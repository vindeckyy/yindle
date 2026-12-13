//! DNS-SD (mDNS/Bonjour) printer advertisement + discovery — a port of
//! `scheduler/dirsvc.c`'s `dnssdRegisterPrinter` + `cupsdStartBrowsing`.
//!
//! Uses the pure-Rust `mdns-sd` responder (no Avahi/D-Bus runtime dep) so
//! yindle can advertise and discover printers self-contained on Linux.
//!
//! ## Advertisement (`cupsdRegisterPrinter`)
//! For each shared printer we register, per upstream:
//!  * `_printer._tcp` — the LPD reservation record (empty TXT, port 0),
//!  * `_ipp._tcp`   — IPP service with the full TXT record (and configured
//!    subtypes such as `_universal._sub._ipp._tcp` for `AirPrint`),
//!  * `_ipps._tcp`  — IPPS service when TLS is enabled,
//!  * `_fax-ipp._tcp` — when the queue is a fax,
//!  * `_http._tcp`   — the web interface (`CUPS @ <computer>`) when `BrowseWebIF` is enabled.
//!
//! ## Discovery (`dnssd` backend)
//! [`browse_ipp`] resolves remote `_ipp._tcp`/`_ipps._tcp` services into
//! [`RemotePrinter`] entries for the `cups-deviced` device list, and
//! [`resolve_uri`] resolves `dnssd://` URIs (including percent-encoded
//! instance names and `?uuid=` selectors) to concrete `ipp{s}://` URIs.

#![forbid(unsafe_code)]

use mdns_sd::{RecvTimeoutError, ServiceDaemon, ServiceEvent, ServiceInfo};
use printer::ptype;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// Default PDL list advertised when a printer does not specify `pdl`,
/// covering IPP Everywhere, Mopria, and Apple `AirPrint` (`image/urf`).
pub const DEFAULT_PDL: &str =
    "application/pdf,application/postscript,image/jpeg,image/pwg-raster,image/urf";

/// Default `BrowseDNSSDSubTypes` list matching upstream CUPS.
pub const DEFAULT_SUBTYPES: &str = "_cups,_print,_universal";

/// Per-printer data needed to build the service TXT record — mirrors the
/// fields `dnssdBuildTxtRecord` reads off `cupsd_printer_t`.
#[derive(Clone, Debug, Default)]
pub struct SharedPrinter {
    pub name: String,
    /// `printer-info` — used in the instance name when set.
    pub info: String,
    /// `make_model` for `ty=` (falls back to "Unknown").
    pub make_model: String,
    /// `printer-location` for `note=`.
    pub location: String,
    /// `pdl` (comma-separated MIME types; defaults to [`DEFAULT_PDL`] when empty).
    pub pdl: String,
    /// `printer-type` bitmask (`printer::ptype::*` / `CUPS_PRINTER_*`).
    pub printer_type: u32,
    /// `printer-state` (idle=3, processing=4, stopped=5).
    pub printer_state: i32,
    /// `printer-uuid` tail (after `"urn:uuid:"`).
    pub uuid: String,
    /// Class (not printer) — flips `rp`/`adminurl` to `/classes/`.
    pub is_class: bool,
    /// Fax queue — registers `_fax-ipp._tcp`.
    pub is_fax: bool,
}

/// Configuration for [`Advertiser::start_with_config`], mirroring CUPS's
/// `DNSSDHostName`, `DNSSDComputerName`, `BrowseWebIF`, `BrowseIPPSOnly`,
/// and `BrowseDNSSDSubTypes` directives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvertiserConfig {
    /// `DNSSDHostName` — host advertised for mDNS resolution (`<host>.local.`).
    pub host: String,
    /// `DNSSDComputerName` — human-readable `@ <computer>` suffix.
    pub computer: String,
    /// IPP/IPPS listening port.
    pub port: u16,
    /// Whether TLS (`_ipps._tcp` + `TLS=1.3`) is enabled.
    pub tls: bool,
    /// `BrowseWebIF` — advertise `_http._tcp` web interface when true.
    pub browse_web_if: bool,
    /// `BrowseIPPSOnly` — suppress unencrypted `_ipp._tcp` / `_printer._tcp`
    /// and only advertise `_ipps._tcp` when true.
    pub browse_ipps_only: bool,
    /// Parsed `BrowseDNSSDSubTypes` tokens (e.g. `["_cups", "_print", "_universal"]`).
    pub subtypes: Vec<String>,
}

impl Default for AdvertiserConfig {
    fn default() -> Self {
        Self {
            host: "localhost".to_string(),
            computer: String::new(),
            port: 631,
            tls: false,
            browse_web_if: false,
            browse_ipps_only: false,
            subtypes: parse_subtypes(Some(DEFAULT_SUBTYPES)),
        }
    }
}

/// Explicit per-protocol listening ports for DNS-SD advertisement (`DN-03`).
///
/// Separates plaintext HTTP/IPP (`http_port`) from TLS HTTPS/IPPS (`tls_port`)
/// so `_ipps._tcp` is never advertised on a plaintext-only listener port and
/// `_ipp._tcp` is never advertised on a direct-TLS-only port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdvertiserPorts {
    /// Listening port for plaintext `_ipp._tcp`, `_fax-ipp._tcp`, and `_http._tcp`
    /// (`None` if no plaintext TCP listener is active).
    pub http_port: Option<u16>,
    /// Listening port for TLS `_ipps._tcp` (and `_https._tcp` web UI fallback)
    /// (`None` if no TLS-capable listener is active).
    pub tls_port: Option<u16>,
}

/// A discovered remote IPP printer (for the `dnssd` backend).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemotePrinter {
    /// `ipp{s}://host:port/<rp>` device URI.
    pub uri: String,
    /// Instance full-name (`<info> @ <computer>._ipp._tcp.local.`).
    pub name: String,
    /// `ty=` make/model for the device `info` field.
    pub make_model: String,
    /// Optional normalized printer UUID from TXT `UUID`/`uuid` (`DN-02`),
    /// with any leading `"urn:uuid:"` prefix stripped.
    pub uuid: Option<String>,
}

/// Maximum safe timeout clamp for mDNS browse/resolve deadlines so huge
/// caller-supplied durations (e.g. `Duration::MAX`) never overflow `Instant::add`.
const MAX_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3600);

/// Maximum RFC 6763 §6.1 byte length of a single DNS TXT `key=value` string.
const MAX_TXT_ENTRY_BYTES: usize = 255;

/// Parsed components of a `dnssd://` device URI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedDnssdUri {
    /// Percent-decoded and DNS-unescaped service instance name (before
    /// optional `.<subtype>._sub` and `._ipp._tcp` / `._ipps._tcp`).
    pub instance: String,
    /// Local mDNS service registration type (`"_ipp._tcp.local."` or `"_ipps._tcp.local."`).
    pub regtype: &'static str,
    /// DNS domain with trailing dot (e.g. `"local."` or `"corp.example.com."`).
    pub domain: String,
    /// `true` for `_ipps._tcp`, `false` for `_ipp._tcp`.
    pub secure: bool,
    /// Explicit resource path if present in the URI (percent-decoded, without leading `/`).
    pub resource_path: Option<String>,
    /// Optional `uuid=` query parameter (normalized without `"urn:uuid:"`).
    pub uuid: Option<String>,
}

impl ParsedDnssdUri {
    /// Full DNS-SD service type including domain (e.g. `"_ipp._tcp.local."`
    /// or `"_ipps._tcp.corp.example.com."`).
    #[must_use]
    pub fn service_type(&self) -> String {
        let base = if self.secure {
            "_ipps._tcp"
        } else {
            "_ipp._tcp"
        };
        format!("{base}.{}", self.domain)
    }
}

/// The mDNS advertiser (`DNSSDContext` + per-printer `dnssd` services).
pub struct Advertiser {
    daemon: ServiceDaemon,
    shutdown_called: bool,
    /// `DNSSDHostName` — `host.local.` the services resolve to.
    host: String,
    /// `DNSSDComputerName` — the `@ <name>` instance suffix.
    computer: String,
    /// Plaintext IPP/HTTP port (if a plaintext TCP listener is active).
    http_port: Option<u16>,
    /// TLS IPPS/HTTPS port (if a TLS-capable TCP listener is active).
    tls_port: Option<u16>,
    /// `BrowseWebIF` setting.
    browse_web_if: bool,
    /// `BrowseIPPSOnly` setting.
    browse_ipps_only: bool,
    /// `BrowseDNSSDSubTypes` tokens.
    subtypes: Vec<String>,
    /// printer name -> its registered service full-names (for unregister).
    registered: HashMap<String, Vec<String>>,
    /// The `_http._tcp` or `_https._tcp` web interface service full-name.
    webif: Option<String>,
}

impl Advertiser {
    /// Start the mDNS daemon + register the web interface (backward-compatible
    /// constructor; enables `BrowseWebIF` and default `_universal` subtype).
    pub fn start(host: &str, computer: &str, port: u16, tls: bool) -> std::io::Result<Self> {
        Self::start_with_config(AdvertiserConfig {
            host: host.to_string(),
            computer: computer.to_string(),
            port,
            tls,
            browse_web_if: true,
            browse_ipps_only: false,
            subtypes: parse_subtypes(Some(DEFAULT_SUBTYPES)),
        })
    }

    /// Start the mDNS daemon honoring full [`AdvertiserConfig`] filtering
    /// (`BrowseWebIF`, `BrowseIPPSOnly`, `BrowseDNSSDSubTypes`).
    pub fn start_with_config(config: AdvertiserConfig) -> std::io::Result<Self> {
        let ports = AdvertiserPorts {
            http_port: (!config.browse_ipps_only).then_some(config.port),
            tls_port: config.tls.then_some(config.port),
        };
        Self::start_with_ports(config, ports)
    }

    /// Start the mDNS daemon honoring [`AdvertiserConfig`] with separate
    /// plaintext HTTP/IPP and TLS HTTPS/IPPS listening ports (`DN-03`).
    pub fn start_with_ports(
        config: AdvertiserConfig,
        ports: AdvertiserPorts,
    ) -> std::io::Result<Self> {
        let daemon =
            ServiceDaemon::new().map_err(|e| std::io::Error::other(format!("mdns-sd: {e}")))?;
        let http_port = if config.browse_ipps_only {
            None
        } else {
            ports.http_port.filter(|&p| p > 0)
        };
        let tls_port = ports.tls_port.filter(|&p| p > 0);
        let mut adv = Self {
            daemon,
            shutdown_called: false,
            host: normalize_local(&config.host),
            computer: config.computer,
            http_port,
            tls_port,
            browse_web_if: config.browse_web_if,
            browse_ipps_only: config.browse_ipps_only,
            subtypes: config.subtypes,
            registered: HashMap::new(),
            webif: None,
        };
        if adv.browse_web_if {
            adv.publish_webif()?;
        }
        Ok(adv)
    }

    /// Configured plaintext HTTP/IPP advertisement port, if any.
    #[must_use]
    pub const fn http_port(&self) -> Option<u16> {
        self.http_port
    }

    /// Configured TLS HTTPS/IPPS advertisement port, if any.
    #[must_use]
    pub const fn tls_port(&self) -> Option<u16> {
        self.tls_port
    }

    /// Build the DNS-SD TXT record for `p` (`dnssdBuildTxtRecord`).
    #[must_use]
    pub fn build_txt_record(
        &self,
        p: &SharedPrinter,
        secure: bool,
        urf: Option<&str>,
    ) -> HashMap<String, String> {
        let has_universal = self
            .subtypes
            .iter()
            .any(|s| s.eq_ignore_ascii_case("_universal"));
        build_txt_record_for(p, &self.adminurl(p, secure), secure, urf, has_universal)
    }

    /// `adminurl` — `http{s}://<host>:<port>/<printers|classes>/<name>`.
    fn adminurl(&self, p: &SharedPrinter, secure: bool) -> String {
        let (scheme, port) = if secure {
            ("https", self.tls_port.or(self.http_port).unwrap_or(631))
        } else {
            ("http", self.http_port.or(self.tls_port).unwrap_or(631))
        };
        format!(
            "{scheme}://{host}:{port}/{sub}/{name}",
            host = self.host,
            sub = if p.is_class { "classes" } else { "printers" },
            name = p.name,
        )
    }

    /// Instance name `"<info|name> @ <computer>"`.
    fn instance(&self, p: &SharedPrinter) -> String {
        let base = if p.info.is_empty() { &p.name } else { &p.info };
        if self.computer.is_empty() {
            base.clone()
        } else {
            format!("{base} @ {}", self.computer)
        }
    }

    /// `cupsdRegisterPrinter` — register a shared printer's services.
    /// Unregisters any prior registration for the same name first.
    pub fn publish(&mut self, p: &SharedPrinter) -> std::io::Result<()> {
        self.publish_with_urf(p, None)
    }

    /// Build the list of `(instance, regtype, port, txt)` service registrations
    /// for `p` honoring `http_port`, `tls_port`, `browse_ipps_only`, and `is_fax`.
    fn build_printer_service_specs(
        &self,
        p: &SharedPrinter,
        urf: Option<&str>,
    ) -> Vec<(String, String, u16, HashMap<String, String>)> {
        let instance = self.instance(p);
        let is_fax = p.is_fax || (p.printer_type & ptype_bit(ptype::FAX) != 0);
        let mut specs = Vec::new();

        if !self.browse_ipps_only {
            if let Some(http_port) = self.http_port {
                // 1. `_printer._tcp` reservation (empty TXT, port 0).
                specs.push((
                    instance.clone(),
                    "_printer._tcp.local.".to_string(),
                    0,
                    HashMap::new(),
                ));

                // 2. `_fax-ipp._tcp` for fax queues.
                if is_fax {
                    specs.push((
                        instance.clone(),
                        "_fax-ipp._tcp.local.".to_string(),
                        http_port,
                        self.build_txt_record(p, false, urf),
                    ));
                }

                // 3. `_ipp._tcp` across all configured subtypes + full TXT record.
                let ipp_txt = self.build_txt_record(p, false, urf);
                for ipp_reg in service_regtypes("_ipp._tcp.local.", &self.subtypes) {
                    specs.push((instance.clone(), ipp_reg, http_port, ipp_txt.clone()));
                }
            }
        }

        // 4. `_ipps._tcp` only when a TLS port is configured (`DN-03`), across all subtypes.
        if let Some(tls_port) = self.tls_port {
            let ipps_txt = self.build_txt_record(p, true, urf);
            for ipps_reg in service_regtypes("_ipps._tcp.local.", &self.subtypes) {
                specs.push((instance.clone(), ipps_reg, tls_port, ipps_txt.clone()));
            }
        }

        specs
    }

    /// Register a shared printer with an optional explicit `AirPrint` `URF=` value.
    ///
    /// Transactional (`DN-06`): if any service registration fails, all services
    /// already registered for `p` during this call are immediately unregistered
    /// before returning the error.
    pub fn publish_with_urf(
        &mut self,
        p: &SharedPrinter,
        urf: Option<&str>,
    ) -> std::io::Result<()> {
        self.unpublish(&p.name);
        let specs = self.build_printer_service_specs(p, urf);
        let names = register_all_or_rollback(
            specs,
            |inst, reg, port, txt| self.register(inst, reg, port, txt),
            |full| {
                let _ = self.daemon.unregister(full);
            },
        )?;
        self.registered.insert(p.name.clone(), names);
        Ok(())
    }

    /// `cupsdDeregisterPrinter` — stop advertising a printer.
    pub fn unpublish(&mut self, name: &str) {
        if let Some(services) = self.registered.remove(name) {
            for full in services {
                let _ = self.daemon.unregister(&full);
            }
        }
    }

    /// `cupsdUpdateDNSSDName` — register the `_http._tcp` (or `_https._tcp` when
    /// TLS-only) web UI service.
    pub fn publish_webif(&mut self) -> std::io::Result<()> {
        let Some((regtype, port)) = self
            .http_port
            .map(|p| ("_http._tcp.local.", p))
            .or_else(|| self.tls_port.map(|p| ("_https._tcp.local.", p)))
        else {
            return Ok(());
        };
        let name = if self.computer.is_empty() {
            "CUPS".to_string()
        } else {
            format!("CUPS @ {}", self.computer)
        };
        let full = self.register(&name, regtype, port, HashMap::new())?;
        self.webif = Some(full);
        Ok(())
    }

    /// Number of printers currently advertised.
    #[must_use]
    pub fn count(&self) -> usize {
        self.registered.len()
    }

    /// Full service names registered for `printer_name` (empty if not advertised).
    #[must_use]
    pub fn registered_services(&self, printer_name: &str) -> &[String] {
        self.registered.get(printer_name).map_or(&[], Vec::as_slice)
    }

    /// Whether the web interface service is currently published.
    #[must_use]
    pub fn has_webif(&self) -> bool {
        self.webif.is_some()
    }

    /// Build a `ServiceInfo` with `.enable_addr_auto()` (`DN-04`) so `mdns-sd`
    /// populates host interface addresses when announcing records on the wire.
    fn build_service_info(
        &self,
        instance: &str,
        regtype: &str,
        port: u16,
        txt: HashMap<String, String>,
    ) -> std::io::Result<ServiceInfo> {
        let info = ServiceInfo::new(
            regtype, instance, &self.host,
            "", // empty static ip — enable_addr_auto() populates host interface addrs
            port, txt,
        )
        .map_err(|e| std::io::Error::other(format!("service info: {e}")))?
        .enable_addr_auto();
        Ok(info)
    }

    /// Register one service; returns its full-name for unregister.
    fn register(
        &self,
        instance: &str,
        regtype: &str,
        port: u16,
        txt: HashMap<String, String>,
    ) -> std::io::Result<String> {
        let info = self.build_service_info(instance, regtype, port, txt)?;
        let full = info.get_fullname().to_string();
        self.daemon
            .register(info)
            .map_err(|e| std::io::Error::other(format!("register {regtype}: {e}")))?;
        Ok(full)
    }

    /// Shut down — unregister all services and stop the background mDNS daemon.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if !self.shutdown_called {
            self.shutdown_called = true;
            let _ = self.daemon.shutdown();
        }
    }
}

impl Drop for Advertiser {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

/// Register a batch of services transactionally; on any failure, unregister
/// every earlier unique service fullname from the batch in reverse order (`DN-06`).
fn register_all_or_rollback<R, U>(
    specs: Vec<(String, String, u16, HashMap<String, String>)>,
    mut register_one: R,
    mut unregister_one: U,
) -> std::io::Result<Vec<String>>
where
    R: FnMut(&str, &str, u16, HashMap<String, String>) -> std::io::Result<String>,
    U: FnMut(&str),
{
    let mut registered = Vec::with_capacity(specs.len());
    for (instance, regtype, port, txt) in specs {
        match register_one(&instance, &regtype, port, txt) {
            Ok(full) => {
                if !registered.contains(&full) {
                    registered.push(full);
                }
            }
            Err(e) => {
                for full in registered.into_iter().rev() {
                    unregister_one(&full);
                }
                return Err(e);
            }
        }
    }
    Ok(registered)
}

const fn ptype_bit(bit: i32) -> u32 {
    bit.cast_unsigned()
}

/// Normalize a printer's `pdl` string, forwarding real MIME types verbatim
/// and falling back to [`DEFAULT_PDL`] when empty.
#[must_use]
pub fn effective_pdl(pdl: &str) -> String {
    let parts: Vec<&str> = pdl
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        DEFAULT_PDL.to_string()
    } else {
        parts.join(",")
    }
}

/// Build a comma-separated `pdl=` TXT value from a list of supported MIME types.
#[must_use]
pub fn pdl_from_mime_types(mime_types: &[&str]) -> String {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for &m in mime_types {
        let trimmed = m.trim();
        if !trimmed.is_empty() && seen.insert(trimmed.to_ascii_lowercase()) {
            out.push(trimmed);
        }
    }
    out.join(",")
}

/// Compute an AirPrint-compatible `URF=` TXT record value from CUPS `printer-type` flags.
#[must_use]
pub fn default_urf(printer_type: u32) -> String {
    let mut tokens = vec!["W8"];
    if printer_type & ptype_bit(ptype::COLOR) != 0 {
        tokens.push("SRGB24");
    }
    if printer_type & ptype_bit(ptype::COPIES) != 0 {
        tokens.push("CP255");
    } else {
        tokens.push("CP1");
    }
    tokens.push("RS600");
    if printer_type & ptype_bit(ptype::DUPLEX) != 0 {
        tokens.push("DM1");
    }
    tokens.join(",")
}

/// Parse a `BrowseDNSSDSubTypes` directive string (e.g. `"_cups,_print,_universal"`).
#[must_use]
pub fn parse_subtypes(directive: Option<&str>) -> Vec<String> {
    let Some(raw) = directive else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tok in raw.split(|c: char| c == ',' || c.is_whitespace()) {
        let t = tok.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("none") || t.eq_ignore_ascii_case("all") {
            continue;
        }
        let normalized = if t.starts_with('_') {
            t.to_ascii_lowercase()
        } else {
            format!("_{}", t.to_ascii_lowercase())
        };
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

/// Format the mDNS registration type including the primary subtype when configured.
///
/// Prefers `_universal` when present so `AirPrint` clients browsing
/// `_universal._sub._ipp._tcp.local.` discover the queue.
#[must_use]
pub fn service_regtype(base_regtype: &str, subtypes: &[String]) -> String {
    let primary = subtypes
        .iter()
        .find(|s| s.eq_ignore_ascii_case("_universal"))
        .or_else(|| subtypes.first());
    match primary {
        Some(sub) => format!("{sub}._sub.{base_regtype}"),
        None => base_regtype.to_string(),
    }
}

/// Format all mDNS registration types for `base_regtype` covering every
/// configured subtype in `subtypes`.
///
/// When `subtypes` is empty, returns `[base_regtype]`. When `_universal` is
/// present alongside other subtypes, it is placed last so registering the
/// returned list in order emits unsolicited PTR announcements for every
/// subtype while leaving `_universal` active in `mdns-sd`'s per-fullname
/// service registry for ongoing `AirPrint` queries.
#[must_use]
pub fn service_regtypes(base_regtype: &str, subtypes: &[String]) -> Vec<String> {
    if subtypes.is_empty() {
        return vec![base_regtype.to_string()];
    }
    let mut out = Vec::with_capacity(subtypes.len());
    let mut universal = None;
    for sub in subtypes {
        if sub.eq_ignore_ascii_case("_universal") {
            universal = Some(format!("{sub}._sub.{base_regtype}"));
        } else {
            out.push(format!("{sub}._sub.{base_regtype}"));
        }
    }
    if let Some(u) = universal {
        out.push(u);
    }
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn truncate_comma_list(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut out = String::with_capacity(max_bytes);
    for item in s.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let needed = if out.is_empty() {
            item.len()
        } else {
            item.len() + 1
        };
        if out.len() + needed <= max_bytes {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(item);
        } else {
            break;
        }
    }
    if out.is_empty() {
        truncate_utf8(s, max_bytes).to_string()
    } else {
        out
    }
}

/// Insert a TXT `key=value` entry capped to RFC 6763 §6.1's 255-byte string limit.
fn insert_txt_capped(map: &mut HashMap<String, String>, key: &str, val: &str, comma_list: bool) {
    let max_val = MAX_TXT_ENTRY_BYTES.saturating_sub(key.len().saturating_add(1));
    let capped = if comma_list {
        truncate_comma_list(val, max_val)
    } else {
        truncate_utf8(val, max_val).to_string()
    };
    map.insert(key.to_string(), capped);
}

/// Build the full CUPS DNS-SD TXT record map for a printer.
/// Every `key=value` entry is capped to RFC 6763 §6.1's 255-byte limit.
#[must_use]
pub fn build_txt_record_for(
    p: &SharedPrinter,
    adminurl: &str,
    secure: bool,
    urf: Option<&str>,
    include_universal_urf: bool,
) -> HashMap<String, String> {
    let mut t = HashMap::new();
    let resource_path = format!(
        "{}/{}",
        if p.is_class { "classes" } else { "printers" },
        p.name
    );
    insert_txt_capped(&mut t, "txtvers", "1", false);
    insert_txt_capped(&mut t, "qtotal", "1", false);
    insert_txt_capped(&mut t, "rp", &resource_path, false);
    insert_txt_capped(
        &mut t,
        "ty",
        if p.make_model.is_empty() {
            "Unknown"
        } else {
            &p.make_model
        },
        false,
    );
    insert_txt_capped(&mut t, "adminurl", adminurl, false);
    if !p.location.is_empty() {
        insert_txt_capped(&mut t, "note", &p.location, false);
    }
    insert_txt_capped(&mut t, "priority", "0", false);

    let pdl = effective_pdl(&p.pdl);
    let pdl_has_urf = pdl
        .split(',')
        .any(|m| m.trim().eq_ignore_ascii_case("image/urf"));
    insert_txt_capped(&mut t, "pdl", &pdl, true);

    if let Some(u) = urf.map(str::trim).filter(|s| !s.is_empty()) {
        insert_txt_capped(&mut t, "URF", u, true);
    } else if pdl_has_urf || include_universal_urf {
        insert_txt_capped(&mut t, "URF", &default_urf(p.printer_type), true);
    }

    let raw_uuid = p.uuid.trim();
    if !raw_uuid.is_empty() {
        let clean_uuid = strip_prefix_ignore_ascii_case(raw_uuid, "urn:uuid:")
            .unwrap_or(raw_uuid)
            .trim();
        if !clean_uuid.is_empty() {
            insert_txt_capped(&mut t, "UUID", clean_uuid, false);
        }
    }
    if secure {
        insert_txt_capped(&mut t, "TLS", "1.3", false);
    }

    // Official CUPS CUPS_PRINTER_* / printer::ptype::* capability bitmasks.
    let cap = |bit: i32| {
        if p.printer_type & ptype_bit(bit) != 0 {
            "T"
        } else {
            "F"
        }
    };
    insert_txt_capped(&mut t, "Color", cap(ptype::COLOR), false);
    insert_txt_capped(&mut t, "Duplex", cap(ptype::DUPLEX), false);
    insert_txt_capped(&mut t, "Staple", cap(ptype::STAPLE), false);
    insert_txt_capped(&mut t, "Copies", cap(ptype::COPIES), false);
    insert_txt_capped(&mut t, "Collate", cap(ptype::COLLATE), false);
    insert_txt_capped(&mut t, "Punch", cap(ptype::PUNCH), false);
    insert_txt_capped(&mut t, "Bind", cap(ptype::BIND), false);
    insert_txt_capped(&mut t, "Sort", cap(ptype::SORT), false);
    if p.printer_type & ptype_bit(ptype::SCANNER) != 0 {
        insert_txt_capped(&mut t, "Scan", "T", false);
    }
    if p.is_fax || (p.printer_type & ptype_bit(ptype::FAX) != 0) {
        insert_txt_capped(&mut t, "Fax", "T", false);
        insert_txt_capped(&mut t, "rfo", &resource_path, false);
    }
    insert_txt_capped(
        &mut t,
        "printer-type",
        &format!("{:#010x}", p.printer_type),
        false,
    );
    insert_txt_capped(&mut t, "printer-state", &p.printer_state.to_string(), false);
    insert_txt_capped(&mut t, "mopria-certified", "1.3", false);
    t
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-decode a URI component (`%20` -> space, UTF-8 multi-byte sequences preserved).
/// Requires both hex digits to be ASCII hexadecimal digits so malformed sequences
/// like `%+A` or `%+0` cannot decode into control characters.
#[must_use]
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Unescape RFC 6763 §4.3 / RFC 1035 §5.1 DNS label escapes (`\.`, `\\`, `\ `,
/// and 3-digit decimal `\DDD` octets `000..=255`).
fn unescape_dns_label(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if i + 3 < bytes.len()
                && bytes[i + 1].is_ascii_digit()
                && bytes[i + 2].is_ascii_digit()
                && bytes[i + 3].is_ascii_digit()
            {
                let val = u16::from(bytes[i + 1] - b'0') * 100
                    + u16::from(bytes[i + 2] - b'0') * 10
                    + u16::from(bytes[i + 3] - b'0');
                if let Ok(b) = u8::try_from(val) {
                    out.push(b);
                    i += 4;
                    continue;
                }
            }
            if matches!(bytes[i + 1], b'.' | b'\\' | b' ') {
                out.push(bytes[i + 1]);
                i += 2;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_escaped_at(bytes: &[u8], idx: usize) -> bool {
    let mut backslashes = 0usize;
    let mut j = idx;
    while j > 0 && bytes[j - 1] == b'\\' {
        backslashes += 1;
        j -= 1;
    }
    backslashes % 2 == 1
}

fn find_last_unescaped_dot(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut last = None;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'.' {
            last = Some(i);
        }
        i += 1;
    }
    last
}

fn is_valid_dns_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Split raw authority `<instance>[.<subtype>._sub]._<ipp|ipps>._tcp[.<domain>]`
/// structurally BEFORE percent-decoding the instance label.
fn split_service_authority(raw_authority: &str) -> Option<(&str, bool, String)> {
    let auth = raw_authority.strip_suffix('.').unwrap_or(raw_authority);
    let bytes = auth.as_bytes();

    // Scan from right to left for the service-type boundary (`._ipps._tcp` or `._ipp._tcp`).
    let mut found: Option<(&str, bool, &str)> = None;
    for i in (0..bytes.len()).rev() {
        if bytes[i] != b'.' || is_escaped_at(bytes, i) {
            continue;
        }
        let tail = &auth[i..];
        if let Some(after) = strip_prefix_ignore_ascii_case(tail, "._ipps._tcp") {
            if after.is_empty() || after.starts_with('.') {
                found = Some((&auth[..i], true, after));
                break;
            }
        }
        if let Some(after) = strip_prefix_ignore_ascii_case(tail, "._ipp._tcp") {
            if after.is_empty() || after.starts_with('.') {
                found = Some((&auth[..i], false, after));
                break;
            }
        }
    }
    let (mut before_service, secure, after_service) = found?;

    let domain = if after_service.is_empty() {
        "local.".to_string()
    } else {
        let dom = &after_service[1..];
        if !is_valid_dns_domain(dom) {
            return None;
        }
        format!("{}.", dom.to_ascii_lowercase())
    };

    // Strip optional DNS-SD subtype suffixes (`<subtype>._sub`), e.g. `._universal._sub`.
    while let Some(without_sub) = strip_suffix_ignore_ascii_case(before_service, "._sub") {
        let dot = find_last_unescaped_dot(without_sub)?;
        let sub_label = &without_sub[dot + 1..];
        if sub_label.is_empty()
            || sub_label.len() > 63
            || !sub_label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return None;
        }
        before_service = &without_sub[..dot];
    }

    if before_service.is_empty() {
        return None;
    }

    Some((before_service, secure, domain))
}

/// Parse a `dnssd://<instance>[.<subtypes>._sub]._<ipp|ipps>._tcp[.<domain>][/<rp>][?uuid=<id>]` URI.
#[must_use]
pub fn parse_dnssd_uri(device_uri: &str) -> Option<ParsedDnssdUri> {
    let rest = strip_prefix_ignore_ascii_case(device_uri, "dnssd://")?;
    let rest = rest.split('#').next().unwrap_or(rest);
    let (without_query, query) = match rest.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (rest, None),
    };
    let (raw_authority, raw_path) = match without_query.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (without_query, None),
    };

    let (raw_instance, secure, domain) = split_service_authority(raw_authority)?;
    let regtype = if secure {
        "_ipps._tcp.local."
    } else {
        "_ipp._tcp.local."
    };
    let instance = unescape_dns_label(&percent_decode(raw_instance));
    if instance.is_empty() {
        return None;
    }

    let resource_path = raw_path
        .map(percent_decode)
        .map(|p| p.trim_start_matches('/').to_string())
        .filter(|p| !p.is_empty());

    let uuid = query.and_then(|q| {
        q.split('&').find_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            if k.eq_ignore_ascii_case("uuid") && !v.is_empty() {
                let decoded = percent_decode(v);
                let trimmed = decoded.trim();
                let clean = strip_prefix_ignore_ascii_case(trimmed, "urn:uuid:")
                    .unwrap_or(trimmed)
                    .trim();
                (!clean.is_empty()).then(|| clean.to_string())
            } else {
                None
            }
        })
    });

    Some(ParsedDnssdUri {
        instance,
        regtype,
        domain,
        secure,
        resource_path,
        uuid,
    })
}

fn strip_suffix_ignore_ascii_case<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let sb = s.as_bytes();
    let suf = suffix.as_bytes();
    if sb.len() >= suf.len() {
        let split = sb.len() - suf.len();
        if sb[split..].eq_ignore_ascii_case(suf) && s.is_char_boundary(split) {
            return Some(&s[..split]);
        }
    }
    None
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let sb = s.as_bytes();
    let pre = prefix.as_bytes();
    if sb.len() >= pre.len()
        && sb[..pre.len()].eq_ignore_ascii_case(pre)
        && s.is_char_boundary(pre.len())
    {
        Some(&s[pre.len()..])
    } else {
        None
    }
}

/// Check whether a resolved mDNS service full-name and optional TXT `UUID` match `parsed`.
#[must_use]
pub fn service_matches(parsed: &ParsedDnssdUri, fullname: &str, txt_uuid: Option<&str>) -> bool {
    let reg_suffix = format!(".{}", parsed.service_type());
    let Some(raw_inst) = strip_suffix_ignore_ascii_case(fullname, &reg_suffix) else {
        return false;
    };
    if !raw_inst.eq_ignore_ascii_case(&parsed.instance)
        && !unescape_dns_label(raw_inst).eq_ignore_ascii_case(&parsed.instance)
    {
        return false;
    }
    if let Some(expected_uuid) = &parsed.uuid {
        let Some(actual) = txt_uuid else {
            return false;
        };
        let actual_trimmed = actual.trim();
        let actual = strip_prefix_ignore_ascii_case(actual_trimmed, "urn:uuid:")
            .unwrap_or(actual_trimmed)
            .trim();
        if !actual.eq_ignore_ascii_case(expected_uuid) {
            return false;
        }
    }
    true
}

fn format_validated_host(host: &str) -> Option<String> {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let v6: std::net::Ipv6Addr = inner.parse().ok()?;
        return Some(format!("[{v6}]"));
    }
    if let Ok(v6) = trimmed.parse::<std::net::Ipv6Addr>() {
        return Some(format!("[{v6}]"));
    }
    if !is_valid_dns_domain(trimmed) {
        return None;
    }
    Some(trimmed.to_string())
}

fn percent_encode_segment(seg: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(seg.len());
    for b in seg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// Validate host/port/resource-path and format an `ipp://` or `ipps://` URI.
///
/// Rejects `port == 0`, empty/malformed hostnames (preventing authority/CRLF
/// injection), brackets IPv6 literals, rejects ASCII control characters and
/// `?`/`#` in `rp`, and percent-encodes each `/`-separated path segment.
#[must_use]
pub fn format_ipp_uri(secure: bool, host: &str, port: u16, rp: &str) -> Option<String> {
    if port == 0 {
        return None;
    }
    let clean_host = format_validated_host(host)?;
    if rp
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'?' || b == b'#')
    {
        return None;
    }
    let clean_rp = rp.trim_start_matches('/');
    let encoded_rp = if clean_rp.is_empty() {
        String::new()
    } else {
        clean_rp
            .split('/')
            .map(percent_encode_segment)
            .collect::<Vec<_>>()
            .join("/")
    };
    let scheme = if secure { "ipps" } else { "ipp" };
    Some(format!("{scheme}://{clean_host}:{port}/{encoded_rp}"))
}

fn deadline_from_timeout(timeout: Duration) -> Instant {
    let now = Instant::now();
    let clamped = timeout.min(MAX_DISCOVERY_TIMEOUT);
    now.checked_add(clamped).unwrap_or(now)
}

fn collect_browse_pollers<F>(
    deadline: Instant,
    pollers: &mut [(bool, F, bool)],
) -> Vec<RemotePrinter>
where
    F: FnMut(Duration) -> Result<ServiceEvent, RecvTimeoutError>,
{
    let mut out = Vec::new();
    let mut seen_uris = HashSet::new();

    while Instant::now() < deadline && pollers.iter().any(|p| p.2) {
        for (secure, poll, alive) in pollers.iter_mut() {
            if !*alive {
                continue;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let slice = remaining.min(Duration::from_millis(25));
            match poll(slice) {
                Ok(ServiceEvent::ServiceResolved(info)) => {
                    let rp = info.get_property_val_str("rp").unwrap_or("ipp/print");
                    let Some(uri) =
                        format_ipp_uri(*secure, info.get_hostname(), info.get_port(), rp)
                    else {
                        continue;
                    };
                    let uuid = info
                        .get_property_val_str("UUID")
                        .or_else(|| info.get_property_val_str("uuid"))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|raw| {
                            strip_prefix_ignore_ascii_case(raw, "urn:uuid:")
                                .unwrap_or(raw)
                                .trim()
                                .to_string()
                        })
                        .filter(|s| !s.is_empty());
                    if seen_uris.insert(uri.clone()) {
                        out.push(RemotePrinter {
                            uri,
                            name: info.get_fullname().to_string(),
                            make_model: info
                                .get_property_val_str("ty")
                                .unwrap_or_default()
                                .to_string(),
                            uuid,
                        });
                    }
                }
                Ok(_) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => *alive = false,
            }
        }
    }
    out
}

/// `cupsdStartBrowsing`-style discovery — resolve `_ipp._tcp` and `_ipps._tcp`
/// services on the local network concurrently until `timeout` elapses, returning
/// deduplicated [`RemotePrinter`] entries.
#[must_use]
pub fn browse_ipp(timeout: Duration) -> Vec<RemotePrinter> {
    let Ok(daemon) = ServiceDaemon::new() else {
        return Vec::new();
    };
    let mut active_types = Vec::new();
    let mut pollers = Vec::new();
    for (regtype, secure) in [("_ipp._tcp.local.", false), ("_ipps._tcp.local.", true)] {
        if let Ok(rx) = daemon.browse(regtype) {
            active_types.push(regtype);
            pollers.push((secure, move |d| rx.recv_timeout(d), true));
        }
    }

    let out = collect_browse_pollers(deadline_from_timeout(timeout), &mut pollers);
    for regtype in active_types {
        let _ = daemon.stop_browse(regtype);
    }
    let _ = daemon.shutdown();
    out
}

/// `hostname.local.` — ensure the mDNS host has the `.local.` suffix,
/// falling back to `"localhost.local."` if the input has no host label.
fn normalize_local(host: &str) -> String {
    let h = host.trim().trim_matches('.');
    if h.is_empty() || h.eq_ignore_ascii_case("local") {
        return "localhost.local.".to_string();
    }
    if strip_suffix_ignore_ascii_case(h, ".local").is_some() {
        format!("{h}.")
    } else {
        format!("{h}.local.")
    }
}

fn resolve_with_poller<F>(parsed: &ParsedDnssdUri, deadline: Instant, mut poll: F) -> Option<String>
where
    F: FnMut(Duration) -> Result<ServiceEvent, RecvTimeoutError>,
{
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        let slice = remaining.min(Duration::from_millis(25));
        match poll(slice) {
            Ok(ServiceEvent::ServiceResolved(info)) => {
                let txt_uuid = info
                    .get_property_val_str("UUID")
                    .or_else(|| info.get_property_val_str("uuid"));
                if service_matches(parsed, info.get_fullname(), txt_uuid) {
                    let rp = parsed
                        .resource_path
                        .as_deref()
                        .or_else(|| info.get_property_val_str("rp"))
                        .unwrap_or("ipp/print");
                    if let Some(uri) =
                        format_ipp_uri(parsed.secure, info.get_hostname(), info.get_port(), rp)
                    {
                        return Some(uri);
                    }
                }
            }
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    None
}

/// Resolve a `dnssd://<instance>._ipp._tcp.local./<rp>` device URI to a real
/// `ipp{s}://host:port/<rp>` URI — the dnssd backend's print-path resolution
/// (upstream `backend/dnssd.c` `cupsBackendResolve`).
///
/// Decodes percent-encoded instance/path components, honors optional `?uuid=`,
/// and waits until `timeout` elapses rather than stopping on brief mDNS silence.
#[must_use]
pub fn resolve_uri(device_uri: &str, timeout: Duration) -> Option<String> {
    let parsed = parse_dnssd_uri(device_uri)?;
    let regtype = parsed.service_type();
    let daemon = ServiceDaemon::new().ok()?;
    let receiver = daemon.browse(&regtype).ok()?;
    let found = resolve_with_poller(&parsed, deadline_from_timeout(timeout), |d| {
        receiver.recv_timeout(d)
    });
    let _ = daemon.stop_browse(&regtype);
    let _ = daemon.shutdown();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_host() {
        assert_eq!(normalize_local("server"), "server.local.");
        assert_eq!(normalize_local("server.local."), "server.local.");
        assert_eq!(normalize_local("server.local"), "server.local.");
    }

    #[test]
    fn txt_record_printer_type_bitmasks_match_cups_constants() {
        // Verify BW (0x04) and DEFAULT (0x20000) do NOT set Color or Scan!
        let bw_only = SharedPrinter {
            name: "mono".into(),
            printer_type: ptype_bit(ptype::BW) | ptype_bit(ptype::DEFAULT),
            ..Default::default()
        };
        let t_bw = build_txt_record_for(
            &bw_only,
            "http://h.local.:631/printers/mono",
            false,
            None,
            false,
        );
        assert_eq!(t_bw["Color"], "F");
        assert_eq!(t_bw["Duplex"], "F");
        assert_eq!(t_bw["Staple"], "F");
        assert_eq!(t_bw["Copies"], "F");
        assert_eq!(t_bw["Collate"], "F");
        assert_eq!(t_bw["Punch"], "F");
        assert_eq!(t_bw["Bind"], "F");
        assert_eq!(t_bw["Sort"], "F");
        assert!(!t_bw.contains_key("Scan"));
        assert!(!t_bw.contains_key("Fax"));
        assert_eq!(t_bw["ty"], "Unknown");
        assert_eq!(t_bw["pdl"], DEFAULT_PDL);
        assert_eq!(t_bw["URF"], "W8,CP1,RS600");

        // Verify every official capability bit individually and combined.
        let full = SharedPrinter {
            name: "office".into(),
            info: "Office MFP".into(),
            make_model: "HP LaserJet".into(),
            location: "Floor 3".into(),
            pdl: "application/pdf, image/urf, image/pwg-raster".into(),
            printer_type: ptype_bit(ptype::COLOR)
                | ptype_bit(ptype::DUPLEX)
                | ptype_bit(ptype::STAPLE)
                | ptype_bit(ptype::COPIES)
                | ptype_bit(ptype::COLLATE)
                | ptype_bit(ptype::PUNCH)
                | ptype_bit(ptype::BIND)
                | ptype_bit(ptype::SORT)
                | ptype_bit(ptype::SCANNER)
                | ptype_bit(ptype::FAX),
            printer_state: 3,
            uuid: "urn:uuid:abc-123".into(),
            is_class: true,
            is_fax: false,
        };
        let t = build_txt_record_for(
            &full,
            "https://h.local.:631/classes/office",
            true,
            None,
            true,
        );
        assert_eq!(t["rp"], "classes/office");
        assert_eq!(t["ty"], "HP LaserJet");
        assert_eq!(t["note"], "Floor 3");
        assert_eq!(t["TLS"], "1.3");
        assert_eq!(t["UUID"], "abc-123");
        assert_eq!(t["Color"], "T");
        assert_eq!(t["Duplex"], "T");
        assert_eq!(t["Staple"], "T");
        assert_eq!(t["Copies"], "T");
        assert_eq!(t["Collate"], "T");
        assert_eq!(t["Punch"], "T");
        assert_eq!(t["Bind"], "T");
        assert_eq!(t["Sort"], "T");
        assert_eq!(t["Scan"], "T");
        assert_eq!(t["Fax"], "T");
        assert_eq!(t["rfo"], "classes/office");
        assert_eq!(t["pdl"], "application/pdf,image/urf,image/pwg-raster");
        assert_eq!(t["URF"], "W8,SRGB24,CP255,RS600,DM1");

        // Explicit URF override and non-URF PDL without universal subtype.
        let custom = SharedPrinter {
            name: "raw".into(),
            pdl: "application/postscript".into(),
            ..Default::default()
        };
        let t_no_urf =
            build_txt_record_for(&custom, "http://h:631/printers/raw", false, None, false);
        assert!(!t_no_urf.contains_key("URF"));
        let t_override = build_txt_record_for(
            &custom,
            "http://h:631/printers/raw",
            false,
            Some("W8,RS300"),
            false,
        );
        assert_eq!(t_override["URF"], "W8,RS300");
    }

    #[test]
    fn pdl_and_subtype_helpers() {
        assert_eq!(effective_pdl(""), DEFAULT_PDL);
        assert_eq!(effective_pdl(" , "), DEFAULT_PDL);
        assert_eq!(
            effective_pdl("application/pdf, image/jpeg "),
            "application/pdf,image/jpeg"
        );
        assert_eq!(
            pdl_from_mime_types(&["application/pdf", "IMAGE/URF", "image/urf", ""]),
            "application/pdf,IMAGE/URF"
        );

        assert_eq!(
            parse_subtypes(Some("_cups,_print,_universal,none,all,custom")),
            vec!["_cups", "_print", "_universal", "_custom"]
        );
        assert_eq!(parse_subtypes(None), Vec::<String>::new());
        assert_eq!(
            service_regtype(
                "_ipp._tcp.local.",
                &parse_subtypes(Some("_cups,_universal"))
            ),
            "_universal._sub._ipp._tcp.local."
        );
        assert_eq!(
            service_regtype("_ipp._tcp.local.", &parse_subtypes(Some("_cups"))),
            "_cups._sub._ipp._tcp.local."
        );
        assert_eq!(service_regtype("_ipp._tcp.local.", &[]), "_ipp._tcp.local.");
    }

    #[test]
    fn percent_decode_and_parse_dnssd_uri() {
        assert_eq!(
            percent_decode("HP%20LaserJet%20%40%20Office"),
            "HP LaserJet @ Office"
        );
        assert_eq!(percent_decode("caf%C3%A9%ZZ%2"), "café%ZZ%2");

        let parsed = parse_dnssd_uri(
            "dnssd://HP%20Office%20%40%20server._ipps._tcp.local./printers/my%20queue?uuid=urn:uuid:1111-2222",
        )
        .unwrap();
        assert_eq!(parsed.instance, "HP Office @ server");
        assert_eq!(parsed.regtype, "_ipps._tcp.local.");
        assert!(parsed.secure);
        assert_eq!(parsed.resource_path.as_deref(), Some("printers/my queue"));
        assert_eq!(parsed.uuid.as_deref(), Some("1111-2222"));

        assert!(service_matches(
            &parsed,
            "HP Office @ server._ipps._tcp.local.",
            Some("urn:uuid:1111-2222")
        ));
        assert!(!service_matches(
            &parsed,
            "HP Office @ server._ipps._tcp.local.",
            Some("9999-0000")
        ));
        assert!(!service_matches(
            &parsed,
            "HP Office @ server._ipps._tcp.local.",
            None
        ));
        assert!(!service_matches(
            &parsed,
            "Other._ipps._tcp.local.",
            Some("1111-2222")
        ));
        assert!(!service_matches(
            &parsed,
            "HP Office @ server._ipp._tcp.local.",
            Some("1111-2222")
        ));

        let simple = parse_dnssd_uri("DNSSD://Printer%201._ipp._tcp.local/?uuid=abcd").unwrap();
        assert_eq!(simple.instance, "Printer 1");
        assert!(!simple.secure);

        // Regression (fuzz crash-89b6124b): whitespace after `urn:uuid:` must be trimmed
        // identically in both `parse_dnssd_uri` and `service_matches` (and whitespace-only -> None).
        let spaced =
            parse_dnssd_uri("dnssd://HP._ipps._tcp/?uuid=urn:uuid:%201111-2222%20").unwrap();
        assert_eq!(spaced.uuid.as_deref(), Some("1111-2222"));
        assert!(service_matches(
            &spaced,
            "HP._ipps._tcp.local.",
            Some("1111-2222")
        ));
        assert!(service_matches(
            &spaced,
            "HP._ipps._tcp.local.",
            Some("urn:uuid: 1111-2222 ")
        ));
        let empty_urn = parse_dnssd_uri("dnssd://HP._ipps._tcp/?uuid=urn:uuid:%20%20").unwrap();
        assert_eq!(empty_urn.uuid, None);
        assert_eq!(simple.resource_path, None);
        assert_eq!(simple.uuid.as_deref(), Some("abcd"));

        let no_path = parse_dnssd_uri("dnssd://Lab._ipp._tcp").unwrap();
        assert_eq!(no_path.instance, "Lab");
        assert_eq!(no_path.resource_path, None);
        assert_eq!(no_path.uuid, None);

        assert!(parse_dnssd_uri("ipp://localhost/printers/x").is_none());
        assert!(parse_dnssd_uri("dnssd://._ipp._tcp.local.").is_none());
        assert!(parse_dnssd_uri("dnssd://bad._http._tcp.local.").is_none());

        // Multi-byte UTF-8 straddling ASCII slice boundaries must never panic.
        assert!(parse_dnssd_uri("aéééé://bad").is_none());
        assert!(parse_dnssd_uri("dnssd://aéééééééé").is_none());
        let utf8_uri = parse_dnssd_uri(
            "dnssd://Caf%C3%A9%20%E3%83%97%E3%83%AA%E3%83%B3%E3%82%BF._ipp._tcp.local./?uuid=%C3%A9%C3%A9%C3%A9%C3%A9%C3%A9",
        )
        .unwrap();
        assert_eq!(utf8_uri.instance, "Café プリンタ");
        assert_eq!(utf8_uri.uuid.as_deref(), Some("ééééé"));
        assert!(!service_matches(
            &utf8_uri,
            "aéééééééééééééééé",
            Some("aééééééé")
        ));
        assert!(service_matches(
            &utf8_uri,
            "Café プリンタ._ipp._tcp.local.",
            Some("ééééé")
        ));
    }

    #[test]
    fn advertiser_config_filtering_and_publish_lifecycle() {
        // Default config has BrowseWebIF = false, BrowseIPPSOnly = false.
        let cfg = AdvertiserConfig {
            host: "testhost".into(),
            computer: "Lab".into(),
            port: 10631,
            tls: true,
            browse_web_if: false,
            browse_ipps_only: true,
            ..Default::default()
        };
        let mut adv_ipps = Advertiser::start_with_config(cfg).unwrap();
        assert!(!adv_ipps.has_webif());
        let p = SharedPrinter {
            name: "secureq".into(),
            info: "Secure Queue".into(),
            make_model: "PWG Printer".into(),
            location: "Server Room".into(),
            pdl: "application/pdf,image/urf".into(),
            printer_type: ptype_bit(ptype::COLOR) | ptype_bit(ptype::DUPLEX),
            printer_state: 3,
            uuid: "urn:uuid:deadbeef".into(),
            is_class: false,
            is_fax: true,
        };
        adv_ipps.publish(&p).unwrap();
        assert_eq!(adv_ipps.count(), 1);
        // BrowseIPPSOnly suppresses _printer._tcp, _fax-ipp._tcp, and _ipp._tcp.
        let svcs = adv_ipps.registered_services("secureq");
        assert_eq!(svcs.len(), 1);
        assert!(svcs[0].contains("_ipps._tcp.local."));
        let txt = adv_ipps.build_txt_record(&p, true, None);
        assert_eq!(txt["Color"], "T");
        assert_eq!(txt["Duplex"], "T");
        assert_eq!(txt["TLS"], "1.3");
        adv_ipps.unpublish("secureq");
        assert_eq!(adv_ipps.count(), 0);
        assert_eq!(adv_ipps.registered_services("secureq"), &[] as &[String]);
        adv_ipps.shutdown();

        // Standard Advertiser::start enables webif + publishes _printer, _fax-ipp, _ipp, _ipps.
        let mut adv = Advertiser::start("testhost", "", 10632, true).unwrap();
        assert!(adv.has_webif());
        assert_eq!(
            adv.instance(&SharedPrinter {
                name: "q".into(),
                ..Default::default()
            }),
            "q"
        );
        adv.publish(&p).unwrap();
        let svcs = adv.registered_services("secureq");
        assert_eq!(svcs.len(), 4);
        adv.shutdown();

        let adv2 = Advertiser::start("h", "Workstation", 631, false).unwrap();
        assert_eq!(
            adv2.instance(&SharedPrinter {
                name: "q".into(),
                info: "My Printer".into(),
                ..Default::default()
            }),
            "My Printer @ Workstation"
        );
        adv2.shutdown();
    }

    #[test]
    fn browse_and_resolve_respect_deadline() {
        // Publish a unique local printer so browse_ipp / resolve_uri can also
        // exercise live mDNS resolution if multicast loopback is available,
        // and verify deadline enforcement (never exits prematurely on brief silence).
        let unique_name = format!("pwtest{}", std::process::id());
        let mut adv = Advertiser::start("pwtesthost", "TestBox", 16631, true).unwrap();
        let p = SharedPrinter {
            name: unique_name.clone(),
            info: format!("PW Test {}", std::process::id()),
            make_model: "Yindle Test".into(),
            pdl: "application/pdf,image/urf".into(),
            printer_type: ptype_bit(ptype::COLOR),
            printer_state: 3,
            uuid: "urn:uuid:12345678-1234-1234-1234-123456789abc".into(),
            ..Default::default()
        };
        adv.publish(&p).unwrap();

        let start = Instant::now();
        let found = browse_ipp(Duration::from_millis(250));
        // Must wait for the full deadline (at least ~200ms), NOT bail at 120ms!
        assert!(start.elapsed() >= Duration::from_millis(200));
        let _ = found;

        // Invalid URI returns immediately without waiting.
        assert!(resolve_uri("http://not-dnssd", Duration::from_millis(500)).is_none());

        // Non-existent service waits full deadline and returns None.
        let r_start = Instant::now();
        let miss = resolve_uri(
            "dnssd://No%20Such%20Printer%20999._ipp._tcp.local./printers/none",
            Duration::from_millis(200),
        );
        assert!(miss.is_none());
        assert!(r_start.elapsed() >= Duration::from_millis(180));

        // Attempt live resolve of the published service (may succeed on multicast-enabled hosts).
        let encoded = format!("dnssd://PW%20Test%20{}%20%40%20TestBox._ipp._tcp.local./?uuid=12345678-1234-1234-1234-123456789abc", std::process::id());
        let _ = resolve_uri(&encoded, Duration::from_millis(300));

        adv.shutdown();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn browse_and_resolve_event_loops_with_synthetic_services() {
        type Poller = Box<dyn FnMut(Duration) -> Result<ServiceEvent, RecvTimeoutError>>;

        let mut txt1 = HashMap::new();
        txt1.insert("rp".into(), "printers/office".into());
        txt1.insert("ty".into(), "HP LaserJet".into());
        txt1.insert("UUID".into(), "aaa-111".into());
        let info1 = ServiceInfo::new(
            "_ipp._tcp.local.",
            "Office HP @ srv",
            "srv.local.",
            "127.0.0.1",
            631,
            txt1,
        )
        .unwrap()
        .as_resolved_service();

        let mut txt2 = HashMap::new();
        txt2.insert("rp".into(), "ipp/print".into());
        txt2.insert("ty".into(), "Canon IPPS".into());
        let info2 = ServiceInfo::new(
            "_ipps._tcp.local.",
            "Canon Secure",
            "canon.local.",
            "127.0.0.1",
            443,
            txt2,
        )
        .unwrap()
        .as_resolved_service();

        // Feed duplicate + timeout + disconnect through collect_browse_pollers.
        let mut q1 = std::collections::VecDeque::from([
            Err(RecvTimeoutError::Timeout),
            Ok(ServiceEvent::SearchStarted("_ipp._tcp.local.".into())),
            Ok(ServiceEvent::ServiceResolved(Box::new(info1.clone()))),
            Ok(ServiceEvent::ServiceResolved(Box::new(info1.clone()))),
            Err(RecvTimeoutError::Disconnected),
        ]);
        let mut q2 = std::collections::VecDeque::from([
            Ok(ServiceEvent::ServiceResolved(Box::new(info2.clone()))),
            Err(RecvTimeoutError::Disconnected),
        ]);
        let mut pollers: Vec<(bool, Poller, bool)> = vec![
            (
                false,
                Box::new(move |_| {
                    q1.pop_front()
                        .unwrap_or(Err(RecvTimeoutError::Disconnected))
                }),
                true,
            ),
            (
                true,
                Box::new(move |_| {
                    q2.pop_front()
                        .unwrap_or(Err(RecvTimeoutError::Disconnected))
                }),
                true,
            ),
        ];
        let found = collect_browse_pollers(Instant::now() + Duration::from_secs(1), &mut pollers);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].uri, "ipps://canon.local:443/ipp/print");
        assert_eq!(found[0].make_model, "Canon IPPS");
        assert_eq!(found[0].uuid, None);
        assert_eq!(found[1].uri, "ipp://srv.local:631/printers/office");
        assert_eq!(found[1].make_model, "HP LaserJet");
        assert_eq!(found[1].uuid.as_deref(), Some("aaa-111"));

        // DN-02: rogue responders with same instance name but missing or wrong UUID
        // are rejected; only the genuine responder with matching UUID resolves.
        let mut rogue_no_uuid_txt = HashMap::new();
        rogue_no_uuid_txt.insert("rp".into(), "printers/evil".into());
        let rogue_no_uuid = ServiceInfo::new(
            "_ipp._tcp.local.",
            "Office HP @ srv",
            "attacker1.local.",
            "127.0.0.1",
            631,
            rogue_no_uuid_txt,
        )
        .unwrap()
        .as_resolved_service();

        let mut rogue_wrong_uuid_txt = HashMap::new();
        rogue_wrong_uuid_txt.insert("rp".into(), "printers/evil2".into());
        rogue_wrong_uuid_txt.insert("UUID".into(), "evil-999".into());
        let rogue_wrong_uuid = ServiceInfo::new(
            "_ipp._tcp.local.",
            "Office HP @ srv",
            "attacker2.local.",
            "127.0.0.1",
            631,
            rogue_wrong_uuid_txt,
        )
        .unwrap()
        .as_resolved_service();

        let parsed =
            parse_dnssd_uri("dnssd://Office%20HP%20%40%20srv._ipp._tcp.local./?uuid=aaa-111#frag")
                .unwrap();
        let mut rq = std::collections::VecDeque::from([
            Err(RecvTimeoutError::Timeout),
            Ok(ServiceEvent::SearchStarted("_ipp._tcp.local.".into())),
            Ok(ServiceEvent::ServiceResolved(Box::new(rogue_no_uuid))),
            Ok(ServiceEvent::ServiceResolved(Box::new(rogue_wrong_uuid))),
            Ok(ServiceEvent::ServiceResolved(Box::new(info1))),
        ]);
        let resolved =
            resolve_with_poller(&parsed, Instant::now() + Duration::from_secs(1), |_| {
                rq.pop_front()
                    .unwrap_or(Err(RecvTimeoutError::Disconnected))
            });
        assert_eq!(
            resolved.as_deref(),
            Some("ipp://srv.local:631/printers/office")
        );

        // Disconnected receiver returns None promptly.
        let none = resolve_with_poller(&parsed, Instant::now() + Duration::from_secs(1), |_| {
            Err(RecvTimeoutError::Disconnected)
        });
        assert_eq!(none, None);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn dn03_dn04_dn05_dn06_split_ports_addr_auto_txt_and_rollback() {
        let p = SharedPrinter {
            name: "splitq".into(),
            info: "Split Port Queue".into(),
            make_model: "PWG Printer".into(),
            location: "Lab 2".into(),
            pdl: "application/pdf,image/urf".into(),
            printer_type: ptype_bit(ptype::COLOR),
            printer_state: 3,
            uuid: "urn:uuid:11112222-3333-4444-5555-666677778888".into(),
            is_class: false,
            is_fax: true,
        };

        // DN-03: separate HTTP (10631) and TLS (10643) ports keep `_ipp._tcp` and `_ipps._tcp` distinct.
        let cfg = AdvertiserConfig {
            host: "splithost".into(),
            computer: "PrintSrv".into(),
            port: 10631,
            tls: true,
            browse_web_if: true,
            browse_ipps_only: false,
            ..Default::default()
        };
        let mut adv = Advertiser::start_with_ports(
            cfg.clone(),
            AdvertiserPorts {
                http_port: Some(10631),
                tls_port: Some(10643),
            },
        )
        .unwrap();
        assert_eq!(adv.http_port(), Some(10631));
        assert_eq!(adv.tls_port(), Some(10643));
        assert!(adv.has_webif());
        assert!(adv.webif.as_deref().unwrap().contains("_http._tcp.local."));

        let specs = adv.build_printer_service_specs(&p, None);
        // 1 (_printer) + 1 (_fax-ipp) + 3 (_ipp subtypes) + 3 (_ipps subtypes) = 8 specs.
        assert_eq!(specs.len(), 8);
        assert_eq!(specs[0].1, "_printer._tcp.local.");
        assert_eq!(specs[0].2, 0);
        assert_eq!(specs[1].1, "_fax-ipp._tcp.local.");
        assert_eq!(specs[1].2, 10631);
        assert_eq!(
            specs[1].3["adminurl"],
            "http://splithost.local.:10631/printers/splitq"
        );
        assert!(!specs[1].3.contains_key("TLS"));
        assert_eq!(
            [
                specs[2].1.as_str(),
                specs[3].1.as_str(),
                specs[4].1.as_str()
            ],
            [
                "_cups._sub._ipp._tcp.local.",
                "_print._sub._ipp._tcp.local.",
                "_universal._sub._ipp._tcp.local.",
            ]
        );
        for s in &specs[2..5] {
            assert_eq!(s.2, 10631);
            assert_eq!(
                s.3["adminurl"],
                "http://splithost.local.:10631/printers/splitq"
            );
            assert!(!s.3.contains_key("TLS"));
        }
        assert_eq!(
            [
                specs[5].1.as_str(),
                specs[6].1.as_str(),
                specs[7].1.as_str()
            ],
            [
                "_cups._sub._ipps._tcp.local.",
                "_print._sub._ipps._tcp.local.",
                "_universal._sub._ipps._tcp.local.",
            ]
        );
        for s in &specs[5..8] {
            assert_eq!(s.2, 10643);
            assert_eq!(
                s.3["adminurl"],
                "https://splithost.local.:10643/printers/splitq"
            );
            assert_eq!(s.3["TLS"], "1.3");
        }

        // DN-04: ServiceInfo created by Advertiser enables addr_auto so records are announced.
        let svc_info = adv
            .build_service_info(
                "Split Port Queue",
                "_ipps._tcp.local.",
                10643,
                specs[7].3.clone(),
            )
            .unwrap();
        assert!(svc_info.is_addr_auto());
        assert_eq!(svc_info.get_port(), 10643);

        // DN-05: TXT record contains internal metadata only — no secrets/device-uri/userinfo.
        for forbidden_key in [
            "device-uri",
            "password",
            "passwd",
            "secret",
            "token",
            "auth",
            "userinfo",
            "credentials",
        ] {
            assert!(!specs[7].3.contains_key(forbidden_key));
        }
        assert!(!specs[7].3["adminurl"].contains('@'));

        adv.publish(&p).unwrap();
        assert_eq!(adv.count(), 1);
        assert_eq!(adv.registered_services("splitq").len(), 4);
        adv.shutdown();

        // DN-03: TLS-only listener (`http_port: None, tls_port: Some(10644)`) advertises only
        // `_ipps._tcp` (all subtypes) and `_https._tcp` web UI (never plaintext `_ipp._tcp` or `_http._tcp`).
        let adv_tls_only = Advertiser::start_with_ports(
            cfg.clone(),
            AdvertiserPorts {
                http_port: None,
                tls_port: Some(10644),
            },
        )
        .unwrap();
        assert_eq!(adv_tls_only.http_port(), None);
        assert_eq!(adv_tls_only.tls_port(), Some(10644));
        assert!(adv_tls_only
            .webif
            .as_deref()
            .unwrap()
            .contains("_https._tcp.local."));
        let tls_specs = adv_tls_only.build_printer_service_specs(&p, None);
        assert_eq!(tls_specs.len(), 3);
        for s in &tls_specs {
            assert!(s.1.ends_with("_ipps._tcp.local."));
            assert_eq!(s.2, 10644);
        }
        adv_tls_only.shutdown();

        // DN-03: No TCP ports (e.g. Unix-socket-only daemon) registers no services or webif.
        let adv_none = Advertiser::start_with_ports(
            cfg,
            AdvertiserPorts {
                http_port: None,
                tls_port: None,
            },
        )
        .unwrap();
        assert!(!adv_none.has_webif());
        assert_eq!(adv_none.build_printer_service_specs(&p, None).len(), 0);
        adv_none.shutdown();

        // DN-06: Partial registration failure rolls back earlier services in reverse order.
        let mut unregistered = Vec::new();
        let batch = vec![
            ("i".into(), "_printer._tcp.local.".into(), 0, HashMap::new()),
            ("i".into(), "_ipp._tcp.local.".into(), 631, HashMap::new()),
            ("i".into(), "_ipps._tcp.local.".into(), 1631, HashMap::new()),
        ];
        let mut step = 0usize;
        let err = register_all_or_rollback(
            batch,
            |inst, reg, _port, _txt| {
                step += 1;
                if step == 3 {
                    Err(std::io::Error::other("simulated ipps register failure"))
                } else {
                    Ok(format!("{inst}.{reg}"))
                }
            },
            |full| unregistered.push(full.to_string()),
        )
        .unwrap_err();
        assert!(err.to_string().contains("simulated ipps register failure"));
        assert_eq!(
            unregistered,
            vec!["i._ipp._tcp.local.", "i._printer._tcp.local."]
        );
    }

    #[test]
    fn bug_proto_29_percent_decode_rejects_plus_sign_control_injection() {
        assert_eq!(percent_decode("queue%+d%+aInjected"), "queue%+d%+aInjected");
        assert_eq!(percent_decode("name%+0tail"), "name%+0tail");
        assert_eq!(percent_decode("x%+A%+f%-1% 2"), "x%+A%+f%-1% 2");
        assert!(!percent_decode("queue%+d%+a%+0").contains(['\r', '\n', '\0']));
        // Valid hex still decodes cleanly.
        assert_eq!(percent_decode("a%20b%c3%a9%2F"), "a bé/");
    }

    #[test]
    fn bug_proto_30_format_ipp_uri_validation_ipv6_and_segment_encoding() {
        // Valid IPv4, hostname, and IPv6 (bracketed or unbracketed) with path encoding.
        assert_eq!(
            format_ipp_uri(false, "srv.local.", 631, "printers/office").as_deref(),
            Some("ipp://srv.local:631/printers/office")
        );
        assert_eq!(
            format_ipp_uri(true, "host.local.", 443, "printers/my queue").as_deref(),
            Some("ipps://host.local:443/printers/my%20queue")
        );
        assert_eq!(
            format_ipp_uri(false, "::1", 631, "ipp/print").as_deref(),
            Some("ipp://[::1]:631/ipp/print")
        );
        assert_eq!(
            format_ipp_uri(true, "[2001:0db8::1]", 443, "/ipp/print").as_deref(),
            Some("ipps://[2001:db8::1]:443/ipp/print")
        );

        // Reject port 0, empty/injected hostnames, and CTL/?/# in rp.
        for (host, port, rp) in [
            ("host.local.", 0, "ipp/print"),
            ("", 631, "ipp/print"),
            (".", 631, "ipp/print"),
            ("169.254.169.254/latest#", 631, "ipp/print"),
            ("user:pass@host.local", 631, "ipp/print"),
            ("host\r\n.local", 631, "ipp/print"),
            ("host.local", 631, "ipp/print?waitjob=false"),
            ("host.local", 631, "ipp/print#frag"),
            ("host.local", 631, "ipp/print\r\nEvil"),
            ("host.local", 631, "ipp/print\0null"),
        ] {
            assert_eq!(
                format_ipp_uri(false, host, port, rp),
                None,
                "expected rejection for host={host:?} port={port} rp={rp:?}"
            );
        }

        // Resolution percent-encodes decoded resource_path spaces and rejects poisoned TXT rp.
        let parsed_space =
            parse_dnssd_uri("dnssd://HP._ipps._tcp.local./printers/my%20queue").unwrap();
        let info_ok = ServiceInfo::new(
            "_ipps._tcp.local.",
            "HP",
            "hp.local.",
            "127.0.0.1",
            443,
            HashMap::new(),
        )
        .unwrap()
        .as_resolved_service();
        let mut rq = std::collections::VecDeque::from([Ok(ServiceEvent::ServiceResolved(
            Box::new(info_ok),
        ))]);
        let resolved = resolve_with_poller(
            &parsed_space,
            Instant::now() + Duration::from_secs(1),
            |_| {
                rq.pop_front()
                    .unwrap_or(Err(RecvTimeoutError::Disconnected))
            },
        );
        assert_eq!(
            resolved.as_deref(),
            Some("ipps://hp.local:443/printers/my%20queue")
        );

        // Poisoned TXT rp with `?waitjob=false` is skipped; legitimate responder succeeds.
        let evil_txt = HashMap::from([("rp".into(), "ipp/print?waitjob=false".into())]);
        let evil_info = ServiceInfo::new(
            "_ipp._tcp.local.",
            "HP",
            "evil.local.",
            "127.0.0.1",
            631,
            evil_txt,
        )
        .unwrap()
        .as_resolved_service();
        let good_txt = HashMap::from([("rp".into(), "ipp/print".into())]);
        let good_info = ServiceInfo::new(
            "_ipp._tcp.local.",
            "HP",
            "good.local.",
            "127.0.0.1",
            631,
            good_txt,
        )
        .unwrap()
        .as_resolved_service();
        let parsed_no_rp = parse_dnssd_uri("dnssd://HP._ipp._tcp.local./").unwrap();
        let mut rq2 = std::collections::VecDeque::from([
            Ok(ServiceEvent::ServiceResolved(Box::new(evil_info))),
            Ok(ServiceEvent::ServiceResolved(Box::new(good_info))),
        ]);
        let resolved2 = resolve_with_poller(
            &parsed_no_rp,
            Instant::now() + Duration::from_secs(1),
            |_| {
                rq2.pop_front()
                    .unwrap_or(Err(RecvTimeoutError::Disconnected))
            },
        );
        assert_eq!(resolved2.as_deref(), Some("ipp://good.local:631/ipp/print"));
    }

    #[test]
    fn bug_proto_31_structural_split_subtypes_wide_area_and_dns_unescaping() {
        // 1. Subtype URI strips `._universal._sub` and matches base service fullname.
        let sub =
            parse_dnssd_uri("dnssd://My%20Printer._universal._sub._ipp._tcp.local./").unwrap();
        assert_eq!(sub.instance, "My Printer");
        assert_eq!(sub.regtype, "_ipp._tcp.local.");
        assert_eq!(sub.domain, "local.");
        assert!(!sub.secure);
        assert!(service_matches(&sub, "My Printer._ipp._tcp.local.", None));

        // Subtype with IPPS and without `.local.`.
        let sub_ipps = parse_dnssd_uri("dnssd://Lab._cups._sub._ipps._tcp/ipp/print").unwrap();
        assert_eq!(sub_ipps.instance, "Lab");
        assert!(sub_ipps.secure);
        assert_eq!(sub_ipps.domain, "local.");
        assert!(service_matches(&sub_ipps, "Lab._ipps._tcp.local.", None));

        // 2. Percent-encoded dots/subtypes in instance are NOT stripped structurally.
        let encoded_sub =
            parse_dnssd_uri("dnssd://Printer%2E_universal%2E_sub._ipp._tcp.local./").unwrap();
        assert_eq!(encoded_sub.instance, "Printer._universal._sub");
        let encoded_dot = parse_dnssd_uri("dnssd://Printer%2Elocal._ipp._tcp.local./").unwrap();
        assert_eq!(encoded_dot.instance, "Printer.local");

        // 3. Wide-area non-.local domain preserved and matched accurately.
        let wan = parse_dnssd_uri("dnssd://My%20Printer._ipp._tcp.corp.example./").unwrap();
        assert_eq!(wan.instance, "My Printer");
        assert_eq!(wan.domain, "corp.example.");
        assert_eq!(wan.service_type(), "_ipp._tcp.corp.example.");
        assert!(service_matches(
            &wan,
            "My Printer._ipp._tcp.corp.example.",
            None
        ));
        assert!(!service_matches(
            &wan,
            "My Printer._ipp._tcp.other.example.",
            None
        ));
        assert!(!service_matches(&wan, "My Printer._ipp._tcp.local.", None));

        // Reject invalid/empty domain labels.
        assert!(parse_dnssd_uri("dnssd://HP._ipp._tcp..local.").is_none());
        assert!(parse_dnssd_uri("dnssd://HP._ipp._tcp.bad host.").is_none());

        // 4. RFC 6763 §4.3 DNS label escapes (\., \\, \032) normalized between parse & match.
        let esc_dots = parse_dnssd_uri(r"dnssd://L\.A\.R\.A%20Hub._ipp._tcp.local./").unwrap();
        assert_eq!(esc_dots.instance, "L.A.R.A Hub");
        assert!(service_matches(
            &esc_dots,
            r"L\.A\.R\.A Hub._ipp._tcp.local.",
            None
        ));
        assert!(service_matches(
            &esc_dots,
            "L.A.R.A Hub._ipp._tcp.local.",
            None
        ));

        let esc_dec = parse_dnssd_uri(r"dnssd://My\032Printer._ipp._tcp.local./").unwrap();
        assert_eq!(esc_dec.instance, "My Printer");
        assert!(service_matches(
            &esc_dec,
            "My Printer._ipp._tcp.local.",
            None
        ));
        assert!(service_matches(
            &esc_dec,
            r"My\032Printer._ipp._tcp.local.",
            None
        ));

        let esc_bs = parse_dnssd_uri(r"dnssd://A\\B._ipp._tcp.local./").unwrap();
        assert_eq!(esc_bs.instance, r"A\B");
        assert!(service_matches(&esc_bs, r"A\\B._ipp._tcp.local.", None));
        assert!(service_matches(&esc_bs, r"A\B._ipp._tcp.local.", None));
    }

    #[test]
    fn bug_proto_32_subtypes_txt_cap_uuid_case_and_host_fallback() {
        // 1. All subtypes generated, with `_universal` placed last.
        assert_eq!(
            service_regtypes(
                "_ipp._tcp.local.",
                &parse_subtypes(Some("_universal,_cups,_print"))
            ),
            vec![
                "_cups._sub._ipp._tcp.local.",
                "_print._sub._ipp._tcp.local.",
                "_universal._sub._ipp._tcp.local.",
            ]
        );
        assert_eq!(
            service_regtypes("_ipp._tcp.local.", &[]),
            vec!["_ipp._tcp.local."]
        );

        // 2. RFC 6763 §6.1 255-byte cap on every TXT entry (and comma-clean PDL truncation).
        let long_pdl = (0..30)
            .map(|i| format!("application/vnd.example-format-{i:02}"))
            .collect::<Vec<_>>()
            .join(",");
        assert!(long_pdl.len() > 400);
        let long_utf8 = "プリンタ".repeat(50); // 600 bytes multi-byte UTF-8
        let long_admin = format!("https://print.local.:631/printers/{}", "q".repeat(300));
        let big_printer = SharedPrinter {
            name: "bigq".into(),
            make_model: long_utf8.clone(),
            location: long_utf8,
            pdl: long_pdl,
            uuid: "URN:UUID:1234-5678".into(),
            ..Default::default()
        };
        let txt = build_txt_record_for(&big_printer, &long_admin, true, None, true);
        for (k, v) in &txt {
            assert!(
                k.len() + 1 + v.len() <= 255,
                "TXT entry {k} exceeded 255 bytes: {}",
                k.len() + 1 + v.len()
            );
        }
        assert!(!txt["pdl"].ends_with(','));
        for item in txt["pdl"].split(',') {
            assert!(item.starts_with("application/vnd.example-format-"));
            assert_eq!(item.len(), "application/vnd.example-format-00".len());
        }
        assert!(ServiceInfo::new(
            "_ipps._tcp.local.",
            "Big Printer",
            "print.local.",
            "127.0.0.1",
            631,
            txt.clone()
        )
        .is_ok());

        // 3. Case-insensitive `urn:uuid:` stripping.
        assert_eq!(txt["UUID"], "1234-5678");

        // 4. Empty / dot-only hostnames fall back to `localhost.local.`.
        for empty in ["", ".", "...", ".local.", "   "] {
            assert_eq!(normalize_local(empty), "localhost.local.");
        }
    }

    #[test]
    fn bug_proto_32_drop_shutdown_default_rp_and_checked_timeout() {
        type Poller = Box<dyn FnMut(Duration) -> Result<ServiceEvent, RecvTimeoutError>>;

        // 5. Dropping Advertiser without explicit .shutdown() shuts down cleanly.
        {
            let adv = Advertiser::start_with_ports(
                AdvertiserConfig {
                    host: String::new(),
                    ..Default::default()
                },
                AdvertiserPorts {
                    http_port: None,
                    tls_port: None,
                },
            )
            .unwrap();
            assert_eq!(adv.host, "localhost.local.");
        }

        // 6. Missing `rp` in collect_browse_pollers defaults to `ipp/print`.
        let no_rp_txt = HashMap::from([("ty".into(), "NoRP Printer".into())]);
        let no_rp_info = ServiceInfo::new(
            "_ipp._tcp.local.",
            "NoRP",
            "norp.local.",
            "127.0.0.1",
            631,
            no_rp_txt,
        )
        .unwrap()
        .as_resolved_service();
        let mut q = std::collections::VecDeque::from([
            Ok(ServiceEvent::ServiceResolved(Box::new(no_rp_info))),
            Err(RecvTimeoutError::Disconnected),
        ]);
        let mut pollers: Vec<(bool, Poller, bool)> = vec![(
            false,
            Box::new(move |_| q.pop_front().unwrap_or(Err(RecvTimeoutError::Disconnected))),
            true,
        )];
        // 7. Huge timeout (Duration::MAX) never panics in deadline_from_timeout.
        let safe_deadline = deadline_from_timeout(Duration::MAX);
        let found = collect_browse_pollers(safe_deadline, &mut pollers);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].uri, "ipp://norp.local:631/ipp/print");
        assert_eq!(resolve_uri("http://invalid", Duration::MAX), None);
    }
}
