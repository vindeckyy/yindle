//! TLS for `cupsd` — a port of `cups/tls.c` + `scheduler/client.c`'s
//! `HTTP_STATE_TLS_*` / `cupsdCreateCert` behavior.
//!
//! Two entry modes:
//!  * `SSLListen`/`SSLPort` — TLS from the first byte (`Encryption Always`).
//!  * RFC 2817 `OPTIONS *` + `Upgrade: TLS/1.x` — `101 Switching Protocols`,
//!    then TLS on the same connection (`Encryption IfRequested/Required`).
//!
//! Security hardening:
//!  * Never panics on mismatched/invalid certs or keys (all errors return `io::Result`).
//!  * Never overwrites existing admin-deployed certificates or keys on parse/match/validity error.
//!  * Sanity-checks the system clock before generating self-signed certs, backdates
//!    `notBefore` by 24h, generates 126-bit CSPRNG serial numbers, and validates
//!    `notBefore`/`notAfter` on every load.
//!  * Validates the `ssl/` keychain directory via `O_DIRECTORY | O_NOFOLLOW` (ownership,
//!    non-writable mode, `0700` enforcement) and reads keys with `O_NOFOLLOW` (`0600`).
//!  * Installs self-signed pairs via unique CSPRNG temp names and atomic non-replacing
//!    links so concurrent admin deployments are never clobbered or deleted.
//!  * Zeroizes all private-key PEM/DER buffers and stores `Arc<CertifiedKey>` so raw
//!    private-key DER is wiped immediately after loading and never cloned per config build.
//!  * Honors `SSLOptions` (`MinTLS1.2`/`MinTLS1.3`/`MaxTLS1.2`/`MaxTLS1.3`, AEAD-only;
//!    `DenyCBC` is accepted as a no-op because `rustls` only negotiates AEAD suites).
//!  * Supports optional and required mTLS client certificate verification from a validated
//!    CA bundle (`BasicConstraints` `CA:TRUE` required; zero ignored/unparsable entries).
//!  * Provides [`ReloadableTls`] for atomic, serialized, zero-downtime `SIGHUP` rotation.

#![forbid(unsafe_code)]

mod x509;

pub use x509::CertValidity;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{RootCertStore, ServerConfig, SupportedProtocolVersion};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

/// Minimum sane wall-clock timestamp (`2020-01-01T00:00:00Z`) required before
/// minting a self-signed certificate. Prevents anchoring a certificate to an
/// unsynchronized pre-RTC/pre-NTP clock (e.g. `1970-01-01`).
const MIN_SANE_CLOCK_EPOCH_SECS: u64 = 1_577_836_800;

/// Maximum sane wall-clock timestamp leaving headroom for `+ 825 days` within
/// RFC 5280 4-digit `GeneralizedTime` (`<= 9999-12-31T23:59:59Z`).
const MAX_SANE_CLOCK_EPOCH_SECS: u64 = 253_330_000_000;

/// Backdate newly generated self-signed `notBefore` by 24 hours to tolerate
/// minor client/server clock skew.
const SELF_SIGNED_BACKDATE_SECS: u64 = 86_400;

/// Total validity span of newly generated self-signed certificates (825 days
/// from `notBefore`, i.e., `now - 24h` through `now + 824d`).
const SELF_SIGNED_VALIDITY_SECS: u64 = 825 * 86_400;

/// Minimum age an orphaned half-pair (`server.crt` without `server.key` or vice
/// versa) must reach before self-signed recovery treats it as abandoned rather
/// than an in-progress admin deployment.
const PARTIAL_ORPHAN_MIN_AGE: Duration = Duration::from_secs(60);

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "m68k",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    )
))]
const O_DIRECTORY: i32 = 0x4000;

#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "m68k",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    ))
))]
const O_DIRECTORY: i32 = 0x10000;

#[cfg(target_os = "macos")]
const O_DIRECTORY: i32 = 0x0010_0000;

#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
const O_DIRECTORY: i32 = 0x20000;

#[cfg(target_os = "netbsd")]
const O_DIRECTORY: i32 = 0x0020_0000;

#[cfg(target_os = "dragonfly")]
const O_DIRECTORY: i32 = 0x0800_0000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "m68k",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    )
))]
const O_NOFOLLOW: i32 = 0x8000;

#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "m68k",
        target_arch = "powerpc",
        target_arch = "powerpc64",
    ))
))]
const O_NOFOLLOW: i32 = 0x20000;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly",
))]
const O_NOFOLLOW: i32 = 0x0100;

/// TLS protocol version selector mirroring CUPS `SSLOptions` (`MinTLS*` / `MaxTLS*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum TlsVersion {
    /// `SSLv3` (insecure; unsupported by rustls).
    Ssl3,
    /// TLS 1.0 (insecure; unsupported by rustls).
    V1_0,
    /// TLS 1.1 (insecure; unsupported by rustls).
    V1_1,
    /// TLS 1.2 (minimum supported secure default).
    #[default]
    V1_2,
    /// TLS 1.3.
    V1_3,
    /// Highest protocol version supported by the TLS stack.
    Max,
}

/// Mutual TLS (client certificate) verification policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ClientAuth {
    /// Do not request or verify client certificates (CUPS default).
    #[default]
    None,
    /// Offer client auth using CA certificates from a PEM file; allow unauthenticated clients.
    OptionalCaFile(PathBuf),
    /// Require a valid client certificate chaining to a CA in this PEM file.
    RequiredCaFile(PathBuf),
    /// Offer client auth using inline PEM CA bytes; allow unauthenticated clients.
    OptionalCaPem(Vec<u8>),
    /// Require a valid client certificate chaining to inline PEM CA bytes.
    RequiredCaPem(Vec<u8>),
}

/// TLS server configuration options (protocol versions + mTLS policy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsConfig {
    /// Minimum allowed TLS version (`MinTLS*`).
    pub min_version: TlsVersion,
    /// Maximum allowed TLS version (`MaxTLS*`).
    pub max_version: TlsVersion,
    /// Deny CBC cipher suites (`DenyCBC` — retained for CUPS config compatibility;
    /// no-op under `rustls`, which only supports AEAD suites).
    pub deny_cbc: bool,
    /// Client certificate verification mode (mTLS).
    pub client_auth: ClientAuth,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            min_version: TlsVersion::V1_2,
            max_version: TlsVersion::Max,
            deny_cbc: true,
            client_auth: ClientAuth::None,
        }
    }
}

impl TlsConfig {
    /// Parse a CUPS `SSLOptions` directive value into a [`TlsConfig`].
    pub fn from_ssl_options_str(directive: &str) -> io::Result<Self> {
        let mut cfg = Self::default();
        let mut requested_min = cfg.min_version;
        let mut deny_floor = TlsVersion::Ssl3;
        for tok in directive.split_whitespace() {
            match tok.to_ascii_lowercase().as_str() {
                "none" => {
                    cfg = Self::default();
                    requested_min = cfg.min_version;
                    deny_floor = TlsVersion::Ssl3;
                }
                "allowssl3" => requested_min = TlsVersion::Ssl3,
                "mintls1.0" => requested_min = TlsVersion::V1_0,
                "mintls1.1" => requested_min = TlsVersion::V1_1,
                "mintls1.2" => requested_min = TlsVersion::V1_2,
                "mintls1.3" => requested_min = TlsVersion::V1_3,
                "denytls1.0" => deny_floor = deny_floor.max(TlsVersion::V1_1),
                "maxtls1.0" => cfg.max_version = TlsVersion::V1_0,
                "maxtls1.1" => cfg.max_version = TlsVersion::V1_1,
                "maxtls1.2" => cfg.max_version = TlsVersion::V1_2,
                "maxtls1.3" => cfg.max_version = TlsVersion::V1_3,
                "denycbc" => cfg.deny_cbc = true, // no-op: rustls only supports AEAD suites
                "allowrc4" | "allowdh" | "nosystem" | "noemptyfragments" => {}
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unknown SSLOptions token: {other}"),
                    ));
                }
            }
        }
        cfg.min_version = requested_min.max(deny_floor);
        // Validate version bounds eagerly.
        let _ = select_protocol_versions(cfg.min_version, cfg.max_version)?;
        Ok(cfg)
    }
}

/// Inspect the X.509 validity window (`notBefore` ..= `notAfter`) of a
/// DER-encoded certificate without loading a private key.
pub fn inspect_cert_validity(cert: &CertificateDer<'_>) -> io::Result<CertValidity> {
    Ok(x509::parse_cert_info(cert.as_ref())?.validity)
}

/// Inspect the leaf certificate validity window from a PEM certificate chain.
///
/// Useful for diagnostics (such as `cupsd doctor`) that want to surface the
/// certificate's `notBefore`/`notAfter` dates even when the certificate is
/// expired or not yet valid.
pub fn inspect_leaf_cert_validity_pem(cert_pem: &[u8]) -> io::Result<CertValidity> {
    let leaf = CertificateDer::from_pem_slice(cert_pem).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidData, format!("invalid cert PEM: {e}"))
    })?;
    inspect_cert_validity(&leaf)
}

/// Validate a PEM-encoded mTLS client CA bundle.
///
/// Rejects empty bundles, non-certificate or malformed PEM blocks, unparsable
/// certificates, and any certificate lacking `BasicConstraints` `CA:TRUE`.
/// Returns the number of validated CA trust anchors.
pub fn validate_client_ca_pem(ca_pem: &[u8]) -> io::Result<usize> {
    let roots = parse_client_ca_roots(ca_pem)?;
    Ok(roots.len())
}

/// Validated certificate + private key material for the TLS listener.
///
/// The certificate chain and private key are verified to match and to be within
/// their X.509 validity window during construction, so [`Self::server_config`]
/// and [`Self::acceptor`] never panic. Raw private-key DER is zeroized
/// immediately after parsing into `CertifiedKey` and is never retained or cloned.
pub struct ServerIdentity {
    certified_key: Arc<CertifiedKey>,
    validity: CertValidity,
    is_self_issued: bool,
    default_config: Arc<ServerConfig>,
}

impl ServerIdentity {
    /// Validate a DER certificate chain + private key at the current wall-clock
    /// time and construct a [`ServerIdentity`].
    pub fn from_der(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> io::Result<Self> {
        Self::from_der_at(certs, key, SystemTime::now())
    }

    /// Validate a DER certificate chain + private key at timestamp `now` and
    /// construct a [`ServerIdentity`].
    pub fn from_der_at(
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        now: SystemTime,
    ) -> io::Result<Self> {
        let mut key_guard = Zeroizing::new(key);
        if certs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "certificate chain is empty",
            ));
        }
        let leaf_info = validate_cert_chain_at(&certs, now)?;

        let provider = crypto_provider();
        let key_owned = std::mem::replace(
            &mut *key_guard,
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(Vec::new())),
        );
        // `aws-lc-rs`'s `KeyProvider::load_private_key` wraps `key_owned` in
        // `Zeroizing` and wipes it before returning, so no plaintext DER remains.
        let certified_key = Arc::new(CertifiedKey::from_der(certs, key_owned, &provider).map_err(
            |e| io::Error::new(io::ErrorKind::InvalidData, format!("cert/key invalid: {e}")),
        )?);
        let default_config = build_server_config_inner(&certified_key, &TlsConfig::default())?;
        Ok(Self {
            certified_key,
            validity: leaf_info.validity,
            is_self_issued: leaf_info.is_self_issued,
            default_config,
        })
    }

    /// Parse PEM certificate chain + private key bytes into a validated [`ServerIdentity`].
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> io::Result<Self> {
        Self::from_pem_at(cert_pem, key_pem, SystemTime::now())
    }

    /// Parse PEM certificate chain + private key bytes and validate at timestamp `now`.
    pub fn from_pem_at(cert_pem: &[u8], key_pem: &[u8], now: SystemTime) -> io::Result<Self> {
        let certs = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, format!("invalid cert PEM: {e}"))
            })?;
        if certs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "certificate chain is empty",
            ));
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("invalid key PEM: {e}"))
        })?;
        Self::from_der_at(certs, key, now)
    }

    /// Return the pre-validated default `rustls::ServerConfig` (TLS 1.2+, no client auth).
    ///
    /// Guaranteed not to panic because the cert/key pair was validated at load time.
    #[must_use]
    pub fn server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.default_config)
    }

    /// Build a `rustls::ServerConfig` honoring custom [`TlsConfig`] (`SSLOptions` + mTLS).
    pub fn build_server_config(&self, opts: &TlsConfig) -> io::Result<Arc<ServerConfig>> {
        build_server_config_inner(&self.certified_key, opts)
    }

    /// A `tokio-rustls` acceptor using the default validated config.
    #[must_use]
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.server_config())
    }

    /// Build a `tokio-rustls` acceptor honoring custom [`TlsConfig`].
    pub fn build_acceptor(&self, opts: &TlsConfig) -> io::Result<TlsAcceptor> {
        Ok(TlsAcceptor::from(self.build_server_config(opts)?))
    }

    /// Access the loaded certificate chain.
    #[must_use]
    pub fn certs(&self) -> &[CertificateDer<'static>] {
        &self.certified_key.cert
    }

    /// Validity window (`notBefore` ..= `notAfter`) of the leaf certificate.
    #[must_use]
    pub fn validity(&self) -> CertValidity {
        self.validity
    }

    /// Whether the leaf certificate is self-issued (`issuer == subject`).
    #[must_use]
    pub fn is_self_issued(&self) -> bool {
        self.is_self_issued
    }
}

#[derive(Clone)]
struct ReloadSource {
    dir: PathBuf,
    cn: String,
    create_self_signed: bool,
}

struct ReloadableState {
    current: Arc<ServerConfig>,
    tls_config: TlsConfig,
    source: Option<ReloadSource>,
}

struct ReloadableInner {
    state: RwLock<ReloadableState>,
    reload_lock: Mutex<()>,
}

/// Hot-reloadable TLS configuration handle for `SIGHUP` certificate rotation.
///
/// Cloning is cheap (`Arc` clone) so all listeners and accepted connection
/// handlers can share a single handle.
#[derive(Clone)]
pub struct ReloadableTls {
    inner: Arc<ReloadableInner>,
}

impl ReloadableTls {
    /// Load (or generate when absent and permitted) a TLS identity and wrap it
    /// in a hot-reloadable handle configured with `tls_config`.
    pub fn load_or_create(
        dir: &Path,
        cn: &str,
        create_self_signed: bool,
        tls_config: TlsConfig,
    ) -> io::Result<Self> {
        let id = load_or_create_with_options(dir, cn, create_self_signed)?;
        let cfg = id.build_server_config(&tls_config)?;
        Ok(Self {
            inner: Arc::new(ReloadableInner {
                state: RwLock::new(ReloadableState {
                    current: cfg,
                    tls_config,
                    source: Some(ReloadSource {
                        dir: dir.to_path_buf(),
                        cn: cn.to_string(),
                        create_self_signed,
                    }),
                }),
                reload_lock: Mutex::new(()),
            }),
        })
    }

    /// Wrap an already-built `Arc<ServerConfig>` (without a disk reload source).
    #[must_use]
    pub fn from_config(config: Arc<ServerConfig>) -> Self {
        Self {
            inner: Arc::new(ReloadableInner {
                state: RwLock::new(ReloadableState {
                    current: config,
                    tls_config: TlsConfig::default(),
                    source: None,
                }),
                reload_lock: Mutex::new(()),
            }),
        }
    }

    /// Current active `Arc<ServerConfig>`.
    #[must_use]
    pub fn server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(
            &self
                .inner
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .current,
        )
    }

    /// Build a `TlsAcceptor` backed by the current active `ServerConfig`.
    #[must_use]
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.server_config())
    }

    /// Atomically replace the active `ServerConfig`, serialized with concurrent
    /// disk reloads via `reload_lock`.
    pub fn swap(&self, new_config: Arc<ServerConfig>) {
        let _guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.inner
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .current = new_config;
    }

    /// Reload certificates and keys from disk using the existing [`TlsConfig`].
    ///
    /// Atomic: if loading or validation fails, the previous active config
    /// remains untouched and the error is returned.
    pub fn reload(&self) -> io::Result<()> {
        self.reload_current_source(None)
    }

    /// Reload certificates from disk AND update [`TlsConfig`] atomically.
    pub fn reload_with_config(&self, tls_config: TlsConfig) -> io::Result<()> {
        self.reload_current_source(Some(tls_config))
    }

    /// Reload certificates from an updated `(dir, cn, create_self_signed)` source
    /// AND update [`TlsConfig`] atomically.
    ///
    /// If loading or validation fails, the previous active `ServerConfig`,
    /// `TlsConfig`, and reload source all remain untouched.
    pub fn reload_from(
        &self,
        dir: &Path,
        cn: &str,
        create_self_signed: bool,
        tls_config: TlsConfig,
    ) -> io::Result<()> {
        let _guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.reload_locked(dir, cn, create_self_signed, tls_config)
    }

    fn reload_current_source(&self, override_cfg: Option<TlsConfig>) -> io::Result<()> {
        let _guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (existing_cfg, src) = {
            let st = self
                .inner
                .state
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(src) = st.source.clone() else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "TLS handle has no disk source to reload",
                ));
            };
            (st.tls_config.clone(), src)
        };
        self.reload_locked(
            &src.dir,
            &src.cn,
            src.create_self_signed,
            override_cfg.unwrap_or(existing_cfg),
        )
    }

    fn reload_locked(
        &self,
        dir: &Path,
        cn: &str,
        create_self_signed: bool,
        tls_config: TlsConfig,
    ) -> io::Result<()> {
        let id = load_or_create_with_options(dir, cn, create_self_signed)?;
        let new_cfg = id.build_server_config(&tls_config)?;
        let new_src = ReloadSource {
            dir: dir.to_path_buf(),
            cn: cn.to_string(),
            create_self_signed,
        };
        let mut st = self
            .inner
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.source = Some(new_src);
        st.tls_config = tls_config;
        st.current = new_cfg;
        Ok(())
    }
}

/// Load `{dir}/server.crt|key`, generating a self-signed pair when absent
/// (`cupsdCreateCert`), or repairing a stale orphaned half safely.
///
/// Never overwrites existing admin-deployed certificate/key pairs on
/// parse, mismatch, or expiration errors.
pub fn load_or_create(dir: &Path, cn: &str) -> io::Result<ServerIdentity> {
    load_or_create_with_options(dir, cn, true)
}

/// Load `{dir}/server.crt|key`, optionally generating a self-signed pair when
/// absent (or renewing an expired cups-managed self-signed pair, or recovering
/// an abandoned stale partial generation) and `create_self_signed`
/// (`CreateSelfSignedCerts`) is `true`.
///
/// Existing admin-deployed certificates/keys and in-progress fresh partial
/// deployments are never overwritten or deleted.
pub fn load_or_create_with_options(
    dir: &Path,
    cn: &str,
    create_self_signed: bool,
) -> io::Result<ServerIdentity> {
    load_or_create_at(dir, cn, create_self_signed, SystemTime::now())
}

fn load_or_create_at(
    dir: &Path,
    cn: &str,
    create_self_signed: bool,
    now: SystemTime,
) -> io::Result<ServerIdentity> {
    // Check directory existence first without following symlinks.
    if metadata_nofollow(dir)?.is_none() {
        if !create_self_signed {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "TLS certificate/key absent in {} and CreateSelfSignedCerts is disabled",
                    dir.display()
                ),
            ));
        }
        return create_at(dir, cn, now, None);
    }

    let dir_file = open_dir_nofollow(dir)?;
    let crt_display = dir.join("server.crt");
    let key_display = dir.join("server.key");
    let crt_access = path_in_dir(&dir_file, dir, "server.crt");
    let key_access = path_in_dir(&dir_file, dir, "server.key");

    let crt_meta = metadata_nofollow(&crt_access)?;
    let key_meta = metadata_nofollow(&key_access)?;

    match (crt_meta, key_meta) {
        (Some(_), Some(_)) => {
            validate_ssl_dir_meta(&dir_file, dir, false)?;
            match load_from_open_dir(&dir_file, dir, now) {
                Ok(id) => Ok(id),
                Err(load_err) => {
                    if !create_self_signed {
                        return Err(load_err);
                    }
                    // Renew ONLY when the existing pair is a matching, expired/not-yet-valid
                    // cups-managed self-signed identity — never overwrite admin-provisioned,
                    // CA-signed, mismatched, or corrupt files.
                    if let Some(inodes) = detect_renewable_self_signed(&dir_file, dir, now) {
                        create_at(dir, cn, now, Some(inodes))
                    } else {
                        Err(load_err)
                    }
                }
            }
        }
        (Some(meta), None) => handle_partial_identity(
            &dir_file,
            dir,
            cn,
            create_self_signed,
            now,
            &meta,
            &crt_access,
            &crt_display,
            &key_display,
            true,
        ),
        (None, Some(meta)) => handle_partial_identity(
            &dir_file,
            dir,
            cn,
            create_self_signed,
            now,
            &meta,
            &key_access,
            &key_display,
            &crt_display,
            false,
        ),
        (None, None) => {
            if !create_self_signed {
                validate_ssl_dir_meta(&dir_file, dir, false)?;
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!(
                        "TLS certificate/key absent in {} and CreateSelfSignedCerts is disabled",
                        dir.display()
                    ),
                ));
            }
            drop(dir_file);
            create_at(dir, cn, now, None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_partial_identity(
    dir_file: &File,
    dir: &Path,
    cn: &str,
    create_self_signed: bool,
    now: SystemTime,
    present_meta: &std::fs::Metadata,
    present_access: &Path,
    present_display: &Path,
    missing_display: &Path,
    present_is_cert: bool,
) -> io::Result<ServerIdentity> {
    validate_ssl_dir_meta(dir_file, dir, true)?;
    if !present_meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "incomplete non-regular TLS identity entry in {}",
                dir.display()
            ),
        ));
    }
    if !create_self_signed {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "incomplete TLS identity: {} exists without {} (install matching pair or remove {})",
                present_display.display(),
                missing_display.display(),
                present_display.display()
            ),
        ));
    }

    // SCHED-05 / TLS-05: refuse to delete or clobber a freshly written lone file
    // that may belong to a concurrent admin deployment racing with SIGHUP.
    let is_stale = present_meta
        .modified()
        .ok()
        .and_then(|mtime| now.duration_since(mtime).ok())
        .is_some_and(|age| age >= PARTIAL_ORPHAN_MIN_AGE);
    if !is_stale {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "incomplete TLS identity: {} exists without {} and was recently modified (refusing to overwrite possible concurrent deployment)",
                present_display.display(),
                missing_display.display()
            ),
        ));
    }

    // Even when stale, never delete an orphaned cert that looks admin-provisioned
    // (CA-signed, multi-cert chain, CA cert, or custom organization DN).
    if present_is_cert && cert_looks_admin_provisioned(present_access, present_display) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "incomplete TLS identity: admin-provisioned {} exists without {}",
                present_display.display(),
                missing_display.display()
            ),
        ));
    }

    // Verify clock sanity BEFORE removing the stale orphan so an unsynchronized
    // clock never deletes existing state without being able to regenerate.
    let _ = compute_self_signed_window(now)?;

    // Re-check that the missing counterpart did not just appear before unlinking
    // the stale orphan, and verify the orphan inode matches what we inspected.
    let missing_name = if present_is_cert {
        "server.key"
    } else {
        "server.crt"
    };
    let missing_access = path_in_dir(dir_file, dir, missing_name);
    if metadata_nofollow(&missing_access)?.is_some() {
        return load_from_open_dir(dir_file, dir, now);
    }
    let expected_id = file_identity(present_meta);
    if let Some(current_meta) = metadata_nofollow(present_access)? {
        if file_identity(&current_meta) == expected_id {
            std::fs::remove_file(present_access)?;
        }
    }
    create_at(dir, cn, now, None)
}

/// Load and validate `{dir}/server.crt` and `{dir}/server.key` without
/// following symlinks (including rejecting a symlinked or unsafe `dir`),
/// enforcing `0700` on `dir` and `0600` on `server.key`, and validating
/// X.509 `notBefore`/`notAfter` dates against the current wall clock.
pub fn load(dir: &Path) -> io::Result<ServerIdentity> {
    load_at(dir, SystemTime::now())
}

fn load_at(dir: &Path, now: SystemTime) -> io::Result<ServerIdentity> {
    let dir_file = open_dir_nofollow(dir)?;
    validate_ssl_dir_meta(&dir_file, dir, false)?;
    load_from_open_dir(&dir_file, dir, now)
}

fn load_from_open_dir(dir_file: &File, dir: &Path, now: SystemTime) -> io::Result<ServerIdentity> {
    let crt_access = path_in_dir(dir_file, dir, "server.crt");
    let key_access = path_in_dir(dir_file, dir, "server.key");
    let crt_display = dir.join("server.crt");
    let key_display = dir.join("server.key");
    let crt_pem = read_regular_nofollow(&crt_access, &crt_display, false)?;
    let key_pem = read_key_pem_nofollow(&key_access, &key_display)?;
    ServerIdentity::from_pem_at(&crt_pem, &key_pem, now)
}

/// Load and validate explicit certificate and private key paths without
/// following symlinks, tightening loose private key permissions to `0600`,
/// and validating X.509 `notBefore`/`notAfter` dates.
pub fn load_files(cert_path: &Path, key_path: &Path) -> io::Result<ServerIdentity> {
    load_files_at(cert_path, key_path, SystemTime::now())
}

fn load_files_at(cert_path: &Path, key_path: &Path, now: SystemTime) -> io::Result<ServerIdentity> {
    let crt_pem = read_regular_nofollow(cert_path, cert_path, false)?;
    let key_pem = read_key_pem_nofollow(key_path, key_path)?;
    ServerIdentity::from_pem_at(&crt_pem, &key_pem, now)
}

/// `ssl_dir` — `{ServerRoot}/ssl`.
#[must_use]
pub fn ssl_dir(server_root: &Path) -> PathBuf {
    server_root.join("ssl")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

fn file_identity(meta: &std::fs::Metadata) -> FileIdentity {
    FileIdentity {
        #[cfg(unix)]
        dev: meta.dev(),
        #[cfg(unix)]
        ino: meta.ino(),
    }
}

#[derive(Debug, Clone, Copy)]
struct ExistingPairInodes {
    crt: FileIdentity,
    key: FileIdentity,
}

fn cert_looks_admin_provisioned(access_path: &Path, display_path: &Path) -> bool {
    let Ok(pem) = read_regular_nofollow(access_path, display_path, false) else {
        return false;
    };
    let Ok(certs) = CertificateDer::pem_slice_iter(&pem).collect::<Result<Vec<_>, _>>() else {
        return false;
    };
    if certs.is_empty() {
        return false;
    }
    if certs.len() > 1 {
        return true;
    }
    let Ok(info) = x509::parse_cert_info(certs[0].as_ref()) else {
        return false;
    };
    !is_cups_managed_self_signed(&info)
}

fn is_cups_managed_self_signed(info: &x509::ParsedCertInfo) -> bool {
    info.cups_self_signed_profile
}

fn detect_renewable_self_signed(
    dir_file: &File,
    dir: &Path,
    now: SystemTime,
) -> Option<ExistingPairInodes> {
    let crt_access = path_in_dir(dir_file, dir, "server.crt");
    let key_access = path_in_dir(dir_file, dir, "server.key");
    let crt_display = dir.join("server.crt");
    let key_display = dir.join("server.key");

    let crt_meta = metadata_nofollow(&crt_access).ok()??;
    let key_meta = metadata_nofollow(&key_access).ok()??;
    if !crt_meta.is_file() || !key_meta.is_file() {
        return None;
    }

    let crt_pem = read_regular_nofollow(&crt_access, &crt_display, false).ok()?;
    let key_pem = read_key_pem_nofollow(&key_access, &key_display).ok()?;

    let certs = CertificateDer::pem_slice_iter(&crt_pem)
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if certs.len() != 1 {
        return None;
    }
    let info = x509::parse_cert_info(certs[0].as_ref()).ok()?;
    if !is_cups_managed_self_signed(&info) || info.validity.is_valid_at(now) {
        return None;
    }

    // Confirm the existing private key actually matches the expired self-signed
    // cert so we NEVER overwrite a mismatched or corrupt admin pair.
    let key = PrivateKeyDer::from_pem_slice(&key_pem).ok()?;
    let provider = crypto_provider();
    let _ = CertifiedKey::from_der(certs, key, &provider).ok()?;

    Some(ExistingPairInodes {
        crt: file_identity(&crt_meta),
        key: file_identity(&key_meta),
    })
}

fn validate_cert_chain_at(
    certs: &[CertificateDer<'_>],
    now: SystemTime,
) -> io::Result<x509::ParsedCertInfo> {
    let mut leaf_info = None;
    for (idx, cert) in certs.iter().enumerate() {
        let info = x509::parse_cert_info(cert.as_ref())?;
        let label = if idx == 0 {
            "server certificate".to_string()
        } else {
            format!("chain certificate #{idx}")
        };
        if info.validity.not_before > info.validity.not_after {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{label} has inverted validity window (notBefore {} > notAfter {})",
                    info.validity.not_before_rfc3339(),
                    info.validity.not_after_rfc3339()
                ),
            ));
        }
        if info.validity.is_expired_at(now) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{label} expired at {} (notBefore {})",
                    info.validity.not_after_rfc3339(),
                    info.validity.not_before_rfc3339()
                ),
            ));
        }
        if info.validity.is_not_yet_valid_at(now) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{label} is not yet valid until {} (notAfter {})",
                    info.validity.not_before_rfc3339(),
                    info.validity.not_after_rfc3339()
                ),
            ));
        }
        if idx == 0 {
            leaf_info = Some(info);
        }
    }
    leaf_info
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "certificate chain is empty"))
}

fn compute_self_signed_window(now: SystemTime) -> io::Result<(u64, u64)> {
    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "system clock is before Unix epoch (1970-01-01); refusing to generate self-signed certificate",
            )
        })?
        .as_secs();
    if now_secs < MIN_SANE_CLOCK_EPOCH_SECS {
        let ts = x509::format_unix_secs_rfc3339(i64::try_from(now_secs).unwrap_or(0));
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "system clock ({ts}) appears unsynchronized (before 2020-01-01T00:00:00Z); refusing to generate self-signed certificate"
            ),
        ));
    }
    if now_secs > MAX_SANE_CLOCK_EPOCH_SECS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "system clock exceeds valid X.509 GeneralizedTime range; refusing to generate self-signed certificate",
        ));
    }
    let not_before_secs = now_secs.saturating_sub(SELF_SIGNED_BACKDATE_SECS);
    let not_after_secs = not_before_secs.saturating_add(SELF_SIGNED_VALIDITY_SECS);
    Ok((not_before_secs, not_after_secs))
}

fn fill_csprng(buf: &mut [u8]) -> io::Result<()> {
    crypto_provider()
        .secure_random
        .fill(buf)
        .map_err(|_| io::Error::other("CSPRNG failure"))
}

fn random_serial_number() -> io::Result<rcgen::SerialNumber> {
    let mut bytes = [0u8; 16];
    fill_csprng(&mut bytes)?;
    // Ensure a strictly positive, canonical 16-octet ASN.1 DER INTEGER
    // (MSB = 0, bit 6 = 1 -> 126 bits of CSPRNG entropy, <= 20 octets per RFC 5280).
    bytes[0] = (bytes[0] & 0x7f) | 0x40;
    Ok(rcgen::SerialNumber::from_slice(&bytes))
}

fn random_hex_suffix() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    fill_csprng(&mut bytes)?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn metadata_nofollow(path: &Path) -> io::Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

struct TempFilesGuard {
    paths: Vec<PathBuf>,
}

impl TempFilesGuard {
    fn disarm(&mut self) {
        self.paths.clear();
    }
}

impl Drop for TempFilesGuard {
    fn drop(&mut self) {
        for p in &self.paths {
            let _ = std::fs::remove_file(p);
        }
    }
}

fn sync_dir_file(dir_file: &File) -> io::Result<()> {
    #[cfg(unix)]
    {
        match dir_file.sync_all() {
            Ok(()) => Ok(()),
            // Virtual/pseudo filesystems that do not support directory fsync return EINVAL.
            Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
            Err(e) => Err(e),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir_file;
        Ok(())
    }
}

/// Atomically install `src_tmp` at `dst` without overwriting any existing entry
/// (POSIX `link(2)` fails with `EEXIST` if `dst` exists, even as a symlink).
fn install_file_noreplace(src_tmp: &Path, dst: &Path) -> io::Result<()> {
    std::fs::hard_link(src_tmp, dst)
}

/// Generate a self-signed cert + write it atomically via unique CSPRNG temp files
/// (`dir` `0700`, `key` `0600` `O_NOFOLLOW`, `cert` `0644`, fsync both, install
/// without clobbering concurrent admin deploys, fsync `dir`).
fn create_at(
    dir: &Path,
    cn: &str,
    now: SystemTime,
    renew_target: Option<ExistingPairInodes>,
) -> io::Result<ServerIdentity> {
    // Sanity-check wall clock BEFORE touching disk or creating directories.
    let (not_before_secs, not_after_secs) = compute_self_signed_window(now)?;
    let dir_file = ensure_ssl_dir(dir)?;

    let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).map_err(to_io)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn.to_string());
    params.serial_number = Some(random_serial_number()?);
    params.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(not_before_secs);
    params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(not_after_secs);
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];

    let pair = Zeroizing::new(rcgen::KeyPair::generate().map_err(to_io)?);
    let cert = params.self_signed(&*pair).map_err(to_io)?;
    let crt_pem = cert.pem();
    let key_pem = Zeroizing::new(pair.serialize_pem());

    let suffix = random_hex_suffix()?;
    let pid = std::process::id();
    let crt_tmp_name = format!(".server.crt.tmp.{pid}.{suffix}");
    let key_tmp_name = format!(".server.key.tmp.{pid}.{suffix}");

    let crt_path = path_in_dir(&dir_file, dir, "server.crt");
    let key_path = path_in_dir(&dir_file, dir, "server.key");
    let crt_tmp = path_in_dir(&dir_file, dir, &crt_tmp_name);
    let key_tmp = path_in_dir(&dir_file, dir, &key_tmp_name);

    let mut guard = TempFilesGuard {
        paths: vec![key_tmp.clone(), crt_tmp.clone()],
    };
    let key_tmp_id = write_new_file(&key_tmp, key_pem.as_bytes(), 0o600)?;
    let _crt_tmp_id = write_new_file(&crt_tmp, crt_pem.as_bytes(), 0o644)?;

    if let Some(expected) = renew_target {
        // Explicit renewal of a previously verified expired self-signed identity:
        // verify neither file was replaced by a concurrent admin deployment
        // while we were generating the new keypair.
        let crt_still_matches =
            metadata_nofollow(&crt_path)?.is_some_and(|m| file_identity(&m) == expected.crt);
        let key_still_matches =
            metadata_nofollow(&key_path)?.is_some_and(|m| file_identity(&m) == expected.key);
        if !crt_still_matches || !key_still_matches {
            drop(guard);
            return load_from_open_dir(&dir_file, dir, now);
        }
        std::fs::rename(&crt_tmp, &crt_path)?;
        std::fs::rename(&key_tmp, &key_path)?;
        guard.disarm();
    } else {
        // Fresh creation: atomic non-replacing link so a racing admin deploy is
        // NEVER clobbered or deleted.
        match install_file_noreplace(&key_tmp, &key_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                drop(guard);
                return load_from_open_dir(&dir_file, dir, now);
            }
            Err(e) => return Err(e),
        }
        if let Err(e) = install_file_noreplace(&crt_tmp, &crt_path) {
            // Roll back ONLY if `server.key` is still our exact newly-linked inode.
            if let Ok(Some(cur)) = metadata_nofollow(&key_path) {
                if file_identity(&cur) == key_tmp_id {
                    let _ = std::fs::remove_file(&key_path);
                }
            }
            drop(guard);
            if e.kind() == io::ErrorKind::AlreadyExists {
                return load_from_open_dir(&dir_file, dir, now);
            }
            return Err(e);
        }
        // Unlink the temporary hardlink names now that both final paths exist.
        let _ = std::fs::remove_file(&key_tmp);
        let _ = std::fs::remove_file(&crt_tmp);
        guard.disarm();
    }

    sync_dir_file(&dir_file)?;
    load_from_open_dir(&dir_file, dir, now)
}

#[cfg(unix)]
fn parse_proc_status_ids(status: &str) -> Option<(u32, u32)> {
    let mut eff_user = None;
    let mut eff_group = None;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            eff_user = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok());
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            eff_group = rest.split_whitespace().nth(1).and_then(|s| s.parse().ok());
        }
    }
    eff_user.zip(eff_group)
}

#[cfg(unix)]
fn current_euid_egid() -> (u32, u32) {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        if let Some(ids) = parse_proc_status_ids(&status) {
            return ids;
        }
    }
    std::fs::metadata("/proc/self").map_or((u32::MAX, u32::MAX), |m| (m.uid(), m.gid()))
}

#[cfg(unix)]
fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).custom_flags(O_DIRECTORY | O_NOFOLLOW);
    opts.open(dir)
}

#[cfg(not(unix))]
fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
    File::open(dir)
}

fn check_ssl_dir_policy(
    dir: &Path,
    owner: u32,
    gid: u32,
    mode: u32,
    user_id: u32,
    group_id: u32,
    allow_upg_group_write: bool,
) -> io::Result<bool> {
    if owner != user_id && owner != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "ssl directory {} owned by uid {owner} (expected 0 or {user_id})",
                dir.display()
            ),
        ));
    }

    let perms = mode & 0o7777;
    if perms & 0o002 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "ssl directory {} is world-writable (mode {perms:04o})",
                dir.display()
            ),
        ));
    }
    if perms & 0o020 != 0 {
        let is_non_root_upg =
            allow_upg_group_write && user_id != 0 && owner == user_id && gid == group_id;
        if !is_non_root_upg {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "ssl directory {} is group-writable (mode {perms:04o})",
                    dir.display()
                ),
            ));
        }
    }

    Ok(owner == user_id && (perms & 0o077 != 0))
}

#[cfg(unix)]
fn validate_ssl_dir_meta(
    dir_file: &File,
    dir: &Path,
    allow_upg_group_write: bool,
) -> io::Result<()> {
    let meta = dir_file.metadata()?;
    let (user_id, group_id) = current_euid_egid();
    let needs_tighten = check_ssl_dir_policy(
        dir,
        meta.uid(),
        meta.gid(),
        meta.permissions().mode(),
        user_id,
        group_id,
        allow_upg_group_write,
    )?;
    if needs_tighten {
        dir_file.set_permissions(std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_ssl_dir_meta(
    _dir_file: &File,
    _dir: &Path,
    _allow_upg_group_write: bool,
) -> io::Result<()> {
    Ok(())
}

#[cfg(target_os = "linux")]
fn path_in_dir(dir_file: &File, _dir: &Path, name: &str) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}/{name}", dir_file.as_raw_fd()))
}

#[cfg(not(target_os = "linux"))]
fn path_in_dir(_dir_file: &File, dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

fn ensure_ssl_dir(dir: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        if metadata_nofollow(dir)?.is_none() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        let dir_file = open_dir_nofollow(dir)?;
        validate_ssl_dir_meta(&dir_file, dir, true)?;
        Ok(dir_file)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)?;
        File::open(dir)
    }
}

fn read_regular_nofollow(
    access_path: &Path,
    display_path: &Path,
    enforce_0600: bool,
) -> io::Result<Vec<u8>> {
    let mut file = open_regular_nofollow(access_path, display_path, enforce_0600)?;
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

fn read_key_pem_nofollow(
    access_path: &Path,
    display_path: &Path,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut file = open_regular_nofollow(access_path, display_path, true)?;
    let mut buf = Zeroizing::new(Vec::new());
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

fn open_regular_nofollow(
    access_path: &Path,
    display_path: &Path,
    enforce_0600: bool,
) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(O_NOFOLLOW);
    let file = opts.open(access_path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", display_path.display()),
        ));
    }
    #[cfg(unix)]
    if enforce_0600 && (meta.permissions().mode() & 0o077 != 0) {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn write_new_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<FileIdentity> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(mode).custom_flags(O_NOFOLLOW);
    }
    let mut file: File = opts.open(path)?;
    file.write_all(bytes)?;
    #[cfg(unix)]
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.sync_all()?;
    let meta = file.metadata()?;
    Ok(file_identity(&meta))
}

fn crypto_provider() -> Arc<CryptoProvider> {
    if let Some(p) = CryptoProvider::get_default() {
        Arc::clone(p)
    } else {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }
}

static ONLY_TLS13: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
static ONLY_TLS12: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS12];
static TLS13_AND_12: [&SupportedProtocolVersion; 2] =
    [&rustls::version::TLS13, &rustls::version::TLS12];

fn select_protocol_versions(
    min: TlsVersion,
    max: TlsVersion,
) -> io::Result<&'static [&'static SupportedProtocolVersion]> {
    if min > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid TLS version bounds: min {min:?} > max {max:?}"),
        ));
    }
    if max < TlsVersion::V1_2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TLS max version {max:?} is below minimum supported TLS 1.2"),
        ));
    }
    if min >= TlsVersion::V1_3 {
        Ok(&ONLY_TLS13)
    } else if max == TlsVersion::V1_2 {
        Ok(&ONLY_TLS12)
    } else {
        Ok(&TLS13_AND_12)
    }
}

fn build_server_config_inner(
    certified_key: &Arc<CertifiedKey>,
    opts: &TlsConfig,
) -> io::Result<Arc<ServerConfig>> {
    let provider = crypto_provider();
    let versions = select_protocol_versions(opts.min_version, opts.max_version)?;

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS versions: {e}")))?;

    let builder = match &opts.client_auth {
        ClientAuth::None => builder.with_no_client_auth(),
        ClientAuth::OptionalCaFile(path) => {
            let pem = read_regular_nofollow(path, path, false)?;
            builder.with_client_cert_verifier(build_client_verifier(&pem, true, &provider)?)
        }
        ClientAuth::RequiredCaFile(path) => {
            let pem = read_regular_nofollow(path, path, false)?;
            builder.with_client_cert_verifier(build_client_verifier(&pem, false, &provider)?)
        }
        ClientAuth::OptionalCaPem(pem) => {
            builder.with_client_cert_verifier(build_client_verifier(pem, true, &provider)?)
        }
        ClientAuth::RequiredCaPem(pem) => {
            builder.with_client_cert_verifier(build_client_verifier(pem, false, &provider)?)
        }
    };

    let cfg =
        builder.with_cert_resolver(Arc::new(SingleCertAndKey::from(Arc::clone(certified_key))));
    Ok(Arc::new(cfg))
}

fn trim_ascii_end(mut bytes: &[u8]) -> &[u8] {
    while let Some(&last) = bytes.last() {
        if last.is_ascii_whitespace() {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

fn parse_client_ca_roots(ca_pem: &[u8]) -> io::Result<RootCertStore> {
    let mut begin_cert_blocks = 0usize;
    for line in ca_pem.split(|&b| b == b'\n' || b == b'\r') {
        if line.starts_with(b"-----BEGIN ") {
            if trim_ascii_end(line) != b"-----BEGIN CERTIFICATE-----" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "client auth CA bundle contains unexpected or malformed PEM section header",
                ));
            }
            begin_cert_blocks += 1;
        }
    }

    let certs = CertificateDer::pem_slice_iter(ca_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid CA PEM: {e}")))?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client auth CA bundle contains no valid certificates",
        ));
    }
    if certs.len() != begin_cert_blocks {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "client auth CA bundle had {} ignored PEM entries",
                begin_cert_blocks.abs_diff(certs.len())
            ),
        ));
    }

    let mut roots = RootCertStore::empty();
    for (idx, cert) in certs.into_iter().enumerate() {
        let info = x509::parse_cert_info(cert.as_ref()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("client auth CA bundle certificate #{idx} is unparsable: {e}"),
            )
        })?;
        if !info.is_ca {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "client auth CA bundle certificate #{idx} is not a CA (missing BasicConstraints CA:TRUE)"
                ),
            ));
        }
        roots.add(cert).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("client auth CA bundle certificate #{idx} rejected: {e}"),
            )
        })?;
    }
    Ok(roots)
}

fn build_client_verifier(
    ca_pem: &[u8],
    allow_unauthenticated: bool,
    provider: &Arc<CryptoProvider>,
) -> io::Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let roots = parse_client_ca_roots(ca_pem)?;
    let mut vb = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider));
    if allow_unauthenticated {
        vb = vb.allow_unauthenticated();
    }
    vb.build()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("mTLS verifier: {e}")))
}

fn to_io(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, ClientConnection, ServerConnection};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "yindle-tls-test-{}-{label}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn create_secure_dir(dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn gen_self_signed(cn: &str) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn.to_string());
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        (cert.pem(), kp.serialize_pem())
    }

    fn gen_self_signed_with_dates(
        cn: &str,
        not_before: (i32, u8, u8),
        not_after: (i32, u8, u8),
    ) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn.to_string());
        params.not_before = rcgen::date_time_ymd(not_before.0, not_before.1, not_before.2);
        params.not_after = rcgen::date_time_ymd(not_after.0, not_after.1, not_after.2);
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let kp = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        (cert.pem(), kp.serialize_pem())
    }

    fn gen_ca_and_leaf(leaf_cn: &str) -> (String, String, String) {
        let mut ca_params = rcgen::CertificateParams::new(vec!["Test CA".to_string()]).unwrap();
        ca_params.distinguished_name = rcgen::DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Test CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_kp);

        let mut leaf_params = rcgen::CertificateParams::new(vec![leaf_cn.to_string()]).unwrap();
        leaf_params.distinguished_name = rcgen::DistinguishedName::new();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, leaf_cn);
        let leaf_kp = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_kp, &issuer).unwrap();
        (ca_cert.pem(), leaf_cert.pem(), leaf_kp.serialize_pem())
    }

    fn run_handshake(
        server_cfg: Arc<ServerConfig>,
        client_cfg: Arc<ClientConfig>,
        server_name: &str,
    ) -> Result<rustls::ProtocolVersion, rustls::Error> {
        let mut srv = ServerConnection::new(server_cfg)?;
        let mut cli = ClientConnection::new(
            client_cfg,
            ServerName::try_from(server_name.to_string()).unwrap(),
        )?;
        let mut buf = Vec::new();
        for _ in 0..16 {
            buf.clear();
            let _ = cli.write_tls(&mut buf);
            if !buf.is_empty() {
                srv.read_tls(&mut &buf[..]).unwrap();
                srv.process_new_packets()?;
            }
            buf.clear();
            let _ = srv.write_tls(&mut buf);
            if !buf.is_empty() {
                cli.read_tls(&mut &buf[..]).unwrap();
                cli.process_new_packets()?;
            }
            if !cli.is_handshaking() && !srv.is_handshaking() {
                break;
            }
        }
        Ok(srv.protocol_version().unwrap())
    }

    #[test]
    fn load_or_create_sets_strict_permissions_and_builds_acceptor() {
        let dir = temp_dir("create");
        assert_eq!(ssl_dir(&dir), dir.join("ssl"));
        let ssl = ssl_dir(&dir);

        let id = load_or_create(&ssl, "localhost").unwrap();
        assert_eq!(id.certs().len(), 1);
        assert!(id.is_self_issued());
        assert!(id.validity().is_valid_at(SystemTime::now()));
        let _acc = id.acceptor();
        let _cfg = id.server_config();

        #[cfg(unix)]
        {
            let dir_mode = std::fs::symlink_metadata(&ssl)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            let key_mode = std::fs::symlink_metadata(ssl.join("server.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(key_mode, 0o600);
        }

        // Subsequent load reuses the existing cert without regenerating.
        let orig_crt = std::fs::read(ssl.join("server.crt")).unwrap();
        let _id2 = load_or_create(&ssl, "localhost").unwrap();
        assert_eq!(std::fs::read(ssl.join("server.crt")).unwrap(), orig_crt);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mismatched_or_corrupt_admin_certs_return_err_and_are_never_overwritten() {
        let dir = temp_dir("mismatch");
        create_secure_dir(&dir);

        // 1. Mismatched cert and key -> Err (NO panic!) and files untouched.
        let (crt1, _key1) = gen_self_signed("host1.local");
        let (_crt2, key2) = gen_self_signed("host2.local");
        std::fs::write(dir.join("server.crt"), &crt1).unwrap();
        std::fs::write(dir.join("server.key"), &key2).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(
            dir.join("server.key"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();

        let err = load_or_create(&dir, "host1.local").err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        // Existing files must NOT be overwritten!
        assert_eq!(
            std::fs::read_to_string(dir.join("server.crt")).unwrap(),
            crt1
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("server.key")).unwrap(),
            key2
        );
        // Key perms must STILL have been tightened to 0600 on read!
        #[cfg(unix)]
        {
            let mode = std::fs::symlink_metadata(dir.join("server.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. Corrupt PEM -> Err and never overwritten.
        std::fs::write(dir.join("server.crt"), "NOT A CERT").unwrap();
        assert!(load_or_create(&dir, "host1.local").is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join("server.crt")).unwrap(),
            "NOT A CERT"
        );

        // 3. CreateSelfSignedCerts = false on empty dir -> NotFound.
        let empty = temp_dir("nocreate");
        let err = load_or_create_with_options(&empty, "localhost", false)
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        // 4. Empty cert chain rejected cleanly (and key zeroized on early error).
        let (_, key) = gen_self_signed("localhost");
        let parsed_key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        assert!(ServerIdentity::from_der(Vec::new(), parsed_key).is_err());
        assert!(ServerIdentity::from_pem(b"", key.as_bytes()).is_err());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_key_and_dir_rejected_via_nofollow() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("symlink");
        create_secure_dir(&dir);
        let (crt, key) = gen_self_signed("localhost");
        let real_key = dir.join("real.key");
        std::fs::write(&real_key, &key).unwrap();
        std::fs::write(dir.join("server.crt"), &crt).unwrap();
        symlink(&real_key, dir.join("server.key")).unwrap();

        assert!(load(&dir).is_err());

        // TLS-04: Symlinked `ssl/` directory itself MUST be rejected on load() and reload()!
        let real_ssl = temp_dir("symlink-real-ssl");
        let _ = load_or_create(&real_ssl, "localhost").unwrap();
        let sym_ssl = dir.join("ssl-link");
        symlink(&real_ssl, &sym_ssl).unwrap();
        assert!(load(&sym_ssl).is_err());
        assert!(load_or_create(&sym_ssl, "localhost").is_err());

        // Non-directory path rejected by ensure_ssl_dir.
        let file_as_dir = dir.join("notadir");
        std::fs::write(&file_as_dir, "x").unwrap();
        assert!(ensure_ssl_dir(&file_as_dir).is_err());
        assert!(load(&file_as_dir).is_err());

        // Directory passed as cert file rejected.
        assert!(read_regular_nofollow(&dir, &dir, false).is_err());

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&real_ssl);
    }

    #[test]
    fn ssl_options_parsing_and_protocol_version_enforcement() {
        let c13 = TlsConfig::from_ssl_options_str("MinTLS1.3 DenyCBC NoEmptyFragments").unwrap();
        assert_eq!(c13.min_version, TlsVersion::V1_3);
        assert!(c13.deny_cbc);

        let c12 = TlsConfig::from_ssl_options_str("MinTLS1.2 MaxTLS1.2").unwrap();
        assert_eq!(c12.min_version, TlsVersion::V1_2);
        assert_eq!(c12.max_version, TlsVersion::V1_2);

        let c_reset =
            TlsConfig::from_ssl_options_str("MinTLS1.3 None AllowDH AllowRC4 NoSystem").unwrap();
        assert_eq!(c_reset.min_version, TlsVersion::V1_2);

        let c_legacy_min =
            TlsConfig::from_ssl_options_str("AllowSSL3 MinTLS1.0 DenyTLS1.0 MaxTLS1.3").unwrap();
        assert_eq!(c_legacy_min.min_version, TlsVersion::V1_1);
        assert_eq!(c_legacy_min.max_version, TlsVersion::V1_3);

        // L-7: DenyTLS1.0 must never downgrade MinTLS1.3, regardless of token order.
        let c13_deny = TlsConfig::from_ssl_options_str("MinTLS1.3 DenyTLS1.0").unwrap();
        assert_eq!(c13_deny.min_version, TlsVersion::V1_3);
        let c_deny_first = TlsConfig::from_ssl_options_str("DenyTLS1.0 MinTLS1.3").unwrap();
        assert_eq!(c_deny_first.min_version, TlsVersion::V1_3);
        let c_deny_allow_ssl3 = TlsConfig::from_ssl_options_str("DenyTLS1.0 AllowSSL3").unwrap();
        assert_eq!(c_deny_allow_ssl3.min_version, TlsVersion::V1_1);
        let c_deny_only = TlsConfig::from_ssl_options_str("DenyTLS1.0").unwrap();
        assert_eq!(c_deny_only.min_version, TlsVersion::V1_2);
        let c_reset_then_deny =
            TlsConfig::from_ssl_options_str("MinTLS1.3 None DenyTLS1.0").unwrap();
        assert_eq!(c_reset_then_deny.min_version, TlsVersion::V1_2);

        // Invalid / conflicting options rejected cleanly.
        assert!(TlsConfig::from_ssl_options_str("MinTLS1.3 MaxTLS1.2").is_err());
        assert!(TlsConfig::from_ssl_options_str("MaxTLS1.1").is_err());
        assert!(TlsConfig::from_ssl_options_str("MaxTLS1.0").is_err());
        assert!(TlsConfig::from_ssl_options_str("BogusOption").is_err());

        // Verify live TLS handshake honors MinTLS1.3 vs MaxTLS1.2.
        let (ca_pem, srv_crt, srv_key) = gen_ca_and_leaf("localhost");
        let id = ServerIdentity::from_pem(srv_crt.as_bytes(), srv_key.as_bytes()).unwrap();
        assert!(!id.is_self_issued());

        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = crypto_provider();

        // Server pinned to TLS 1.3 only -> TLS 1.3 client succeeds, TLS 1.2-only client fails.
        let srv13 = id.build_server_config(&c13).unwrap();
        let cli13 = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        assert_eq!(
            run_handshake(Arc::clone(&srv13), cli13, "localhost").unwrap(),
            rustls::ProtocolVersion::TLSv1_3
        );
        let cli12 = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        assert!(run_handshake(srv13, Arc::clone(&cli12), "localhost").is_err());

        // Server pinned to MaxTLS1.2 -> TLS 1.2 client succeeds.
        let srv12 = id.build_server_config(&c12).unwrap();
        assert_eq!(
            run_handshake(srv12, Arc::clone(&cli12), "localhost").unwrap(),
            rustls::ProtocolVersion::TLSv1_2
        );

        // min_version = Max, max_version = Max -> enforces TLS 1.3 only (rejects TLS 1.2).
        let c_max = TlsConfig {
            min_version: TlsVersion::Max,
            max_version: TlsVersion::Max,
            ..Default::default()
        };
        let srv_max = id.build_server_config(&c_max).unwrap();
        assert!(run_handshake(srv_max, cli12, "localhost").is_err());

        // L-7 live handshake: MinTLS1.3 DenyTLS1.0 must keep TLS 1.3 minimum and reject TLS 1.2.
        let srv13_deny = id.build_server_config(&c13_deny).unwrap();
        let cli13_only = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots_clone_for_l7(&ca_pem))
                .with_no_client_auth(),
        );
        let cli12_only = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(roots_clone_for_l7(&ca_pem))
                .with_no_client_auth(),
        );
        assert_eq!(
            run_handshake(Arc::clone(&srv13_deny), cli13_only, "localhost").unwrap(),
            rustls::ProtocolVersion::TLSv1_3
        );
        assert!(run_handshake(srv13_deny, cli12_only, "localhost").is_err());
    }

    fn roots_clone_for_l7(ca_pem: &str) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
            roots.add(cert.unwrap()).unwrap();
        }
        roots
    }

    #[test]
    fn mtls_optional_and_required_client_auth() {
        let dir = temp_dir("mtls");
        create_secure_dir(&dir);

        let (srv_ca, srv_crt, srv_key) = gen_ca_and_leaf("localhost");
        let (cli_ca, cli_crt, cli_key) = gen_ca_and_leaf("client.local");
        let ca_path = dir.join("client-ca.pem");
        std::fs::write(&ca_path, &cli_ca).unwrap();

        let id = ServerIdentity::from_pem(srv_crt.as_bytes(), srv_key.as_bytes()).unwrap();
        let mut srv_roots = RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(srv_ca.as_bytes()) {
            srv_roots.add(cert.unwrap()).unwrap();
        }
        let provider = crypto_provider();

        let anon_client = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(srv_roots.clone())
                .with_no_client_auth(),
        );
        let client_certs: Vec<_> = CertificateDer::pem_slice_iter(cli_crt.as_bytes())
            .map(Result::unwrap)
            .collect();
        let client_key = PrivateKeyDer::from_pem_slice(cli_key.as_bytes()).unwrap();
        let authed_client = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(srv_roots)
                .with_client_auth_cert(client_certs, client_key)
                .unwrap(),
        );

        // Required mTLS via CA file: rejects anonymous client, accepts valid client cert.
        let req_cfg = TlsConfig {
            client_auth: ClientAuth::RequiredCaFile(ca_path.clone()),
            ..Default::default()
        };
        let srv_req = id.build_server_config(&req_cfg).unwrap();
        assert!(
            run_handshake(Arc::clone(&srv_req), Arc::clone(&anon_client), "localhost").is_err()
        );
        assert!(run_handshake(srv_req, Arc::clone(&authed_client), "localhost").is_ok());

        // Optional mTLS via CA file: accepts BOTH anonymous and valid client cert.
        let opt_cfg = TlsConfig {
            client_auth: ClientAuth::OptionalCaFile(ca_path),
            ..Default::default()
        };
        let srv_opt = id.build_server_config(&opt_cfg).unwrap();
        assert!(run_handshake(Arc::clone(&srv_opt), Arc::clone(&anon_client), "localhost").is_ok());
        assert!(run_handshake(srv_opt, Arc::clone(&authed_client), "localhost").is_ok());

        // Inline PEM variants + empty CA bundle rejection.
        let req_pem_cfg = TlsConfig {
            client_auth: ClientAuth::RequiredCaPem(cli_ca.as_bytes().to_vec()),
            ..Default::default()
        };
        assert!(id.build_acceptor(&req_pem_cfg).is_ok());
        let opt_pem_cfg = TlsConfig {
            client_auth: ClientAuth::OptionalCaPem(cli_ca.as_bytes().to_vec()),
            ..Default::default()
        };
        assert!(id.build_server_config(&opt_pem_cfg).is_ok());
        let empty_ca_cfg = TlsConfig {
            client_auth: ClientAuth::RequiredCaPem(Vec::new()),
            ..Default::default()
        };
        assert!(id.build_server_config(&empty_ca_cfg).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reloadable_tls_rotates_and_rolls_back_safely() {
        let dir = temp_dir("reload");
        let handle =
            ReloadableTls::load_or_create(&dir, "localhost", true, TlsConfig::default()).unwrap();
        let before = handle.server_config();
        let _acc = handle.acceptor();

        // Rotate cert + key on disk, then reload().
        let (new_crt, new_key) = gen_self_signed("rotated.local");
        std::fs::write(dir.join("server.crt"), &new_crt).unwrap();
        std::fs::write(dir.join("server.key"), &new_key).unwrap();
        handle.reload().unwrap();
        let after = handle.server_config();
        assert!(!Arc::ptr_eq(&before, &after));

        // Corrupt cert on disk -> reload() fails cleanly AND previous valid config stays active!
        std::fs::write(dir.join("server.crt"), "BROKEN").unwrap();
        assert!(handle.reload().is_err());
        assert!(Arc::ptr_eq(&after, &handle.server_config()));

        // ReloadableTls::from_config cannot reload from disk.
        let static_handle = ReloadableTls::from_config(Arc::clone(&after));
        assert!(Arc::ptr_eq(&static_handle.server_config(), &after));
        assert!(static_handle.reload().is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn handshake_served_leaf_der(
        server_cfg: Arc<ServerConfig>,
        trusted_ca_pem: &str,
        server_name: &str,
    ) -> CertificateDer<'static> {
        let provider = crypto_provider();
        let roots = roots_clone_for_l7(trusted_ca_pem);
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let mut srv = ServerConnection::new(server_cfg).unwrap();
        let mut cli = ClientConnection::new(
            client_cfg,
            ServerName::try_from(server_name.to_string()).unwrap(),
        )
        .unwrap();
        let mut buf = Vec::new();
        for _ in 0..16 {
            buf.clear();
            let _ = cli.write_tls(&mut buf);
            if !buf.is_empty() {
                srv.read_tls(&mut &buf[..]).unwrap();
                srv.process_new_packets().unwrap();
            }
            buf.clear();
            let _ = srv.write_tls(&mut buf);
            if !buf.is_empty() {
                cli.read_tls(&mut &buf[..]).unwrap();
                cli.process_new_packets().unwrap();
            }
            if !cli.is_handshaking() && !srv.is_handshaking() {
                break;
            }
        }
        cli.peer_certificates().unwrap()[0].clone().into_owned()
    }

    #[test]
    fn reload_from_updates_source_dir_and_rolls_back_on_error() {
        let dir1 = temp_dir("reload-src-1");
        let dir2 = temp_dir("reload-src-2");
        let dir_bad = temp_dir("reload-src-bad");
        create_secure_dir(&dir1);
        create_secure_dir(&dir2);
        create_secure_dir(&dir_bad);

        let (crt1, key1) = gen_self_signed("host1.local");
        let (crt2, key2) = gen_self_signed("host2.local");
        let (crt3, key3) = gen_self_signed("host3.local");
        std::fs::write(dir1.join("server.crt"), &crt1).unwrap();
        std::fs::write(dir1.join("server.key"), &key1).unwrap();
        std::fs::write(dir2.join("server.crt"), &crt2).unwrap();
        std::fs::write(dir2.join("server.key"), &key2).unwrap();

        let handle =
            ReloadableTls::load_or_create(&dir1, "host1.local", false, TlsConfig::default())
                .unwrap();
        let leaf1 = handshake_served_leaf_der(handle.server_config(), &crt1, "host1.local");

        // Switch keychain directory via reload_from -> serves cert from dir2.
        handle
            .reload_from(&dir2, "host2.local", false, TlsConfig::default())
            .unwrap();
        let cfg2 = handle.server_config();
        let leaf2 = handshake_served_leaf_der(Arc::clone(&cfg2), &crt2, "host2.local");
        assert_ne!(leaf1.as_ref(), leaf2.as_ref());

        // Failed reload_from (missing certs with create_self_signed=false) rolls back BOTH config AND source.
        assert!(handle
            .reload_from(&dir_bad, "bad.local", false, TlsConfig::default())
            .is_err());
        assert!(Arc::ptr_eq(&cfg2, &handle.server_config()));

        // Subsequent plain reload() uses the updated source (dir2), NOT dir1 or dir_bad!
        std::fs::write(dir2.join("server.crt"), &crt3).unwrap();
        std::fs::write(dir2.join("server.key"), &key3).unwrap();
        handle.reload().unwrap();
        let leaf3 = handshake_served_leaf_der(handle.server_config(), &crt3, "host3.local");
        assert_ne!(leaf2.as_ref(), leaf3.as_ref());

        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir_bad);
    }

    #[test]
    fn partial_cert_generation_and_race_safe_tmp_preservation() {
        let now = SystemTime::now();
        let stale_now = now + Duration::from_secs(120);

        // 1. Fresh lone key (concurrent admin deploy in progress) is NOT deleted or clobbered!
        let dir_fresh_key = temp_dir("partial-fresh-key");
        create_secure_dir(&dir_fresh_key);
        let (_, orphan_key) = gen_self_signed("orphan.local");
        std::fs::write(dir_fresh_key.join("server.key"), &orphan_key).unwrap();
        std::fs::write(dir_fresh_key.join("server.crt.tmp"), b"admin-staging").unwrap();
        std::fs::write(dir_fresh_key.join("server.key.tmp"), b"admin-staging").unwrap();

        let err = load_or_create_with_options(&dir_fresh_key, "localhost", true)
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(
            std::fs::read_to_string(dir_fresh_key.join("server.key")).unwrap(),
            orphan_key
        );
        assert_eq!(
            std::fs::read(dir_fresh_key.join("server.crt.tmp")).unwrap(),
            b"admin-staging"
        );
        assert_eq!(
            std::fs::read(dir_fresh_key.join("server.key.tmp")).unwrap(),
            b"admin-staging"
        );

        // 2. Once stale (> 60s old), orphaned self-signed half recovers cleanly AND STILL
        //    preserves external `server.*.tmp` staging files (unique random temp names!).
        let id1 = load_or_create_at(&dir_fresh_key, "localhost", true, stale_now).unwrap();
        assert_eq!(id1.certs().len(), 1);
        assert_eq!(
            std::fs::read(dir_fresh_key.join("server.crt.tmp")).unwrap(),
            b"admin-staging"
        );
        assert_eq!(
            std::fs::read(dir_fresh_key.join("server.key.tmp")).unwrap(),
            b"admin-staging"
        );
        assert_ne!(
            std::fs::read_to_string(dir_fresh_key.join("server.key")).unwrap(),
            orphan_key
        );

        // 3. Stale self-signed cert without key recovers cleanly; CA-signed orphan cert is NEVER deleted.
        let dir_crt_only = temp_dir("partial-crt");
        create_secure_dir(&dir_crt_only);
        let (orphan_crt, _) = gen_self_signed("orphan.local");
        std::fs::write(dir_crt_only.join("server.crt"), &orphan_crt).unwrap();
        let id2 = load_or_create_at(&dir_crt_only, "localhost", true, stale_now).unwrap();
        assert_eq!(id2.certs().len(), 1);

        let dir_ca_orphan = temp_dir("partial-ca-crt");
        create_secure_dir(&dir_ca_orphan);
        let (_ca, ca_leaf, _) = gen_ca_and_leaf("admin.local");
        std::fs::write(dir_ca_orphan.join("server.crt"), &ca_leaf).unwrap();
        assert!(load_or_create_at(&dir_ca_orphan, "localhost", true, stale_now).is_err());
        assert_eq!(
            std::fs::read_to_string(dir_ca_orphan.join("server.crt")).unwrap(),
            ca_leaf
        );

        // 4. Partial state + CreateSelfSignedCerts=false returns explicit error and preserves file.
        let dir_no_create = temp_dir("partial-nocreate");
        create_secure_dir(&dir_no_create);
        std::fs::write(dir_no_create.join("server.key"), &orphan_key).unwrap();
        let err = load_or_create_with_options(&dir_no_create, "localhost", false)
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(err.to_string().contains("server.key"));
        assert!(err.to_string().contains("server.crt"));
        assert_eq!(
            std::fs::read_to_string(dir_no_create.join("server.key")).unwrap(),
            orphan_key
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // 5. Symlink at orphaned server.key must fail closed and preserve target.
            let dir_sym = temp_dir("partial-symlink");
            create_secure_dir(&dir_sym);
            let target = dir_sym.join("outside.key");
            std::fs::write(&target, &orphan_key).unwrap();
            symlink(&target, dir_sym.join("server.key")).unwrap();
            assert!(load_or_create_with_options(&dir_sym, "localhost", true).is_err());
            assert_eq!(std::fs::read_to_string(&target).unwrap(), orphan_key);
            let _ = std::fs::remove_dir_all(&dir_sym);
        }

        let _ = std::fs::remove_dir_all(&dir_fresh_key);
        let _ = std::fs::remove_dir_all(&dir_crt_only);
        let _ = std::fs::remove_dir_all(&dir_ca_orphan);
        let _ = std::fs::remove_dir_all(&dir_no_create);
    }

    #[test]
    fn self_signed_cert_profile_sets_bounded_validity_key_usage_and_server_auth_eku() {
        let dir = temp_dir("profile");
        let id = load_or_create(&dir, "printer.local").unwrap();
        let crt_pem = std::fs::read_to_string(dir.join("server.crt")).unwrap();
        let leaf_der = id.certs()[0].as_ref();

        // OID 2.5.29.15 (KeyUsage) and OID 1.3.6.1.5.5.7.3.1 (id-kp-serverAuth EKU) must be encoded.
        let key_usage_oid: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
        let server_auth_eku_oid: &[u8] =
            &[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
        assert!(leaf_der
            .windows(key_usage_oid.len())
            .any(|w| w == key_usage_oid));
        assert!(leaf_der
            .windows(server_auth_eku_oid.len())
            .any(|w| w == server_auth_eku_oid));
        // Must NOT use rcgen's unbounded 4096-01-01 default.
        assert!(!leaf_der.windows(4).any(|w| w == b"4096"));

        // Verify TLS-01 backdating (not_before ~= now - 24h) and 825-day span.
        let validity = inspect_cert_validity(&id.certs()[0]).unwrap();
        assert_eq!(validity, id.validity());
        assert_eq!(
            validity,
            inspect_leaf_cert_validity_pem(crt_pem.as_bytes()).unwrap()
        );
        let now = SystemTime::now();
        assert!(validity.is_valid_at(now));
        // Still valid 23 hours in the past (24h backdate tolerance).
        assert!(validity.is_valid_at(now - Duration::from_secs(23 * 3600)));
        assert_eq!(
            validity
                .not_after
                .duration_since(validity.not_before)
                .unwrap(),
            Duration::from_secs(SELF_SIGNED_VALIDITY_SECS)
        );

        // Verify rustls/webpki accepts the generated cert for TLS server authentication.
        let leaf = handshake_served_leaf_der(id.server_config(), &crt_pem, "printer.local");
        assert_eq!(leaf.as_ref(), leaf_der);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls01_clock_sanity_check_and_validity_rejection() {
        // 1. Pre-epoch and pre-2020 clocks fail closed on self-signed generation.
        let pre_epoch = UNIX_EPOCH - Duration::from_secs(10);
        assert_eq!(
            compute_self_signed_window(pre_epoch).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let epoch_1970 = UNIX_EPOCH + Duration::from_secs(60);
        assert_eq!(
            compute_self_signed_window(epoch_1970).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let pre_2020 = UNIX_EPOCH + Duration::from_secs(MIN_SANE_CLOCK_EPOCH_SECS - 1);
        assert_eq!(
            compute_self_signed_window(pre_2020).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        let far_future = UNIX_EPOCH + Duration::from_secs(MAX_SANE_CLOCK_EPOCH_SECS + 1);
        assert_eq!(
            compute_self_signed_window(far_future).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let dir_bad_clock = temp_dir("tls01-bad-clock");
        assert!(create_at(&dir_bad_clock, "localhost", epoch_1970, None).is_err());
        assert!(!dir_bad_clock.exists());

        // 2. Not-yet-valid certificate rejected cleanly.
        let (fut_crt, fut_key) =
            gen_self_signed_with_dates("future.local", (2099, 1, 1), (2099, 6, 1));
        let fut_err = ServerIdentity::from_pem(fut_crt.as_bytes(), fut_key.as_bytes())
            .err()
            .unwrap();
        assert!(fut_err
            .to_string()
            .contains("not yet valid until 2099-01-01T00:00:00Z"));

        // 3. Inverted validity window (notBefore > notAfter) rejected cleanly.
        let (inv_crt, inv_key) =
            gen_self_signed_with_dates("inverted.local", (2030, 1, 1), (2025, 1, 1));
        let inv_err = ServerIdentity::from_pem(inv_crt.as_bytes(), inv_key.as_bytes())
            .err()
            .unwrap();
        assert!(inv_err.to_string().contains("inverted validity window"));
    }

    #[test]
    fn tls01_expired_self_signed_renews_while_admin_certs_preserved() {
        // 1. Expired 1970..1972 self-signed cert is rejected by load() with dates in message.
        let dir_exp_ss = temp_dir("tls01-expired-ss");
        create_secure_dir(&dir_exp_ss);
        let (exp_crt, exp_key) =
            gen_self_signed_with_dates("localhost", (1970, 1, 1), (1972, 3, 6));
        std::fs::write(dir_exp_ss.join("server.crt"), &exp_crt).unwrap();
        std::fs::write(dir_exp_ss.join("server.key"), &exp_key).unwrap();

        let err = load(&dir_exp_ss).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("expired at 1972-03-06T00:00:00Z"));
        assert!(err.to_string().contains("1970-01-01T00:00:00Z"));

        let v = inspect_leaf_cert_validity_pem(exp_crt.as_bytes()).unwrap();
        assert_eq!(v.not_before_rfc3339(), "1970-01-01T00:00:00Z");
        assert_eq!(v.not_after_rfc3339(), "1972-03-06T00:00:00Z");
        assert!(v.is_expired_at(SystemTime::now()));
        assert!(!v.is_valid_at(SystemTime::now()));
        assert!(v.is_not_yet_valid_at(UNIX_EPOCH - Duration::from_secs(1)));

        // With CreateSelfSignedCerts=false, expired self-signed cert is NOT overwritten.
        assert!(load_or_create_with_options(&dir_exp_ss, "localhost", false).is_err());
        assert_eq!(
            std::fs::read_to_string(dir_exp_ss.join("server.crt")).unwrap(),
            exp_crt
        );

        // With CreateSelfSignedCerts=true and sane clock, expired cups-managed self-signed cert
        // IS regenerated cleanly!
        let renewed = load_or_create_with_options(&dir_exp_ss, "localhost", true).unwrap();
        assert!(renewed.validity().is_valid_at(SystemTime::now()));
        assert_ne!(
            std::fs::read_to_string(dir_exp_ss.join("server.crt")).unwrap(),
            exp_crt
        );

        // 2. Expired ADMIN-PROVISIONED CA-signed cert is NEVER overwritten even when
        //    CreateSelfSignedCerts=true!
        let dir_exp_admin = temp_dir("tls01-expired-admin");
        create_secure_dir(&dir_exp_admin);
        let mut ca_params = rcgen::CertificateParams::new(vec!["Corp CA".to_string()]).unwrap();
        ca_params.distinguished_name = rcgen::DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Corp CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_kp);

        let mut leaf_params =
            rcgen::CertificateParams::new(vec!["print.corp".to_string()]).unwrap();
        leaf_params.distinguished_name = rcgen::DistinguishedName::new();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "print.corp");
        leaf_params.use_authority_key_identifier_extension = true;
        leaf_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        leaf_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let leaf_kp = rcgen::KeyPair::generate().unwrap();
        let exp_admin_crt = leaf_params.signed_by(&leaf_kp, &issuer).unwrap().pem();
        let exp_admin_key = leaf_kp.serialize_pem();
        std::fs::write(dir_exp_admin.join("server.crt"), &exp_admin_crt).unwrap();
        std::fs::write(dir_exp_admin.join("server.key"), &exp_admin_key).unwrap();

        assert!(load_or_create_with_options(&dir_exp_admin, "print.corp", true).is_err());
        assert_eq!(
            std::fs::read_to_string(dir_exp_admin.join("server.crt")).unwrap(),
            exp_admin_crt
        );
        assert_eq!(
            std::fs::read_to_string(dir_exp_admin.join("server.key")).unwrap(),
            exp_admin_key
        );

        // 3. Expired admin self-signed cert with Organization DN is also NEVER overwritten!
        let dir_exp_org = temp_dir("tls01-expired-org");
        create_secure_dir(&dir_exp_org);
        let mut org_params = rcgen::CertificateParams::new(vec!["print.corp".to_string()]).unwrap();
        org_params.distinguished_name = rcgen::DistinguishedName::new();
        org_params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Acme Corp");
        org_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "print.corp");
        org_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        org_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let org_kp = rcgen::KeyPair::generate().unwrap();
        let org_crt = org_params.self_signed(&org_kp).unwrap().pem();
        let org_key = org_kp.serialize_pem();
        std::fs::write(dir_exp_org.join("server.crt"), &org_crt).unwrap();
        std::fs::write(dir_exp_org.join("server.key"), &org_key).unwrap();

        assert!(load_or_create_with_options(&dir_exp_org, "print.corp", true).is_err());
        assert_eq!(
            std::fs::read_to_string(dir_exp_org.join("server.crt")).unwrap(),
            org_crt
        );

        let _ = std::fs::remove_dir_all(&dir_exp_ss);
        let _ = std::fs::remove_dir_all(&dir_exp_admin);
        let _ = std::fs::remove_dir_all(&dir_exp_org);
    }

    #[test]
    fn tls03_mtls_rejects_non_ca_and_ignored_or_malformed_pem_entries() {
        let (ca_pem, leaf_crt, leaf_key) = gen_ca_and_leaf("localhost");
        let id = ServerIdentity::from_pem(leaf_crt.as_bytes(), leaf_key.as_bytes()).unwrap();

        // Valid CA passes validate_client_ca_pem and builds verifier.
        assert_eq!(validate_client_ca_pem(ca_pem.as_bytes()).unwrap(), 1);
        let ok_cfg = TlsConfig {
            client_auth: ClientAuth::RequiredCaPem(ca_pem.as_bytes().to_vec()),
            ..Default::default()
        };
        assert!(id.build_server_config(&ok_cfg).is_ok());

        // 1. End-entity (non-CA) certificate MUST be rejected!
        let (non_ca_crt, _) = gen_self_signed("not-a-ca.local");
        let err = validate_client_ca_pem(non_ca_crt.as_bytes()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("CA:TRUE"));
        let non_ca_cfg = TlsConfig {
            client_auth: ClientAuth::RequiredCaPem(non_ca_crt.as_bytes().to_vec()),
            ..Default::default()
        };
        assert!(id.build_server_config(&non_ca_cfg).is_err());

        // 2. Explicit BasicConstraints CA:FALSE certificate MUST be rejected!
        let mut explicit_no_ca =
            rcgen::CertificateParams::new(vec!["explicit-leaf.local".to_string()]).unwrap();
        explicit_no_ca.is_ca = rcgen::IsCa::ExplicitNoCa;
        let explicit_kp = rcgen::KeyPair::generate().unwrap();
        let explicit_crt = explicit_no_ca.self_signed(&explicit_kp).unwrap().pem();
        assert!(validate_client_ca_pem(explicit_crt.as_bytes()).is_err());

        // 3. Valid CA + end-entity cert concatenated -> rejected!
        let mixed = format!("{ca_pem}\n{non_ca_crt}");
        assert!(validate_client_ca_pem(mixed.as_bytes()).is_err());

        // 4. Valid CA + corrupt DER certificate entry -> rejected (ignored > 0 MUST fail)!
        let bad_der =
            format!("{ca_pem}\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
        let err = validate_client_ca_pem(bad_der.as_bytes()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 5. Valid CA + mistyped PEM header (`-----BEGIN CERTIFCATE-----`) -> rejected!
        let typo_pem =
            format!("{ca_pem}\n-----BEGIN CERTIFCATE-----\nAAAA\n-----END CERTIFCATE-----\n");
        assert!(validate_client_ca_pem(typo_pem.as_bytes()).is_err());

        // 6. Valid CA + unexpected PRIVATE KEY section -> rejected!
        let with_key = format!("{ca_pem}\n{leaf_key}");
        assert!(validate_client_ca_pem(with_key.as_bytes()).is_err());

        // 7. Standard PEM comment lines before a valid CA are accepted.
        let commented = format!("# Corporate Client CA\n{ca_pem}");
        assert_eq!(validate_client_ca_pem(commented.as_bytes()).unwrap(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn tls04_keychain_dir_permissions_validated_and_tightened_on_load() {
        let dir = temp_dir("tls04-perms");
        let _ = load_or_create(&dir, "localhost").unwrap();

        // 1. World-writable ssl/ dir (0777) MUST be rejected on load() and create().
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let err = load(&dir).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // 2. Group-writable ssl/ dir (0770) MUST be rejected on load().
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        let err = load(&dir).err().unwrap();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        // 3. Loose non-writable ssl/ dir (0755) owned by current user is tightened to 0700 on load().
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _id = load(&dir).unwrap();
        let mode = std::fs::symlink_metadata(&dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);

        // 4. Empty world-writable dir rejected on create().
        let ww_empty = temp_dir("tls04-ww-empty");
        std::fs::create_dir_all(&ww_empty).unwrap();
        std::fs::set_permissions(&ww_empty, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            load_or_create(&ww_empty, "localhost").err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&ww_empty);
    }

    #[test]
    fn tls05_noreplace_install_never_clobbers_existing_files() {
        let dir = temp_dir("tls05-noreplace");
        create_secure_dir(&dir);

        let existing = dir.join("server.crt");
        let staged = dir.join(".server.crt.tmp.test");
        std::fs::write(&existing, b"admin-cert").unwrap();
        std::fs::write(&staged, b"self-signed-cert").unwrap();

        let err = install_file_noreplace(&staged, &existing).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&existing).unwrap(), b"admin-cert");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls06_swap_serializes_with_reload_without_deadlock_or_drop() {
        let dir = temp_dir("tls06-swap");
        let handle =
            ReloadableTls::load_or_create(&dir, "localhost", true, TlsConfig::default()).unwrap();
        let (alt_crt, alt_key) = gen_self_signed("swapped.local");
        let alt_cfg = ServerIdentity::from_pem(alt_crt.as_bytes(), alt_key.as_bytes())
            .unwrap()
            .server_config();

        // Direct swap takes reload_lock and replaces active config.
        handle.swap(Arc::clone(&alt_cfg));
        assert!(Arc::ptr_eq(&handle.server_config(), &alt_cfg));

        // Verify reload_with_config updates config atomically and concurrent swap+reload
        // serialize cleanly without deadlocking.
        let h1 = handle.clone();
        let h2 = handle.clone();
        let alt_clone = Arc::clone(&alt_cfg);
        let t1 = std::thread::spawn(move || {
            for _ in 0..8 {
                let _ = h1.reload_with_config(TlsConfig::default());
            }
        });
        let t2 = std::thread::spawn(move || {
            for _ in 0..8 {
                h2.swap(Arc::clone(&alt_clone));
            }
        });
        t1.join().unwrap();
        t2.join().unwrap();

        // Hold reload_lock explicitly and confirm swap() blocks until released.
        let guard = handle.inner.reload_lock.lock().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let h3 = handle.clone();
        let alt3 = Arc::clone(&alt_cfg);
        let t3 = std::thread::spawn(move || {
            h3.swap(alt3);
            tx.send(()).unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_millis(40)).is_err());
        drop(guard);
        rx.recv_timeout(Duration::from_secs(2)).unwrap();
        t3.join().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rng04_self_signed_serial_is_positive_and_csprng_random() {
        let dir1 = temp_dir("rng04-1");
        let dir2 = temp_dir("rng04-2");
        let id1 = load_or_create(&dir1, "printer.local").unwrap();
        let id2 = load_or_create(&dir2, "printer.local").unwrap();

        let info1 = x509::parse_cert_info(id1.certs()[0].as_ref()).unwrap();
        let info2 = x509::parse_cert_info(id2.certs()[0].as_ref()).unwrap();

        // Serial must be 16 octets, strictly positive (MSB 0, bit 6 set -> >= 0x40),
        // <= 20 octets per RFC 5280, and distinct across generations.
        for serial in [&info1.serial_der, &info2.serial_der] {
            assert_eq!(serial.len(), 16);
            assert_eq!(serial[0] & 0x80, 0);
            assert!(serial[0] >= 0x40);
        }
        assert_ne!(info1.serial_der, info2.serial_der);

        // Two direct calls to random_serial_number() also differ.
        assert_ne!(
            random_serial_number().unwrap().to_bytes(),
            random_serial_number().unwrap().to_bytes()
        );

        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn tls02_zeroization_and_certified_key_reuse_across_configs() {
        use zeroize::Zeroize;

        let dir = temp_dir("tls02-zeroize");
        let id = load_or_create(&dir, "zeroize.local").unwrap();

        // load_files() loads explicit paths and validates dates + tightens permissions.
        let id_files = load_files(&dir.join("server.crt"), &dir.join("server.key")).unwrap();
        assert_eq!(id_files.certs(), id.certs());

        // Building multiple distinct ServerConfigs reuses Arc<CertifiedKey> without cloning DER.
        let c12 = id
            .build_server_config(&TlsConfig::from_ssl_options_str("MaxTLS1.2").unwrap())
            .unwrap();
        let c13 = id
            .build_server_config(&TlsConfig::from_ssl_options_str("MinTLS1.3").unwrap())
            .unwrap();
        assert!(!Arc::ptr_eq(&c12, &c13));

        // Direct PrivateKeyDer & KeyPair zeroization via `zeroize` trait.
        let mut kp = rcgen::KeyPair::generate().unwrap();
        let mut pem = Zeroizing::new(kp.serialize_pem());
        assert!(!pem.is_empty());
        let mut key_der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
        assert!(key_der.secret_der().len() > 16);
        key_der.zeroize();
        assert_eq!(key_der.secret_der().len(), 0);
        kp.zeroize();
        pem.zeroize();
        assert!(pem.is_empty());

        // Invalid cert / key PEM paths return InvalidData cleanly.
        assert_eq!(
            ServerIdentity::from_pem(
                b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
                b"not-a-key"
            )
            .err()
            .unwrap()
            .kind(),
            io::ErrorKind::InvalidData
        );
        let (crt, _) = gen_self_signed("badkey.local");
        assert_eq!(
            ServerIdentity::from_pem(crt.as_bytes(), b"not-a-key")
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidData
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tls01_chain_cert_validation_and_tls04_ownership_policy() {
        // Multi-cert chain where intermediate CA is expired -> rejected with chain cert index.
        let mut root_params = rcgen::CertificateParams::new(vec!["Root CA".to_string()]).unwrap();
        root_params.distinguished_name = rcgen::DistinguishedName::new();
        root_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Root CA");
        root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(1));
        root_params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        root_params.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let root_kp = rcgen::KeyPair::generate().unwrap();
        let root_cert = root_params.self_signed(&root_kp).unwrap();
        let root_issuer = rcgen::Issuer::new(root_params, root_kp);

        let mut leaf_params = rcgen::CertificateParams::new(vec!["chain.local".into()]).unwrap();
        leaf_params.distinguished_name = rcgen::DistinguishedName::new();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "chain.local");
        let leaf_kp = rcgen::KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_kp, &root_issuer).unwrap();

        // Constrained CA passes validate_client_ca_pem (covers BasicConstraints pathLenConstraint).
        assert_eq!(
            validate_client_ca_pem(root_cert.pem().as_bytes()).unwrap(),
            1
        );

        let chain_pem = format!("{}\n{}", leaf_cert.pem(), root_cert.pem());
        let err =
            ServerIdentity::from_pem(chain_pem.as_bytes(), leaf_kp.serialize_pem().as_bytes())
                .err()
                .unwrap();
        assert!(err.to_string().contains("chain certificate #1 expired"));

        // TLS-04 policy matrix across root (uid 0) and non-root (uid 1000) owners/modes.
        let p = Path::new("/etc/cups/ssl");
        assert!(check_ssl_dir_policy(p, 631, 631, 0o700, 0, 0, false).is_err());
        assert!(check_ssl_dir_policy(p, 631, 631, 0o700, 1000, 1000, false).is_err());
        assert!(check_ssl_dir_policy(p, 0, 0, 0o770, 0, 0, true).is_err());
        assert!(check_ssl_dir_policy(p, 0, 0, 0o777, 0, 0, true).is_err());
        assert!(!check_ssl_dir_policy(p, 0, 0, 0o700, 0, 0, false).unwrap());
        assert!(check_ssl_dir_policy(p, 0, 0, 0o755, 0, 0, false).unwrap());
        assert!(check_ssl_dir_policy(p, 1000, 1000, 0o775, 1000, 1000, true).unwrap());
        assert!(check_ssl_dir_policy(p, 1000, 1000, 0o775, 1000, 1000, false).is_err());
        assert!(check_ssl_dir_policy(p, 1000, 999, 0o775, 1000, 1000, true).is_err());
        assert!(!check_ssl_dir_policy(p, 0, 0, 0o750, 1000, 1000, false).unwrap());
    }

    #[test]
    fn tls05_concurrent_race_paths_preserve_admin_files_and_clean_temps() {
        let now = SystemTime::now();

        // 1. Race during fresh create_at when admin already placed both server.key and server.crt:
        //    install_file_noreplace gets AlreadyExists, temp files are cleaned, admin pair is loaded!
        let dir_race_both = temp_dir("tls05-race-both");
        create_secure_dir(&dir_race_both);
        let (admin_crt, admin_key) = gen_self_signed("admin-won.local");
        std::fs::write(dir_race_both.join("server.crt"), &admin_crt).unwrap();
        std::fs::write(dir_race_both.join("server.key"), &admin_key).unwrap();
        let id = create_at(&dir_race_both, "self-signed.local", now, None).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir_race_both.join("server.crt")).unwrap(),
            admin_crt
        );
        assert_eq!(
            std::fs::read_to_string(dir_race_both.join("server.key")).unwrap(),
            admin_key
        );
        assert_eq!(id.certs().len(), 1);
        // No leftover `.server.*.tmp.*` files remain.
        assert!(std::fs::read_dir(&dir_race_both)
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().contains(".tmp.")));

        // 2. Race where admin placed ONLY server.crt while create_at links server.key first:
        //    create_at rolls back its own newly linked server.key and preserves admin's server.crt!
        let dir_race_crt = temp_dir("tls05-race-crt");
        create_secure_dir(&dir_race_crt);
        std::fs::write(dir_race_crt.join("server.crt"), &admin_crt).unwrap();
        assert!(create_at(&dir_race_crt, "self-signed.local", now, None).is_err());
        assert_eq!(
            std::fs::read_to_string(dir_race_crt.join("server.crt")).unwrap(),
            admin_crt
        );
        assert!(!dir_race_crt.join("server.key").exists());

        // 3. Race during expired self-signed renewal where admin deployed a fresh pair before
        //    create_at finished generating (mismatched ExistingPairInodes -> abort & load admin pair!).
        let stale_inodes = ExistingPairInodes {
            crt: FileIdentity {
                #[cfg(unix)]
                dev: 0,
                #[cfg(unix)]
                ino: 0,
            },
            key: FileIdentity {
                #[cfg(unix)]
                dev: 0,
                #[cfg(unix)]
                ino: 0,
            },
        };
        let id_renew_race =
            create_at(&dir_race_both, "self-signed.local", now, Some(stale_inodes)).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir_race_both.join("server.crt")).unwrap(),
            admin_crt
        );
        assert_eq!(id_renew_race.certs().len(), 1);

        // 4. Stale multi-cert admin orphan server.crt is never deleted.
        let dir_multi_orphan = temp_dir("tls05-multi-orphan");
        create_secure_dir(&dir_multi_orphan);
        let (ca, leaf, _) = gen_ca_and_leaf("multi.local");
        let chain = format!("{leaf}\n{ca}");
        std::fs::write(dir_multi_orphan.join("server.crt"), &chain).unwrap();
        assert!(load_or_create_at(
            &dir_multi_orphan,
            "localhost",
            true,
            now + Duration::from_secs(120),
        )
        .is_err());
        assert_eq!(
            std::fs::read_to_string(dir_multi_orphan.join("server.crt")).unwrap(),
            chain
        );

        let _ = std::fs::remove_dir_all(&dir_race_both);
        let _ = std::fs::remove_dir_all(&dir_race_crt);
        let _ = std::fs::remove_dir_all(&dir_multi_orphan);
    }

    #[test]
    fn x509_parser_edge_cases_and_malformed_der_rejected() {
        // Test UTCTime (<50 -> 20xx, >=50 -> 19xx), GeneralizedTime (4096), leap & non-leap Feb.
        let (c_1970, _) = gen_self_signed_with_dates("utc.local", (1999, 12, 31), (2024, 2, 29));
        let v = inspect_leaf_cert_validity_pem(c_1970.as_bytes()).unwrap();
        assert_eq!(v.not_before_rfc3339(), "1999-12-31T00:00:00Z");
        assert_eq!(v.not_after_rfc3339(), "2024-02-29T00:00:00Z");

        let (c_nonleap, _) =
            gen_self_signed_with_dates("nonleap.local", (1969, 12, 31), (2023, 2, 28));
        let vn = inspect_leaf_cert_validity_pem(c_nonleap.as_bytes()).unwrap();
        assert_eq!(vn.not_before_rfc3339(), "1969-12-31T00:00:00Z");
        assert_eq!(vn.not_after_rfc3339(), "2023-02-28T00:00:00Z");

        let (c_4096, _) = gen_self_signed("gen.local");
        let v4096 = inspect_leaf_cert_validity_pem(c_4096.as_bytes()).unwrap();
        assert_eq!(v4096.not_before_rfc3339(), "1975-01-01T00:00:00Z");
        assert_eq!(v4096.not_after_rfc3339(), "4096-01-01T00:00:00Z");

        // Malformed / truncated / non-minimal DER inputs fail closed without panicking.
        for bad in [
            &b""[..],
            &[0x30],
            &[0x30, 0x80],                // indefinite length
            &[0x30, 0x85, 1, 2, 3, 4, 5], // >4 length bytes
            &[0x30, 0x81, 0x00],          // non-minimal leading zero
            &[0x30, 0x81, 0x10],          // non-minimal long form (< 0x80)
            &[0x30, 0x05, 0x01, 0x02],    // truncated value
            &[0x31, 0x00],                // wrong outer tag
            &[0x30, 0x00, 0x00],          // trailing bytes after Certificate
        ] {
            assert!(x509::parse_cert_info(bad).is_err());
        }

        // Invalid PEM to inspect_leaf_cert_validity_pem fails cleanly.
        assert!(inspect_leaf_cert_validity_pem(b"not pem").is_err());
        // Corrupt base64 in CA PEM fails cleanly.
        assert!(validate_client_ca_pem(
            b"-----BEGIN CERTIFICATE-----\n!!!bad!!!\n-----END CERTIFICATE-----\n"
        )
        .is_err());
    }
}
