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
//!    non-writable mode, `0700` enforcement via `yindle-sys` `geteuid`/`getegid`) and reads
//!    certs/keys/CAs/CRLs via `O_NONBLOCK | O_NOFOLLOW` + `S_IFREG` with bounded read caps
//!    (1 MiB cert/CA/CRL, 64 KiB private key), strict key ownership/mode checks (permitting
//!    `root:egid 0640` for non-root daemons and rejecting `0o7026` modes), and cross-platform
//!    directory-FD anchoring (`openat`).
//!  * Serializes `ssl/` directory mutations with exclusive advisory `flock` on the keychain
//!    directory descriptor, backs up `server.crt` via hard-link during renewal for atomic
//!    rollback on error, and never auto-deletes an orphaned `server.key`.
//!  * Generates self-signed certificates with `BasicConstraints: CA:FALSE` (`ExplicitNoCa`),
//!    `SubjectKeyIdentifier`, `<= 397`-day validity, and normalized deduplicated SAN lists
//!    (unbracketed IPv6, loopback, explicit non-wildcard `ServerAlias`es).
//!  * Zeroizes all private-key PEM/DER buffers and stores `Arc<CertifiedKey>` so raw
//!    private-key DER is wiped immediately after loading and never cloned per config build.
//!  * Honors `SSLOptions` (`MinTLS1.2`/`MinTLS1.3`/`MaxTLS1.2`/`MaxTLS1.3`, AEAD-only;
//!    `DenyCBC` is accepted as a no-op because `rustls` only negotiates AEAD suites).
//!  * Supports optional and required mTLS client certificate verification from a validated
//!    CA bundle (`BasicConstraints` `CA:TRUE` and X.509 `notBefore`..=`notAfter` validity
//!    required; zero ignored/unparsable entries), optional X.509 CRL revocation checking,
//!    and verified client certificate identity/fingerprint extraction ([`inspect_client_cert`]).
//!    Note that `ClientAuth::OptionalCaFile` preserves CUPS compatibility for auto-discovered
//!    `client-ca.pem`; deployments requiring client authentication must use `RequiredCaFile`.
//!  * Provides [`ReloadableTls`] with atomic two-phase [`ReloadableTls::prepare_reload_from`] +
//!    [`ReloadableTls::commit`] for transactional `SIGHUP` rotation and [`inspect`] for
//!    side-effect-free keychain diagnostics.
//!
//! ## Cryptographic Provider & Certificate Expiry Semantics
//!
//! * **Single active provider (`aws-lc-rs`)**: `rustls`, `tokio-rustls`, and `rcgen` are
//!   configured with `default-features = false` and explicit `aws_lc_rs`. `ring` may still
//!   appear in `Cargo.lock` solely as an unactivated weak optional dependency of
//!   `rustls-webpki` (`alloc = ["ring?/alloc", ...]`); it is neither activated nor compiled.
//! * **Certificate expiry**: [`ServerIdentity`] validates `notBefore`/`notAfter` on every load
//!   and `SIGHUP` reload. Long-running daemons can monitor active certificate expiry via
//!   [`ReloadableTls::validity`] and [`ReloadableTls::expires_within`] to trigger timely
//!   renewal or rotation.

#![forbid(unsafe_code)]

mod x509;

pub use x509::{CertValidity, ClientCertIdentity};

use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{RootCertStore, ServerConfig, SupportedProtocolVersion};
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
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

/// Maximum sane wall-clock timestamp leaving headroom for `+ 397 days` within
/// RFC 5280 4-digit `GeneralizedTime` (`<= 9999-12-31T23:59:59Z`).
const MAX_SANE_CLOCK_EPOCH_SECS: u64 = 253_330_000_000;

/// Backdate newly generated self-signed `notBefore` by 24 hours to tolerate
/// minor client/server clock skew.
const SELF_SIGNED_BACKDATE_SECS: u64 = 86_400;

/// Total validity span of newly generated self-signed certificates (397 days
/// from `notBefore`, i.e., `now - 24h` through `now + 396d`, within modern
/// 398-day TLS leaf certificate limits — CRYPTO-38).
const SELF_SIGNED_VALIDITY_SECS: u64 = 397 * 86_400;

/// Minimum age an orphaned self-signed `server.crt` without `server.key` must
/// reach before self-signed recovery treats it as abandoned rather than an
/// in-progress admin deployment. (Orphaned `server.key` is NEVER auto-deleted.)
const PARTIAL_ORPHAN_MIN_AGE: Duration = Duration::from_secs(60);

/// Maximum permitted PEM file size for server certificates, mTLS CA bundles,
/// and mTLS CRL bundles (1 MiB — CRYPTO-08).
const MAX_CERT_OR_CA_PEM_BYTES: u64 = 1024 * 1024;

/// Maximum permitted PEM file size for private key files (64 KiB — CRYPTO-08).
const MAX_KEY_PEM_BYTES: u64 = 64 * 1024;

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

/// Source of X.509 Certificate Revocation Lists (CRLs) for mTLS client
/// certificate revocation checks (CRYPTO-23).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientCrl {
    /// PEM-encoded CRL bundle read from a regular, non-symlink file path.
    File(PathBuf),
    /// Inline PEM-encoded CRL bundle bytes (`-----BEGIN X509 CRL-----`).
    Pem(Vec<u8>),
}

/// TLS server configuration options (protocol versions + mTLS policy + optional CRLs).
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
    /// Optional X.509 CRL sources checked against client certificates during mTLS.
    pub client_crls: Vec<ClientCrl>,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            min_version: TlsVersion::V1_2,
            max_version: TlsVersion::Max,
            deny_cbc: true,
            client_auth: ClientAuth::None,
            client_crls: Vec::new(),
        }
    }
}

impl TlsConfig {
    /// Attach a PEM CRL bundle file for mTLS client revocation checking.
    #[must_use]
    pub fn with_client_crl_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.client_crls.push(ClientCrl::File(path.into()));
        self
    }

    /// Attach inline PEM CRL bytes for mTLS client revocation checking.
    #[must_use]
    pub fn with_client_crl_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.client_crls.push(ClientCrl::Pem(pem.into()));
        self
    }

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

/// Validate a PEM-encoded mTLS client CA bundle at the current wall-clock time.
///
/// Rejects empty bundles, non-certificate or malformed PEM blocks, unparsable
/// certificates, any certificate lacking `BasicConstraints` `CA:TRUE`, and any
/// expired, not-yet-valid, or inverted-validity CA certificate (CRYPTO-23).
/// Returns the number of validated CA trust anchors.
pub fn validate_client_ca_pem(ca_pem: &[u8]) -> io::Result<usize> {
    validate_client_ca_pem_at(ca_pem, SystemTime::now())
}

/// Like [`validate_client_ca_pem`], evaluating CA certificate validity against
/// timestamp `now`.
pub fn validate_client_ca_pem_at(ca_pem: &[u8], now: SystemTime) -> io::Result<usize> {
    let roots = parse_client_ca_roots_at(ca_pem, now)?;
    Ok(roots.len())
}

/// Validate a PEM-encoded X.509 CRL bundle (`-----BEGIN X509 CRL-----`).
///
/// Rejects empty bundles, non-CRL or malformed PEM sections, ignored entries,
/// and invalid outer DER CRL structures. Returns the number of parsed CRLs.
pub fn validate_client_crl_pem(crl_pem: &[u8]) -> io::Result<usize> {
    let crls = parse_client_crls(crl_pem)?;
    Ok(crls.len())
}

/// Extract verified identity metadata (subject CN/DN, SANs, SHA-256 fingerprint,
/// serial, validity) from a DER-encoded client leaf certificate (CRYPTO-23).
pub fn inspect_client_cert(cert: &CertificateDer<'_>) -> io::Result<ClientCertIdentity> {
    x509::parse_client_cert_identity(cert.as_ref())
}

/// Extract [`ClientCertIdentity`] from the peer certificate chain returned by
/// `rustls::CommonState::peer_certificates()` (CRYPTO-23).
///
/// Returns `Ok(None)` when no peer certificates were presented (for example an
/// anonymous client under `ClientAuth::OptionalCaFile`).
pub fn inspect_peer_certificates(
    certs: Option<&[CertificateDer<'_>]>,
) -> io::Result<Option<ClientCertIdentity>> {
    match certs.and_then(|chain| chain.first()) {
        Some(leaf) => inspect_client_cert(leaf).map(Some),
        None => Ok(None),
    }
}

/// Build a deduplicated, normalized SAN list for self-signed certificate
/// generation (CRYPTO-38):
/// - Includes `cn` (stripping surrounding IPv6 `[...]` brackets when present).
/// - When `include_loopback` is `true`, appends `localhost`, `127.0.0.1`, and `::1`.
/// - Appends explicit non-wildcard entries from `aliases` (skipping empty
///   strings, wildcards containing `*`, and invalid host/IP tokens).
#[must_use]
pub fn build_self_signed_sans(cn: &str, aliases: &[String], include_loopback: bool) -> Vec<String> {
    let mut raw: Vec<&str> = Vec::with_capacity(aliases.len() + 4);
    raw.push(cn);
    if include_loopback {
        raw.push("localhost");
        raw.push("127.0.0.1");
        raw.push("::1");
    }
    for alias in aliases {
        raw.push(alias.as_str());
    }
    normalize_san_list(&raw)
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
        let default_config = build_server_config_inner(&certified_key, &TlsConfig::default(), now)?;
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

    /// Build a `rustls::ServerConfig` honoring custom [`TlsConfig`] (`SSLOptions` + mTLS + CRLs).
    pub fn build_server_config(&self, opts: &TlsConfig) -> io::Result<Arc<ServerConfig>> {
        build_server_config_inner(&self.certified_key, opts, SystemTime::now())
    }

    #[cfg(test)]
    fn build_server_config_at(
        &self,
        opts: &TlsConfig,
        now: SystemTime,
    ) -> io::Result<Arc<ServerConfig>> {
        build_server_config_inner(&self.certified_key, opts, now)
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
    extra_sans: Vec<String>,
    create_self_signed: bool,
}

struct ReloadableState {
    current: Arc<ServerConfig>,
    tls_config: TlsConfig,
    source: Option<ReloadSource>,
    validity: Option<CertValidity>,
}

struct ReloadableInner {
    state: RwLock<ReloadableState>,
    reload_lock: Mutex<()>,
}

/// Validated, pre-built TLS state staged for atomic two-phase commit via
/// [`ReloadableTls::commit`] (CRYPTO-09).
///
/// Dropping a `PreparedTls` without calling [`ReloadableTls::commit`] leaves
/// the live [`ReloadableTls`] handle completely untouched.
pub struct PreparedTls {
    config: Arc<ServerConfig>,
    tls_config: TlsConfig,
    source: ReloadSource,
    validity: CertValidity,
}

impl PreparedTls {
    /// Access the staged `rustls::ServerConfig` before commit.
    #[must_use]
    pub fn server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.config)
    }

    /// Validity window (`notBefore` ..= `notAfter`) of the staged leaf certificate.
    #[must_use]
    pub fn validity(&self) -> CertValidity {
        self.validity
    }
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
        Self::load_or_create_with_sans(dir, cn, &[], create_self_signed, tls_config)
    }

    /// Like [`Self::load_or_create`], additionally supplying extra SAN entries
    /// (e.g. loopback names/IPs and explicit non-wildcard `ServerAlias`es) used
    /// when minting or renewing a self-signed certificate (CRYPTO-38).
    pub fn load_or_create_with_sans(
        dir: &Path,
        cn: &str,
        extra_sans: &[String],
        create_self_signed: bool,
        tls_config: TlsConfig,
    ) -> io::Result<Self> {
        let id = load_or_create_with_sans(dir, cn, extra_sans, create_self_signed)?;
        let cfg = id.build_server_config(&tls_config)?;
        let validity = id.validity();
        Ok(Self {
            inner: Arc::new(ReloadableInner {
                state: RwLock::new(ReloadableState {
                    current: cfg,
                    tls_config,
                    source: Some(ReloadSource {
                        dir: dir.to_path_buf(),
                        cn: cn.to_string(),
                        extra_sans: extra_sans.to_vec(),
                        create_self_signed,
                    }),
                    validity: Some(validity),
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
                    validity: None,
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

    /// Validity window (`notBefore` ..= `notAfter`) of the currently active leaf
    /// certificate, or `None` if created via [`Self::from_config`] or [`Self::swap`].
    #[must_use]
    pub fn validity(&self) -> Option<CertValidity> {
        self.inner
            .state
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .validity
    }

    /// Returns `true` if the active certificate is already expired or will expire
    /// within `margin` from now (CRYPTO-45 expiry monitoring hook).
    ///
    /// Returns `false` when no validity window is tracked (e.g. [`Self::from_config`]).
    #[must_use]
    pub fn expires_within(&self, margin: Duration) -> bool {
        let Some(validity) = self.validity() else {
            return false;
        };
        let now = SystemTime::now();
        validity.is_expired_at(now)
            || validity
                .not_after
                .duration_since(now)
                .is_ok_and(|rem| rem <= margin)
    }

    /// Atomically replace the active `ServerConfig`, serialized with concurrent
    /// disk reloads via `reload_lock`.
    pub fn swap(&self, new_config: Arc<ServerConfig>) {
        let _guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut st = self
            .inner
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.current = new_config;
        st.validity = None;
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
        self.reload_from_with_sans(dir, cn, &[], create_self_signed, tls_config)
    }

    /// Like [`Self::reload_from`], additionally passing extra SAN entries used
    /// when creating or renewing a self-signed certificate (CRYPTO-38).
    pub fn reload_from_with_sans(
        &self,
        dir: &Path,
        cn: &str,
        extra_sans: &[String],
        create_self_signed: bool,
        tls_config: TlsConfig,
    ) -> io::Result<()> {
        let _guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.reload_locked(dir, cn, extra_sans, create_self_signed, tls_config)
    }

    /// Stage a reload from `(dir, cn, create_self_signed, tls_config)` without
    /// mutating live TLS state (CRYPTO-09).
    ///
    /// Call [`Self::commit`] only after all other reload steps (such as listener
    /// reconciliation) succeed. Dropping the returned [`PreparedTls`] aborts the
    /// reload with zero changes to this handle.
    pub fn prepare_reload_from(
        &self,
        dir: &Path,
        cn: &str,
        create_self_signed: bool,
        tls_config: TlsConfig,
    ) -> io::Result<PreparedTls> {
        self.prepare_reload_from_with_sans(dir, cn, &[], create_self_signed, tls_config)
    }

    /// Like [`Self::prepare_reload_from`], additionally specifying extra SAN
    /// entries for self-signed cert generation/renewal (CRYPTO-09 + CRYPTO-38).
    pub fn prepare_reload_from_with_sans(
        &self,
        dir: &Path,
        cn: &str,
        extra_sans: &[String],
        create_self_signed: bool,
        tls_config: TlsConfig,
    ) -> io::Result<PreparedTls> {
        let _ = self;
        let id = load_or_create_with_sans(dir, cn, extra_sans, create_self_signed)?;
        let config = id.build_server_config(&tls_config)?;
        Ok(PreparedTls {
            config,
            tls_config,
            source: ReloadSource {
                dir: dir.to_path_buf(),
                cn: cn.to_string(),
                extra_sans: extra_sans.to_vec(),
                create_self_signed,
            },
            validity: id.validity(),
        })
    }

    /// Atomically commit a [`PreparedTls`] produced by [`Self::prepare_reload_from`]
    /// or [`Self::prepare_reload_from_with_sans`], serialized with concurrent
    /// reloads and swaps via `reload_lock` (CRYPTO-09).
    pub fn commit(&self, prepared: PreparedTls) {
        let _guard = self
            .inner
            .reload_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut st = self
            .inner
            .state
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.source = Some(prepared.source);
        st.tls_config = prepared.tls_config;
        st.current = prepared.config;
        st.validity = Some(prepared.validity);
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
            &src.extra_sans,
            src.create_self_signed,
            override_cfg.unwrap_or(existing_cfg),
        )
    }

    fn reload_locked(
        &self,
        dir: &Path,
        cn: &str,
        extra_sans: &[String],
        create_self_signed: bool,
        tls_config: TlsConfig,
    ) -> io::Result<()> {
        let id = load_or_create_with_sans(dir, cn, extra_sans, create_self_signed)?;
        let new_cfg = id.build_server_config(&tls_config)?;
        let validity = id.validity();
        let new_src = ReloadSource {
            dir: dir.to_path_buf(),
            cn: cn.to_string(),
            extra_sans: extra_sans.to_vec(),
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
        st.validity = Some(validity);
        Ok(())
    }
}

/// Non-mutating diagnostic report for an `ssl/` keychain directory returned by
/// [`inspect`] / [`inspect_at`] (CRYPTO-41).
///
/// Inspecting a directory NEVER calls `chmod`/`set_permissions`, NEVER creates
/// directories or certificates, and NEVER modifies or deletes files on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct TlsInspection {
    /// Directory exists as a real directory (not missing, not a symlink).
    pub dir_exists: bool,
    /// Unix permission bits (`mode & 0o7777`) of `ssl/` when present.
    pub dir_mode: Option<u32>,
    /// True if `ssl/` is owned by `euid` with loose bits (`mode & 0o077 != 0`)
    /// that `load()` would tighten to `0700` (without mutating permissions).
    pub dir_needs_tighten: bool,
    /// Whether `server.crt` is present (checked without following symlinks).
    pub cert_present: bool,
    /// Whether `server.key` is present (checked without following symlinks).
    pub key_present: bool,
    /// Unix permission bits (`mode & 0o7777`) of `server.key` when present.
    pub key_mode: Option<u32>,
    /// True if `server.key` is owned by `euid` with loose non-forbidden bits
    /// (e.g. `0640`) that `load()` would tighten to `0600`.
    pub key_needs_tighten: bool,
    /// Number of certificates parsed from `server.crt`.
    pub cert_count: usize,
    /// Leaf certificate validity window (`notBefore` ..= `notAfter`), populated
    /// even when the certificate is expired or not yet valid.
    pub leaf_validity: Option<CertValidity>,
    /// Whether the leaf certificate is self-issued (`issuer == subject`).
    pub is_self_issued: Option<bool>,
    /// True when `server.crt` and `server.key` both parsed, matched
    /// cryptographically, and passed X.509 validity checks at the inspection time.
    pub identity_valid: bool,
    /// Optional `{ssl_dir}/client-ca.pem` validation result (`None` if absent).
    pub client_ca: Option<Result<usize, String>>,
    /// Optional `{ssl_dir}/client-crl.pem` validation result (`None` if absent).
    pub client_crl: Option<Result<usize, String>>,
    /// Hard errors encountered during inspection.
    pub errors: Vec<String>,
    /// Non-fatal warnings (e.g. loose permissions that need tightening).
    pub warnings: Vec<String>,
}

impl TlsInspection {
    /// Returns `true` when inspection found zero errors and a valid identity.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty() && self.identity_valid
    }

    /// Returns `true` when neither `server.crt` nor `server.key` is present.
    #[must_use]
    pub fn is_absent(&self) -> bool {
        !self.cert_present && !self.key_present
    }
}

/// Inspect `dir` (`{ServerRoot}/ssl`) without modifying any files or permissions
/// on disk (CRYPTO-41).
#[must_use]
pub fn inspect(dir: &Path) -> TlsInspection {
    inspect_at(dir, SystemTime::now())
}

/// Like [`inspect`], evaluating certificate and CA validity at timestamp `now`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn inspect_at(dir: &Path, now: SystemTime) -> TlsInspection {
    let mut report = TlsInspection {
        dir_exists: false,
        dir_mode: None,
        dir_needs_tighten: false,
        cert_present: false,
        key_present: false,
        key_mode: None,
        key_needs_tighten: false,
        cert_count: 0,
        leaf_validity: None,
        is_self_issued: None,
        identity_valid: false,
        client_ca: None,
        client_crl: None,
        errors: Vec::new(),
        warnings: Vec::new(),
    };

    let dir_lmeta = match metadata_nofollow(dir) {
        Ok(Some(m)) => m,
        Ok(None) => return report,
        Err(e) => {
            report
                .errors
                .push(format!("cannot stat ssl directory {}: {e}", dir.display()));
            return report;
        }
    };
    if dir_lmeta.file_type().is_symlink() {
        report
            .errors
            .push(format!("ssl directory {} is a symlink", dir.display()));
        return report;
    }
    if !dir_lmeta.is_dir() {
        report.errors.push(format!(
            "ssl directory {} is not a directory",
            dir.display()
        ));
        return report;
    }

    let dir_file = match open_dir_nofollow(dir) {
        Ok(f) => f,
        Err(e) => {
            report
                .errors
                .push(format!("cannot open ssl directory {}: {e}", dir.display()));
            return report;
        }
    };
    report.dir_exists = true;

    #[cfg(unix)]
    {
        match dir_file.metadata() {
            Ok(meta) => {
                let mode = meta.permissions().mode() & 0o7777;
                report.dir_mode = Some(mode);
                let (user_id, group_id) = current_euid_egid();
                match check_ssl_dir_policy(
                    dir,
                    meta.uid(),
                    meta.gid(),
                    meta.permissions().mode(),
                    user_id,
                    group_id,
                    false,
                ) {
                    Ok(true) => {
                        report.dir_needs_tighten = true;
                        report.warnings.push(format!(
                            "ssl directory {} has loose permissions (mode {mode:04o}; expected 0700)",
                            dir.display()
                        ));
                    }
                    Ok(false) => {}
                    Err(e) => report.errors.push(e.to_string()),
                }
            }
            Err(e) => report.errors.push(format!(
                "cannot inspect ssl directory {}: {e}",
                dir.display()
            )),
        }
    }

    let crt_display = dir.join("server.crt");
    let key_display = dir.join("server.key");

    let crt_pem = match open_regular_in_dir(&dir_file, dir, "server.crt") {
        Ok(mut f) => {
            report.cert_present = true;
            match read_bounded(&mut f, &crt_display, MAX_CERT_OR_CA_PEM_BYTES) {
                Ok(pem) => Some(pem),
                Err(e) => {
                    report.errors.push(e.to_string());
                    None
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            report.cert_present = true;
            report.errors.push(format!(
                "invalid certificate entry {}: {e}",
                crt_display.display()
            ));
            None
        }
    };

    let key_pem = match open_regular_in_dir(&dir_file, dir, "server.key") {
        Ok(mut f) => {
            report.key_present = true;
            #[cfg(unix)]
            {
                match f.metadata() {
                    Ok(meta) => {
                        let mode = meta.permissions().mode() & 0o7777;
                        report.key_mode = Some(mode);
                        let (user_id, group_id) = current_euid_egid();
                        match check_key_file_policy(
                            &key_display,
                            meta.uid(),
                            meta.gid(),
                            meta.permissions().mode(),
                            user_id,
                            group_id,
                        ) {
                            Ok(true) => {
                                report.key_needs_tighten = true;
                                report.warnings.push(format!(
                                    "private key {} has loose permissions (mode {mode:04o}; expected 0600)",
                                    key_display.display()
                                ));
                            }
                            Ok(false) => {}
                            Err(e) => report.errors.push(e.to_string()),
                        }
                    }
                    Err(e) => report.errors.push(format!(
                        "cannot inspect private key {}: {e}",
                        key_display.display()
                    )),
                }
            }
            match read_key_bounded(&mut f, &key_display, MAX_KEY_PEM_BYTES) {
                Ok(pem) => Some(pem),
                Err(e) => {
                    report.errors.push(e.to_string());
                    None
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            report.key_present = true;
            #[cfg(unix)]
            if let Ok(Some(lm)) = metadata_nofollow(&key_display) {
                report.key_mode = Some(lm.permissions().mode() & 0o7777);
            }
            report.errors.push(format!(
                "invalid private key entry {}: {e}",
                key_display.display()
            ));
            None
        }
    };

    if report.cert_present ^ report.key_present {
        report.errors.push(format!(
            "incomplete TLS identity in {}: server.crt present={}, server.key present={}",
            dir.display(),
            report.cert_present,
            report.key_present
        ));
    }

    let mut cert_chain_error = false;
    if let Some(ref pem) = crt_pem {
        match CertificateDer::pem_slice_iter(pem).collect::<Result<Vec<_>, _>>() {
            Ok(certs) if !certs.is_empty() => {
                report.cert_count = certs.len();
                if let Ok(leaf_info) = x509::parse_cert_info(certs[0].as_ref()) {
                    report.leaf_validity = Some(leaf_info.validity);
                    report.is_self_issued = Some(leaf_info.is_self_issued);
                }
                if let Err(e) = validate_cert_chain_at(&certs, now) {
                    cert_chain_error = true;
                    report.errors.push(e.to_string());
                }
            }
            Ok(_) => {
                cert_chain_error = true;
                report.errors.push("certificate chain is empty".into());
            }
            Err(e) => {
                cert_chain_error = true;
                report.errors.push(format!("invalid cert PEM: {e}"));
            }
        }
    }

    if let (Some(crt), Some(key)) = (crt_pem.as_deref(), key_pem.as_deref()) {
        match ServerIdentity::from_pem_at(crt, key, now) {
            Ok(_) => report.identity_valid = true,
            Err(e) => {
                if !cert_chain_error {
                    report.errors.push(e.to_string());
                }
            }
        }
    }

    // Optional `{ssl_dir}/client-ca.pem` diagnostic.
    let ca_display = dir.join("client-ca.pem");
    match open_regular_in_dir(&dir_file, dir, "client-ca.pem") {
        Ok(mut f) => {
            let res = read_bounded(&mut f, &ca_display, MAX_CERT_OR_CA_PEM_BYTES)
                .and_then(|pem| validate_client_ca_pem_at(&pem, now))
                .map_err(|e| e.to_string());
            if let Err(ref msg) = res {
                report
                    .errors
                    .push(format!("invalid client CA {}: {msg}", ca_display.display()));
            }
            report.client_ca = Some(res);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            let msg = format!("invalid client CA entry {}: {e}", ca_display.display());
            report.errors.push(msg.clone());
            report.client_ca = Some(Err(msg));
        }
    }

    // Optional `{ssl_dir}/client-crl.pem` diagnostic.
    let client_crl_display = dir.join("client-crl.pem");
    match open_regular_in_dir(&dir_file, dir, "client-crl.pem") {
        Ok(mut f) => {
            let res = read_bounded(&mut f, &client_crl_display, MAX_CERT_OR_CA_PEM_BYTES)
                .and_then(|pem| validate_client_crl_pem(&pem))
                .map_err(|e| e.to_string());
            if let Err(ref msg) = res {
                report.errors.push(format!(
                    "invalid client CRL {}: {msg}",
                    client_crl_display.display()
                ));
            }
            report.client_crl = Some(res);
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            let msg = format!(
                "invalid client CRL entry {}: {e}",
                client_crl_display.display()
            );
            report.errors.push(msg.clone());
            report.client_crl = Some(Err(msg));
        }
    }

    report
}

/// Load `{dir}/server.crt|key`, generating a self-signed pair when absent
/// (`cupsdCreateCert`), or repairing a stale orphaned self-signed cert safely.
///
/// Never overwrites existing admin-deployed certificate/key pairs on
/// parse, mismatch, or expiration errors, and never auto-deletes an orphaned
/// `server.key`.
pub fn load_or_create(dir: &Path, cn: &str) -> io::Result<ServerIdentity> {
    load_or_create_with_options(dir, cn, true)
}

/// Load `{dir}/server.crt|key`, optionally generating a self-signed pair when
/// absent (or renewing an expired cups-managed self-signed pair, or recovering
/// an abandoned stale self-signed `server.crt`) and `create_self_signed`
/// (`CreateSelfSignedCerts`) is `true`.
///
/// Existing admin-deployed certificates/keys, any orphaned `server.key`, and
/// in-progress fresh partial deployments are never overwritten or deleted.
pub fn load_or_create_with_options(
    dir: &Path,
    cn: &str,
    create_self_signed: bool,
) -> io::Result<ServerIdentity> {
    load_or_create_at(dir, cn, &[], create_self_signed, SystemTime::now())
}

/// Like [`load_or_create_with_options`], additionally supplying extra SAN
/// entries (such as loopback names/IPs and explicit non-wildcard `ServerAlias`es)
/// for self-signed certificate generation/renewal (CRYPTO-38).
pub fn load_or_create_with_sans(
    dir: &Path,
    cn: &str,
    extra_sans: &[String],
    create_self_signed: bool,
) -> io::Result<ServerIdentity> {
    load_or_create_at(dir, cn, extra_sans, create_self_signed, SystemTime::now())
}

enum DirEntryState {
    Regular(std::fs::Metadata),
    Absent,
}

fn probe_entry_in_dir(dir_file: &File, dir: &Path, name: &str) -> io::Result<DirEntryState> {
    match open_regular_in_dir(dir_file, dir, name) {
        Ok(file) => Ok(DirEntryState::Regular(file.metadata()?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(DirEntryState::Absent),
        Err(e) => Err(e),
    }
}

fn load_or_create_at(
    dir: &Path,
    cn: &str,
    extra_sans: &[String],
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
        // Validate clock before creating directory.
        let _ = compute_self_signed_window(now)?;
        let dir_file = ensure_ssl_dir(dir)?;
        return mutate_in_dir(&dir_file, dir, cn, extra_sans, create_self_signed, now);
    }

    let dir_file = open_dir_nofollow(dir)?;
    let crt_state = probe_entry_in_dir(&dir_file, dir, "server.crt")?;
    let key_state = probe_entry_in_dir(&dir_file, dir, "server.key")?;

    // Fast path: both regular files exist and load cleanly without taking an exclusive flock.
    if matches!(
        (&crt_state, &key_state),
        (DirEntryState::Regular(_), DirEntryState::Regular(_))
    ) {
        validate_ssl_dir_meta(&dir_file, dir, false)?;
        match load_from_open_dir(&dir_file, dir, now) {
            Ok(id) => return Ok(id),
            Err(load_err) => {
                if !create_self_signed {
                    return Err(load_err);
                }
                // Fall through to locked renewal check below.
            }
        }
    }

    if !create_self_signed {
        return handle_readonly_incomplete(&dir_file, dir, &crt_state, &key_state);
    }

    mutate_in_dir(&dir_file, dir, cn, extra_sans, create_self_signed, now)
}

fn handle_readonly_incomplete(
    dir_file: &File,
    dir: &Path,
    crt_state: &DirEntryState,
    key_state: &DirEntryState,
) -> io::Result<ServerIdentity> {
    validate_ssl_dir_meta(dir_file, dir, false)?;
    let crt_display = dir.join("server.crt");
    let key_display = dir.join("server.key");
    match (crt_state, key_state) {
        (DirEntryState::Regular(_), DirEntryState::Absent) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "incomplete TLS identity: {} exists without {} (install matching pair or remove {})",
                crt_display.display(),
                key_display.display(),
                crt_display.display()
            ),
        )),
        (DirEntryState::Absent, DirEntryState::Regular(_)) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "incomplete TLS identity: {} exists without {} (install matching pair or remove {})",
                key_display.display(),
                crt_display.display(),
                key_display.display()
            ),
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "TLS certificate/key absent in {} and CreateSelfSignedCerts is disabled",
                dir.display()
            ),
        )),
    }
}

/// Serialize all `ssl/` keychain mutations (creation, self-signed renewal, and
/// stale-orphan recovery) under an exclusive advisory `flock` on `dir_file`
/// (CRYPTO-24), re-checking directory contents after acquiring the lock.
fn mutate_in_dir(
    dir_file: &File,
    dir: &Path,
    cn: &str,
    extra_sans: &[String],
    create_self_signed: bool,
    now: SystemTime,
) -> io::Result<ServerIdentity> {
    #[cfg(unix)]
    let _flock = sys::FlockGuard::lock_exclusive(dir_file)?;

    let crt_state = probe_entry_in_dir(dir_file, dir, "server.crt")?;
    let key_state = probe_entry_in_dir(dir_file, dir, "server.key")?;

    match (crt_state, key_state) {
        (DirEntryState::Regular(_), DirEntryState::Regular(_)) => {
            validate_ssl_dir_meta(dir_file, dir, false)?;
            match load_from_open_dir(dir_file, dir, now) {
                Ok(id) => Ok(id),
                Err(load_err) => {
                    if !create_self_signed {
                        return Err(load_err);
                    }
                    // Renew ONLY when the existing pair is a matching, expired/not-yet-valid
                    // cups-managed self-signed identity — never overwrite admin-provisioned,
                    // CA-signed, mismatched, or corrupt files.
                    if let Some(inodes) = detect_renewable_self_signed(dir_file, dir, now) {
                        create_in_locked_dir(dir_file, dir, cn, extra_sans, now, Some(inodes))
                    } else {
                        Err(load_err)
                    }
                }
            }
        }
        (DirEntryState::Regular(crt_meta), DirEntryState::Absent) => {
            handle_partial_cert_in_locked_dir(
                dir_file,
                dir,
                cn,
                extra_sans,
                create_self_signed,
                now,
                &crt_meta,
            )
        }
        (DirEntryState::Absent, DirEntryState::Regular(_)) => {
            // CRYPTO-24: NEVER auto-delete an orphaned `server.key` (regardless of age).
            validate_ssl_dir_meta(dir_file, dir, true)?;
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "incomplete TLS identity: {} exists without {}; refusing to auto-delete private key (install matching certificate or remove {} manually)",
                    dir.join("server.key").display(),
                    dir.join("server.crt").display(),
                    dir.join("server.key").display(),
                ),
            ))
        }
        (DirEntryState::Absent, DirEntryState::Absent) => {
            validate_ssl_dir_meta(dir_file, dir, true)?;
            create_in_locked_dir(dir_file, dir, cn, extra_sans, now, None)
        }
    }
}

fn handle_partial_cert_in_locked_dir(
    dir_file: &File,
    dir: &Path,
    cn: &str,
    extra_sans: &[String],
    create_self_signed: bool,
    now: SystemTime,
    crt_meta: &std::fs::Metadata,
) -> io::Result<ServerIdentity> {
    validate_ssl_dir_meta(dir_file, dir, true)?;
    let crt_display = dir.join("server.crt");
    let key_display = dir.join("server.key");
    if !crt_meta.is_file() {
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
                crt_display.display(),
                key_display.display(),
                crt_display.display()
            ),
        ));
    }

    // SCHED-05 / TLS-05: refuse to delete or clobber a freshly written lone cert
    // that may belong to a concurrent admin deployment racing with SIGHUP.
    let is_stale = crt_meta
        .modified()
        .ok()
        .and_then(|mtime| now.duration_since(mtime).ok())
        .is_some_and(|age| age >= PARTIAL_ORPHAN_MIN_AGE);
    if !is_stale {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            format!(
                "incomplete TLS identity: {} exists without {} and was recently modified (refusing to overwrite possible concurrent deployment)",
                crt_display.display(),
                key_display.display()
            ),
        ));
    }

    // Even when stale, never delete an orphaned cert that looks admin-provisioned
    // (CA-signed, multi-cert chain, CA cert, or custom organization DN).
    if cert_looks_admin_provisioned_in_dir(dir_file, dir) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "incomplete TLS identity: admin-provisioned {} exists without {}",
                crt_display.display(),
                key_display.display()
            ),
        ));
    }

    // Verify clock sanity BEFORE removing the stale orphan so an unsynchronized
    // clock never deletes existing state without being able to regenerate.
    let _ = compute_self_signed_window(now)?;

    // Re-check that `server.key` did not just appear before unlinking the stale
    // orphan, and verify the orphan inode matches what we inspected.
    if matches!(
        probe_entry_in_dir(dir_file, dir, "server.key")?,
        DirEntryState::Regular(_)
    ) {
        return load_from_open_dir(dir_file, dir, now);
    }
    let expected_id = file_identity(crt_meta);
    let crt_path = path_in_dir(dir_file, dir, "server.crt")?;
    if let DirEntryState::Regular(current_meta) = probe_entry_in_dir(dir_file, dir, "server.crt")? {
        if file_identity(&current_meta) == expected_id {
            std::fs::remove_file(&crt_path)?;
        }
    }
    create_in_locked_dir(dir_file, dir, cn, extra_sans, now, None)
}

/// Load and validate `{dir}/server.crt` and `{dir}/server.key` without
/// following symlinks (including rejecting a symlinked or unsafe `dir`),
/// enforcing `0700` on `dir` and ownership/mode checks on `server.key`
/// (`0600` when owned by `euid`, permitting `root:egid 0640` for non-root
/// daemons), and validating X.509 `notBefore`/`notAfter` dates.
pub fn load(dir: &Path) -> io::Result<ServerIdentity> {
    load_at(dir, SystemTime::now())
}

fn load_at(dir: &Path, now: SystemTime) -> io::Result<ServerIdentity> {
    let dir_file = open_dir_nofollow(dir)?;
    validate_ssl_dir_meta(&dir_file, dir, false)?;
    load_from_open_dir(&dir_file, dir, now)
}

fn load_from_open_dir(dir_file: &File, dir: &Path, now: SystemTime) -> io::Result<ServerIdentity> {
    let crt_pem = read_cert_in_dir(dir_file, dir, "server.crt")?;
    let key_pem = read_key_in_dir(dir_file, dir, "server.key", true)?;
    ServerIdentity::from_pem_at(&crt_pem, &key_pem, now)
}

/// Load and validate explicit certificate and private key paths without
/// following symlinks or blocking on FIFOs, validating key ownership and
/// permissions (rejecting `0o7026`, permitting `root:egid 0640`, tightening
/// loose `euid`-owned keys to `0600`), bounding file reads, and validating
/// X.509 `notBefore`/`notAfter` dates.
pub fn load_files(cert_path: &Path, key_path: &Path) -> io::Result<ServerIdentity> {
    load_files_at(cert_path, key_path, SystemTime::now())
}

fn load_files_at(cert_path: &Path, key_path: &Path, now: SystemTime) -> io::Result<ServerIdentity> {
    let crt_pem = read_regular_nofollow_bounded(cert_path, MAX_CERT_OR_CA_PEM_BYTES)?;
    let key_pem = read_key_pem_nofollow_bounded(key_path, true)?;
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

fn cert_looks_admin_provisioned_in_dir(dir_file: &File, dir: &Path) -> bool {
    let Ok(pem) = read_cert_in_dir(dir_file, dir, "server.crt") else {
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
    let DirEntryState::Regular(crt_meta) = probe_entry_in_dir(dir_file, dir, "server.crt").ok()?
    else {
        return None;
    };
    let DirEntryState::Regular(key_meta) = probe_entry_in_dir(dir_file, dir, "server.key").ok()?
    else {
        return None;
    };

    let crt_pem = read_cert_in_dir(dir_file, dir, "server.crt").ok()?;
    let key_pem = read_key_in_dir(dir_file, dir, "server.key", false).ok()?;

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

/// Strip surrounding `[...]` brackets from an IPv6 literal (`[::1]` -> `::1`).
fn strip_ipv6_brackets(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        if inner.parse::<IpAddr>().is_ok() {
            return inner;
        }
    }
    trimmed
}

fn is_valid_dns_san(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 || name.contains('*') {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Normalize and deduplicate SAN entries (stripping IPv6 brackets, canonicalizing
/// IP literals and DNS casing, filtering wildcards and invalid entries).
fn normalize_san_list(candidates: &[&str]) -> Vec<String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut out: Vec<String> = Vec::new();
    for raw in candidates {
        let stripped = strip_ipv6_brackets(raw);
        if stripped.is_empty() || stripped.contains('*') {
            continue;
        }
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            let canon = ip.to_string();
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
            continue;
        }
        let dns = stripped.trim_end_matches('.');
        if is_valid_dns_san(dns) {
            let lower = dns.to_ascii_lowercase();
            if seen.insert(lower.clone()) {
                out.push(lower);
            }
        }
    }
    out
}

/// Replace `crt_path` and `key_path` during self-signed renewal while keeping a
/// hard-link backup of the previous `server.crt` so a failure renaming `key_tmp`
/// rolls `server.crt` back atomically instead of bricking TLS (CRYPTO-24).
fn install_renewed_pair_with_ops<FRenameKey>(
    crt_tmp: &Path,
    key_tmp: &Path,
    crt_path: &Path,
    key_path: &Path,
    crt_bak: &Path,
    rename_key: FRenameKey,
) -> io::Result<()>
where
    FRenameKey: FnOnce(&Path, &Path) -> io::Result<()>,
{
    std::fs::hard_link(crt_path, crt_bak)?;
    if let Err(e) = std::fs::rename(crt_tmp, crt_path) {
        let _ = std::fs::remove_file(crt_bak);
        return Err(e);
    }
    if let Err(e) = rename_key(key_tmp, key_path) {
        // Atomically restore previous `server.crt` matching the untouched `server.key`.
        let _ = std::fs::rename(crt_bak, crt_path);
        let _ = std::fs::remove_file(crt_bak);
        return Err(e);
    }
    let _ = std::fs::remove_file(crt_bak);
    Ok(())
}

#[cfg(test)]
fn create_at(
    dir: &Path,
    cn: &str,
    now: SystemTime,
    renew_target: Option<ExistingPairInodes>,
) -> io::Result<ServerIdentity> {
    let _ = compute_self_signed_window(now)?;
    let dir_file = ensure_ssl_dir(dir)?;
    #[cfg(unix)]
    let _flock = sys::FlockGuard::lock_exclusive(&dir_file)?;
    create_in_locked_dir(&dir_file, dir, cn, &[], now, renew_target)
}

/// Generate a self-signed cert + write it atomically via unique CSPRNG temp files
/// inside an exclusively `flock`'d `dir_file` (`dir` `0700`, `key` `0600`,
/// `cert` `0644`, `ExplicitNoCa`, `<= 397d` validity, deduplicated SANs, fsync
/// both, install without clobbering concurrent admin deploys, hard-link backup
/// rollback on renewal, fsync `dir`).
fn create_in_locked_dir(
    dir_file: &File,
    dir: &Path,
    cn: &str,
    extra_sans: &[String],
    now: SystemTime,
    renew_target: Option<ExistingPairInodes>,
) -> io::Result<ServerIdentity> {
    // Sanity-check wall clock BEFORE generating keys or writing temp files.
    let (not_before_secs, not_after_secs) = compute_self_signed_window(now)?;

    let clean_cn = strip_ipv6_brackets(cn);
    let mut san_inputs: Vec<&str> = Vec::with_capacity(extra_sans.len() + 1);
    san_inputs.push(clean_cn);
    for s in extra_sans {
        san_inputs.push(s.as_str());
    }
    let sans = normalize_san_list(&san_inputs);
    if sans.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no valid DNS or IP SANs could be derived from CN '{cn}'"),
        ));
    }

    let mut params = rcgen::CertificateParams::new(sans).map_err(to_io)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, clean_cn.to_string());
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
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
    let crt_bak_name = format!(".server.crt.bak.{pid}.{suffix}");

    let crt_path = path_in_dir(dir_file, dir, "server.crt")?;
    let key_path = path_in_dir(dir_file, dir, "server.key")?;
    let crt_tmp = path_in_dir(dir_file, dir, &crt_tmp_name)?;
    let key_tmp = path_in_dir(dir_file, dir, &key_tmp_name)?;
    let crt_bak = path_in_dir(dir_file, dir, &crt_bak_name)?;

    let mut guard = TempFilesGuard {
        paths: vec![key_tmp.clone(), crt_tmp.clone()],
    };
    let key_tmp_id = write_new_file(&key_tmp, key_pem.as_bytes(), 0o600)?;
    let _crt_tmp_id = write_new_file(&crt_tmp, crt_pem.as_bytes(), 0o644)?;

    if let Some(expected) = renew_target {
        // Explicit renewal of a previously verified expired self-signed identity:
        // verify neither file was replaced by a concurrent admin deployment
        // while we were generating the new keypair.
        let crt_still_matches = matches!(
            probe_entry_in_dir(dir_file, dir, "server.crt")?,
            DirEntryState::Regular(m) if file_identity(&m) == expected.crt
        );
        let key_still_matches = matches!(
            probe_entry_in_dir(dir_file, dir, "server.key")?,
            DirEntryState::Regular(m) if file_identity(&m) == expected.key
        );
        if !crt_still_matches || !key_still_matches {
            drop(guard);
            return load_from_open_dir(dir_file, dir, now);
        }
        install_renewed_pair_with_ops(
            &crt_tmp,
            &key_tmp,
            &crt_path,
            &key_path,
            &crt_bak,
            |src, dst| std::fs::rename(src, dst),
        )?;
        guard.disarm();
    } else {
        // Fresh creation: atomic non-replacing link so a racing admin deploy is
        // NEVER clobbered or deleted.
        match install_file_noreplace(&key_tmp, &key_path) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                drop(guard);
                return load_from_open_dir(dir_file, dir, now);
            }
            Err(e) => return Err(e),
        }
        if let Err(e) = install_file_noreplace(&crt_tmp, &crt_path) {
            // Roll back ONLY if `server.key` is still our exact newly-linked inode.
            if let Ok(DirEntryState::Regular(cur)) = probe_entry_in_dir(dir_file, dir, "server.key")
            {
                if file_identity(&cur) == key_tmp_id {
                    let _ = std::fs::remove_file(&key_path);
                }
            }
            drop(guard);
            if e.kind() == io::ErrorKind::AlreadyExists {
                return load_from_open_dir(dir_file, dir, now);
            }
            return Err(e);
        }
        // Unlink the temporary hardlink names now that both final paths exist.
        let _ = std::fs::remove_file(&key_tmp);
        let _ = std::fs::remove_file(&crt_tmp);
        guard.disarm();
    }

    sync_dir_file(dir_file)?;
    load_from_open_dir(dir_file, dir, now)
}

#[cfg(unix)]
fn current_euid_egid() -> (u32, u32) {
    sys::current_euid_egid()
}

#[cfg(unix)]
fn open_dir_nofollow(dir: &Path) -> io::Result<File> {
    sys::open_dir_nofollow(dir)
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

/// Validate private-key file ownership and permissions (CRYPTO-08):
/// - Owner must be `0` (root) or `user_id` (`euid`).
/// - Rejects any special (`0o7000`), group-write (`0o0020`), or world (`0o0007`,
///   strictly covering `0o7026`) permission bits.
/// - Permits `root:egid 0640` / `0440` (and `0600` / `0400`) for non-root
///   daemons without attempting `chmod`.
/// - Returns `Ok(true)` only when `owner == user_id` and non-forbidden group
///   bits (e.g. `0640`) should be tightened to `0600`.
fn check_key_file_policy(
    path: &Path,
    owner: u32,
    gid: u32,
    mode: u32,
    user_id: u32,
    group_id: u32,
) -> io::Result<bool> {
    if owner != user_id && owner != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "private key {} owned by uid {owner} (expected 0 or {user_id})",
                path.display()
            ),
        ));
    }

    let perms = mode & 0o7777;
    if perms & 0o7027 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "private key {} has insecure permissions (mode {perms:04o})",
                path.display()
            ),
        ));
    }

    if owner == 0 && user_id != 0 {
        if perms & 0o010 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "private key {} has group-execute permission (mode {perms:04o})",
                    path.display()
                ),
            ));
        }
        if (perms & 0o040 != 0) && gid != group_id {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "private key {} is group-readable by gid {gid} (expected {group_id})",
                    path.display()
                ),
            ));
        }
        return Ok(false);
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

#[cfg(unix)]
fn validate_key_file_meta(file: &File, display_path: &Path, tighten: bool) -> io::Result<()> {
    let meta = file.metadata()?;
    let (user_id, group_id) = current_euid_egid();
    let needs_tighten = check_key_file_policy(
        display_path,
        meta.uid(),
        meta.gid(),
        meta.permissions().mode(),
        user_id,
        group_id,
    )?;
    if tighten && needs_tighten {
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn validate_key_file_meta(_file: &File, _display_path: &Path, _tighten: bool) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn verify_dir_path_matches_fd(dir_file: &File, dir: &Path) -> io::Result<()> {
    let fd_id = file_identity(&dir_file.metadata()?);
    let Some(path_meta) = metadata_nofollow(dir)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("ssl directory {} disappeared", dir.display()),
        ));
    };
    if !path_meta.is_dir() || file_identity(&path_meta) != fd_id {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "ssl directory {} changed identity during operation",
                dir.display()
            ),
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn path_in_dir(dir_file: &File, dir: &Path, name: &str) -> io::Result<PathBuf> {
    use std::os::fd::AsRawFd;
    let proc_dir = PathBuf::from(format!("/proc/self/fd/{}", dir_file.as_raw_fd()));
    if proc_dir.exists() {
        Ok(proc_dir.join(name))
    } else {
        verify_dir_path_matches_fd(dir_file, dir)?;
        Ok(dir.join(name))
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn path_in_dir(dir_file: &File, dir: &Path, name: &str) -> io::Result<PathBuf> {
    verify_dir_path_matches_fd(dir_file, dir)?;
    Ok(dir.join(name))
}

#[cfg(not(unix))]
fn path_in_dir(_dir_file: &File, dir: &Path, name: &str) -> io::Result<PathBuf> {
    Ok(dir.join(name))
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

/// Open a direct child regular file inside an already-opened directory
/// descriptor `dir_file` using `openat(..., O_NONBLOCK | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC)`
/// and `S_IFREG` verification (CRYPTO-08). Works identically on Linux (including
/// procfs-less containers), macOS, and BSDs.
#[cfg(unix)]
fn open_regular_in_dir(dir_file: &File, _dir: &Path, name: &str) -> io::Result<File> {
    sys::openat_regular_nofollow(dir_file, name, false, false, 0)
}

#[cfg(not(unix))]
fn open_regular_in_dir(_dir_file: &File, dir: &Path, name: &str) -> io::Result<File> {
    let p = dir.join(name);
    let file = File::open(&p)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", p.display()),
        ));
    }
    Ok(file)
}

/// Open an explicit regular file path with `O_NONBLOCK | O_NOFOLLOW | O_NOCTTY | O_CLOEXEC`
/// + `S_IFREG` verification (CRYPTO-08).
#[cfg(unix)]
fn open_regular_by_path(path: &Path) -> io::Result<File> {
    sys::open_readonly_nofollow(path)
}

#[cfg(not(unix))]
fn open_regular_by_path(path: &Path) -> io::Result<File> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

fn read_bounded(file: &mut File, display_path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} exceeds maximum permitted size ({max_bytes} bytes)",
                display_path.display()
            ),
        ));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} exceeds maximum permitted size ({max_bytes} bytes)",
                display_path.display()
            ),
        ));
    }
    Ok(buf)
}

fn read_key_bounded(
    file: &mut File,
    display_path: &Path,
    max_bytes: u64,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let meta = file.metadata()?;
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} exceeds maximum permitted size ({max_bytes} bytes)",
                display_path.display()
            ),
        ));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} exceeds maximum permitted size ({max_bytes} bytes)",
                display_path.display()
            ),
        ));
    }
    Ok(buf)
}

fn read_cert_in_dir(dir_file: &File, dir: &Path, name: &str) -> io::Result<Vec<u8>> {
    let display = dir.join(name);
    let mut file = open_regular_in_dir(dir_file, dir, name)?;
    read_bounded(&mut file, &display, MAX_CERT_OR_CA_PEM_BYTES)
}

fn read_key_in_dir(
    dir_file: &File,
    dir: &Path,
    name: &str,
    tighten: bool,
) -> io::Result<Zeroizing<Vec<u8>>> {
    let display = dir.join(name);
    let mut file = open_regular_in_dir(dir_file, dir, name)?;
    validate_key_file_meta(&file, &display, tighten)?;
    read_key_bounded(&mut file, &display, MAX_KEY_PEM_BYTES)
}

fn read_regular_nofollow_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut file = open_regular_by_path(path)?;
    read_bounded(&mut file, path, max_bytes)
}

fn read_key_pem_nofollow_bounded(path: &Path, tighten: bool) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut file = open_regular_by_path(path)?;
    validate_key_file_meta(&file, path, tighten)?;
    read_key_bounded(&mut file, path, MAX_KEY_PEM_BYTES)
}

fn write_new_file(path: &Path, bytes: &[u8], mode: u32) -> io::Result<FileIdentity> {
    let mut opts = OpenOptions::new();
    // `create_new(true)` uses `O_CREAT | O_EXCL`, which POSIX guarantees never follows symlinks.
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(mode);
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

fn load_client_crls(
    sources: &[ClientCrl],
) -> io::Result<Vec<CertificateRevocationListDer<'static>>> {
    let mut out = Vec::new();
    for src in sources {
        match src {
            ClientCrl::File(path) => {
                let pem = read_regular_nofollow_bounded(path, MAX_CERT_OR_CA_PEM_BYTES)?;
                out.extend(parse_client_crls(&pem)?);
            }
            ClientCrl::Pem(pem) => {
                out.extend(parse_client_crls(pem)?);
            }
        }
    }
    Ok(out)
}

fn build_server_config_inner(
    certified_key: &Arc<CertifiedKey>,
    opts: &TlsConfig,
    now: SystemTime,
) -> io::Result<Arc<ServerConfig>> {
    let provider = crypto_provider();
    let versions = select_protocol_versions(opts.min_version, opts.max_version)?;

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("TLS versions: {e}")))?;

    let builder = match &opts.client_auth {
        ClientAuth::None => {
            if !opts.client_crls.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "client CRLs configured without mTLS client_auth",
                ));
            }
            builder.with_no_client_auth()
        }
        ClientAuth::OptionalCaFile(path) => {
            let pem = read_regular_nofollow_bounded(path, MAX_CERT_OR_CA_PEM_BYTES)?;
            let crls = load_client_crls(&opts.client_crls)?;
            builder.with_client_cert_verifier(build_client_verifier_at(
                &pem, crls, true, &provider, now,
            )?)
        }
        ClientAuth::RequiredCaFile(path) => {
            let pem = read_regular_nofollow_bounded(path, MAX_CERT_OR_CA_PEM_BYTES)?;
            let crls = load_client_crls(&opts.client_crls)?;
            builder.with_client_cert_verifier(build_client_verifier_at(
                &pem, crls, false, &provider, now,
            )?)
        }
        ClientAuth::OptionalCaPem(pem) => {
            let crls = load_client_crls(&opts.client_crls)?;
            builder.with_client_cert_verifier(build_client_verifier_at(
                pem, crls, true, &provider, now,
            )?)
        }
        ClientAuth::RequiredCaPem(pem) => {
            let crls = load_client_crls(&opts.client_crls)?;
            builder.with_client_cert_verifier(build_client_verifier_at(
                pem, crls, false, &provider, now,
            )?)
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

fn parse_client_ca_roots_at(ca_pem: &[u8], now: SystemTime) -> io::Result<RootCertStore> {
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
        // CRYPTO-23: RootCertStore::add strips Validity when creating TrustAnchor,
        // so enforce CA validity window (notBefore <= notAfter and valid at `now`) explicitly.
        if info.validity.not_before > info.validity.not_after {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "client auth CA bundle certificate #{idx} has inverted validity window (notBefore {} > notAfter {})",
                    info.validity.not_before_rfc3339(),
                    info.validity.not_after_rfc3339()
                ),
            ));
        }
        if info.validity.is_expired_at(now) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "client auth CA bundle certificate #{idx} expired at {} (notBefore {})",
                    info.validity.not_after_rfc3339(),
                    info.validity.not_before_rfc3339()
                ),
            ));
        }
        if info.validity.is_not_yet_valid_at(now) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "client auth CA bundle certificate #{idx} is not yet valid until {} (notAfter {})",
                    info.validity.not_before_rfc3339(),
                    info.validity.not_after_rfc3339()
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

fn parse_client_crls(crl_pem: &[u8]) -> io::Result<Vec<CertificateRevocationListDer<'static>>> {
    let mut begin_crl_blocks = 0usize;
    for line in crl_pem.split(|&b| b == b'\n' || b == b'\r') {
        if line.starts_with(b"-----BEGIN ") {
            if trim_ascii_end(line) != b"-----BEGIN X509 CRL-----" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "client CRL bundle contains unexpected or malformed PEM section header",
                ));
            }
            begin_crl_blocks += 1;
        }
    }

    let crls = CertificateRevocationListDer::pem_slice_iter(crl_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid CRL PEM: {e}")))?;
    if crls.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "client CRL bundle contains no valid CRL entries",
        ));
    }
    if crls.len() != begin_crl_blocks {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "client CRL bundle had {} ignored PEM entries",
                begin_crl_blocks.abs_diff(crls.len())
            ),
        ));
    }
    for (idx, crl) in crls.iter().enumerate() {
        x509::validate_crl_der(crl.as_ref()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("client CRL bundle entry #{idx} is invalid DER: {e}"),
            )
        })?;
    }
    Ok(crls)
}

fn build_client_verifier_at(
    ca_pem: &[u8],
    crls: Vec<CertificateRevocationListDer<'static>>,
    allow_unauthenticated: bool,
    provider: &Arc<CryptoProvider>,
    now: SystemTime,
) -> io::Result<Arc<dyn rustls::server::danger::ClientCertVerifier>> {
    let roots = parse_client_ca_roots_at(ca_pem, now)?;
    let mut vb = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(provider));
    if !crls.is_empty() {
        vb = vb.with_crls(crls);
    }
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

    fn write_key_file(path: &Path, pem: &str) {
        std::fs::write(path, pem).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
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
        // Loose non-forbidden group-readable mode (0640) owned by euid is tightened to 0600 on read.
        #[cfg(unix)]
        std::fs::set_permissions(
            dir.join("server.key"),
            std::fs::Permissions::from_mode(0o640),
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
        assert!(read_regular_nofollow_bounded(&dir, MAX_CERT_OR_CA_PEM_BYTES).is_err());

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
        write_key_file(&dir1.join("server.key"), &key1);
        std::fs::write(dir2.join("server.crt"), &crt2).unwrap();
        write_key_file(&dir2.join("server.key"), &key2);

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

        // 1. Lone `server.key` (both fresh AND stale > 60s old) is NEVER auto-deleted or
        //    clobbered (CRYPTO-24), and external `server.*.tmp` staging files are preserved!
        let dir_fresh_key = temp_dir("partial-fresh-key");
        create_secure_dir(&dir_fresh_key);
        let (_, orphan_key) = gen_self_signed("orphan.local");
        write_key_file(&dir_fresh_key.join("server.key"), &orphan_key);
        std::fs::write(dir_fresh_key.join("server.crt.tmp"), b"admin-staging").unwrap();
        std::fs::write(dir_fresh_key.join("server.key.tmp"), b"admin-staging").unwrap();

        let err = load_or_create_with_options(&dir_fresh_key, "localhost", true)
            .err()
            .unwrap();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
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

        // Even when > 60s stale, lone `server.key` MUST STILL NOT be auto-deleted!
        let stale_key_err = load_or_create_at(&dir_fresh_key, "localhost", &[], true, stale_now)
            .err()
            .unwrap();
        assert_eq!(stale_key_err.kind(), io::ErrorKind::NotFound);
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

        // 2. Fresh lone self-signed cert -> WouldBlock; stale self-signed cert without key
        //    recovers cleanly (preserving external `.tmp` files); CA-signed orphan cert is NEVER deleted.
        let dir_crt_only = temp_dir("partial-crt");
        create_secure_dir(&dir_crt_only);
        let (orphan_crt, _) = gen_self_signed("orphan.local");
        std::fs::write(dir_crt_only.join("server.crt"), &orphan_crt).unwrap();
        std::fs::write(dir_crt_only.join("server.crt.tmp"), b"admin-staging").unwrap();
        assert_eq!(
            load_or_create_with_options(&dir_crt_only, "localhost", true)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        let id2 = load_or_create_at(&dir_crt_only, "localhost", &[], true, stale_now).unwrap();
        assert_eq!(id2.certs().len(), 1);
        assert_eq!(
            std::fs::read(dir_crt_only.join("server.crt.tmp")).unwrap(),
            b"admin-staging"
        );

        let dir_ca_orphan = temp_dir("partial-ca-crt");
        create_secure_dir(&dir_ca_orphan);
        let (_ca, ca_leaf, _) = gen_ca_and_leaf("admin.local");
        std::fs::write(dir_ca_orphan.join("server.crt"), &ca_leaf).unwrap();
        assert!(load_or_create_at(&dir_ca_orphan, "localhost", &[], true, stale_now).is_err());
        assert_eq!(
            std::fs::read_to_string(dir_ca_orphan.join("server.crt")).unwrap(),
            ca_leaf
        );

        // 3. Partial state + CreateSelfSignedCerts=false returns explicit error and preserves file.
        let dir_no_create = temp_dir("partial-nocreate");
        create_secure_dir(&dir_no_create);
        write_key_file(&dir_no_create.join("server.key"), &orphan_key);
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
        write_key_file(&dir_exp_ss.join("server.key"), &exp_key);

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
        write_key_file(&dir_exp_admin.join("server.key"), &exp_admin_key);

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
        write_key_file(&dir_exp_org.join("server.key"), &org_key);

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

        // CRYPTO-23: Expired constrained CA (2020..2021) MUST be rejected at current wall clock,
        // while still accepted when evaluated inside its 2020 validity window (covering pathLenConstraint).
        assert!(validate_client_ca_pem(root_cert.pem().as_bytes()).is_err());
        let mid_2020 = UNIX_EPOCH + Duration::from_secs(1_593_561_600); // 2020-07-01T00:00:00Z
        assert_eq!(
            validate_client_ca_pem_at(root_cert.pem().as_bytes(), mid_2020).unwrap(),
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
        write_key_file(&dir_race_both.join("server.key"), &admin_key);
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
            &[],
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

    #[cfg(unix)]
    #[test]
    fn crypto07_euid_egid_uses_sys_without_proc_fallback() {
        let (u, g) = current_euid_egid();
        assert_eq!((u, g), sys::current_euid_egid());
        assert_ne!(u, u32::MAX);
        assert_ne!(g, u32::MAX);

        // On macOS/BSD and procfs-less Linux, a loose 0755 dir owned by euid must tighten to 0700.
        let dir = temp_dir("crypto07-euid");
        let _ = load_or_create(&dir, "localhost").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = load(&dir).unwrap();
        let mode = std::fs::symlink_metadata(&dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn crypto08_key_policy_ownership_0640_0o7026_caps_and_fifo() {
        let p = Path::new("/etc/cups/ssl/server.key");

        // 1. Key ownership & permission matrix.
        assert!(!check_key_file_policy(p, 1000, 1000, 0o600, 1000, 1000).unwrap());
        assert!(!check_key_file_policy(p, 1000, 1000, 0o400, 1000, 1000).unwrap());
        assert!(check_key_file_policy(p, 1000, 1000, 0o640, 1000, 1000).unwrap());
        assert!(check_key_file_policy(p, 0, 0, 0o640, 0, 0).unwrap());
        assert!(!check_key_file_policy(p, 0, 0, 0o600, 0, 0).unwrap());
        // Non-root daemon reading root:egid 0640 / 0440 key -> allowed WITHOUT chmod.
        assert!(!check_key_file_policy(p, 0, 7, 0o640, 7, 7).unwrap());
        assert!(!check_key_file_policy(p, 0, 7, 0o440, 7, 7).unwrap());
        assert!(!check_key_file_policy(p, 0, 7, 0o600, 7, 7).unwrap());
        // Wrong group for root-owned 0640 key -> rejected.
        assert!(check_key_file_policy(p, 0, 99, 0o640, 7, 7).is_err());
        assert!(check_key_file_policy(p, 0, 7, 0o650, 7, 7).is_err());
        // Foreign owner -> rejected.
        assert!(check_key_file_policy(p, 999, 999, 0o600, 1000, 1000).is_err());
        assert!(check_key_file_policy(p, 999, 999, 0o600, 0, 0).is_err());
        // Forbidden mode bits (0o7026 / 0o7027): world-read, group-write, world-write, suid/sgid/sticky.
        for bad_mode in [
            0o644, 0o660, 0o666, 0o604, 0o602, 0o601, 0o4600, 0o2600, 0o1600,
        ] {
            assert_eq!(
                check_key_file_policy(p, 1000, 1000, bad_mode, 1000, 1000)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "mode {bad_mode:04o} must be rejected"
            );
            assert_eq!(
                check_key_file_policy(p, 0, 7, bad_mode, 7, 7)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "root:egid mode {bad_mode:04o} must be rejected"
            );
        }

        // 2. load_files() rejects 0644/0660 keys, tightens euid-owned 0640 -> 0600.
        let dir = temp_dir("crypto08-files");
        create_secure_dir(&dir);
        let (crt, key) = gen_self_signed("files.local");
        let crt_path = dir.join("server.crt");
        let key_path = dir.join("server.key");
        std::fs::write(&crt_path, &crt).unwrap();
        write_key_file(&key_path, &key);

        for bad_mode in [0o644, 0o660] {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert_eq!(
                load_files(&crt_path, &key_path).err().unwrap().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_files(&crt_path, &key_path).is_ok());
        assert_eq!(
            std::fs::symlink_metadata(&key_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        // 3. Bounded reads reject oversized cert (> 1 MiB) and oversized key (> 64 KiB).
        let big_key_path = dir.join("big.key");
        let big_key_bytes = vec![b'A'; usize::try_from(MAX_KEY_PEM_BYTES + 1).unwrap()];
        std::fs::write(&big_key_path, &big_key_bytes).unwrap();
        std::fs::set_permissions(&big_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            load_files(&crt_path, &big_key_path).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );

        let big_crt_path = dir.join("big.crt");
        let big_crt_bytes = vec![b'B'; usize::try_from(MAX_CERT_OR_CA_PEM_BYTES + 1).unwrap()];
        std::fs::write(&big_crt_path, &big_crt_bytes).unwrap();
        assert_eq!(
            load_files(&big_crt_path, &key_path).err().unwrap().kind(),
            io::ErrorKind::InvalidData
        );

        // 4. FIFO at server.crt / server.key / CA file must fail immediately without blocking!
        let fifo_dir = temp_dir("crypto08-fifo");
        create_secure_dir(&fifo_dir);
        let fifo_crt = fifo_dir.join("server.crt");
        let fifo_key = fifo_dir.join("server.key");
        let mkfifo_ok = std::process::Command::new("mkfifo")
            .arg(&fifo_crt)
            .status()
            .is_ok_and(|s| s.success());
        if mkfifo_ok {
            write_key_file(&fifo_key, &key);
            assert_eq!(
                load(&fifo_dir).err().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                load_files(&fifo_crt, &fifo_key).err().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
            // Also verify FIFO passed as mTLS CA bundle does not hang!
            let id = ServerIdentity::from_pem(crt.as_bytes(), key.as_bytes()).unwrap();
            let ca_fifo_cfg = TlsConfig {
                client_auth: ClientAuth::RequiredCaFile(fifo_crt),
                ..Default::default()
            };
            assert_eq!(
                id.build_server_config(&ca_fifo_cfg).err().unwrap().kind(),
                io::ErrorKind::InvalidInput
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&fifo_dir);
    }

    #[test]
    fn crypto09_prepare_reload_from_and_commit_two_phase_and_expiry_hook() {
        let dir1 = temp_dir("crypto09-d1");
        let dir2 = temp_dir("crypto09-d2");
        create_secure_dir(&dir1);
        create_secure_dir(&dir2);

        let (crt1, key1) = gen_self_signed("one.local");
        let (crt2, key2) = gen_self_signed("two.local");
        let (crt3, key3) = gen_self_signed("three.local");
        std::fs::write(dir1.join("server.crt"), &crt1).unwrap();
        write_key_file(&dir1.join("server.key"), &key1);
        std::fs::write(dir2.join("server.crt"), &crt2).unwrap();
        write_key_file(&dir2.join("server.key"), &key2);

        let handle =
            ReloadableTls::load_or_create(&dir1, "one.local", false, TlsConfig::default()).unwrap();
        let cfg1 = handle.server_config();
        let val1 = handle.validity().unwrap();
        assert!(!handle.expires_within(Duration::from_secs(0)));

        // Stage a reload from dir2 without committing: live handle must remain untouched.
        let prepared_aborted = handle
            .prepare_reload_from(&dir2, "two.local", false, TlsConfig::default())
            .unwrap();
        assert!(!Arc::ptr_eq(&prepared_aborted.server_config(), &cfg1));
        assert!(Arc::ptr_eq(&handle.server_config(), &cfg1));
        assert_eq!(handle.validity(), Some(val1));
        drop(prepared_aborted);

        // Plain reload after aborted prepare still uses dir1.
        assert!(Arc::ptr_eq(&handle.server_config(), &cfg1));
        handle.reload().unwrap();
        let leaf_still_1 = handshake_served_leaf_der(handle.server_config(), &crt1, "one.local");

        // Now stage and commit dir2 with extra SANs.
        let extra = vec!["localhost".to_string()];
        let prepared = handle
            .prepare_reload_from_with_sans(&dir2, "two.local", &extra, false, TlsConfig::default())
            .unwrap();
        let staged_validity = prepared.validity();
        handle.commit(prepared);
        assert_eq!(handle.validity(), Some(staged_validity));
        let leaf_2 = handshake_served_leaf_der(handle.server_config(), &crt2, "two.local");
        assert_ne!(leaf_still_1.as_ref(), leaf_2.as_ref());

        // Subsequent plain reload() uses committed source (dir2).
        std::fs::write(dir2.join("server.crt"), &crt3).unwrap();
        write_key_file(&dir2.join("server.key"), &key3);
        handle.reload().unwrap();
        let leaf_3 = handshake_served_leaf_der(handle.server_config(), &crt3, "three.local");
        assert_ne!(leaf_2.as_ref(), leaf_3.as_ref());

        // Expiry hook on a bounded self-signed cert (397d) + from_config (None).
        let dir_ss = temp_dir("crypto09-expiry");
        let h_ss = ReloadableTls::load_or_create(&dir_ss, "localhost", true, TlsConfig::default())
            .unwrap();
        assert!(h_ss.validity().is_some());
        assert!(!h_ss.expires_within(Duration::from_secs(30 * 86_400)));
        assert!(h_ss.expires_within(Duration::from_secs(400 * 86_400)));

        let static_h = ReloadableTls::from_config(handle.server_config());
        assert!(static_h.validity().is_none());
        assert!(!static_h.expires_within(Duration::from_secs(400 * 86_400)));

        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir_ss);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn crypto23_ca_validity_crl_revocation_and_client_cert_identity() {
        let dir = temp_dir("crypto23-mtls");
        create_secure_dir(&dir);

        let (srv_ca, srv_crt, srv_key) = gen_ca_and_leaf("localhost");
        let srv_id = ServerIdentity::from_pem(srv_crt.as_bytes(), srv_key.as_bytes()).unwrap();

        // 1. Expired, future, and inverted-validity CA trust anchors MUST all be rejected!
        for (label, nb, na, expect_msg) in [
            ("expired", (2020, 1, 1), (2021, 1, 1), "expired at"),
            ("future", (2099, 1, 1), (2100, 1, 1), "not yet valid"),
            ("inverted", (2030, 1, 1), (2025, 1, 1), "inverted validity"),
        ] {
            let mut ca_params = rcgen::CertificateParams::new(vec![format!("{label} CA")]).unwrap();
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            ca_params.not_before = rcgen::date_time_ymd(nb.0, nb.1, nb.2);
            ca_params.not_after = rcgen::date_time_ymd(na.0, na.1, na.2);
            let ca_kp = rcgen::KeyPair::generate().unwrap();
            let ca_pem = ca_params.self_signed(&ca_kp).unwrap().pem();
            let err = validate_client_ca_pem(ca_pem.as_bytes()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains(expect_msg), "{label}: got {err}");
            let bad_cfg = TlsConfig {
                client_auth: ClientAuth::RequiredCaPem(ca_pem.into_bytes()),
                ..Default::default()
            };
            assert!(srv_id
                .build_server_config_at(&bad_cfg, SystemTime::now())
                .is_err());
        }

        // 2. Build a valid Client CA + 2 client certs (one revoked via CRL, one valid) + CRL.
        let mut ca_params = rcgen::CertificateParams::new(vec!["Client Root CA".into()]).unwrap();
        ca_params.distinguished_name = rcgen::DistinguishedName::new();
        ca_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Client Root CA");
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_kp);

        let revoked_serial = rcgen::SerialNumber::from(0x1122_3344_u64);
        let mut rev_params = rcgen::CertificateParams::new(vec!["revoked.local".into()]).unwrap();
        rev_params.serial_number = Some(revoked_serial.clone());
        rev_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let rev_kp = rcgen::KeyPair::generate().unwrap();
        let rev_cert = rev_params.signed_by(&rev_kp, &ca_issuer).unwrap();

        let valid_serial = rcgen::SerialNumber::from(0x5566_7788_u64);
        let mut ok_params = rcgen::CertificateParams::new(vec![
            "alice.client.local".into(),
            "127.0.0.1".into(),
            "::1".into(),
        ])
        .unwrap();
        ok_params.subject_alt_names.push(rcgen::SanType::Rfc822Name(
            "alice@example.com".try_into().unwrap(),
        ));
        ok_params.distinguished_name = rcgen::DistinguishedName::new();
        ok_params
            .distinguished_name
            .push(rcgen::DnType::OrganizationName, "Print Corp");
        ok_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "alice-client");
        ok_params.serial_number = Some(valid_serial);
        ok_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let ok_kp = rcgen::KeyPair::generate().unwrap();
        let ok_cert = ok_params.signed_by(&ok_kp, &ca_issuer).unwrap();

        let crl_params = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2024, 1, 1),
            next_update: rcgen::date_time_ymd(2099, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![rcgen::RevokedCertParams {
                serial_number: revoked_serial,
                revocation_time: rcgen::date_time_ymd(2024, 6, 1),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };
        let crl_pem = crl_params.signed_by(&ca_issuer).unwrap().pem().unwrap();

        assert_eq!(validate_client_crl_pem(crl_pem.as_bytes()).unwrap(), 1);
        assert!(validate_client_crl_pem(b"").is_err());
        assert!(validate_client_crl_pem(ca_cert.pem().as_bytes()).is_err());
        assert!(validate_client_crl_pem(
            b"-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n"
        )
        .is_err());

        // CRL configured without client_auth fails closed.
        let crl_without_mtls = TlsConfig::default().with_client_crl_pem(crl_pem.as_bytes());
        assert_eq!(
            srv_id
                .build_server_config(&crl_without_mtls)
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        let ca_file = dir.join("client-ca.pem");
        let crl_file = dir.join("client-crl.pem");
        std::fs::write(&ca_file, ca_cert.pem()).unwrap();
        std::fs::write(&crl_file, &crl_pem).unwrap();

        let mtls_crl_cfg = TlsConfig {
            client_auth: ClientAuth::RequiredCaFile(ca_file),
            ..Default::default()
        }
        .with_client_crl_file(&crl_file);
        let srv_cfg = srv_id.build_server_config(&mtls_crl_cfg).unwrap();

        let provider = crypto_provider();
        let make_client = |cert_pem: &str, key_pem: &str| {
            let roots = roots_clone_for_l7(&srv_ca);
            let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .map(Result::unwrap)
                .collect();
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
            Arc::new(
                ClientConfig::builder_with_provider(Arc::clone(&provider))
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_client_auth_cert(certs, key)
                    .unwrap(),
            )
        };

        // Revoked client cert MUST be rejected by the CRL!
        let rev_cli = make_client(&rev_cert.pem(), &rev_kp.serialize_pem());
        assert!(run_handshake(Arc::clone(&srv_cfg), rev_cli, "localhost").is_err());

        // Non-revoked client cert MUST succeed and expose full identity metadata!
        let ok_cli = make_client(&ok_cert.pem(), &ok_kp.serialize_pem());
        let mut srv = ServerConnection::new(srv_cfg).unwrap();
        let mut cli = ClientConnection::new(
            ok_cli,
            ServerName::try_from("localhost".to_string()).unwrap(),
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
        let peer_id = inspect_peer_certificates(srv.peer_certificates())
            .unwrap()
            .expect("peer client cert must be present");
        assert_eq!(peer_id.subject_cn.as_deref(), Some("alice-client"));
        assert!(peer_id.subject_dn.contains("CN=alice-client"));
        assert!(peer_id.subject_dn.contains("O=Print Corp"));
        assert!(peer_id
            .subject_alt_names
            .iter()
            .any(|s| s == "DNS:alice.client.local"));
        assert!(peer_id
            .subject_alt_names
            .iter()
            .any(|s| s == "email:alice@example.com"));
        assert!(peer_id
            .subject_alt_names
            .iter()
            .any(|s| s == "IP:127.0.0.1"));
        assert!(peer_id.subject_alt_names.iter().any(|s| s == "IP:::1"));
        assert_eq!(peer_id.sha256_fingerprint.len(), 64);
        assert_eq!(
            peer_id.sha256_fingerprint,
            x509::hex_lower(&x509::sha256(ok_cert.der().as_ref()))
        );
        assert_eq!(peer_id.serial_hex, "55667788");
        assert!(peer_id.validity.is_valid_at(SystemTime::now()));
        assert_eq!(inspect_peer_certificates(None).unwrap(), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crypto24_renewal_backup_hardlink_rollback_and_flock_serialization() {
        // 1. Simulated key rename failure during renewal rolls back server.crt atomically!
        let dir = temp_dir("crypto24-rollback");
        create_secure_dir(&dir);
        let (orig_crt, orig_key) = gen_self_signed("orig.local");
        let (new_crt, new_key) = gen_self_signed("new.local");

        let crt_path = dir.join("server.crt");
        let key_path = dir.join("server.key");
        let crt_tmp = dir.join(".server.crt.tmp.test");
        let key_tmp = dir.join(".server.key.tmp.test");
        let crt_bak = dir.join(".server.crt.bak.test");

        std::fs::write(&crt_path, &orig_crt).unwrap();
        write_key_file(&key_path, &orig_key);
        std::fs::write(&crt_tmp, &new_crt).unwrap();
        write_key_file(&key_tmp, &new_key);
        let orig_crt_id = file_identity(&std::fs::symlink_metadata(&crt_path).unwrap());

        let err = install_renewed_pair_with_ops(
            &crt_tmp,
            &key_tmp,
            &crt_path,
            &key_path,
            &crt_bak,
            |_, _| {
                Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    "simulated ENOSPC",
                ))
            },
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::StorageFull);
        // server.crt rolled back to exact original inode + content matching server.key!
        assert_eq!(std::fs::read_to_string(&crt_path).unwrap(), orig_crt);
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), orig_key);
        assert_eq!(
            file_identity(&std::fs::symlink_metadata(&crt_path).unwrap()),
            orig_crt_id
        );
        assert!(!crt_bak.exists());
        // Original pair still loads cleanly!
        assert!(load(&dir).is_ok());

        // 2. Concurrent threads racing on empty ssl/ dir serialize cleanly via flock and agree on one pair.
        let race_dir = temp_dir("crypto24-flock-race");
        create_secure_dir(&race_dir);
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let d = race_dir.clone();
                std::thread::spawn(move || {
                    load_or_create(&d, "localhost").unwrap().certs()[0]
                        .as_ref()
                        .to_vec()
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for der in &results[1..] {
            assert_eq!(der, &results[0]);
        }
        assert!(std::fs::read_dir(&race_dir)
            .unwrap()
            .filter_map(Result::ok)
            .all(|e| !e.file_name().to_string_lossy().contains(".tmp.")));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&race_dir);
    }

    #[test]
    fn crypto38_explicit_no_ca_ski_397d_validity_and_deduplicated_sans() {
        // 1. SAN normalization: strip IPv6 brackets, deduplicate, drop wildcards/invalid entries.
        let aliases = vec![
            "*".to_string(),
            "*.example.com".to_string(),
            "Print.Corp".to_string(),
            "print.corp.".to_string(),
            "[2001:db8::5]".to_string(),
            "2001:0db8::5".to_string(),
            "bad host name".to_string(),
            "LOCALHOST".to_string(),
        ];
        let sans = build_self_signed_sans("[::1]", &aliases, true);
        assert_eq!(
            sans,
            vec!["::1", "localhost", "127.0.0.1", "print.corp", "2001:db8::5"]
        );

        // 2. Generated self-signed cert carries ExplicitNoCa, SKI, <= 397d validity, and all SANs.
        let dir = temp_dir("crypto38-sans");
        let extra = build_self_signed_sans("printer.local", &aliases, true);
        let id = load_or_create_with_sans(&dir, "[::1]", &extra, true).unwrap();
        let info = x509::parse_cert_info(id.certs()[0].as_ref()).unwrap();
        assert!(info.has_basic_constraints);
        assert!(!info.is_ca);
        assert!(info.has_subject_key_id);
        assert!(info.cups_self_signed_profile);
        assert_eq!(info.subject_cn.as_deref(), Some("::1"));
        assert_eq!(
            info.validity
                .not_after
                .duration_since(info.validity.not_before)
                .unwrap(),
            Duration::from_secs(397 * 86_400)
        );

        // Verify live rustls handshakes succeed for localhost, 127.0.0.1, ::1, and ServerAlias!
        let crt_pem = std::fs::read_to_string(dir.join("server.crt")).unwrap();
        for target in ["localhost", "127.0.0.1", "::1", "print.corp"] {
            let served = handshake_served_leaf_der(id.server_config(), &crt_pem, target);
            assert_eq!(served.as_ref(), id.certs()[0].as_ref());
        }

        // 3. Backward-compatible `load_or_create(dir, "other.example")` keeps only its CN SAN.
        let dir_single = temp_dir("crypto38-single");
        let id_single = load_or_create(&dir_single, "other.example").unwrap();
        let info_single = x509::parse_cert_info(id_single.certs()[0].as_ref()).unwrap();
        assert_eq!(info_single.subject_alt_names, vec!["DNS:other.example"]);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir_single);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn crypto41_inspect_is_side_effect_free_and_reports_diagnostics() {
        use std::os::unix::fs::symlink;

        // 1. Missing directory -> not created, reported absent with no errors.
        let missing = temp_dir("crypto41-missing");
        let rep_missing = inspect(&missing);
        assert!(!rep_missing.dir_exists);
        assert!(rep_missing.is_absent());
        assert_eq!(rep_missing.errors, Vec::<String>::new());
        assert!(!missing.exists());

        // 2. Symlinked ssl/ directory -> rejected without following.
        let base = temp_dir("crypto41-sym");
        let real = base.join("real");
        let link = base.join("link");
        let _ = load_or_create(&real, "localhost").unwrap();
        symlink(&real, &link).unwrap();
        let rep_sym = inspect(&link);
        assert!(!rep_sym.dir_exists);
        assert_ne!(rep_sym.errors, Vec::<String>::new());

        // 3. Loose 0755 dir + 0640 key: inspect reports warnings & NEVER calls chmod!
        let loose = temp_dir("crypto41-loose");
        let _ = load_or_create(&loose, "localhost").unwrap();
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(
            loose.join("server.key"),
            std::fs::Permissions::from_mode(0o640),
        )
        .unwrap();
        let rep_loose = inspect(&loose);
        assert!(rep_loose.dir_exists);
        assert_eq!(rep_loose.dir_mode, Some(0o755));
        assert!(rep_loose.dir_needs_tighten);
        assert_eq!(rep_loose.key_mode, Some(0o640));
        assert!(rep_loose.key_needs_tighten);
        assert!(rep_loose.identity_valid);
        assert!(rep_loose.is_ok());
        assert_eq!(rep_loose.warnings.len(), 2);
        // Verify ZERO disk mutations happened!
        assert_eq!(
            std::fs::symlink_metadata(&loose)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::symlink_metadata(loose.join("server.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );

        // 4. World-readable 0644 key: inspect reports error & leaves mode untouched at 0644!
        std::fs::set_permissions(
            loose.join("server.key"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        let rep_644 = inspect(&loose);
        assert_eq!(rep_644.key_mode, Some(0o644));
        assert!(!rep_644.is_ok());
        assert_ne!(rep_644.errors, Vec::<String>::new());
        assert_eq!(
            std::fs::symlink_metadata(loose.join("server.key"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );

        // 5. Valid & invalid mTLS client-ca.pem / client-crl.pem diagnostics.
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(
            loose.join("server.key"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let (ca_pem, _, _) = gen_ca_and_leaf("client.local");
        std::fs::write(loose.join("client-ca.pem"), &ca_pem).unwrap();
        let rep_ca_ok = inspect(&loose);
        assert_eq!(rep_ca_ok.client_ca, Some(Ok(1)));
        assert!(rep_ca_ok.is_ok());

        // Symlinked client-crl.pem -> reported as error without following.
        let dummy_crl = loose.join("outside.crl");
        std::fs::write(&dummy_crl, b"bad").unwrap();
        symlink(&dummy_crl, loose.join("client-crl.pem")).unwrap();
        let rep_crl_bad = inspect(&loose);
        assert!(matches!(rep_crl_bad.client_crl, Some(Err(_))));
        assert!(!rep_crl_bad.is_ok());

        // 6. Expired cert still surfaces leaf_validity in inspect().
        let exp_dir = temp_dir("crypto41-expired");
        create_secure_dir(&exp_dir);
        let (exp_crt, exp_key) =
            gen_self_signed_with_dates("localhost", (2020, 1, 1), (2021, 1, 1));
        std::fs::write(exp_dir.join("server.crt"), &exp_crt).unwrap();
        write_key_file(&exp_dir.join("server.key"), &exp_key);
        let rep_exp = inspect(&exp_dir);
        assert!(!rep_exp.identity_valid);
        assert!(rep_exp
            .leaf_validity
            .is_some_and(|v| v.is_expired_at(SystemTime::now())));
        assert_ne!(rep_exp.errors, Vec::<String>::new());

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&loose);
        let _ = std::fs::remove_dir_all(&exp_dir);
    }

    #[cfg(unix)]
    #[test]
    #[allow(clippy::too_many_lines)]
    fn coverage_inspect_renewal_helpers_and_mtls_edge_paths() {
        use std::os::unix::fs::symlink;

        // 1. inspect() on non-directory file, 0o777 dir, symlinked crt/key, oversized crt/key,
        //    empty/corrupt crt, mismatched key, bad/symlinked client-ca.pem, valid/bad client-crl.pem.
        let base = temp_dir("cov-inspect");
        create_secure_dir(&base);

        let not_a_dir = base.join("plainfile");
        std::fs::write(&not_a_dir, b"x").unwrap();
        let rep_file = inspect(&not_a_dir);
        assert!(!rep_file.dir_exists);
        assert_ne!(rep_file.errors, Vec::<String>::new());

        // World-writable dir (0o777) + symlinked server.crt + missing server.key.
        let d1 = base.join("d1");
        create_secure_dir(&d1);
        std::fs::set_permissions(&d1, std::fs::Permissions::from_mode(0o777)).unwrap();
        symlink(&not_a_dir, d1.join("server.crt")).unwrap();
        let rep_d1 = inspect(&d1);
        assert!(rep_d1.cert_present && !rep_d1.key_present);
        assert!(rep_d1.errors.len() >= 3);

        // Missing server.crt + symlinked server.key.
        let d2 = base.join("d2");
        create_secure_dir(&d2);
        symlink(&not_a_dir, d2.join("server.key")).unwrap();
        let rep_d2 = inspect(&d2);
        assert!(!rep_d2.cert_present && rep_d2.key_present);
        assert_ne!(rep_d2.errors, Vec::<String>::new());

        // Oversized server.crt (> 1 MiB) and oversized server.key (> 64 KiB).
        let d3 = base.join("d3");
        create_secure_dir(&d3);
        std::fs::write(
            d3.join("server.crt"),
            vec![b'A'; usize::try_from(MAX_CERT_OR_CA_PEM_BYTES + 16).unwrap()],
        )
        .unwrap();
        let big_key = d3.join("server.key");
        std::fs::write(
            &big_key,
            vec![b'K'; usize::try_from(MAX_KEY_PEM_BYTES + 16).unwrap()],
        )
        .unwrap();
        std::fs::set_permissions(&big_key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let rep_d3 = inspect(&d3);
        assert!(rep_d3.errors.iter().any(|e| e.contains("exceeds maximum")));

        // Empty server.crt, corrupt PEM server.crt, and mismatched valid cert+key.
        let d4 = base.join("d4");
        create_secure_dir(&d4);
        let (crt1, _key1) = gen_self_signed("one.local");
        let (_crt2, key2) = gen_self_signed("two.local");
        std::fs::write(d4.join("server.crt"), b"").unwrap();
        write_key_file(&d4.join("server.key"), &key2);
        assert!(inspect(&d4)
            .errors
            .iter()
            .any(|e| e.contains("certificate chain is empty")));

        std::fs::write(
            d4.join("server.crt"),
            b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(inspect(&d4)
            .errors
            .iter()
            .any(|e| e.contains("invalid cert PEM")));

        std::fs::write(d4.join("server.crt"), &crt1).unwrap();
        let rep_mis = inspect(&d4);
        assert!(!rep_mis.identity_valid);
        assert_ne!(rep_mis.errors, Vec::<String>::new());

        // client-ca.pem: invalid PEM and symlink; client-crl.pem: valid and invalid PEM.
        std::fs::write(d4.join("client-ca.pem"), b"not-a-ca").unwrap();
        std::fs::write(d4.join("client-crl.pem"), b"not-a-crl").unwrap();
        let rep_bad_mtls = inspect(&d4);
        assert!(matches!(rep_bad_mtls.client_ca, Some(Err(_))));
        assert!(matches!(rep_bad_mtls.client_crl, Some(Err(_))));

        std::fs::remove_file(d4.join("client-ca.pem")).unwrap();
        symlink(&not_a_dir, d4.join("client-ca.pem")).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec!["CRL CA".into()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_kp = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_issuer = rcgen::Issuer::new(ca_params, ca_kp);
        let crl_pem = rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(2024, 1, 1),
            next_update: rcgen::date_time_ymd(2035, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![],
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&ca_issuer)
        .unwrap()
        .pem()
        .unwrap();
        std::fs::write(d4.join("client-crl.pem"), &crl_pem).unwrap();
        let rep_crl_ok = inspect(&d4);
        assert!(matches!(rep_crl_ok.client_ca, Some(Err(_))));
        assert_eq!(rep_crl_ok.client_crl, Some(Ok(1)));

        // 2. handle_readonly_incomplete with lone server.crt, mutate_in_dir(false),
        //    cert_looks_admin_provisioned_in_dir, and detect_renewable_self_signed edge cases.
        let d5 = base.join("d5");
        create_secure_dir(&d5);
        std::fs::write(d5.join("server.crt"), &crt1).unwrap();
        assert!(load_or_create_with_options(&d5, "localhost", false).is_err());

        let df5 = open_dir_nofollow(&d5).unwrap();
        let crt_meta = std::fs::symlink_metadata(d5.join("server.crt")).unwrap();
        assert!(handle_partial_cert_in_locked_dir(
            &df5,
            &d5,
            "localhost",
            &[],
            false,
            SystemTime::now(),
            &crt_meta
        )
        .is_err());
        assert!(detect_renewable_self_signed(&df5, &d5, SystemTime::now()).is_none());

        std::fs::write(d5.join("server.crt"), b"").unwrap();
        assert!(!cert_looks_admin_provisioned_in_dir(&df5, &d5));
        std::fs::write(
            d5.join("server.crt"),
            b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(!cert_looks_admin_provisioned_in_dir(&df5, &d5));
        std::fs::write(
            d5.join("server.crt"),
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(!cert_looks_admin_provisioned_in_dir(&df5, &d5));
        std::fs::remove_file(d5.join("server.crt")).unwrap();
        assert!(!cert_looks_admin_provisioned_in_dir(&df5, &d5));
        assert!(detect_renewable_self_signed(&df5, &d5, SystemTime::now()).is_none());

        // mutate_in_dir with create_self_signed=false on expired pair returns Err.
        let (exp_crt, exp_key) =
            gen_self_signed_with_dates("localhost", (2020, 1, 1), (2021, 1, 1));
        std::fs::write(d5.join("server.crt"), &exp_crt).unwrap();
        write_key_file(&d5.join("server.key"), &exp_key);
        assert!(mutate_in_dir(&df5, &d5, "localhost", &[], false, SystemTime::now()).is_err());

        // 3. Helper edge paths: strip_ipv6_brackets, is_valid_dns_san, empty SAN rejection,
        //    install_renewed_pair_with_ops failing on crt rename, verify_dir_path_matches_fd,
        //    select_protocol_versions max < V1_2, ClientCrl::Pem, trim_ascii_end, to_io.
        assert_eq!(strip_ipv6_brackets("[::1]"), "::1");
        assert!(!is_valid_dns_san(""));
        assert!(!is_valid_dns_san("*.example.com"));
        let d6 = base.join("d6");
        create_secure_dir(&d6);
        assert_eq!(
            load_or_create(&d6, "*.wildcard.invalid")
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::InvalidInput
        );

        std::fs::write(d6.join("server.crt"), &crt1).unwrap();
        let err_ren = install_renewed_pair_with_ops(
            &d6.join("nonexistent.tmp"),
            &d6.join("key.tmp"),
            &d6.join("server.crt"),
            &d6.join("server.key"),
            &d6.join("server.crt.bak"),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(err_ren.kind(), io::ErrorKind::NotFound);
        assert!(!d6.join("server.crt.bak").exists());

        let d_swap = base.join("swap");
        create_secure_dir(&d_swap);
        let swap_fd = open_dir_nofollow(&d_swap).unwrap();
        std::fs::remove_dir(&d_swap).unwrap();
        assert_eq!(
            verify_dir_path_matches_fd(&swap_fd, &d_swap)
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        create_secure_dir(&d_swap);
        assert_eq!(
            verify_dir_path_matches_fd(&swap_fd, &d_swap)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );

        assert!(select_protocol_versions(TlsVersion::V1_0, TlsVersion::V1_1).is_err());
        assert_eq!(trim_ascii_end(b"abc  \t"), b"abc");
        assert!(to_io("err").to_string().contains("err"));

        // ClientCrl::Pem with OptionalCaPem, plus invalid CA errors on Optional/RequiredCaFile & OptionalCaPem.
        let srv_id = ServerIdentity::from_pem(crt1.as_bytes(), key2.as_bytes()).ok();
        let _ = srv_id;
        let ok_id = load_or_create(&base.join("srv_mtls"), "localhost").unwrap();
        let opt_pem_cfg = TlsConfig {
            client_auth: ClientAuth::OptionalCaPem(ca_cert.pem().into_bytes()),
            ..Default::default()
        }
        .with_client_crl_pem(crl_pem.as_bytes());
        assert!(ok_id.build_server_config(&opt_pem_cfg).is_ok());

        let bad_ca_file = base.join("bad-ca.pem");
        std::fs::write(&bad_ca_file, b"not-pem").unwrap();
        for bad_auth in [
            ClientAuth::OptionalCaFile(bad_ca_file.clone()),
            ClientAuth::RequiredCaFile(bad_ca_file),
            ClientAuth::OptionalCaPem(b"not-pem".to_vec()),
        ] {
            let bad_cfg = TlsConfig {
                client_auth: bad_auth,
                ..Default::default()
            };
            assert!(ok_id.build_server_config(&bad_cfg).is_err());
        }

        // Ignored PEM entry detection (BEGIN header without matching END before next BEGIN).
        let extra_ca_hdr = format!("-----BEGIN CERTIFICATE-----\n{}", ca_cert.pem());
        assert!(parse_client_ca_roots_at(extra_ca_hdr.as_bytes(), SystemTime::now()).is_err());
        let extra_crl_hdr = format!("-----BEGIN X509 CRL-----\n{crl_pem}");
        assert!(parse_client_crls(extra_crl_hdr.as_bytes()).is_err());

        let _ = std::fs::remove_dir_all(&base);
    }
}
