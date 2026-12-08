//! Comprehensive security-regression and parser coverage tests for `cups-config`.

use cups_config::*;
use std::io::Cursor;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[test]
fn security_defaults_and_prohibited_env() {
    assert_eq!(Satisfy::default(), Satisfy::All);

    let files = CupsFilesConfig::defaults();
    assert_eq!(files.log_file_perm, 0o640);
    assert_eq!(
        files.document_root.as_deref(),
        Some("/usr/share/cups/doc-root")
    );
    assert_eq!(
        files.system_group_names,
        vec!["sys", "root", "wheel", "lpadmin"]
    );

    let pol = default_policy();
    assert!(pol.sub_values.contains(&"notify-recipient-uri".to_string()));
    assert!(pol.ops.iter().all(|o| o.loc.satisfy == Satisfy::All));
    assert!(pol
        .ops
        .iter()
        .any(|o| o.op == u32::from(ipp_codec::ops::op::CUPS_GET_DEVICES)));

    for var in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_DEBUG",
        "LD_CUSTOM_ANYTHING",
        "ld_preload",
        "GCONV_PATH",
        "PATH",
        "IFS",
        "ENV",
        "BASH_ENV",
        "PYTHONPATH",
        "PERL5LIB",
        "RUBYLIB",
        "NODE_OPTIONS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "DEVICE_URI",
    ] {
        assert!(is_prohibited_env(var), "{var} must be prohibited");
    }
    assert!(!is_prohibited_env("TZ"));
    assert!(!is_prohibited_env("MY_SAFE_APP_VAR"));
}

#[test]
fn types_parsers_and_conversions() {
    for (s, lvl) in [
        ("debug2", LogLevel::Debug2),
        ("debug", LogLevel::Debug),
        ("info", LogLevel::Info),
        ("notice", LogLevel::Notice),
        ("warn", LogLevel::Warn),
        ("error", LogLevel::Error),
        ("crit", LogLevel::Crit),
        ("alert", LogLevel::Alert),
        ("emerg", LogLevel::Emerg),
        ("none", LogLevel::None),
    ] {
        assert_eq!(LogLevel::parse(s), Some(lvl));
        assert_eq!(lvl.as_str(), s);
        assert_eq!(lvl.to_string(), s);
    }
    assert_eq!(LogLevel::parse("loud"), None);

    let (f_none, bad) = FatalErrors::parse(None);
    assert_eq!(f_none, FatalErrors::NONE);
    assert_eq!(bad, Vec::<String>::new());

    let (f_all, bad) = FatalErrors::parse(Some(
        "all -browse -config -listen -log -permissions -unknown none",
    ));
    assert!(!f_all.has(FatalErrors::BROWSE));
    assert!(!f_all.has(FatalErrors::CONFIG));
    assert!(!f_all.has(FatalErrors::LISTEN));
    assert!(!f_all.has(FatalErrors::LOG));
    assert!(!f_all.has(FatalErrors::PERMISSIONS));
    assert!(!f_all.has(FatalErrors::UNKNOWN));
    assert_eq!(bad, Vec::<String>::new());

    let (f_some, bad) =
        FatalErrors::parse(Some("browse,config listen log permissions unknown bogus"));
    assert!(f_some.has(FatalErrors::BROWSE));
    assert!(f_some.has(FatalErrors::CONFIG));
    assert!(f_some.has(FatalErrors::LISTEN));
    assert!(f_some.has(FatalErrors::LOG));
    assert!(f_some.has(FatalErrors::PERMISSIONS));
    assert!(f_some.has(FatalErrors::UNKNOWN));
    assert_eq!(bad, vec!["bogus"]);

    assert_eq!(BrowseProtocols::parse("all"), Ok(BrowseProtocols::ALL));
    assert_eq!(
        BrowseProtocols::parse("dnssd, none"),
        Ok(BrowseProtocols::DNSSD)
    );
    assert_eq!(BrowseProtocols::parse("none"), Ok(BrowseProtocols(0)));
    assert_eq!(BrowseProtocols::parse("cups"), Err("cups".to_string()));

    let n4 = IpNet::from(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let n6 = IpNet::from(IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(n4.bits(), 32);
    assert_eq!(n6.bits(), 128);
}

#[test]
#[allow(clippy::too_many_lines)]
fn cupsd_all_directives_and_error_branches() {
    let conf = br"
# Every typed CUPSD_VAR
AutoPurgeJobs yes
BrowseDNSSDSubTypes _cups,_universal
BrowseIPPSOnly yes
BrowseWebIF yes
Browsing true
Classification confidential
ClassifyOverride 1
DefaultLanguage fr
DefaultLeaseDuration 1h
DefaultPaperSize A4
DefaultPolicy default
DefaultShared no
DirtyCleanInterval 45
DNSSDComputerName Office Printer
DNSSDHostName print.local
ErrorPolicy retry-job
FilterLimit 0x10
GSSServiceName IPP
IdleExitTimeout 2m
JobKillDelay 10
JobRetryLimit 010
JobRetryInterval 1w
KeepAlive off
LaunchdTimeout 30
LimitRequestBody 1g
LogDebugHistory 50
MaxActiveJobs 5
MaxClients 200
MaxClientsPerHost 20
MaxCopies 99
MaxEvents 50
MaxHoldTime 3h
MaxJobs 100
MaxJobsPerPrinter 25
MaxJobsPerUser 10
MaxJobTime 1d
MaxLeaseDuration 2d
MaxLogSize 512k
MaxRequestSize 10m
MaxSubscriptions 20
MaxSubscriptionsPerJob 5
MaxSubscriptionsPerPrinter 5
MaxSubscriptionsPerUser 5
MultipleOperationTimeout 60
PageLogFormat %p %u
PreserveJobFiles no
PreserveJobHistory yes
ReloadTimeout 15
RootCertDuration 120
ServerAdmin root@localhost
ServerName print.example.com
StrictConformance yes
Timeout 60
WebInterface disabled

# Special cupsd directives
FaxRetryInterval 40
FaxRetryLimit 3
SSLOptions AllowRC4 AllowSSL3 AllowDH DenyCBC DenyTLS1.0 MaxTLS1.0 MaxTLS1.1 MaxTLS1.2 MaxTLS1.3 MinTLS1.0 MinTLS1.1 MinTLS1.2 MinTLS1.3 NoSystem NoEmptyFragments None UnknownSSLOpt
SSLOptions
Port 631
Port 631
SSLPort 8631
Listen *:632
Listen 127.0.0.1:633
Listen [::1]:634
Listen ::1
Listen 127.0.0.1:ipp_not_num
Listen /tmp/pw-test.sock
Listen /tmp/pw-test.sock
Listen /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
Listen nonexistent.invalid.host.example:631
BrowseProtocols dnssd
BrowseLocalProtocols
DefaultAuthType None
DefaultAuthType Basic
DefaultAuthType Bearer
DefaultAuthType Negotiate
DefaultAuthType Auto
DefaultAuthType BogusAuth
DefaultEncryption
DefaultEncryption Never
DefaultEncryption Required
DefaultEncryption IfRequested
DefaultEncryption BogusEnc
HostNameLookups off
HostNameLookups on
HostNameLookups double
HostNameLookups weird
AccessLogLevel all
AccessLogLevel actions
AccessLogLevel config
AccessLogLevel none
AccessLogLevel bogus
LogLevel debug2
LogLevel bogus
LogTimeFormat standard
LogTimeFormat usecs
LogTimeFormat bogus
ReadyPaperSizes Letter, A4, Legal
ServerTokens ProductOnly
ServerTokens Major
ServerTokens Minor
ServerTokens Minimal
ServerTokens OS
ServerTokens Full
ServerTokens None
ServerTokens BogusTok
ServerAlias host1.local, host2.local host1.local
FilterNice 10
FilterNice 99
FileDevice No
";
    let mut cfg = CupsdConfig::defaults();
    cfg.fatal_errors = FatalErrors::NONE;
    let mut diags = Diagnostics::default();
    assert!(read_cupsd_conf(
        &conf[..],
        "cupsd.conf",
        &mut cfg,
        &mut diags
    ));
    assert_eq!(cfg.filter_limit, 16);
    assert_eq!(cfg.job_retry_limit, 3);
    assert_eq!(cfg.job_retry_interval, 40);
    assert_eq!(cfg.filter_nice, 10);
    assert_eq!(cfg.ready_paper_sizes, vec!["Letter", "A4", "Legal"]);
    assert_eq!(cfg.server_aliases, vec!["host1.local", "host2.local"]);
    assert_eq!(cfg.max_request_size, 10 * 1024 * 1024);
    assert_eq!(cfg.max_log_size, 512 * 1024);
    assert_eq!(cfg.preserve_job_files, 0);
    assert_eq!(cfg.preserve_job_history, i32::MAX);
    assert!(diags
        .entries
        .iter()
        .any(|d| d.message.contains("Please move")));
    assert!(diags
        .entries
        .iter()
        .any(|d| d.message.contains("Duplicate listen")));
    assert!(diags.entries.iter().any(|d| d.message.contains("too long")));

    // Default listeners helper
    let mut empty_cfg = CupsdConfig::defaults();
    default_listeners(&mut empty_cfg);
    assert_eq!(empty_cfg.listeners.len(), 2);

    // BrowseProtocols unknown aborts loop
    let (_c, d) = parse_cupsd_conf(b"BrowseLocalProtocols bogus\n".as_slice(), "x");
    assert!(d.has_errors());
}

#[test]
fn cupsd_var_coercion_error_paths() {
    let bad_lines = br"
MaxClients
MaxClients abc
MaxClients 99999999999999
MaxRequestSize
MaxRequestSize abc
MaxRequestSize 10x
MaxRequestSize 99999999999999999999999
Timeout
Timeout abc
Timeout 10z
Timeout 999999999999
Browsing
Browsing maybe
DefaultLanguage
";
    let mut cfg = CupsdConfig::defaults();
    cfg.fatal_errors = FatalErrors::NONE;
    let mut diags = Diagnostics::default();
    assert!(read_cupsd_conf(
        &bad_lines[..],
        "bad.conf",
        &mut cfg,
        &mut diags
    ));
    assert!(diags.entries.len() >= 12);

    // Fatal config error aborts early
    let mut cfg_fatal = CupsdConfig::defaults();
    cfg_fatal.fatal_errors = FatalErrors::CONFIG;
    let mut d2 = Diagnostics::default();
    assert!(!read_cupsd_conf(
        b"MaxClients abc\n".as_slice(),
        "f",
        &mut cfg_fatal,
        &mut d2
    ));

    // Fatal unknown aborts early
    let mut cfg_unk = CupsdConfig::defaults();
    cfg_unk.fatal_errors = FatalErrors::UNKNOWN;
    let mut d3 = Diagnostics::default();
    assert!(!read_cupsd_conf(
        b"TotallyUnknown 1\n".as_slice(),
        "f",
        &mut cfg_unk,
        &mut d3
    ));
}

#[test]
fn location_and_policy_block_edge_cases_and_errors() {
    let conf = br"
<Location /dup>
  <Limit ALL GET HEAD OPTIONS POST PUT TRACE DELETE BOGUSMETHOD>
    Order deny,allow
  </Limit>
  <Limit>
  MissingValDirective
  UnknownLocDir x
  Order bogusorder
</Location>
<Location /dup>
  Order allow,deny
</Location>

<Policy p1>
  JobPrivateAccess default custom_user
  JobPrivateValues default job-sheets
  SubscriptionPrivateAccess default sub_user
  SubscriptionPrivateValues default notify-lease-duration
  <Limit All Print-Job UnknownOpName>
    Order deny,allow
    JobPrivateAccess default
    MissingInLimit
    UnknownPolDir y
    Order bogus
  </Limit>
  <Limit>
  OutsideLimitDir z
  <Limit UnknownOnlyOp>
    Order deny,allow
  </Limit>
</Policy>
<Policy p1>
  <Limit Print-Job>
    Order deny,allow
</Policy>
";
    let mut cfg = CupsdConfig::defaults();
    cfg.fatal_errors = FatalErrors::NONE;
    let mut diags = Diagnostics::default();
    assert!(read_cupsd_conf(
        &conf[..],
        "blocks.conf",
        &mut cfg,
        &mut diags
    ));
    assert!(diags
        .entries
        .iter()
        .any(|d| d.message.contains("Duplicate <Location")));
    assert!(diags
        .entries
        .iter()
        .any(|d| d.message.contains("Duplicate <Policy")));
    assert!(diags
        .entries
        .iter()
        .any(|d| d.message.contains("Missing </Limit>")));
    assert!(diags
        .entries
        .iter()
        .any(|d| d.message.contains("Unknown request type")));
    assert!(diags
        .entries
        .iter()
        .any(|d| d.message.contains("Bad IPP operation name")));

    // Unexpected EOF in Location and Policy (both non-fatal and fatal)
    let mut c1 = CupsdConfig::defaults();
    c1.fatal_errors = FatalErrors::CONFIG;
    let mut d1 = Diagnostics::default();
    assert!(!read_cupsd_conf(
        b"<Location /eof>\n".as_slice(),
        "x",
        &mut c1,
        &mut d1
    ));
    assert!(d1
        .entries
        .iter()
        .any(|d| d.message.contains("Unexpected end-of-file")));

    let mut c2 = CupsdConfig::defaults();
    c2.fatal_errors = FatalErrors::CONFIG;
    let mut d2 = Diagnostics::default();
    assert!(!read_cupsd_conf(
        b"<Policy eof>\n".as_slice(),
        "x",
        &mut c2,
        &mut d2
    ));
    assert!(d2
        .entries
        .iter()
        .any(|d| d.message.contains("Unexpected end-of-file")));

    // >100 ops in a single <Limit>
    let many_ops = format!(
        "<Policy big>\n<Limit {}>\nOrder deny,allow\n</Limit>\n</Policy>\n",
        vec!["Print-Job"; 105].join(" ")
    );
    let (_c3, d3) = parse_cupsd_conf(many_ops.as_bytes(), "big");
    assert!(d3
        .entries
        .iter()
        .any(|d| d.message.contains("Too many operations")));
}

#[test]
#[allow(clippy::too_many_lines)]
fn cups_files_all_directives_and_error_paths() {
    let dir = std::env::temp_dir().join(format!("pw-cfg-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let oauth_file = dir.join("oauth.grp");
    std::fs::write(&oauth_file, b"alice\n").unwrap();

    let conf = format!(
        r#"
FatalErrors none
AccessLog /var/log/cups/access_log
CacheDir /var/cache/cups
ConfigFilePerm 0600
CreateSelfSignedCerts yes
DataDir /usr/share/cups
DocumentRoot /usr/share/cups/doc-root
ErrorLog /var/log/cups/error_log
LogFilePerm 0640
OAuthScopes openid
OAuthServer https://idp.example.com
PageLog /var/log/cups/page_log
Printcap /run/cups/printcap
PrintcapFormat bsd
PrintcapFormat plist
PrintcapFormat solaris
PrintcapFormat badfmt
RemoteRoot remroot
RequestRoot /var/spool/cups
ServerBin {}
ServerKeychain ssl
ServerRoot {}
StateDir /run/cups
StripUserDomain yes
SyncOnClose yes
SystemGroupAuthKey system.print.admin
TempDir {}
FileDevice No
FileDevice Yes
FileDevice ^/dev/lp[0-9]+$
FileDevice /bad/no/caret
Group 100
Group staff
Group missinggrp
LogFileGroup 200
LogFileGroup staff
LogFileGroup missinggrp
OAuthGroup admins {}
OAuthGroup relgrp oauth.grp
OAuthGroup missing missing.grp
PassEnv TZ, LANG LD_PRELOAD HTTP_PROXY
SetEnv MY_VAR hello
SetEnv NO_VAL
SetEnv LD_LIBRARY_PATH /tmp
PeerCred off
PeerCred on
PeerCred root-only
PeerCred bogus
Sandboxing off
Sandboxing relaxed
Sandboxing strict
Sandboxing bogus
SystemGroup "my admin" 'sec grp' missinggrp
User 1000
User 0
User lp
User root
User missinguser
ServerCertificate /etc/cups/ssl/a.crt
ServerKey /etc/cups/ssl/a.key
ConfigFilePerm
ConfigFilePerm abc
ConfigFilePerm 999
ServerBin
ServerBin /nonexistent/serverbin/path
UnknownFilesDir foo
"#,
        dir.display(),
        dir.display(),
        dir.display(),
        oauth_file.display()
    );

    let mut cfg = CupsFilesConfig::defaults();
    let mut fatal = FatalErrors::NONE;
    let mut diags = Diagnostics::default();
    let ok = read_cups_files_conf(
        Cursor::new(conf.as_bytes()),
        "cups-files.conf",
        &mut cfg,
        &dir.to_string_lossy(),
        &mut fatal,
        &mut diags,
        &|g| match g {
            "staff" => Some(50),
            "my admin" => Some(51),
            "sec grp" => Some(52),
            _ => None,
        },
        &|u| match u {
            "lp" => Some(7),
            "root" => Some(0),
            _ => None,
        },
    );
    assert!(ok);
    assert_eq!(cfg.config_file_perm, 0o600);
    assert_eq!(cfg.log_file_perm, 0o640);
    assert_eq!(cfg.user, 7);
    assert_eq!(cfg.group, 50);
    assert_eq!(cfg.log_file_group, Some(50));
    assert_eq!(cfg.pass_env, vec!["TZ"]);
    assert_eq!(cfg.set_env, vec![("MY_VAR".into(), "hello".into())]);
    // Explicit SystemGroup replaced the default list!
    // An unresolvable name is kept (with a warning), not dropped: runtime
    // `@SYSTEM` checks match by group name, and the validating host may
    // simply lack the group (e.g. `lpadmin` before CUPS is installed).
    assert_eq!(
        cfg.system_group_names,
        vec!["my admin", "sec grp", "missinggrp"]
    );
    assert_eq!(cfg.system_groups, vec![51, 52]);
    assert!(diags.entries.iter().any(|d| d.severity == Severity::Warn
        && d.message.contains("Unknown SystemGroup")
        && d.message.contains("missinggrp")));
    assert_eq!(cfg.oauth_groups.len(), 2);
    assert!(cfg.strip_user_domain);
    assert!(cfg.sync_on_close);
    assert!(diags
        .entries
        .iter()
        .any(|d| d.message.contains("LD_PRELOAD")));
    assert!(diags
        .entries
        .iter()
        .any(|d| d.message.contains("LD_LIBRARY_PATH")));
    assert!(diags.entries.iter().any(|d| d.message.contains("User 0")));
    assert!(diags.entries.iter().any(|d| d.message.contains("UID=0")));

    // Fatal config errors abort read_cups_files_conf cleanly
    let mut cfg2 = CupsFilesConfig::defaults();
    let mut fat2 = FatalErrors::CONFIG;
    let mut d2 = Diagnostics::default();
    assert!(!read_cups_files_conf(
        b"PassEnv LD_PRELOAD\n".as_slice(),
        "f",
        &mut cfg2,
        "/etc/cups",
        &mut fat2,
        &mut d2,
        &|_| None,
        &|_| None,
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn load_and_paths_resolution_and_lexer_utf8() {
    // Lexer multi-byte UTF-8 and \n \r escapes
    let mut lines = conf_lines("SetEnv U cafés\\n\\r日本語\n".as_bytes());
    let l = lines.next().unwrap().unwrap();
    assert_eq!(l.name, "SetEnv");
    assert_eq!(l.value.as_deref(), Some("U cafés\n\r日本語"));
    assert_eq!(lines.linenum(), 1);
    assert!(lines.next().is_none());

    // `Paths::resolve` + `load()` lifecycle
    let dir = std::env::temp_dir().join(format!("pw-cfg-load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let paths = Paths::resolve(Some(&dir));
    assert_eq!(paths.server_root, dir);

    // Missing cupsd.conf -> ok == false
    let missing = load(&paths);
    assert!(!missing.ok);

    // cupsd.conf with missing explicit DefaultPolicy logs Severity::Error -> ok == false (CFG-01),
    // while still synthesizing default policy in the returned Config and resolving default system groups.
    std::fs::write(
        &paths.cupsd_conf,
        b"DefaultPolicy nonexistent\nLogLevel info\n",
    )
    .unwrap();
    let res1 = load(&paths);
    assert!(!res1.ok);
    assert!(res1
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error && d.message.contains("Default policy")));
    assert_eq!(res1.config.cupsd.default_policy.as_deref(), Some("default"));
    assert_ne!(res1.config.cupsd.listeners, Vec::<Listener>::new());
    assert_ne!(res1.config.files.system_group_names, Vec::<String>::new());
    assert_ne!(res1.config.files.system_groups, Vec::<u32>::new()); // at least `root` resolves on Linux

    // Valid cupsd.conf without explicit DefaultPolicy + absent cups-files.conf -> ok == true + default policy synthesized.
    std::fs::write(&paths.cupsd_conf, b"LogLevel info\n").unwrap();
    let res_clean = load(&paths);
    assert!(res_clean.ok);
    assert_eq!(
        res_clean.config.cupsd.default_policy.as_deref(),
        Some("default")
    );

    // Present cups-files.conf + valid cupsd.conf
    std::fs::write(&paths.cups_files_conf, b"SystemGroup root\nFileDevice No\n").unwrap();
    let res2 = load(&paths);
    assert!(res2.ok);
    assert_eq!(res2.config.files.system_group_names, vec!["root"]);
    assert_eq!(res2.config.files.system_groups, vec![0]);

    // Fatal error inside cups-files.conf and cupsd.conf
    std::fs::write(&paths.cups_files_conf, b"FatalErrors config\nUser 0\n").unwrap();
    let res3 = load(&paths);
    assert!(!res3.ok);

    // Unreadable cups-files.conf (directory instead of file)
    let _ = std::fs::remove_file(&paths.cups_files_conf);
    std::fs::create_dir_all(&paths.cups_files_conf).unwrap();
    let res4 = load(&paths);
    assert!(!res4.ok);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ssl_options_deny_tls10_preserves_stronger_minimum() {
    // L-7: DenyTLS1.0 must act as a floor (TLS 1.1) and never downgrade MinTLS1.3.
    let (c1, d1) = parse_cupsd_conf(
        b"SSLOptions MinTLS1.3 DenyTLS1.0\n".as_slice(),
        "cupsd.conf",
    );
    assert!(!d1.has_errors());
    assert_eq!(c1.tls_options.min_version, TlsVersion::V1_3);
    assert!(c1.tls_options.deny_tls10);

    let audit_rep = audit_config(&Config {
        cupsd: c1,
        files: CupsFilesConfig::defaults(),
    });
    assert!(
        !audit_rep
            .findings
            .iter()
            .any(|f| f.code == "WEAK_TLS_OPTIONS"),
        "MinTLS1.3 DenyTLS1.0 must not trigger WEAK_TLS_OPTIONS"
    );

    // Across multiple SSLOptions lines
    let (c2, d2) = parse_cupsd_conf(
        b"SSLOptions MinTLS1.3\nSSLOptions DenyTLS1.0\n".as_slice(),
        "cupsd.conf",
    );
    assert!(!d2.has_errors());
    assert_eq!(c2.tls_options.min_version, TlsVersion::V1_3);
    assert!(c2.tls_options.deny_tls10);

    // DenyTLS1.0 floor holds even if AllowSSL3 appears later
    let (c3, _) = parse_cupsd_conf(
        b"SSLOptions DenyTLS1.0\nSSLOptions AllowSSL3\n".as_slice(),
        "cupsd.conf",
    );
    assert_eq!(c3.tls_options.min_version, TlsVersion::V1_1);
    assert!(c3.tls_options.deny_tls10);

    // None resets deny_tls10 before applying subsequent tokens
    let (c4, _) = parse_cupsd_conf(
        b"SSLOptions MinTLS1.3 None DenyTLS1.0\n".as_slice(),
        "cupsd.conf",
    );
    assert_eq!(c4.tls_options.min_version, TlsVersion::V1_1);
    assert!(c4.tls_options.deny_tls10);
}

#[test]
fn default_encryption_missing_value_errors() {
    // L-14a: Bare `DefaultEncryption` without a value must fail config validation (default FatalErrors::CONFIG).
    let mut cfg_fatal = CupsdConfig::defaults();
    let mut d_fatal = Diagnostics::default();
    assert!(!read_cupsd_conf(
        b"DefaultEncryption\n".as_slice(),
        "cupsd.conf",
        &mut cfg_fatal,
        &mut d_fatal
    ));
    assert!(d_fatal.has_errors());

    // Under FatalErrors::NONE, bare `DefaultEncryption` logs an error and does not overwrite prior value with Never.
    let mut cfg_nonfatal = CupsdConfig::defaults();
    cfg_nonfatal.fatal_errors = FatalErrors::NONE;
    let mut d_nonfatal = Diagnostics::default();
    assert!(read_cupsd_conf(
        b"DefaultEncryption Required\nDefaultEncryption\n".as_slice(),
        "cupsd.conf",
        &mut cfg_nonfatal,
        &mut d_nonfatal
    ));
    assert!(d_nonfatal.has_errors());
    assert_eq!(cfg_nonfatal.default_encryption, Encryption::Required);
}

#[test]
fn default_encryption_applies_independently_of_directive_order() {
    // L-14b: Final DefaultEncryption applies uniformly to all locations lacking explicit Encryption.
    let conf = br"
DefaultEncryption Never
<Location /early>
  Order allow,deny
  <Limit POST>
    Order allow,deny
  </Limit>
</Location>
<Location /explicit-never>
  Encryption Never
  <Limit POST>
    Order allow,deny
  </Limit>
</Location>
<Location /mixed>
  Order allow,deny
  <Limit POST>
    Encryption IfRequested
  </Limit>
</Location>
DefaultEncryption Required
<Location /late>
  Order allow,deny
</Location>
";
    let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
    assert!(!diags.has_errors());
    assert_eq!(cfg.default_encryption, Encryption::Required);

    let early_all = cfg
        .locations
        .iter()
        .find(|l| l.path == "/early" && l.limit != limit::POST)
        .unwrap();
    let early_post = cfg
        .locations
        .iter()
        .find(|l| l.path == "/early" && l.limit == limit::POST)
        .unwrap();
    assert_eq!(early_all.encryption, Encryption::Required);
    assert!(!early_all.explicit_encryption);
    assert_eq!(early_post.encryption, Encryption::Required);
    assert!(!early_post.explicit_encryption);

    let exp_all = cfg
        .locations
        .iter()
        .find(|l| l.path == "/explicit-never" && l.limit != limit::POST)
        .unwrap();
    let exp_post = cfg
        .locations
        .iter()
        .find(|l| l.path == "/explicit-never" && l.limit == limit::POST)
        .unwrap();
    assert_eq!(exp_all.encryption, Encryption::Never);
    assert!(exp_all.explicit_encryption);
    assert_eq!(exp_post.encryption, Encryption::Never);
    assert!(exp_post.explicit_encryption);

    let mixed_parent = cfg
        .locations
        .iter()
        .find(|l| l.path == "/mixed" && l.limit != limit::POST)
        .unwrap();
    let mixed_post = cfg
        .locations
        .iter()
        .find(|l| l.path == "/mixed" && l.limit == limit::POST)
        .unwrap();
    assert_eq!(mixed_parent.encryption, Encryption::Required);
    assert!(!mixed_parent.explicit_encryption);
    assert_eq!(mixed_post.encryption, Encryption::IfRequested);
    assert!(mixed_post.explicit_encryption);

    let late = cfg.locations.iter().find(|l| l.path == "/late").unwrap();
    assert_eq!(late.encryption, Encryption::Required);

    // Conversely, DefaultEncryption Never at end overrides earlier DefaultEncryption Required on non-explicit locations.
    let conf_downgrade = br"
DefaultEncryption Required
<Location /a>
  Order allow,deny
</Location>
<Location /b>
  Encryption Required
</Location>
DefaultEncryption Never
";
    let (cfg2, d2) = parse_cupsd_conf(&conf_downgrade[..], "cupsd.conf");
    assert!(!d2.has_errors());
    assert_eq!(
        cfg2.locations
            .iter()
            .find(|l| l.path == "/a")
            .unwrap()
            .encryption,
        Encryption::Never
    );
    assert_eq!(
        cfg2.locations
            .iter()
            .find(|l| l.path == "/b")
            .unwrap()
            .encryption,
        Encryption::Required
    );
}

#[test]
#[allow(clippy::too_many_lines)]
fn az01_and_po03_shipped_configs_and_mutating_op_audit() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let cupsd_default = std::fs::read(repo_root.join("data/cupsd.conf.default")).unwrap();
    let files_default = std::fs::read(repo_root.join("data/cups-files.conf.default")).unwrap();
    let cupsd_example = std::fs::read(repo_root.join("etc/cupsd.conf.example")).unwrap();

    for (label, raw) in [
        ("data/cupsd.conf.default", &cupsd_default),
        ("etc/cupsd.conf.example", &cupsd_example),
    ] {
        let (cfg, report) = audit_readers(
            raw.as_slice(),
            label,
            Some((files_default.as_slice(), "data/cups-files.conf.default")),
            "/etc/cups",
        );
        assert!(report.ok, "{label} must pass audit: {}", report.summary());
        assert!(
            !report.has_errors(),
            "{label} had errors: {}",
            report.summary()
        );
        assert!(
            !report.has_high_findings(),
            "{label} had high findings: {}",
            report.summary()
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.code == "POLICY_UNCOVERED_MUTATING_OPS"),
            "{label} had uncovered mutating ops: {}",
            report.summary()
        );

        let pol = cfg
            .cupsd
            .policies
            .iter()
            .find(|p| p.name == "default")
            .unwrap();
        assert_eq!(uncovered_mutating_ops(pol), Vec::<u16>::new());

        // AZ-01: Set-Printer-Attributes must be explicitly limited to @SYSTEM with Satisfy::All.
        let spa = pol
            .ops
            .iter()
            .find(|o| o.op == u32::from(ipp_codec::ops::op::SET_PRINTER_ATTRIBUTES))
            .expect("Set-Printer-Attributes must have explicit <Limit>");
        assert_eq!(spa.loc.auth_level, AuthLevel::User);
        assert_eq!(spa.loc.names, vec!["@SYSTEM"]);
        assert_eq!(spa.loc.satisfy, Satisfy::All);

        // PO-03: CUPS-Get-PPD must have an explicit @LOCAL <Limit>.
        let ppd = pol
            .ops
            .iter()
            .find(|o| o.op == u32::from(ipp_codec::ops::op::CUPS_GET_PPD))
            .expect("CUPS-Get-PPD must have explicit <Limit>");
        assert_eq!(ppd.loc.order, OrderType::Deny);
        assert_eq!(ppd.loc.allow, vec![HostMask::Name("@LOCAL".into())]);
    }

    // Synthesized default_policy() also passes mutating-op audit and covers CUPS-Get-PPD.
    let synth = default_policy();
    assert_eq!(uncovered_mutating_ops(&synth), Vec::<u16>::new());
    assert!(synth
        .ops
        .iter()
        .any(|o| o.op == u32::from(ipp_codec::ops::op::CUPS_GET_PPD)));

    // Dropping Set-Printer-Attributes (and Cancel-Job) with anonymous `<Limit All>` triggers High finding
    // enumerating both `Set-Printer-Attributes`, `Cancel-Job`, and fallback `Cancel-Document`!
    let mut broken_pol = default_policy();
    broken_pol.ops.retain(|o| {
        o.op != u32::from(ipp_codec::ops::op::SET_PRINTER_ATTRIBUTES)
            && o.op != u32::from(ipp_codec::ops::op::CANCEL_JOB)
    });
    let missing = uncovered_mutating_ops(&broken_pol);
    assert!(missing.contains(&ipp_codec::ops::op::SET_PRINTER_ATTRIBUTES));
    assert!(missing.contains(&ipp_codec::ops::op::CANCEL_JOB));
    assert!(missing.contains(&ipp_codec::ops::op::CANCEL_DOCUMENT));

    let mut cfg = Config {
        cupsd: CupsdConfig::defaults(),
        files: CupsFilesConfig::defaults(),
    };
    cfg.cupsd.policies = vec![broken_pol];
    let rep_high = audit_config(&cfg);
    let f_high = rep_high
        .findings
        .iter()
        .find(|f| f.code == "POLICY_UNCOVERED_MUTATING_OPS")
        .expect("must report uncovered mutating ops");
    assert_eq!(f_high.severity, AuditSeverity::High);
    assert!(f_high.message.contains("Set-Printer-Attributes"));
    assert!(f_high.message.contains("Cancel-Job"));
    assert!(f_high.message.contains("Cancel-Document"));

    // Without an anonymous `<Limit All>`, uncovered mutating ops emit Warning (not High).
    let mut strict_pol = default_policy();
    strict_pol.ops.retain(|o| {
        o.op != u32::from(ipp_codec::ops::op::SET_PRINTER_ATTRIBUTES)
            && o.op != ipp_codec::ops::op::ANY_OPERATION
    });
    cfg.cupsd.policies = vec![strict_pol];
    let rep_warn = audit_config(&cfg);
    let f_warn = rep_warn
        .findings
        .iter()
        .find(|f| f.code == "POLICY_UNCOVERED_MUTATING_OPS")
        .expect("must report uncovered mutating ops");
    assert_eq!(f_warn.severity, AuditSeverity::Warning);
    assert!(f_warn.message.contains("Set-Printer-Attributes"));
}

#[test]
fn az02_unknown_limit_tokens_are_config_fatal() {
    // Unknown HTTP method in <Location><Limit> -> config-fatal error under default FatalErrors::CONFIG.
    for conf in [
        b"<Location /x>\n  <Limit GET,POST>\n    Require user @SYSTEM\n  </Limit>\n</Location>\n"
            .as_slice(),
        b"<Location /x>\n  <Limit POSTT>\n    Require user @SYSTEM\n  </Limit>\n</Location>\n"
            .as_slice(),
        b"<Location /x>\n  <Limit    >\n    Require user @SYSTEM\n  </Limit>\n</Location>\n"
            .as_slice(),
        b"<Policy p>\n  <Limit Set-Printer-Attribute>\n    Require user @SYSTEM\n  </Limit>\n</Policy>\n"
            .as_slice(),
        b"<Policy p>\n  <Limit   >\n    Require user @SYSTEM\n  </Limit>\n</Policy>\n".as_slice(),
    ] {
        let mut cfg = CupsdConfig::defaults();
        let mut diags = Diagnostics::default();
        assert!(
            !read_cupsd_conf(conf, "cupsd.conf", &mut cfg, &mut diags),
            "invalid <Limit> must fail under default FatalErrors::CONFIG"
        );
        assert!(diags.has_errors());
    }

    // >100 ops in a policy <Limit> is also fatal under default FatalErrors::CONFIG.
    let many_ops = format!(
        "<Policy big>\n<Limit {}>\nOrder deny,allow\n</Limit>\n</Policy>\n",
        vec!["Print-Job"; 105].join(" ")
    );
    let mut big_cfg = CupsdConfig::defaults();
    let mut big_d = Diagnostics::default();
    assert!(!read_cupsd_conf(
        many_ops.as_bytes(),
        "big",
        &mut big_cfg,
        &mut big_d
    ));
    assert!(big_d.has_errors());

    // Under FatalErrors::NONE, an all-invalid <Limit>/<LimitExcept> does NOT corrupt parent
    // and an all-invalid policy <Limit> does NOT install ANY_OPERATION (<Limit All>)!
    let conf_nonfatal = br"
<Location /x>
  Order allow,deny
  <LimitExcept BOGUS>
    AuthType Basic
    Require valid-user
  </LimitExcept>
</Location>
<Policy p>
  <Limit UnknownOnlyOp>
    Require user @SYSTEM
  </Limit>
</Policy>
";
    let mut cfg = CupsdConfig::defaults();
    cfg.fatal_errors = FatalErrors::NONE;
    let mut diags = Diagnostics::default();
    assert!(read_cupsd_conf(
        &conf_nonfatal[..],
        "nf.conf",
        &mut cfg,
        &mut diags
    ));
    assert!(diags.has_errors());
    assert_eq!(cfg.locations.len(), 1);
    assert_eq!(cfg.locations[0].limit, limit::ALL);
    assert_eq!(cfg.locations[0].auth_level, AuthLevel::Anon);
    let pol = cfg.policies.iter().find(|p| p.name == "p").unwrap();
    assert!(pol.ops.is_empty(), "must not fall back to ANY_OPERATION");
}

#[test]
fn cfg01_unknown_browse_protocol_fails_closed_and_does_not_truncate_under_nonfatal() {
    let conf = br"
BrowseLocalProtocols dnssd ipp
DefaultEncryption Required
<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Order allow,deny
</Location>
";
    // Under default FatalErrors::CONFIG, unknown browse protocol fails read_cupsd_conf immediately.
    let mut cfg_fatal = CupsdConfig::defaults();
    let mut d_fatal = Diagnostics::default();
    assert!(!read_cupsd_conf(
        &conf[..],
        "cupsd.conf",
        &mut cfg_fatal,
        &mut d_fatal
    ));
    assert!(d_fatal.has_errors());

    // Under FatalErrors::NONE, parsing continues (subsequent directives are NOT silently dropped!)
    let mut cfg_nf = CupsdConfig::defaults();
    cfg_nf.fatal_errors = FatalErrors::NONE;
    let mut d_nf = Diagnostics::default();
    assert!(read_cupsd_conf(
        &conf[..],
        "cupsd.conf",
        &mut cfg_nf,
        &mut d_nf
    ));
    assert!(d_nf.has_errors());
    assert_eq!(cfg_nf.default_encryption, Encryption::Required);
    assert!(cfg_nf.locations.iter().any(|l| l.path == "/admin"));

    // Even when cups-files.conf sets `FatalErrors none`, load() treats any Severity::Error as ok == false!
    let dir = std::env::temp_dir().join(format!("pw-cfg01-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let paths = Paths::resolve(Some(&dir));
    std::fs::write(&paths.cups_files_conf, b"FatalErrors none\n").unwrap();
    std::fs::write(&paths.cupsd_conf, conf).unwrap();
    let outcome = load(&paths);
    assert!(!outcome.ok);
    assert!(outcome
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error && d.message.contains("Unknown browse protocol")));
    assert_eq!(
        outcome.config.cupsd.default_encryption,
        Encryption::Required
    );
    assert!(outcome
        .config
        .cupsd
        .locations
        .iter()
        .any(|l| l.path == "/admin"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cfg03_duplicate_location_post_limit_detected_and_audit_inspects_active_block() {
    // Post-<Limit> duplicate `<Location /admin>` (where parent.limit != ALL) AND canonical `/admin/`.
    let conf_post_limit = br"
<Location /admin>
  AuthType Default
  Require user @SYSTEM
  <Limit POST>
    AuthType Default
    Require user @SYSTEM
  </Limit>
</Location>
<Location /admin/>
  Order deny,allow
</Location>
";
    let mut cfg_fatal = CupsdConfig::defaults();
    let mut d_fatal = Diagnostics::default();
    assert!(!read_cupsd_conf(
        &conf_post_limit[..],
        "cupsd.conf",
        &mut cfg_fatal,
        &mut d_fatal
    ));
    assert!(d_fatal
        .entries
        .iter()
        .any(|d| d.severity == Severity::Error && d.message.contains("Duplicate <Location")));

    // Programmatic / non-fatal duplicate: first block open & unencrypted, second block hardened.
    // Because runtime is first-match wins, audit MUST report MISSING_ADMIN_LOCATION_AUTH and ADMIN_PLAINTEXT_REMOTE!
    let conf_open_first = br"
Listen 0.0.0.0:631
<Location /admin>
  Order deny,allow
</Location>
<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
</Location>
";
    let mut cfg_nf = CupsdConfig::defaults();
    cfg_nf.fatal_errors = FatalErrors::NONE;
    let mut d_nf = Diagnostics::default();
    assert!(read_cupsd_conf(
        &conf_open_first[..],
        "cupsd.conf",
        &mut cfg_nf,
        &mut d_nf
    ));
    let report = audit_config(&Config {
        cupsd: cfg_nf,
        files: CupsFilesConfig::defaults(),
    });
    let codes: Vec<&str> = report.findings.iter().map(|f| f.code).collect();
    assert!(codes.contains(&"MISSING_ADMIN_LOCATION_AUTH"));
    assert!(codes.contains(&"ADMIN_PLAINTEXT_REMOTE"));

    // Conversely, first block hardened + second block open -> active block IS hardened!
    let conf_hardened_first = br"
Listen 0.0.0.0:631
<Location /admin>
  AuthType Default
  Require user @SYSTEM
  Encryption Required
  Order allow,deny
</Location>
<Location /admin>
  Order deny,allow
</Location>
";
    let mut cfg_nf2 = CupsdConfig::defaults();
    cfg_nf2.fatal_errors = FatalErrors::NONE;
    let mut d_nf2 = Diagnostics::default();
    assert!(read_cupsd_conf(
        &conf_hardened_first[..],
        "cupsd.conf",
        &mut cfg_nf2,
        &mut d_nf2
    ));
    let report2 = audit_config(&Config {
        cupsd: cfg_nf2,
        files: CupsFilesConfig::defaults(),
    });
    let codes2: Vec<&str> = report2.findings.iter().map(|f| f.code).collect();
    assert!(!codes2.contains(&"MISSING_ADMIN_LOCATION_AUTH"));
    assert!(!codes2.contains(&"ADMIN_PLAINTEXT_REMOTE"));
}

#[test]
fn cfg04_default_encryption_applies_to_policy_limits_and_synthesized_default_policy() {
    let conf = br"
<Policy custom>
  <Limit Print-Job>
    Order deny,allow
  </Limit>
  <Limit Validate-Job>
    Encryption Never
    Order deny,allow
  </Limit>
</Policy>
DefaultEncryption Required
";
    let (cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
    assert!(!diags.has_errors());
    let pol = cfg.policies.iter().find(|p| p.name == "custom").unwrap();
    let print_job = pol
        .ops
        .iter()
        .find(|o| o.op == u32::from(ipp_codec::ops::op::PRINT_JOB))
        .unwrap();
    let validate_job = pol
        .ops
        .iter()
        .find(|o| o.op == u32::from(ipp_codec::ops::op::VALIDATE_JOB))
        .unwrap();
    assert_eq!(print_job.loc.encryption, Encryption::Required);
    assert!(!print_job.loc.explicit_encryption);
    assert_eq!(validate_job.loc.encryption, Encryption::Never);
    assert!(validate_job.loc.explicit_encryption);

    // Synthesized default_policy() in load() and audit_readers() also inherits DefaultEncryption Required!
    let (aud_cfg, rep) = audit_readers(
        b"DefaultEncryption Required\n".as_slice(),
        "cupsd.conf",
        None::<(&[u8], &str)>,
        "/etc/cups",
    );
    assert!(rep.ok);
    let synth = aud_cfg
        .cupsd
        .policies
        .iter()
        .find(|p| p.name == "default")
        .unwrap();
    assert!(synth
        .ops
        .iter()
        .all(|o| o.loc.encryption == Encryption::Required));

    let dir = std::env::temp_dir().join(format!("pw-cfg04-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let paths = Paths::resolve(Some(&dir));
    std::fs::write(&paths.cupsd_conf, b"DefaultEncryption Required\n").unwrap();
    let loaded = load(&paths);
    assert!(loaded.ok);
    let loaded_pol = loaded
        .config
        .cupsd
        .policies
        .iter()
        .find(|p| p.name == "default")
        .unwrap();
    assert!(loaded_pol
        .ops
        .iter()
        .all(|o| o.loc.encryption == Encryption::Required));
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn cfg05_config_file_symlink_and_permission_validation() {
    use std::os::unix::fs::{symlink, PermissionsExt};

    let dir = std::env::temp_dir().join(format!("pw-cfg05-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let paths = Paths::resolve(Some(&dir));

    let real_file = dir.join("real.conf");
    std::fs::write(&real_file, b"LogLevel warn\n").unwrap();
    std::fs::set_permissions(&real_file, std::fs::Permissions::from_mode(0o640)).unwrap();

    // 1. Symlink cupsd.conf rejected by both load() and audit_paths().
    symlink(&real_file, &paths.cupsd_conf).unwrap();
    let sym_load = load(&paths);
    assert!(!sym_load.ok);
    assert!(sym_load
        .diagnostics
        .iter()
        .any(|d| d.message.contains("symbolic link")));
    let (_, sym_audit) = audit_paths(&paths);
    assert!(!sym_audit.ok);
    assert!(sym_audit
        .diagnostics
        .iter()
        .any(|d| d.message.contains("symbolic link")));
    std::fs::remove_file(&paths.cupsd_conf).unwrap();

    // 2. Directory as cupsd.conf rejected as non-regular file.
    std::fs::create_dir(&paths.cupsd_conf).unwrap();
    let dir_load = load(&paths);
    assert!(!dir_load.ok);
    assert!(dir_load
        .diagnostics
        .iter()
        .any(|d| d.message.contains("not a regular file")));
    std::fs::remove_dir(&paths.cupsd_conf).unwrap();

    // 3. Symlink cups-files.conf rejected by both load() and audit_paths().
    std::fs::write(&paths.cupsd_conf, b"LogLevel warn\n").unwrap();
    std::fs::set_permissions(&paths.cupsd_conf, std::fs::Permissions::from_mode(0o640)).unwrap();
    symlink(&real_file, &paths.cups_files_conf).unwrap();
    assert!(!load(&paths).ok);
    assert!(!audit_paths(&paths).1.ok);
    std::fs::remove_file(&paths.cups_files_conf).unwrap();

    // 4. World-writable (0666) cupsd.conf rejected by load() and audit_paths().
    std::fs::set_permissions(&paths.cupsd_conf, std::fs::Permissions::from_mode(0o666)).unwrap();
    let ww_load = load(&paths);
    assert!(!ww_load.ok);
    assert!(ww_load
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error && d.message.contains("world-writable")));
    let (_, ww_audit) = audit_paths(&paths);
    assert!(!ww_audit.ok);

    // 5. Group-writable (0664) non-root cupsd.conf: allowed with warning under default CONFIG,
    //    rejected when cups-files.conf enables `FatalErrors permissions`!
    std::fs::set_permissions(&paths.cupsd_conf, std::fs::Permissions::from_mode(0o664)).unwrap();
    let gw_ok = load(&paths);
    assert!(gw_ok.ok);
    assert!(gw_ok
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Warn && d.message.contains("group-writable")));

    std::fs::write(&paths.cups_files_conf, b"FatalErrors config permissions\n").unwrap();
    std::fs::set_permissions(
        &paths.cups_files_conf,
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    let gw_fatal = load(&paths);
    assert!(!gw_fatal.ok);
    assert!(gw_fatal
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error && d.message.contains("group-writable")));
    assert!(!audit_paths(&paths).1.ok);

    // 6. Group-writable (0664) cups-files.conf that itself sets `FatalErrors permissions` -> rejected on re-check!
    std::fs::set_permissions(&paths.cupsd_conf, std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::set_permissions(
        &paths.cups_files_conf,
        std::fs::Permissions::from_mode(0o664),
    )
    .unwrap();
    assert!(!load(&paths).ok);
    assert!(!audit_paths(&paths).1.ok);

    // 7. Tight 0640 permissions on both -> succeeds cleanly with zero permission warnings!
    std::fs::set_permissions(
        &paths.cups_files_conf,
        std::fs::Permissions::from_mode(0o640),
    )
    .unwrap();
    let clean = load(&paths);
    assert!(clean.ok);
    assert!(!clean
        .diagnostics
        .iter()
        .any(|d| d.message.contains("writable")));
    assert!(audit_paths(&paths).1.ok);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cfg07_moved_directive_redacts_value() {
    let conf = b"SetEnv API_SECRET hunter2-top-secret\nFileDevice No\n";
    let (_cfg, diags) = parse_cupsd_conf(&conf[..], "cupsd.conf");
    let setenv_diag = diags
        .entries
        .iter()
        .find(|d| d.message.contains("Please move \"SetEnv\""))
        .expect("expected moved diagnostic for SetEnv");
    assert!(!setenv_diag.message.contains("API_SECRET"));
    assert!(!setenv_diag.message.contains("hunter2-top-secret"));
}

#[test]
fn ct01_and_ct04_listener_ssl_conflict_and_unix_ssl_rejected() {
    // CT-01: Port + SSLPort conflict in both directions fails under FatalErrors::CONFIG.
    for conf in [
        b"Port 631\nSSLPort 631\n".as_slice(),
        b"SSLPort 631\nPort 631\n".as_slice(),
        b"Listen *:631\nSSLListen *:631\n".as_slice(),
        b"Listen 127.0.0.1:8631\nSSLListen 127.0.0.1:8631\n".as_slice(),
    ] {
        let mut cfg = CupsdConfig::defaults();
        let mut diags = Diagnostics::default();
        assert!(!read_cupsd_conf(conf, "cupsd.conf", &mut cfg, &mut diags));
        assert!(diags
            .entries
            .iter()
            .any(|d| d.severity == Severity::Error && d.message.contains("Conflicting TLS")));
        // Even before abort, the existing listener is upgraded fail-closed to ssl=true.
        assert!(cfg.listeners.iter().any(|l| l.ssl));
    }

    // CT-01 under FatalErrors::NONE: error logged AND existing listener upgraded to ssl=true.
    let mut cfg_nf = CupsdConfig::defaults();
    cfg_nf.fatal_errors = FatalErrors::NONE;
    let mut d_nf = Diagnostics::default();
    assert!(read_cupsd_conf(
        b"Listen 127.0.0.1:8631\nSSLListen 127.0.0.1:8631\n".as_slice(),
        "cupsd.conf",
        &mut cfg_nf,
        &mut d_nf
    ));
    assert!(d_nf.has_errors());
    assert_eq!(cfg_nf.listeners.len(), 1);
    assert!(cfg_nf.listeners[0].ssl);

    // CT-04: SSLListen / SSLPort with Unix socket path is rejected as an error and never added.
    for conf in [
        b"SSLListen /run/cups/cups.sock\n".as_slice(),
        b"SSLPort /tmp/cups.sock\n".as_slice(),
    ] {
        let mut cfg = CupsdConfig::defaults();
        let mut diags = Diagnostics::default();
        assert!(!read_cupsd_conf(conf, "cupsd.conf", &mut cfg, &mut diags));
        assert!(diags.has_errors());
        assert_eq!(cfg.listeners, Vec::<Listener>::new());
    }
}

#[test]
fn ct05_server_keychain_explicit_flag_and_effective_resolution() {
    use std::path::Path;

    let def = CupsFilesConfig::defaults();
    assert!(!def.server_keychain_explicit);
    assert_eq!(
        def.effective_server_keychain(Path::new("/opt/cups")),
        Path::new("/opt/cups/ssl")
    );
    assert_eq!(
        def.effective_server_keychain(Path::new("/etc/cups")),
        Path::new("/etc/cups/ssl")
    );

    // Explicit `ServerKeychain /etc/cups/ssl` with different `ServerRoot /opt/cups` is honored!
    let (explicit_etc, _, diags) = parse_cups_files_conf(
        b"ServerRoot /opt/cups\nServerKeychain /etc/cups/ssl\n".as_slice(),
        "cups-files.conf",
        "/opt/cups",
    );
    assert!(!diags.has_errors());
    assert!(explicit_etc.server_keychain_explicit);
    assert_eq!(
        explicit_etc.effective_server_keychain(Path::new("/opt/cups")),
        Path::new("/etc/cups/ssl")
    );

    // Relative `ServerKeychain custom-ssl` resolves under server_root and sets explicit flag.
    let (rel_kc, _, diags2) = parse_cups_files_conf(
        b"ServerKeychain custom-ssl\n".as_slice(),
        "cups-files.conf",
        "/opt/cups",
    );
    assert!(!diags2.has_errors());
    assert!(rel_kc.server_keychain_explicit);
    assert_eq!(
        rel_kc.effective_server_keychain(Path::new("/opt/cups")),
        Path::new("/opt/cups/custom-ssl")
    );

    // Programmatic override without explicit flag is still respected.
    let mut prog = CupsFilesConfig::defaults();
    prog.server_keychain = Some("/var/lib/custom-ssl".into());
    assert_eq!(
        prog.effective_server_keychain(Path::new("/opt/cups")),
        Path::new("/var/lib/custom-ssl")
    );
}

#[test]
fn sched02_sched08_auth05_and_audit_hardening() {
    // SCHED-02: World-accessible and special mode bits on ConfigFilePerm/LogFilePerm rejected.
    for bad in [
        "ConfigFilePerm 0666\n",
        "ConfigFilePerm 0644\n",
        "ConfigFilePerm 0641\n",
        "ConfigFilePerm 04640\n",
        "LogFilePerm 0644\n",
        "LogFilePerm 0666\n",
        "LogFilePerm 02640\n",
    ] {
        let mut cfg = CupsFilesConfig::defaults();
        let mut fatal = FatalErrors::CONFIG;
        let mut diags = Diagnostics::default();
        assert!(
            !read_cups_files_conf(
                bad.as_bytes(),
                "cups-files.conf",
                &mut cfg,
                "/etc/cups",
                &mut fatal,
                &mut diags,
                &|_| None,
                &|_| None,
            ),
            "expected failure for {bad:?}"
        );
        assert!(diags.has_errors());
        assert_eq!(cfg.config_file_perm, 0o640);
        assert_eq!(cfg.log_file_perm, 0o640);
    }

    // Programmatic world-accessible perm caught by audit_config.
    let mut world_cfg = Config {
        cupsd: CupsdConfig::defaults(),
        files: CupsFilesConfig::defaults(),
    };
    world_cfg.files.config_file_perm = 0o644;
    let mut inert_loc = Location::new("/inert");
    inert_loc
        .deny
        .push(HostMask::parse_one("evil.example.com").unwrap());
    world_cfg.cupsd.locations.push(inert_loc);
    let rep = audit_config(&world_cfg);
    assert!(rep
        .findings
        .iter()
        .any(|f| f.code == "WORLD_ACCESSIBLE_FILE_PERM" && f.severity == AuditSeverity::High));
    assert!(rep
        .findings
        .iter()
        .any(|f| f.code == "INERT_HOSTNAME_ACL" && f.severity == AuditSeverity::Warning));

    // SCHED-08: Newly prohibited credential/TLS/CUPS env variables blocked in both PassEnv and SetEnv.
    for var in [
        "KRB5CCNAME",
        "krb5ccname",
        "KRB5_KTNAME",
        "SSLKEYLOGFILE",
        "sslkeylogfile",
        "SSH_AUTH_SOCK",
        "CUPS_SERVER",
        "CUPS_ENCRYPTION",
    ] {
        assert!(is_prohibited_env(var), "{var} must be prohibited");
        let pass_conf = format!("PassEnv {var}\n");
        let mut c1 = CupsFilesConfig::defaults();
        let mut f1 = FatalErrors::CONFIG;
        let mut d1 = Diagnostics::default();
        assert!(!read_cups_files_conf(
            pass_conf.as_bytes(),
            "f",
            &mut c1,
            "/etc/cups",
            &mut f1,
            &mut d1,
            &|_| None,
            &|_| None,
        ));
        assert_eq!(c1.pass_env, Vec::<String>::new());

        let set_conf = format!("SetEnv {var} evil\n");
        let mut c2 = CupsFilesConfig::defaults();
        let mut f2 = FatalErrors::CONFIG;
        let mut d2 = Diagnostics::default();
        assert!(!read_cups_files_conf(
            set_conf.as_bytes(),
            "f",
            &mut c2,
            "/etc/cups",
            &mut f2,
            &mut d2,
            &|_| None,
            &|_| None,
        ));
        assert_eq!(c2.set_env, Vec::<(String, String)>::new());
    }

    // AUTH-05: Bounded default MaxClientsPerHost (32) with explicit override still supported.
    let def_cupsd = CupsdConfig::defaults();
    assert_eq!(def_cupsd.max_clients, 100);
    assert_eq!(def_cupsd.max_clients_per_host, 32);
    let (override_zero, d_zero) = parse_cupsd_conf(b"MaxClientsPerHost 0\n".as_slice(), "x");
    assert!(!d_zero.has_errors());
    assert_eq!(override_zero.max_clients_per_host, 0);
}
