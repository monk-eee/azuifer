//! Azurite drop-in CLI and environment compatibility (ADR-0061).
//!
//! Translates `AZURITE_ACCOUNTS` and `azuifer azurite ...` flags onto Azuifer's
//! typed [`Options`] without weakening bare `azuifer serve` security defaults.

use crate::{
    compat,
    config::{Options, ServiceHosts},
    oauth,
};
use anyhow::{Context as _, Result, bail, ensure};
use clap::{ArgAction, Parser};
use std::{
    collections::HashSet,
    ffi::OsString,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};

const MIB_F64: f64 = (1024 * 1024) as f64;
const MAX_MEMORY_LIMIT_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Parsed Azurite drop-in command line (`azuifer azurite ...`).
#[derive(Debug, Parser)]
#[command(
    name = "azuifer azurite",
    version,
    disable_version_flag = true,
    about = "Run Azuifer with Azurite-compatible CLI flags (Blob, Queue, and Table)"
)]
pub(crate) struct AzuriteCli {
    /// Print version.
    #[arg(short = 'v', long = "version", action = ArgAction::Version)]
    _version: Option<bool>,
    /// Blob service listening IP address or `localhost`.
    #[arg(long = "blobHost", default_value = "127.0.0.1")]
    blob_host: String,
    /// Blob service listening port (`0` selects an ephemeral port).
    #[arg(long = "blobPort", default_value_t = 10000)]
    blob_port: u16,
    /// Queue service listening IP address or `localhost`.
    #[arg(long = "queueHost", default_value = "127.0.0.1")]
    queue_host: String,
    /// Queue service listening port (`0` selects an ephemeral port).
    #[arg(long = "queuePort", default_value_t = 10001)]
    queue_port: u16,
    /// Table service listening IP address or `localhost`.
    #[arg(long = "tableHost", default_value = "127.0.0.1")]
    table_host: String,
    /// Table service listening port (`0` selects an ephemeral port).
    #[arg(long = "tablePort", default_value_t = 10002)]
    table_port: u16,
    /// Workspace location path for persistent SQLite and extent storage.
    #[arg(short = 'l', long = "location")]
    location: Option<PathBuf>,
    /// Store all data in memory instead of on disk.
    #[arg(long = "inMemoryPersistence")]
    in_memory_persistence: bool,
    /// In-memory content limit in megabytes (requires `--inMemoryPersistence`).
    #[arg(long = "extentMemoryLimit", value_name = "MEGABYTES")]
    extent_memory_limit: Option<f64>,
    /// Enable Azuifer lenient compatibility mode (ignores only listed non-semantic headers).
    #[arg(short = 'L', long = "loose")]
    loose: bool,
    /// Skip checking requested `x-ms-version` headers against supported baselines.
    #[arg(long = "skipApiVersionCheck")]
    skip_api_version_check: bool,
    /// Disable INFO request access logs (keeps startup warnings and errors).
    #[arg(short = 's', long = "silent")]
    silent: bool,
    /// Enable DEBUG logging, optionally writing logs to the given file path.
    #[arg(
        short = 'd',
        long = "debug",
        value_name = "PATH",
        num_args = 0..=1,
        default_missing_value = ""
    )]
    debug: Option<PathBuf>,
    /// Enable OAuth authentication (`basic` only; requires `--cert` and loopback binding).
    #[arg(long = "oauth")]
    oauth: Option<String>,
    /// Path to a PEM certificate chain (with `--key`) or PKCS#12 PFX file (with `--pwd`).
    #[arg(long = "cert")]
    cert: Option<PathBuf>,
    /// Path to a PEM private key (requires `--cert`).
    #[arg(long = "key")]
    key: Option<PathBuf>,
    /// Password for a PKCS#12 PFX `--cert` file.
    #[arg(long = "pwd")]
    pwd: Option<String>,
    /// Always parse the storage account name from the URI path rather than the host name.
    #[arg(long = "disableProductStyleUrl")]
    disable_product_style_url: bool,
    /// Accepted for Azurite CLI compatibility; Azuifer never collects telemetry by default.
    #[arg(long = "disableTelemetry")]
    _disable_telemetry: bool,
    /// Gracefully stop when the supervising process closes standard input.
    #[arg(long = "shutdown-on-stdin-eof", hide = true)]
    pub(crate) shutdown_on_stdin_eof: bool,
}

/// One `(account_name, keys)` entry parsed from `AZURITE_ACCOUNTS`.
pub(crate) type AzuriteAccount = (String, Vec<String>);

/// Parses `AZURITE_ACCOUNTS` (`account1:key1[:key2];account2:key1[:key2]`).
///
/// Returns `Ok(None)` when `raw` is empty or whitespace-only. Never includes key
/// material in error diagnostics.
pub(crate) fn parse_azurite_accounts(raw: &str) -> Result<Option<Vec<AzuriteAccount>>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let body = trimmed.strip_suffix(';').unwrap_or(trimmed);
    let mut seen = HashSet::new();
    let mut parsed = Vec::new();
    for (idx, segment) in body.split(';').enumerate() {
        let segment = segment.trim();
        ensure!(
            !segment.is_empty(),
            "AZURITE_ACCOUNTS entry {} is empty",
            idx + 1
        );
        let parts: Vec<&str> = segment.split(':').map(str::trim).collect();
        ensure!(
            matches!(parts.len(), 2 | 3),
            "AZURITE_ACCOUNTS entry {} must have the form `account:key1[:key2]`",
            idx + 1
        );
        let name = parts[0];
        ensure!(
            !name.is_empty(),
            "AZURITE_ACCOUNTS entry {} is missing an account name",
            idx + 1
        );
        ensure!(
            seen.insert(name.to_owned()),
            "duplicate account `{name}` in AZURITE_ACCOUNTS"
        );
        let mut keys = Vec::with_capacity(parts.len() - 1);
        for (key_idx, key) in parts[1..].iter().enumerate() {
            ensure!(
                !key.is_empty(),
                "AZURITE_ACCOUNTS account `{name}` key {} must not be empty",
                key_idx + 1
            );
            keys.push((*key).to_owned());
        }
        parsed.push((name.to_owned(), keys));
    }
    ensure!(
        !parsed.is_empty(),
        "AZURITE_ACCOUNTS must list at least one account"
    );
    Ok(Some(parsed))
}

/// Parses `azuifer azurite ...` arguments starting after the binary name.
pub(crate) fn parse_cli(args: impl IntoIterator<Item = OsString>) -> AzuriteCli {
    AzuriteCli::parse_from(args)
}

impl AzuriteCli {
    /// Translates Azurite CLI flags into Azuifer [`Options`] and validates
    /// Azurite-specific flag constraints.
    pub(crate) fn into_options(self) -> Result<(Options, bool)> {
        self.into_options_with_env(env_value)
    }

    fn into_options_with_env<F>(self, mut get_env: F) -> Result<(Options, bool)>
    where
        F: FnMut(&str) -> Result<Option<String>>,
    {
        if get_env("AZURITE_DB")?.is_some_and(|v| !v.trim().is_empty()) {
            bail!(
                "AZURITE_DB is not supported; Azuifer stores state in its built-in SQLite or in-memory store"
            );
        }
        ensure!(
            !(self.in_memory_persistence && self.location.is_some()),
            "--inMemoryPersistence cannot be combined with --location"
        );
        let memory_limit = match self.extent_memory_limit {
            Some(mb) => {
                ensure!(
                    self.in_memory_persistence,
                    "--extentMemoryLimit requires --inMemoryPersistence"
                );
                Some(megabytes_to_bytes(mb)?)
            }
            None => None,
        };

        let blob_ip = parse_azurite_host(&self.blob_host, "--blobHost")?;
        let queue_ip = parse_azurite_host(&self.queue_host, "--queueHost")?;
        let table_ip = parse_azurite_host(&self.table_host, "--tableHost")?;
        let admin_ip = if blob_ip.is_ipv6() && queue_ip.is_ipv6() && table_ip.is_ipv6() {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };

        let mut options = Options::default();
        options.config = get_env("AZUIFER_CONFIG")?.map(PathBuf::from);
        options.bind = Some(blob_ip);
        options.port = Some(self.blob_port);
        options.queue_port = Some(self.queue_port);
        options.table_port = Some(self.table_port);
        options.admin_port = match get_env("AZUIFER_ADMIN_PORT")? {
            Some(raw) => Some(
                raw.parse::<u16>()
                    .context("AZUIFER_ADMIN_PORT must be a valid TCP port")?,
            ),
            None => Some(if self.blob_port == 0 { 0 } else { 10005 }),
        };
        options.services =
            Some(get_env("AZUIFER_SERVICES")?.unwrap_or_else(|| "blob,queue,table".to_owned()));
        options.service_hosts = ServiceHosts {
            blob: Some(blob_ip),
            queue: Some(queue_ip),
            table: Some(table_ip),
            admin: Some(admin_ip),
        };
        options.in_memory = Some(self.in_memory_persistence);
        options.location = if self.in_memory_persistence {
            None
        } else {
            self.location
                .or(get_env("AZUIFER_LOCATION")?.map(PathBuf::from))
        };
        options.memory_limit = memory_limit;
        options.skip_api_version_check = Some(self.skip_api_version_check);
        if self.loose {
            options.compatibility_mode = Some(compat::Mode::Lenient);
        }
        options.compatibility_allow = get_env("AZUIFER_COMPATIBILITY_ALLOW")?;
        options.hns_accounts = get_env("AZUIFER_HNS_ACCOUNTS")?;
        options.versioning_accounts = get_env("AZUIFER_VERSIONING_ACCOUNTS")?;
        options.disable_product_style_url = self.disable_product_style_url;
        // Explicit `azuifer azurite` drop-in invocation opts into the public dev key on
        // container bridges (`0.0.0.0`), emitting a startup warning log (ADR-0061).
        options.allow_dev_key_on_bind = Some(true);

        options.telemetry.silent = self.silent;
        if let Some(debug_path) = self.debug {
            options.telemetry.debug = true;
            if !debug_path.as_os_str().is_empty() {
                options.telemetry.log_file = Some(debug_path);
            }
        }

        apply_tls_and_oauth(
            &mut options,
            self.cert,
            self.key,
            self.pwd,
            self.oauth.as_deref(),
        )?;

        Ok((options, self.shutdown_on_stdin_eof))
    }
}

fn apply_tls_and_oauth(
    options: &mut Options,
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    pwd: Option<String>,
    oauth_arg: Option<&str>,
) -> Result<()> {
    ensure!(
        !(key.is_some() && pwd.is_some()),
        "--key (PEM) and --pwd (PFX) cannot be used together"
    );
    ensure!(key.is_none() || cert.is_some(), "--key requires --cert");
    ensure!(pwd.is_none() || cert.is_some(), "--pwd requires --cert");

    let has_tls = if let Some(cert_path) = cert {
        if let Some(key_path) = key {
            options.tls.cert = Some(cert_path);
            options.tls.key = Some(key_path);
        } else if pwd.is_some() || is_pfx_path(&cert_path) {
            options.tls.pfx = Some(cert_path);
            options.tls.pfx_password = pwd;
        } else {
            bail!(
                "PEM --cert requires --key; for a PKCS#12 file use a .pfx/.p12 path or pass --pwd"
            );
        }
        true
    } else {
        false
    };

    if let Some(level) = oauth_arg {
        ensure!(
            level.eq_ignore_ascii_case("basic"),
            "unsupported --oauth level `{level}`; Azurite compatibility mode supports `--oauth basic`"
        );
        ensure!(has_tls, "--oauth requires HTTPS (--cert)");
        options.oauth.mode = Some(oauth::Mode::Basic);
    }
    Ok(())
}

fn is_pfx_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pfx") || ext.eq_ignore_ascii_case("p12"))
}

fn parse_azurite_host(raw: &str, flag: &str) -> Result<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    trimmed
        .parse::<IpAddr>()
        .with_context(|| format!("{flag} must be an IP address or `localhost` (got `{trimmed}`)"))
}

fn megabytes_to_bytes(mb: f64) -> Result<u64> {
    ensure!(
        mb.is_finite() && mb > 0.0,
        "--extentMemoryLimit must be a positive number of megabytes"
    );
    let bytes = (mb * MIB_F64).round();
    ensure!(
        bytes >= 1.0 && bytes <= MAX_MEMORY_LIMIT_BYTES as f64,
        "--extentMemoryLimit must be between 1 byte and 16384 MiB"
    );
    Ok(bytes as u64)
}

fn env_value(name: &str) -> Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} must be UTF-8"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, Service};
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    fn synthetic_key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn parse(args: &[&str]) -> AzuriteCli {
        let mut full = vec![OsString::from("azuifer azurite")];
        full.extend(args.iter().map(OsString::from));
        AzuriteCli::try_parse_from(full).unwrap()
    }

    fn no_env(_: &str) -> Result<Option<String>> {
        Ok(None)
    }

    #[test]
    fn azurite_accounts_parses_single_multiple_and_secondary_keys() {
        let (k1, k2, k3) = (synthetic_key(1), synthetic_key(2), synthetic_key(3));
        assert_eq!(parse_azurite_accounts("").unwrap(), None);
        assert_eq!(parse_azurite_accounts("   ").unwrap(), None);

        let single = parse_azurite_accounts(&format!("acct1:{k1}"))
            .unwrap()
            .unwrap();
        assert_eq!(single, vec![("acct1".into(), vec![k1.clone()])]);

        let multi = parse_azurite_accounts(&format!("acct1:{k1}:{k2};acct2:{k3};"))
            .unwrap()
            .unwrap();
        assert_eq!(
            multi,
            vec![("acct1".into(), vec![k1, k2]), ("acct2".into(), vec![k3]),]
        );
    }

    #[test]
    fn azurite_accounts_rejects_malformed_and_duplicate_entries_without_leaking_keys() {
        let secret = "c2VjcmV0X21hdGVyaWFsX3Nob3VsZF9ub3RfbGVhaw==";
        for bad in [
            "acct1".to_owned(),
            format!("acct1:{secret}:k2:k3"),
            format!(":{secret}"),
            "acct1:".to_owned(),
            format!("acct1:{secret}:"),
            format!(";acct1:{secret}"),
            format!("acct1:{secret};;acct2:{secret}"),
            format!("acct1:{secret};acct1:{secret}"),
        ] {
            let err = format!("{:#}", parse_azurite_accounts(&bad).unwrap_err());
            assert!(
                !err.contains(secret),
                "error for `{bad}` leaked key material: {err}"
            );
        }
    }

    #[test]
    fn azurite_cli_maps_aspire_and_testcontainers_flags_to_config() {
        let cli = parse(&[
            "--blobHost",
            "0.0.0.0",
            "--blobPort",
            "11000",
            "--queueHost",
            "0.0.0.0",
            "--queuePort",
            "11001",
            "--tableHost",
            "localhost",
            "--tablePort",
            "11002",
            "--inMemoryPersistence",
            "--extentMemoryLimit",
            "128",
            "--loose",
            "--skipApiVersionCheck",
            "--silent",
            "--disableProductStyleUrl",
            "--disableTelemetry",
        ]);
        let (options, shutdown) = cli.into_options_with_env(no_env).unwrap();
        assert!(!shutdown);
        let config = Config::load_without_env_accounts(options).unwrap();
        assert_eq!(config.blob.to_string(), "0.0.0.0:11000");
        assert_eq!(config.queue.to_string(), "0.0.0.0:11001");
        assert_eq!(config.table.to_string(), "127.0.0.1:11002");
        assert_eq!(config.admin.to_string(), "127.0.0.1:10005");
        assert_eq!(config.location, None);
        assert_eq!(config.memory_limit, 128 * 1024 * 1024);
        assert!(config.disable_product_style_url);
        assert!(config.dev_key_on_non_loopback);
        assert_eq!(
            config.services.iter().copied().collect::<Vec<_>>(),
            vec![Service::Blob, Service::Queue, Service::Table]
        );
        assert_eq!(
            config.telemetry.level_filter(),
            tracing_subscriber::filter::LevelFilter::WARN
        );
    }

    #[test]
    fn azurite_cli_enforces_flag_conflicts_and_security_boundaries() {
        let refused = |args: &[&str]| {
            parse(args)
                .into_options_with_env(no_env)
                .err()
                .expect("expected refusal")
                .to_string()
        };

        // --inMemoryPersistence + --location rejected.
        let err = refused(&["--inMemoryPersistence", "-l", "/tmp/data"]);
        assert!(err.contains("--location"), "{err}");

        // --extentMemoryLimit without --inMemoryPersistence rejected.
        let err = refused(&["--extentMemoryLimit", "64"]);
        assert!(err.contains("--inMemoryPersistence"), "{err}");

        // --oauth without --cert rejected.
        let err = refused(&["--oauth", "basic"]);
        assert!(err.contains("--cert"), "{err}");

        // Unsupported --oauth value rejected.
        let err = refused(&["--oauth", "strict"]);
        assert!(err.contains("unsupported --oauth"), "{err}");

        // --key and --pwd together rejected without printing the password.
        let secret = "super-secret-pfx-pass";
        let err = refused(&["--cert", "a.pfx", "--key", "a.key", "--pwd", secret]);
        assert!(!err.contains(secret), "{err}");

        // AZURITE_DB rejected cleanly.
        let err = parse(&[])
            .into_options_with_env(|name| {
                Ok((name == "AZURITE_DB").then(|| "mssql://host/db".to_owned()))
            })
            .err()
            .expect("expected refusal")
            .to_string();
        assert!(err.contains("AZURITE_DB"), "{err}");

        // Unknown flags rejected by clap.
        assert!(AzuriteCli::try_parse_from(["azuifer azurite", "--bogusFlag"]).is_err());
    }

    #[test]
    fn azurite_cli_maps_debug_log_and_short_flags() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("debug.log");
        let (options, _) = parse(&[
            "-L",
            "-s",
            "-d",
            log_path.to_str().unwrap(),
            "-l",
            dir.path().to_str().unwrap(),
            "--blobPort",
            "0",
            "--queuePort",
            "0",
            "--tablePort",
            "0",
        ])
        .into_options_with_env(no_env)
        .unwrap();
        let config = Config::load_without_env_accounts(options).unwrap();
        assert_eq!(
            config.admin.port(),
            0,
            "ephemeral blobPort makes admin ephemeral too"
        );
        assert_eq!(
            config.telemetry.level_filter(),
            tracing_subscriber::filter::LevelFilter::DEBUG
        );
        assert_eq!(config.location.as_deref(), Some(dir.path()));
    }
}
