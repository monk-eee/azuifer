//! Azurite drop-in CLI and environment compatibility (ADR-0061).
//!
//! Translates `AZURITE_ACCOUNTS` and `azuifer azurite ...` flags onto Azuifer's
//! typed [`Options`] without weakening bare `azuifer serve` security defaults.

use crate::config::{Options, ServiceHosts};
use anyhow::{Context as _, Result, bail, ensure};
use azuifer_core::compat;
use azuifer_core::oauth;
use clap::{ArgAction, CommandFactory as _, FromArgMatches as _, Parser};
use std::{
    collections::HashSet,
    ffi::{OsStr, OsString},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
};

const MIB_F64: f64 = (1024 * 1024) as f64;

/// Which Azurite drop-in subcommand was invoked (ADR-0061).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AzuriteMode {
    All,
    Blob,
    Queue,
    Table,
}

impl AzuriteMode {
    pub(crate) fn from_subcommand(arg: &OsStr) -> Option<Self> {
        match arg.to_str()? {
            "azurite" => Some(Self::All),
            "azurite-blob" => Some(Self::Blob),
            "azurite-queue" => Some(Self::Queue),
            "azurite-table" => Some(Self::Table),
            _ => None,
        }
    }

    pub(crate) fn command_name(self) -> &'static str {
        match self {
            Self::All => "azuifer azurite",
            Self::Blob => "azuifer azurite-blob",
            Self::Queue => "azuifer azurite-queue",
            Self::Table => "azuifer azurite-table",
        }
    }

    fn about(self) -> &'static str {
        match self {
            Self::All => {
                "Run Azuifer with Azurite-compatible CLI flags (Blob, Queue, and Table; add --with-dfs and --with-files for Data Lake and Files)"
            }
            Self::Blob => "Run Blob only with Azurite-compatible CLI flags",
            Self::Queue => "Run Queue only with Azurite-compatible CLI flags",
            Self::Table => "Run Table only with Azurite-compatible CLI flags",
        }
    }
}

/// Parsed Azurite drop-in command line (`azuifer azurite[-blob|-queue|-table] ...`).
#[derive(Debug, Parser)]
#[command(
    name = "azuifer azurite",
    version,
    disable_version_flag = true,
    about = "Run Azuifer with Azurite-compatible CLI flags (Blob, Queue, and Table; add --with-dfs and --with-files for Data Lake and Files)"
)]
pub(crate) struct AzuriteCli {
    /// Print version.
    #[arg(short = 'v', long = "version", action = ArgAction::Version)]
    _version: Option<bool>,
    /// Blob service listening IP address or `localhost` (default: 127.0.0.1).
    #[arg(long = "blobHost")]
    blob_host: Option<String>,
    /// Blob service listening port (`0` selects an ephemeral port; default: 10000).
    #[arg(long = "blobPort")]
    blob_port: Option<u16>,
    /// Queue service listening IP address or `localhost` (default: 127.0.0.1).
    #[arg(long = "queueHost")]
    queue_host: Option<String>,
    /// Queue service listening port (`0` selects an ephemeral port; default: 10001).
    #[arg(long = "queuePort")]
    queue_port: Option<u16>,
    /// Table service listening IP address or `localhost` (default: 127.0.0.1).
    #[arg(long = "tableHost")]
    table_host: Option<String>,
    /// Table service listening port (`0` selects an ephemeral port; default: 10002).
    #[arg(long = "tablePort")]
    table_port: Option<u16>,
    /// Also run the Data Lake (DFS) service, which Azurite does not have (default port 10003).
    #[arg(long = "with-dfs")]
    with_dfs: bool,
    /// Data Lake listening IP address or `localhost` (default: the `--blobHost` value).
    #[arg(long = "dfsHost")]
    dfs_host: Option<String>,
    /// Data Lake listening port (`0` selects an ephemeral port; default: 10003).
    #[arg(long = "dfsPort")]
    dfs_port: Option<u16>,
    /// Also run the Azure Files service, which Azurite does not have (default port 10004).
    #[arg(long = "with-files")]
    with_files: bool,
    /// Files listening IP address or `localhost` (default: the `--blobHost` value).
    #[arg(long = "filesHost")]
    files_host: Option<String>,
    /// Files listening port (`0` selects an ephemeral port; default: 10004).
    #[arg(long = "filesPort")]
    files_port: Option<u16>,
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
    debug: Option<OsString>,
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
    Ok(Some(parsed))
}

/// Parses `azuifer azurite[-blob|-queue|-table] ...` arguments starting with the subcommand name.
pub(crate) fn parse_cli(
    mode: AzuriteMode,
    args: impl IntoIterator<Item = OsString>,
) -> Result<AzuriteCli> {
    let matches = AzuriteCli::command()
        .name(mode.command_name())
        .about(mode.about())
        .get_matches_from(args);
    AzuriteCli::from_arg_matches(&matches).map_err(Into::into)
}

fn non_empty_env<F>(get_env: &mut F, name: &str) -> Result<Option<String>>
where
    F: FnMut(&str) -> Result<Option<String>>,
{
    Ok(get_env(name)?.filter(|value| !value.trim().is_empty()))
}

/// The comma-separated names in an environment variable.
fn names_env<F>(get_env: &mut F, name: &str) -> Result<Vec<String>>
where
    F: FnMut(&str) -> Result<Option<String>>,
{
    let names = non_empty_env(get_env, name)?;
    Ok(names
        .iter()
        .flat_map(|names| names.split(','))
        .map(str::to_owned)
        .collect())
}

fn bool_env<F>(get_env: &mut F, name: &str) -> Result<Option<bool>>
where
    F: FnMut(&str) -> Result<Option<String>>,
{
    non_empty_env(get_env, name)?
        .map(|value| {
            value
                .trim()
                .parse()
                .with_context(|| format!("{name} must be `true` or `false`"))
        })
        .transpose()
}

impl AzuriteCli {
    /// Translates Azurite CLI flags into Azuifer [`Options`] and validates
    /// Azurite-specific flag constraints for `mode`.
    pub(crate) fn into_options_for(self, mode: AzuriteMode) -> Result<(Options, bool)> {
        self.into_options_with_env(mode, env_value)
    }

    fn into_options_with_env<F>(self, mode: AzuriteMode, mut get_env: F) -> Result<(Options, bool)>
    where
        F: FnMut(&str) -> Result<Option<String>>,
    {
        if non_empty_env(&mut get_env, "AZURITE_DB")?.is_some() {
            bail!(
                "AZURITE_DB is not supported; Azuifer stores state in its built-in SQLite or in-memory store"
            );
        }
        check_mode_flags(mode, &self)?;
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

        let blob_ip = parse_azurite_host(
            self.blob_host.as_deref().unwrap_or("127.0.0.1"),
            "--blobHost",
        )?;
        let queue_ip = parse_azurite_host(
            self.queue_host.as_deref().unwrap_or("127.0.0.1"),
            "--queueHost",
        )?;
        let table_ip = parse_azurite_host(
            self.table_host.as_deref().unwrap_or("127.0.0.1"),
            "--tableHost",
        )?;
        let blob_default = self.blob_host.as_deref().unwrap_or("127.0.0.1");
        let dfs_ip = self
            .with_dfs
            .then(|| {
                parse_azurite_host(
                    self.dfs_host.as_deref().unwrap_or(blob_default),
                    "--dfsHost",
                )
            })
            .transpose()?;
        let files_ip = self
            .with_files
            .then(|| {
                parse_azurite_host(
                    self.files_host.as_deref().unwrap_or(blob_default),
                    "--filesHost",
                )
            })
            .transpose()?;
        let blob_port = self.blob_port.unwrap_or(10000);
        let queue_port = self.queue_port.unwrap_or(10001);
        let table_port = self.table_port.unwrap_or(10002);

        let (primary_ip, ephemeral_primary, all_ipv6, services) = match mode {
            AzuriteMode::All => (
                blob_ip,
                blob_port == 0,
                blob_ip.is_ipv6()
                    && queue_ip.is_ipv6()
                    && table_ip.is_ipv6()
                    && dfs_ip.is_none_or(|ip| ip.is_ipv6())
                    && files_ip.is_none_or(|ip| ip.is_ipv6()),
                with_extensions(
                    non_empty_env(&mut get_env, "AZUIFER_SERVICES")?
                        .unwrap_or_else(|| "blob,queue,table".to_owned()),
                    self.with_dfs,
                    self.with_files,
                ),
            ),
            AzuriteMode::Blob => (
                blob_ip,
                blob_port == 0,
                blob_ip.is_ipv6(),
                "blob".to_owned(),
            ),
            AzuriteMode::Queue => (
                queue_ip,
                queue_port == 0,
                queue_ip.is_ipv6(),
                "queue".to_owned(),
            ),
            AzuriteMode::Table => (
                table_ip,
                table_port == 0,
                table_ip.is_ipv6(),
                "table".to_owned(),
            ),
        };
        let admin_ip = if all_ipv6 {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };

        let mut options = Options::default();
        options.config = non_empty_env(&mut get_env, "AZUIFER_CONFIG")?.map(PathBuf::from);
        options.bind = Some(primary_ip);
        options.port = Some(blob_port);
        options.queue_port = Some(queue_port);
        options.table_port = Some(table_port);
        // Left unset, an extension service takes its default port (10003, 10004), or an
        // ephemeral one when `--blobPort 0` asked for ephemeral ports.
        options.dfs_port = self.dfs_port;
        options.file_port = self.files_port;
        options.admin_port = match non_empty_env(&mut get_env, "AZUIFER_ADMIN_PORT")? {
            Some(raw) => Some(
                raw.trim()
                    .parse::<u16>()
                    .context("AZUIFER_ADMIN_PORT must be a valid TCP port")?,
            ),
            None => Some(if ephemeral_primary { 0 } else { 10005 }),
        };
        options.services = Some(services);
        options.service_hosts = ServiceHosts {
            blob: Some(blob_ip),
            queue: Some(queue_ip),
            table: Some(table_ip),
            dfs: dfs_ip,
            file: files_ip,
            admin: Some(admin_ip),
        };
        options.in_memory = Some(self.in_memory_persistence);
        options.location = if self.in_memory_persistence {
            None
        } else {
            self.location
                .or(non_empty_env(&mut get_env, "AZUIFER_LOCATION")?.map(PathBuf::from))
        };
        options.memory_limit = memory_limit;
        options.skip_api_version_check = Some(self.skip_api_version_check);
        if self.loose {
            options.compatibility_mode = Some(compat::Mode::Lenient);
        }
        options.compatibility_allow = non_empty_env(&mut get_env, "AZUIFER_COMPATIBILITY_ALLOW")?;
        options.hns_accounts = non_empty_env(&mut get_env, "AZUIFER_HNS_ACCOUNTS")?;
        options.versioning_accounts = non_empty_env(&mut get_env, "AZUIFER_VERSIONING_ACCOUNTS")?;
        options.allow_host = names_env(&mut get_env, "AZUIFER_ALLOW_HOST")?;
        options.allow_admin_host = names_env(&mut get_env, "AZUIFER_ALLOW_ADMIN_HOST")?;
        options.admin_reset = bool_env(&mut get_env, "AZUIFER_ADMIN_RESET")?;
        options.disable_product_style_url = self.disable_product_style_url;
        // Explicit `azuifer azurite` drop-in invocation opts into the public dev key on
        // container bridges (`0.0.0.0`), emitting a startup warning log (ADR-0061).
        options.allow_dev_key_on_bind = Some(true);

        options.telemetry.silent = self.silent;
        options.telemetry.prometheus = bool_env(&mut get_env, "AZUIFER_PROMETHEUS")?;
        if let Some(debug_path) = self.debug {
            options.telemetry.debug = true;
            if !debug_path.is_empty() {
                options.telemetry.log_file = Some(PathBuf::from(debug_path));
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

/// Adds `dfs` and `file` to the service list for `--with-dfs` and `--with-files`.
fn with_extensions(mut services: String, dfs: bool, files: bool) -> String {
    for (wanted, name) in [(dfs, "dfs"), (files, "file")] {
        if wanted && !services.split(',').any(|service| service.trim() == name) {
            services.push(',');
            services.push_str(name);
        }
    }
    services
}

fn check_mode_flags(mode: AzuriteMode, cli: &AzuriteCli) -> Result<()> {
    let extensions: &[(&str, bool)] = &[
        ("--with-dfs", cli.with_dfs),
        ("--dfsHost", cli.dfs_host.is_some()),
        ("--dfsPort", cli.dfs_port.is_some()),
        ("--with-files", cli.with_files),
        ("--filesHost", cli.files_host.is_some()),
        ("--filesPort", cli.files_port.is_some()),
    ];
    if mode != AzuriteMode::All {
        for &(flag, present) in extensions {
            ensure!(
                !present,
                "{flag} is only valid with `azuifer azurite`, which runs the extra services next to Blob, Queue, and Table"
            );
        }
    }
    for (flag, option, requires) in [
        (
            "--dfsHost",
            cli.dfs_host.is_some(),
            ("--with-dfs", cli.with_dfs),
        ),
        (
            "--dfsPort",
            cli.dfs_port.is_some(),
            ("--with-dfs", cli.with_dfs),
        ),
        (
            "--filesHost",
            cli.files_host.is_some(),
            ("--with-files", cli.with_files),
        ),
        (
            "--filesPort",
            cli.files_port.is_some(),
            ("--with-files", cli.with_files),
        ),
    ] {
        ensure!(!option || requires.1, "{flag} requires {}", requires.0);
    }
    let disallowed: &[(&str, bool)] = match mode {
        AzuriteMode::All => &[],
        AzuriteMode::Blob => &[
            ("--queueHost", cli.queue_host.is_some()),
            ("--queuePort", cli.queue_port.is_some()),
            ("--tableHost", cli.table_host.is_some()),
            ("--tablePort", cli.table_port.is_some()),
        ],
        AzuriteMode::Queue => &[
            ("--blobHost", cli.blob_host.is_some()),
            ("--blobPort", cli.blob_port.is_some()),
            ("--tableHost", cli.table_host.is_some()),
            ("--tablePort", cli.table_port.is_some()),
        ],
        AzuriteMode::Table => &[
            ("--blobHost", cli.blob_host.is_some()),
            ("--blobPort", cli.blob_port.is_some()),
            ("--queueHost", cli.queue_host.is_some()),
            ("--queuePort", cli.queue_port.is_some()),
        ],
    };
    for &(flag, present) in disallowed {
        ensure!(
            !present,
            "{flag} is not valid with `{}`",
            mode.command_name()
        );
    }
    Ok(())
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
        bytes >= 1.0,
        "--extentMemoryLimit must be at least one byte"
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
mod tests;
