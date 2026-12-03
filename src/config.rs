use crate::telemetry;
use anyhow::{Context as _, Result, bail, ensure};
use azuifer_core::domain::{AccountName, ApiVersion};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::Args;
use serde::Deserialize;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

mod file;
use file::read_file;
mod service;
pub(crate) use service::Service;
use service::check_service_limits;

const DEV_ACCOUNT: &str = "devstoreaccount1";
// Public emulator interoperability fixture, never permitted on a non-loopback bind.
const PUBLIC_DEV_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
const MIB: u64 = 1024 * 1024;
pub(crate) const CONFORMANCE: &str = include_str!("../specs/conformance/blob.json");

/// Per-service bind host overrides used by `azuifer azurite` (ADR-0061).
#[derive(Default)]
pub(crate) struct ServiceHosts {
    pub(crate) blob: Option<IpAddr>,
    pub(crate) queue: Option<IpAddr>,
    pub(crate) table: Option<IpAddr>,
    pub(crate) admin: Option<IpAddr>,
}

#[derive(Args, Default)]
pub struct Options {
    #[arg(long, env = "AZUIFER_CONFIG", global = true)]
    pub(crate) config: Option<PathBuf>,
    #[arg(long, env = "AZUIFER_BIND", global = true)]
    pub(crate) bind: Option<IpAddr>,
    #[arg(long, env = "AZUIFER_PORT", global = true)]
    pub(crate) port: Option<u16>,
    #[arg(long, env = "AZUIFER_ADMIN_PORT", global = true)]
    pub(crate) admin_port: Option<u16>,
    #[arg(long, env = "AZUIFER_LOCATION", global = true)]
    pub(crate) location: Option<PathBuf>,
    #[arg(long, env = "AZUIFER_IN_MEMORY", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub(crate) in_memory: Option<bool>,
    #[arg(long, env = "AZUIFER_MEMORY_LIMIT", global = true)]
    pub(crate) memory_limit: Option<u64>,
    #[arg(long, env = "AZUIFER_MAX_BLOB_BYTES", global = true)]
    max_blob_bytes: Option<u64>,
    #[arg(long, env = "AZUIFER_MAX_BLOCK_BYTES", global = true)]
    max_block_bytes: Option<u64>,
    #[arg(long, env = "AZUIFER_MAX_ASSEMBLED_BLOB_BYTES", global = true)]
    max_assembled_blob_bytes: Option<u64>,
    #[arg(long, env = "AZUIFER_TEST_CLOCK", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    test_clock: Option<bool>,
    /// Enable opt-in deterministic fault injection endpoints at `/_admin/faults` (loopback only).
    #[arg(long, env = "AZUIFER_FAULT_INJECTION", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    fault_injection: Option<bool>,
    /// Enable opt-in live state reset at `POST /_admin/reset` on the admin listener (ADR-0063).
    #[arg(long, env = "AZUIFER_ADMIN_RESET", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub(crate) admin_reset: Option<bool>,
    /// Enable named local state checkpoints on the admin listener.
    #[arg(long, env = "AZUIFER_ADMIN_CHECKPOINTS", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    admin_checkpoints: Option<bool>,
    /// Maximum named checkpoints (1 through 32; default 8).
    #[arg(long, env = "AZUIFER_MAX_CHECKPOINTS", global = true)]
    max_checkpoints: Option<usize>,
    /// Keep the most recent N requests and serve them at `GET /_admin/requests` on the admin
    /// listener (ADR-0070). 0, the default, turns the inspector off; the most is 10000.
    #[arg(long, env = "AZUIFER_REQUEST_LOG_SIZE", global = true)]
    request_log_size: Option<usize>,
    #[arg(long, env = "AZUIFER_UPLOAD_TIMEOUT_SECONDS", global = true)]
    upload_timeout_seconds: Option<u64>,
    #[arg(long, env = "AZUIFER_SKIP_API_VERSION_CHECK", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub(crate) skip_api_version_check: Option<bool>,
    /// `strict` (the default) rejects every unknown query parameter and `x-ms-*` header an
    /// operation does not implement; `lenient` also ignores the names on a short list and logs
    /// each one.
    #[arg(long, env = "AZUIFER_COMPATIBILITY_MODE", global = true, value_enum)]
    pub(crate) compatibility_mode: Option<azuifer_core::compat::Mode>,
    /// Comma-separated extra names `lenient` may ignore: `x-ms-*` names are headers, others
    /// are query parameters. Names that carry protocol meaning are refused.
    #[arg(long, env = "AZUIFER_COMPATIBILITY_ALLOW", global = true)]
    pub(crate) compatibility_allow: Option<String>,
    #[arg(long, env = "AZUIFER_SERVICES", global = true)]
    pub(crate) services: Option<String>,
    #[arg(long, env = "AZUIFER_QUEUE_PORT", global = true)]
    pub(crate) queue_port: Option<u16>,
    #[arg(long, env = "AZUIFER_TABLE_PORT", global = true)]
    pub(crate) table_port: Option<u16>,
    #[arg(long, env = "AZUIFER_DFS_PORT", global = true)]
    dfs_port: Option<u16>,
    /// Comma-separated configured accounts with the DFS namespace enabled.
    #[arg(long, env = "AZUIFER_HNS_ACCOUNTS", global = true)]
    pub(crate) hns_accounts: Option<String>,
    /// Comma-separated configured accounts with Blob versioning enabled.
    #[arg(long, env = "AZUIFER_VERSIONING_ACCOUNTS", global = true)]
    pub(crate) versioning_accounts: Option<String>,
    #[arg(long, env = "AZUIFER_FILE_PORT", global = true)]
    file_port: Option<u16>,
    /// Days a deleted Azure Files share stays restorable with Restore Share; 0 deletes at once.
    #[arg(long, env = "AZUIFER_SHARE_RETENTION_DAYS", global = true)]
    share_retention_days: Option<u32>,
    /// Comma-separated hosts (`host`, `host:port`, `*.domain`) that Copy Blob and the
    /// `...From URL` operations may read from other servers. Off by default.
    #[arg(long, env = "AZUIFER_ALLOW_EXTERNAL_COPY_SOURCES", global = true)]
    allow_external_copy_sources: Option<String>,
    /// Seconds a Copy Blob (without `x-ms-requires-sync: true`) of a block blob stays pending
    /// on the shared clock before it completes (ADR-0068); 0, the default, completes at once.
    #[arg(long, env = "AZUIFER_ASYNC_COPY_DELAY_SECONDS", global = true)]
    async_copy_delay_seconds: Option<u64>,
    /// Explicitly permit the well-known public `devstoreaccount1` Shared Key on non-loopback
    /// binds (intended for isolated Aspire/Testcontainers containers; ADR-0061).
    #[arg(long, env = "AZUIFER_ALLOW_DEV_KEY_ON_BIND", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub(crate) allow_dev_key_on_bind: Option<bool>,
    #[arg(skip)]
    pub(crate) disable_product_style_url: bool,
    #[arg(skip)]
    pub(crate) service_hosts: ServiceHosts,
    #[command(flatten)]
    pub(crate) telemetry: telemetry::TelemetryOptions,
    #[command(flatten)]
    pub(crate) tls: azuifer_core::tls::TlsOptions,
    #[command(flatten)]
    pub(crate) oauth: azuifer_core::oauth::OAuthOptions,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct FileConfig {
    bind: Option<IpAddr>,
    port: Option<u16>,
    admin_port: Option<u16>,
    location: Option<PathBuf>,
    in_memory: Option<bool>,
    memory_limit: Option<u64>,
    max_blob_bytes: Option<u64>,
    max_block_bytes: Option<u64>,
    max_assembled_blob_bytes: Option<u64>,
    test_clock: Option<bool>,
    fault_injection: Option<bool>,
    admin_reset: Option<bool>,
    admin_checkpoints: Option<bool>,
    max_checkpoints: Option<usize>,
    request_log_size: Option<usize>,
    upload_timeout_seconds: Option<u64>,
    skip_api_version_check: Option<bool>,
    compatibility_mode: Option<azuifer_core::compat::Mode>,
    compatibility_allow: Option<String>,
    services: Option<String>,
    queue_port: Option<u16>,
    table_port: Option<u16>,
    dfs_port: Option<u16>,
    hns_accounts: Option<String>,
    versioning_accounts: Option<String>,
    file_port: Option<u16>,
    share_retention_days: Option<u32>,
    allow_external_copy_sources: Option<String>,
    async_copy_delay_seconds: Option<u64>,
    allow_dev_key_on_bind: Option<bool>,
    otlp_endpoint: Option<String>,
    otlp_protocol: Option<telemetry::OtlpProtocol>,
    prometheus: Option<bool>,
    log_format: Option<telemetry::LogFormat>,
    log_file: Option<PathBuf>,
    tls: azuifer_core::tls::FileSettings,
    oauth: azuifer_core::oauth::FileSettings,
    accounts: Vec<AccountConfig>,
}

/// One `[[accounts]]` entry (ADR-0043, ADR-0062). `hns` and `versioning` join the lists
/// given by `hns_accounts` and `versioning_accounts`; `services` limits the account to a
/// subset of the services the process runs; `containers`, `queues`, `tables`, and `shares`
/// declare startup resources to seed idempotently.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AccountConfig {
    name: String,
    keys: Vec<String>,
    #[serde(default)]
    hns: bool,
    #[serde(default)]
    versioning: bool,
    services: Option<Vec<String>>,
    #[serde(default)]
    containers: Vec<crate::seed::ContainerEntry>,
    #[serde(default)]
    queues: Vec<crate::seed::QueueEntry>,
    #[serde(default)]
    tables: Vec<crate::seed::TableEntry>,
    #[serde(default)]
    shares: Vec<crate::seed::ShareEntry>,
}

impl AccountConfig {
    fn new(name: String, keys: Vec<String>) -> Self {
        Self {
            name,
            keys,
            hns: false,
            versioning: false,
            services: None,
            containers: Vec::new(),
            queues: Vec::new(),
            tables: Vec::new(),
            shares: Vec::new(),
        }
    }
}

/// The accounts the configuration defines and what each one enables.
struct Accounts {
    keys: HashMap<AccountName, Vec<Vec<u8>>>,
    hns: HashSet<AccountName>,
    versioning: HashSet<AccountName>,
    services: HashMap<AccountName, BTreeSet<Service>>,
    seeds: crate::seed::SeedPlan,
    uses_public_dev_key: bool,
}

pub struct Config {
    pub(crate) services: BTreeSet<Service>,
    pub(crate) blob: SocketAddr,
    pub(crate) queue: SocketAddr,
    pub(crate) table: SocketAddr,
    pub(crate) dfs: SocketAddr,
    pub(crate) file: SocketAddr,
    pub(crate) admin: SocketAddr,
    pub(crate) location: Option<PathBuf>,
    pub(crate) memory_limit: u64,
    pub(crate) max_blob_bytes: u64,
    pub(crate) max_block_bytes: u64,
    pub(crate) max_assembled_blob_bytes: u64,
    pub(crate) test_clock: bool,
    pub(crate) fault_injection: bool,
    pub(crate) admin_reset: bool,
    pub(crate) admin_checkpoints: bool,
    pub(crate) max_checkpoints: usize,
    /// Requests the inspector keeps; 0 when it is off (ADR-0070).
    pub(crate) request_log_size: usize,
    pub(crate) upload_timeout: Duration,
    pub(crate) versions: std::sync::Arc<azuifer_core::versions::Versions>,
    pub(crate) compat: azuifer_core::compat::Policy,
    pub(crate) accounts: std::sync::Arc<HashMap<AccountName, Vec<Vec<u8>>>>,
    /// The services an account is limited to; an account not listed has all of them.
    pub(crate) account_services: std::sync::Arc<HashMap<AccountName, BTreeSet<Service>>>,
    /// Declarative startup resources to ensure exist before listeners serve (ADR-0062).
    pub(crate) seeds: crate::seed::SeedPlan,
    pub(crate) hns_accounts: HashSet<AccountName>,
    pub(crate) versioning_accounts: HashSet<AccountName>,
    pub(crate) share_retention_days: u32,
    pub(crate) external_copy_sources: azuifer_blob::Allowlist,
    /// How long a held Copy Blob stays pending; `None` completes copies at once (ADR-0068).
    pub(crate) async_copy_delay: Option<Duration>,
    pub(crate) disable_product_style_url: bool,
    pub(crate) dev_key_on_non_loopback: bool,
    pub(crate) tls: Option<azuifer_core::tls::Settings>,
    pub(crate) oauth: std::sync::Arc<azuifer_core::oauth::OAuth>,
    pub(crate) delegation: std::sync::Arc<azuifer_core::delegation::Keys>,
    /// The Blob baseline, for the services and helpers that report it.
    pub(crate) api_version: ApiVersion,
    pub(crate) telemetry: telemetry::Settings,
}

impl Config {
    /// Whether `service` answers requests for `account`. An account is limited only by an
    /// explicit `services` list, so every configured account is served by every running
    /// service otherwise.
    pub(crate) fn serves(&self, service: Service, account: &AccountName) -> bool {
        self.account_services
            .get(account)
            .is_none_or(|services| services.contains(&service))
    }

    /// The services that really answer for `account`: its list, or all of the process's,
    /// limited to those running, and Data Lake only where the namespace is enabled.
    pub(crate) fn account_capabilities(&self, account: &AccountName) -> Vec<Service> {
        Service::ALL
            .into_iter()
            .filter(|service| self.services.contains(service))
            .filter(|service| self.serves(*service, account))
            .filter(|service| *service != Service::Dfs || self.hns_accounts.contains(account))
            .collect()
    }
}

impl Options {
    /// The compatibility policy these options select (command line, then environment, then
    /// the TOML file), for commands that do not load the whole configuration.
    pub(crate) fn compat_policy(&self) -> Result<azuifer_core::compat::Policy> {
        let file = read_file(self.config.as_deref())?;
        azuifer_core::compat::Policy::resolve(
            self.compatibility_mode.or(file.compatibility_mode),
            self.compatibility_allow
                .as_deref()
                .or(file.compatibility_allow.as_deref()),
        )
    }
}

impl Config {
    pub fn load(options: Options) -> Result<Self> {
        Self::load_with_env(options, env_value)
    }

    #[cfg(test)]
    pub(crate) fn load_without_env_accounts(options: Options) -> Result<Self> {
        Self::load_with_env(options, |_| Ok(None))
    }

    pub(crate) fn load_with_env<F>(options: Options, mut get_env: F) -> Result<Self>
    where
        F: FnMut(&str) -> Result<Option<String>>,
    {
        let file = read_file(options.config.as_deref())?;
        // A command-line value wins over the file's, which wins over the default.
        macro_rules! pick {
            ($name:ident, $default:expr) => {
                options.$name.or(file.$name).unwrap_or($default)
            };
        }
        let binding = options
            .bind
            .or(file.bind)
            .unwrap_or(Ipv4Addr::LOCALHOST.into());
        let port = pick!(port, 10000);
        let admin_port = pick!(admin_port, 10005);
        let services = Service::parse_list(
            &options
                .services
                .or(file.services)
                .unwrap_or_else(|| "blob,queue,table,dfs,file".into()),
        )?;
        // An ephemeral Blob port makes unspecified service ports ephemeral too,
        // so parallel test runs never collide on the fixed defaults.
        let service_port = |service: Service, explicit: Option<u16>| {
            explicit.unwrap_or(if port == 0 { 0 } else { service.default_port() })
        };
        let service_ip = |service: Service| match service {
            Service::Blob => options.service_hosts.blob.unwrap_or(binding),
            Service::Queue => options.service_hosts.queue.unwrap_or(binding),
            Service::Table => options.service_hosts.table.unwrap_or(binding),
            Service::Dfs | Service::File => binding,
        };
        let admin_addr =
            SocketAddr::new(options.service_hosts.admin.unwrap_or(binding), admin_port);
        let addrs = [
            (
                Service::Blob,
                SocketAddr::new(service_ip(Service::Blob), port),
            ),
            (
                Service::Queue,
                SocketAddr::new(
                    service_ip(Service::Queue),
                    service_port(Service::Queue, options.queue_port.or(file.queue_port)),
                ),
            ),
            (
                Service::Table,
                SocketAddr::new(
                    service_ip(Service::Table),
                    service_port(Service::Table, options.table_port.or(file.table_port)),
                ),
            ),
            (
                Service::Dfs,
                SocketAddr::new(
                    service_ip(Service::Dfs),
                    service_port(Service::Dfs, options.dfs_port.or(file.dfs_port)),
                ),
            ),
            (
                Service::File,
                SocketAddr::new(
                    service_ip(Service::File),
                    service_port(Service::File, options.file_port.or(file.file_port)),
                ),
            ),
        ];
        let mut bound_listeners: Vec<SocketAddr> = Vec::new();
        let mut all_loopback = admin_addr.ip().is_loopback();
        for (service, addr) in addrs
            .iter()
            .filter(|(service, _)| services.contains(service))
            .copied()
            .chain([(Service::Blob, admin_addr)])
        {
            all_loopback &= addr.ip().is_loopback();
            if addr.port() != 0 {
                let conflict = bound_listeners.iter().any(|existing| {
                    existing.port() == addr.port()
                        && (existing.ip() == addr.ip()
                            || existing.ip().is_unspecified()
                            || addr.ip().is_unspecified())
                });
                ensure!(
                    !conflict,
                    "service ports must differ ({} conflicts)",
                    service.name()
                );
                bound_listeners.push(addr);
            }
        }
        let address = |service: Service| {
            addrs
                .iter()
                .find_map(|(candidate, addr)| (*candidate == service).then_some(*addr))
                .unwrap_or_else(|| SocketAddr::new(binding, 0))
        };
        let in_memory = pick!(in_memory, false);
        let location = if in_memory {
            None
        } else {
            Some(
                options
                    .location
                    .or(file.location)
                    .unwrap_or_else(|| "data".into()),
            )
        };
        let memory_limit = pick!(memory_limit, 64 * MIB);
        let max_blob_bytes = pick!(max_blob_bytes, 256 * MIB);
        let max_block_bytes = pick!(max_block_bytes, 5000 * MIB);
        let max_assembled_blob_bytes = pick!(max_assembled_blob_bytes, 512 * MIB);
        within("max-blob-bytes", max_blob_bytes, 1, 5000 * MIB)?;
        within("max-block-bytes", max_block_bytes, 1, 5000 * MIB)?;
        within("memory-limit", memory_limit, 1, 16 * 1024 * MIB)?;
        within(
            "max-assembled-blob-bytes",
            max_assembled_blob_bytes,
            1,
            16 * 1024 * MIB,
        )?;
        let upload_timeout = within(
            "upload-timeout-seconds",
            pick!(upload_timeout_seconds, 60),
            1,
            600,
        )?;

        let allow_dev_key = pick!(allow_dev_key_on_bind, false);
        let Accounts {
            keys: accounts,
            hns: account_hns,
            versioning: account_versioning,
            services: account_services,
            seeds,
            uses_public_dev_key,
        } = load_accounts(
            file.accounts,
            all_loopback,
            allow_dev_key,
            options
                .config
                .as_deref()
                .and_then(Path::parent)
                .unwrap_or(Path::new(".")),
            &mut get_env,
        )?;
        let mut hns_accounts = HashSet::new();
        if let Some(value) = options.hns_accounts.or(file.hns_accounts)
            && !value.is_empty()
        {
            for name in value.split(',').map(str::trim) {
                let account = AccountName::parse(name)
                    .map_err(|_| anyhow::anyhow!("invalid name in hns-accounts"))?;
                ensure!(
                    accounts.contains_key(&account),
                    "HNS account `{name}` is not configured"
                );
                ensure!(
                    hns_accounts.insert(account),
                    "duplicate HNS account `{name}`"
                );
            }
        }
        hns_accounts.extend(account_hns);
        let mut versioning_accounts = account_list(
            options.versioning_accounts.or(file.versioning_accounts),
            &accounts,
            "versioning-accounts",
        )?;
        versioning_accounts.extend(account_versioning);
        check_service_limits(&account_services, &hns_accounts)?;
        seeds.check_blobs(&hns_accounts, max_blob_bytes)?;
        let external_copy_sources = azuifer_blob::Allowlist::parse(
            &options
                .allow_external_copy_sources
                .or(file.allow_external_copy_sources)
                .unwrap_or_default(),
        )
        .context("invalid allow-external-copy-sources")?;
        let async_copy_delay_seconds = pick!(async_copy_delay_seconds, 0);
        ensure!(
            async_copy_delay_seconds <= 14 * 24 * 3600,
            "async-copy-delay-seconds must be between 0 and 1209600 (14 days)"
        );
        let share_retention_days = within(
            "share-retention-days",
            pick!(share_retention_days, 0),
            0,
            365,
        )?;
        let test_clock = pick!(test_clock, false);
        ensure!(
            !test_clock || all_loopback,
            "--test-clock requires loopback binding"
        );
        let fault_injection = pick!(fault_injection, false);
        ensure!(
            !fault_injection || all_loopback,
            "--fault-injection requires loopback binding"
        );
        let admin_reset = pick!(admin_reset, false);
        let admin_checkpoints = pick!(admin_checkpoints, false);
        let max_checkpoints = within("--max-checkpoints", pick!(max_checkpoints, 8), 1, 32)?;
        let request_log_size = pick!(request_log_size, 0);
        ensure!(
            request_log_size <= crate::request_log::MAX_ENTRIES,
            "--request-log-size is at most {}",
            crate::request_log::MAX_ENTRIES
        );
        let versions =
            azuifer_core::versions::Versions::load(pick!(skip_api_version_check, false))?;
        let api_version = ApiVersion::parse(versions.baseline(Service::Blob).as_str())
            .map_err(|_| anyhow::anyhow!("invalid Blob API version in the version manifest"))?;
        Ok(Self {
            blob: address(Service::Blob),
            queue: address(Service::Queue),
            table: address(Service::Table),
            dfs: address(Service::Dfs),
            file: address(Service::File),
            services,
            admin: admin_addr,
            location,
            memory_limit,
            max_blob_bytes,
            max_block_bytes,
            max_assembled_blob_bytes,
            test_clock,
            fault_injection,
            admin_reset,
            admin_checkpoints,
            max_checkpoints,
            request_log_size,
            upload_timeout: Duration::from_secs(upload_timeout),
            versions: std::sync::Arc::new(versions),
            compat: azuifer_core::compat::Policy::resolve(
                options.compatibility_mode.or(file.compatibility_mode),
                options
                    .compatibility_allow
                    .as_deref()
                    .or(file.compatibility_allow.as_deref()),
            )?,
            accounts: std::sync::Arc::new(accounts),
            account_services: std::sync::Arc::new(account_services),
            seeds,
            hns_accounts,
            versioning_accounts,
            share_retention_days,
            external_copy_sources,
            async_copy_delay: (async_copy_delay_seconds > 0)
                .then(|| Duration::from_secs(async_copy_delay_seconds)),
            disable_product_style_url: options.disable_product_style_url,
            dev_key_on_non_loopback: !all_loopback && uses_public_dev_key,
            tls: azuifer_core::tls::Settings::resolve(options.tls, file.tls)?,
            oauth: std::sync::Arc::new(azuifer_core::oauth::OAuth::resolve(
                options.oauth,
                file.oauth,
                all_loopback,
            )?),
            delegation: std::sync::Arc::new(azuifer_core::delegation::Keys::default()),
            api_version,
            telemetry: telemetry::Settings::resolve(
                options.telemetry,
                telemetry::FileSettings {
                    otlp_endpoint: file.otlp_endpoint,
                    otlp_protocol: file.otlp_protocol,
                    prometheus: file.prometheus,
                    log_format: file.log_format,
                    log_file: file.log_file,
                },
            )?,
        })
    }
}

fn within<T: PartialOrd + std::fmt::Display + Copy>(
    name: &str,
    value: T,
    min: T,
    max: T,
) -> Result<T> {
    ensure!(
        (min..=max).contains(&value),
        "{name} must be between {min} and {max}"
    );
    Ok(value)
}

fn account_list(
    value: Option<String>,
    accounts: &HashMap<AccountName, Vec<Vec<u8>>>,
    option: &str,
) -> Result<HashSet<AccountName>> {
    let mut selected = HashSet::new();
    for name in value
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
    {
        if name.is_empty() {
            continue;
        }
        let account =
            AccountName::parse(name).map_err(|_| anyhow::anyhow!("invalid name in {option}"))?;
        ensure!(
            accounts.contains_key(&account),
            "account `{name}` in {option} is not configured"
        );
        ensure!(
            selected.insert(account),
            "duplicate account `{name}` in {option}"
        );
    }
    Ok(selected)
}

fn load_accounts<F>(
    mut entries: Vec<AccountConfig>,
    loopback: bool,
    allow_dev_key_on_bind: bool,
    root: &Path,
    get_env: &mut F,
) -> Result<Accounts>
where
    F: FnMut(&str) -> Result<Option<String>>,
{
    if let Some(raw) = get_env("AZURITE_ACCOUNTS")?
        && let Some(azurite_entries) = crate::azurite_compat::parse_azurite_accounts(&raw)?
    {
        for (name, keys) in azurite_entries {
            match entries.iter_mut().find(|entry| entry.name == name) {
                Some(entry) => entry.keys = keys,
                None => entries.push(AccountConfig::new(name, keys)),
            }
        }
    }
    let env_name = get_env("AZUIFER_ACCOUNT_NAME")?;
    if let Some(key) = get_env("AZUIFER_ACCOUNT_KEY")? {
        let name = env_name.unwrap_or_else(|| DEV_ACCOUNT.into());
        // The environment supplies the credential only; the file keeps the account's settings.
        match entries.iter_mut().find(|entry| entry.name == name) {
            Some(entry) => entry.keys = vec![key],
            None => entries.push(AccountConfig::new(name, vec![key])),
        }
    } else {
        ensure!(
            env_name.is_none(),
            "AZUIFER_ACCOUNT_NAME requires AZUIFER_ACCOUNT_KEY"
        );
    }
    if entries.is_empty() {
        entries.push(AccountConfig::new(
            DEV_ACCOUNT.into(),
            vec![PUBLIC_DEV_KEY.into()],
        ));
    }
    build_accounts(entries, loopback, allow_dev_key_on_bind, root)
}

fn build_accounts(
    entries: Vec<AccountConfig>,
    loopback: bool,
    allow_dev_key_on_bind: bool,
    root: &Path,
) -> Result<Accounts> {
    let mut inputs = crate::seed::FixtureInputs::new(root);
    let mut result = Accounts {
        keys: HashMap::new(),
        hns: HashSet::new(),
        versioning: HashSet::new(),
        services: HashMap::new(),
        seeds: crate::seed::SeedPlan::default(),
        uses_public_dev_key: false,
    };
    for entry in entries {
        let name =
            AccountName::parse(&entry.name).map_err(|_| anyhow::anyhow!("invalid account name"))?;
        ensure!(
            (1..=2).contains(&entry.keys.len()),
            "an account must have one or two Shared Keys"
        );
        let keys = entry
            .keys
            .into_iter()
            .map(|key| {
                let is_dev_key = key == PUBLIC_DEV_KEY;
                if is_dev_key {
                    result.uses_public_dev_key = true;
                }
                ensure!(
                    loopback || allow_dev_key_on_bind || !is_dev_key,
                    "the public development Shared Key requires loopback"
                );
                let key = STANDARD
                    .decode(key)
                    .map_err(|_| anyhow::anyhow!("Shared Key must be valid Base64"))?;
                ensure!(
                    (32..=64).contains(&key.len()),
                    "Shared Key must decode to 32 through 64 bytes"
                );
                Ok(key)
            })
            .collect::<Result<Vec<_>>>()?;
        let allowed_services = if let Some(names) = &entry.services {
            let services = Service::parse_names(names.iter().map(String::as_str))
                .with_context(|| format!("invalid services for account `{}`", name.as_str()))?;
            result.services.insert(name.clone(), services.clone());
            Some(services)
        } else {
            None
        };
        let account_seeds = crate::seed::parse_account_seeds(
            &name,
            crate::seed::RawAccountSeeds {
                containers: entry.containers,
                queues: entry.queues,
                tables: entry.tables,
                shares: entry.shares,
            },
            allowed_services.as_ref(),
            &mut inputs,
        )?;
        result.seeds.push(name.clone(), account_seeds);
        if entry.hns {
            result.hns.insert(name.clone());
        }
        if entry.versioning {
            result.versioning.insert(name.clone());
        }
        ensure!(
            result.keys.insert(name, keys).is_none(),
            "duplicate account in configuration"
        );
    }
    Ok(result)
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

impl Config {
    /// `https` when the listeners terminate TLS, otherwise `http`.
    pub(crate) fn scheme(&self) -> &'static str {
        if self.tls.is_some() { "https" } else { "http" }
    }

    pub(crate) fn blob_config(&self) -> std::sync::Arc<azuifer_blob::BlobConfig> {
        std::sync::Arc::new(azuifer_blob::BlobConfig {
            runtime: self.service_runtime(),
            max_blob_bytes: self.max_blob_bytes,
            max_block_bytes: self.max_block_bytes,
            max_assembled_blob_bytes: self.max_assembled_blob_bytes,
            test_clock: self.test_clock,
            hns_accounts: self.hns_accounts.clone(),
            versioning_accounts: self.versioning_accounts.clone(),
            external_copy_sources: self.external_copy_sources.clone(),
            async_copy_delay: self.async_copy_delay,
            api_version: self.api_version.clone(),
        })
    }

    pub(crate) fn service_runtime(&self) -> std::sync::Arc<azuifer_core::runtime::ServiceRuntime> {
        std::sync::Arc::new(azuifer_core::runtime::ServiceRuntime {
            accounts: self.accounts.clone(),
            account_services: self.account_services.clone(),
            oauth: self.oauth.clone(),
            delegation: self.delegation.clone(),
            versions: self.versions.clone(),
            compat: self.compat.clone(),
            upload_timeout: self.upload_timeout,
            https: self.tls.is_some(),
            disable_product_style_url: self.disable_product_style_url,
        })
    }
}
