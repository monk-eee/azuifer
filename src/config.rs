use crate::error::FromAnyhow as _;
use crate::error::{Result, bail, ensure};
use crate::host_guard::{self, Names};
use crate::telemetry;
use azuifer_core::domain::{AccountName, ApiVersion};
use azuniverse_runtime::{AdminBind, ProductEnv, RuntimeArgs, RuntimeConfig, RuntimeDefaults};
use clap::Args;
use ohno::IntoAppError as _;
use serde::Deserialize;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};

mod accounts;
use accounts::{AccountConfig, Accounts, account_list, load_accounts};
mod events;
mod file;
use file::read_file;
mod limits;
mod service;
pub(crate) use service::Service;
use service::check_service_limits;

pub(crate) const DEV_ACCOUNT: &str = "devstoreaccount1";
// Public emulator interoperability fixture, never permitted on a non-loopback bind.
pub(crate) const PUBLIC_DEV_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
const MIB: u64 = 1024 * 1024;
pub(crate) const CONFORMANCE: &str = include_str!("../specs/conformance/blob.json");

/// Per-service bind host overrides used by `azuifer azurite` (ADR-0061).
#[derive(Default)]
pub(crate) struct ServiceHosts {
    pub(crate) blob: Option<IpAddr>,
    pub(crate) queue: Option<IpAddr>,
    pub(crate) table: Option<IpAddr>,
    pub(crate) dfs: Option<IpAddr>,
    pub(crate) file: Option<IpAddr>,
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
    /// Admin listener address with a non-loopback --bind (default: loopback).
    #[arg(long, global = true, value_enum)]
    admin_bind: Option<AdminBind>,
    /// File holding the admin API token.
    #[arg(long, global = true, value_name = "PATH")]
    admin_token_file: Option<PathBuf>,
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
    pub(crate) dfs_port: Option<u16>,
    /// Comma-separated configured accounts with the DFS namespace enabled.
    #[arg(long, env = "AZUIFER_HNS_ACCOUNTS", global = true)]
    pub(crate) hns_accounts: Option<String>,
    /// Comma-separated configured accounts with Blob versioning enabled.
    #[arg(long, env = "AZUIFER_VERSIONING_ACCOUNTS", global = true)]
    pub(crate) versioning_accounts: Option<String>,
    #[arg(long, env = "AZUIFER_FILE_PORT", global = true)]
    pub(crate) file_port: Option<u16>,
    /// Days a deleted Azure Files share stays restorable with Restore Share; 0 deletes at once.
    #[arg(long, env = "AZUIFER_SHARE_RETENTION_DAYS", global = true)]
    share_retention_days: Option<u32>,
    /// Comma-separated hosts (`host`, `host:port`, `*.domain`) that Copy Blob and the
    /// `...From URL` operations may read from other servers. Off by default.
    #[arg(long, env = "AZUIFER_ALLOW_EXTERNAL_COPY_SOURCES", global = true)]
    allow_external_copy_sources: Option<String>,
    /// Another name the storage listeners answer to, for a custom domain: `NAME` or `*.DOMAIN`,
    /// without a port. Repeat it, or separate names with commas.
    #[arg(
        long,
        env = "AZUIFER_ALLOW_HOST",
        global = true,
        value_name = "NAME",
        value_delimiter = ','
    )]
    pub(crate) allow_host: Vec<String>,
    /// Another name the admin listener answers to. It is trusted with the whole admin API. Repeat it,
    /// or separate names with commas.
    #[arg(
        long,
        env = "AZUIFER_ALLOW_ADMIN_HOST",
        global = true,
        value_name = "NAME",
        value_delimiter = ','
    )]
    pub(crate) allow_admin_host: Vec<String>,
    /// Seconds a Copy Blob (without `x-ms-requires-sync: true`) of a block blob stays pending
    /// on the shared clock before it completes (ADR-0068); 0, the default, completes at once.
    #[arg(long, env = "AZUIFER_ASYNC_COPY_DELAY_SECONDS", global = true)]
    async_copy_delay_seconds: Option<u64>,
    /// Publish Microsoft.Storage.BlobCreated and BlobDeleted events to this webhook: an `https`
    /// URL, or an `http` URL on a loopback address (ADR-0090). Repeat it, or separate URLs
    /// with commas. Off by default.
    #[arg(
        long,
        env = "AZUIFER_EVENT_WEBHOOK",
        global = true,
        value_name = "URL",
        value_delimiter = ','
    )]
    event_webhook: Vec<String>,
    /// The envelope `--event-webhook` receives: `EventGridSchema` (the default) or
    /// `CloudEventSchemaV1_0`.
    #[arg(long, env = "AZUIFER_EVENT_SCHEMA", global = true)]
    event_schema: Option<String>,
    /// Explicitly permit the well-known public `devstoreaccount1` Shared Key on non-loopback
    /// binds (intended for isolated Aspire/Testcontainers containers; ADR-0061).
    #[arg(long, env = "AZUIFER_ALLOW_DEV_KEY_ON_BIND", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub(crate) allow_dev_key_on_bind: Option<bool>,
    /// Open the Seismograph runtime monitor so the `seismograph` CLI can inspect per-worker task
    /// polls, stalls and blocking work (ADR-0082). Off by default; read before the runtime starts,
    /// so it is a flag or environment variable only, not an `azuifer.toml` key.
    #[arg(long, env = "AZUIFER_SEISMOGRAPH_MONITOR", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    pub(crate) seismograph_monitor: Option<bool>,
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
    admin_bind: Option<String>,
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
    allow_host: Option<String>,
    allow_admin_host: Option<String>,
    async_copy_delay_seconds: Option<u64>,
    allow_dev_key_on_bind: Option<bool>,
    otlp_endpoint: Option<String>,
    otlp_protocol: Option<telemetry::OtlpProtocol>,
    prometheus: Option<bool>,
    log_format: Option<telemetry::LogFormat>,
    log_file: Option<PathBuf>,
    tls: azuifer_core::tls::FileSettings,
    oauth: azuifer_core::oauth::FileSettings,
    events: events::FileSettings,
    accounts: Vec<AccountConfig>,
}

pub struct Config {
    pub(crate) services: BTreeSet<Service>,
    pub(crate) blob: SocketAddr,
    pub(crate) queue: SocketAddr,
    pub(crate) table: SocketAddr,
    pub(crate) dfs: SocketAddr,
    pub(crate) file: SocketAddr,
    pub(crate) admin: SocketAddr,
    pub(crate) admin_runtime: RuntimeConfig,
    pub(crate) location: Option<PathBuf>,
    /// What the process may keep in memory for the user, across every service: `--in-memory` content,
    /// and fixtures in either mode.
    pub(crate) memory: azuifer_core::memory::Budget,
    /// Pays for the fixtures, which stay in memory for resets.
    _fixtures: azuifer_core::memory::Reservation,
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
    /// How long a request body may send nothing before the request fails.
    pub(crate) upload_idle: Duration,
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
    /// Extra names the storage and the admin listeners answer to (ADR-0087).
    pub(crate) data_hosts: Names,
    pub(crate) admin_access: azuniverse_runtime::AdminAccess,
    /// How long a held Copy Blob stays pending; `None` completes copies at once (ADR-0068).
    pub(crate) async_copy_delay: Option<Duration>,
    /// Blob event subscriptions (ADR-0090); none, the default, publishes nothing.
    pub(crate) events: azuifer_blob::events::EventSettings,
    pub(crate) disable_product_style_url: bool,
    pub(crate) public_dev_key: bool,
    pub(crate) dev_key_on_non_loopback: bool,
    pub(crate) tls: Option<azuifer_core::tls::Settings>,
    pub(crate) oauth: std::sync::Arc<azuifer_core::oauth::OAuth>,
    pub(crate) delegation: std::sync::Arc<azuifer_core::delegation::Keys>,
    /// The Blob baseline, for the services and helpers that report it.
    pub(crate) api_version: ApiVersion,
    pub(crate) telemetry: telemetry::Settings,
    pub(crate) host_admin: Option<crate::host_reg::HostSettings>,
}

impl Config {
    pub(crate) fn address(&self, service: Service) -> SocketAddr {
        match service {
            Service::Blob => self.blob,
            Service::Queue => self.queue,
            Service::Table => self.table,
            Service::Dfs => self.dfs,
            Service::File => self.file,
        }
    }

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
        .app()
    }

    pub(crate) fn admin_runtime(&self) -> Result<RuntimeConfig> {
        self.resolve_admin(&read_file(self.config.as_deref())?, &mut env_value)
    }

    fn resolve_admin(
        &self,
        file: &FileConfig,
        get_env: &mut impl FnMut(&str) -> Result<Option<String>>,
    ) -> Result<RuntimeConfig> {
        let defaults = RuntimeDefaults {
            product: "azuifer",
            admin_port: 10005,
            location: "data".into(),
        };
        let args = RuntimeArgs {
            bind: self.bind.or(file.bind),
            admin_port: self.admin_port.or(file.admin_port),
            admin_bind: self
                .service_hosts
                .admin
                .map(|_| AdminBind::Loopback)
                .or(self.admin_bind),
            admin_token_file: self.admin_token_file.clone(),
            location: self.location.clone().or_else(|| file.location.clone()),
            in_memory: self.in_memory.or(file.in_memory),
            ..RuntimeArgs::default()
        };
        let env = product_env("AZUIFER", get_env)?;
        let mut args = args
            .with_env(defaults.product, &env)
            .into_app_err("invalid admin configuration")?;
        if args.admin_bind.is_none()
            && let Some(value) = &file.admin_bind
        {
            args.admin_bind = Some(match value.as_str() {
                "loopback" => AdminBind::Loopback,
                "same" => AdminBind::Same,
                _ => bail!("admin_bind in the configuration file must be loopback or same"),
            });
        }
        let mut runtime = args
            .resolve_in(&defaults, &env)
            .into_app_err("invalid admin configuration")?;
        if let Some(ip) = self.service_hosts.admin {
            runtime.admin_addr.set_ip(ip);
        }
        Ok(runtime)
    }
}

impl Config {
    pub fn load(options: Options) -> Result<Self> {
        Self::load_with_env(options, env_value)
    }

    /// Returns `anyhow` because the Azurite tests, which still use it, chain this call.
    #[cfg(test)]
    pub(crate) fn load_without_env_accounts(options: Options) -> anyhow::Result<Self> {
        Self::load_with_env(options, |_| Ok(None)).map_err(crate::error::to_anyhow)
    }

    pub(crate) fn load_with_env<F>(options: Options, mut get_env: F) -> Result<Self>
    where
        F: FnMut(&str) -> Result<Option<String>>,
    {
        let file = read_file(options.config.as_deref())?;
        let admin_runtime = options.resolve_admin(&file, &mut get_env)?;
        // A command-line value wins over the file's, which wins over the default.
        macro_rules! pick {
            ($name:ident, $default:expr) => {
                options.$name.or(file.$name).unwrap_or($default)
            };
        }
        let binding = admin_runtime.bind;
        let port = pick!(port, 10000);
        let services = Service::parse_list(
            &options
                .services
                .or(file.services)
                .unwrap_or_else(|| "blob,queue,table,dfs,file".into()),
        )
        .app()?;
        // An ephemeral Blob port makes unspecified service ports ephemeral too,
        // so parallel test runs never collide on the fixed defaults.
        let service_port = |service: Service, explicit: Option<u16>| {
            explicit.unwrap_or(if port == 0 { 0 } else { service.default_port() })
        };
        let service_ip = |service: Service| match service {
            Service::Blob => options.service_hosts.blob.unwrap_or(binding),
            Service::Queue => options.service_hosts.queue.unwrap_or(binding),
            Service::Table => options.service_hosts.table.unwrap_or(binding),
            Service::Dfs => options.service_hosts.dfs.unwrap_or(binding),
            Service::File => options.service_hosts.file.unwrap_or(binding),
        };
        let admin_addr = admin_runtime.admin_addr;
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
        let location = admin_runtime.location.clone();
        let memory_limit = match options.memory_limit.or(file.memory_limit) {
            Some(bytes) => limits::at_least_one("memory-limit", bytes)?,
            None => limits::memory()?,
        };
        let memory = azuifer_core::memory::Budget::from(memory_limit);
        let root = options.config.as_deref().and_then(Path::parent);
        let mut fixtures = crate::seed::FixtureInputs::new(root.unwrap_or(Path::new(".")), &memory);
        let max_blob_bytes = pick!(max_blob_bytes, limits::PUT_BLOB);
        let max_block_bytes = pick!(max_block_bytes, limits::PUT_BLOCK);
        let max_assembled_blob_bytes = pick!(max_assembled_blob_bytes, limits::ASSEMBLED_BLOB);
        within("max-blob-bytes", max_blob_bytes, 1, limits::PUT_BLOB)?;
        // Up to 0.5.3 the default was 5,000 MiB, so a configuration may still name it.
        within("max-block-bytes", max_block_bytes, 1, limits::PUT_BLOB)?;
        within(
            "max-assembled-blob-bytes",
            max_assembled_blob_bytes,
            1,
            limits::ASSEMBLED_BLOB,
        )?;
        let upload_idle =
            limits::at_least_one("upload-timeout-seconds", pick!(upload_timeout_seconds, 60))?;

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
            &mut fixtures,
            &mut get_env,
        )?;
        let mut hns_accounts = HashSet::new();
        if let Some(value) = options.hns_accounts.or(file.hns_accounts)
            && !value.is_empty()
        {
            for name in value.split(',').map(str::trim) {
                let account = AccountName::parse(name)
                    .map_err(|_| ohno::app_err!("invalid name in hns-accounts"))?;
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
        .app()
        .into_app_err("invalid allow-external-copy-sources")?;
        let names = |given: Vec<String>, file: Option<String>| -> Vec<String> {
            if given.is_empty() {
                file.iter()
                    .flat_map(|list| list.split(','))
                    .map(str::to_owned)
                    .collect()
            } else {
                given
            }
        };
        let data_hosts = Names::parse(&names(options.allow_host, file.allow_host))?;
        let admin_access =
            host_guard::admin_access(&names(options.allow_admin_host, file.allow_admin_host))?;
        let async_copy_delay_seconds = pick!(async_copy_delay_seconds, 0);
        ensure!(
            async_copy_delay_seconds <= 14 * 24 * 3600,
            "async-copy-delay-seconds must be between 0 and 1209600 (14 days)"
        );
        let events = events::resolve(
            options.event_webhook,
            options.event_schema.as_deref(),
            file.events,
            &accounts,
        )?;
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
        let host_admin = match crate::host_reg::HostSettings::from_env(&mut get_env) {
            Ok(host) => host,
            Err(error) => {
                tracing::warn!(%error, "ignoring invalid azuniverse host configuration; continuing standalone");
                None
            }
        };
        let versions =
            azuifer_core::versions::Versions::load(pick!(skip_api_version_check, false)).app()?;
        let api_version = ApiVersion::parse(versions.baseline(Service::Blob).as_str())
            .map_err(|_| ohno::app_err!("invalid Blob API version in the version manifest"))?;
        Ok(Self {
            blob: address(Service::Blob),
            queue: address(Service::Queue),
            table: address(Service::Table),
            dfs: address(Service::Dfs),
            file: address(Service::File),
            services,
            admin: admin_addr,
            admin_runtime,
            location,
            memory,
            _fixtures: fixtures.into_held(),
            max_blob_bytes,
            max_block_bytes,
            max_assembled_blob_bytes,
            test_clock,
            fault_injection,
            admin_reset,
            admin_checkpoints,
            max_checkpoints,
            request_log_size,
            upload_idle: Duration::from_secs(upload_idle),
            versions: std::sync::Arc::new(versions),
            compat: azuifer_core::compat::Policy::resolve(
                options.compatibility_mode.or(file.compatibility_mode),
                options
                    .compatibility_allow
                    .as_deref()
                    .or(file.compatibility_allow.as_deref()),
            )
            .app()?,
            accounts: std::sync::Arc::new(accounts),
            account_services: std::sync::Arc::new(account_services),
            seeds,
            hns_accounts,
            versioning_accounts,
            share_retention_days,
            external_copy_sources,
            data_hosts,
            admin_access,
            async_copy_delay: (async_copy_delay_seconds > 0)
                .then(|| Duration::from_secs(async_copy_delay_seconds)),
            events,
            disable_product_style_url: options.disable_product_style_url,
            public_dev_key: uses_public_dev_key,
            dev_key_on_non_loopback: !all_loopback && uses_public_dev_key,
            tls: azuifer_core::tls::Settings::resolve(options.tls, file.tls).app()?,
            oauth: std::sync::Arc::new(
                azuifer_core::oauth::OAuth::resolve(options.oauth, file.oauth, all_loopback)
                    .app()?,
            ),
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
            )
            .app()?,
            host_admin,
        })
    }
}

pub(crate) fn product_env(
    prefix: &str,
    get_env: &mut impl FnMut(&str) -> Result<Option<String>>,
) -> Result<ProductEnv> {
    let mut pairs = Vec::new();
    for suffix in ProductEnv::SUFFIXES {
        let name = format!("{prefix}_{suffix}");
        if let Some(value) = get_env(&name)? {
            pairs.push((name, value));
        }
    }
    Ok(ProductEnv::from_pairs(pairs))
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
    /// Whether the built-in `devstoreaccount1` account is configured with the well-known public
    /// development Shared Key (never true when only custom account keys are configured).
    pub(crate) fn has_public_dev_account(&self) -> bool {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let Ok(account) = AccountName::parse(DEV_ACCOUNT) else {
            return false;
        };
        let Ok(dev_key) = STANDARD.decode(PUBLIC_DEV_KEY) else {
            return false;
        };
        self.accounts
            .get(&account)
            .is_some_and(|keys| keys.iter().any(|key| key == &dev_key))
    }

    /// `https` when the listeners terminate TLS, otherwise `http`.
    pub(crate) fn scheme(&self) -> &'static str {
        if self.tls.is_some() { "https" } else { "http" }
    }

    pub(crate) fn blob_config(
        &self,
        events: Option<azuifer_blob::events::Events>,
    ) -> std::sync::Arc<azuifer_blob::BlobConfig> {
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
            events,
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
            upload_idle: self.upload_idle,
            https: self.tls.is_some(),
            disable_product_style_url: self.disable_product_style_url,
        })
    }
}
