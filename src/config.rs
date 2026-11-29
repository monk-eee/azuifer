use crate::domain::{AccountName, ApiVersion};
use crate::telemetry;
use anyhow::{Context as _, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::Args;
use serde::Deserialize;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

const DEV_ACCOUNT: &str = "devstoreaccount1";
// Public emulator interoperability fixture, never permitted on a non-loopback bind.
const PUBLIC_DEV_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
const MIB: u64 = 1024 * 1024;
/// How long a request queues for one of the 16 active-request permits before the
/// listener answers `503 ServerBusy`; AzCopy opens hundreds of connections at once.
pub(crate) const PERMIT_WAIT: Duration = Duration::from_secs(5);
pub(crate) const CONFORMANCE: &str = include_str!("../specs/conformance/blob.json");

#[derive(Args, Default)]
pub(crate) struct Options {
    #[arg(long, env = "AZUIFER_CONFIG", global = true)]
    config: Option<PathBuf>,
    #[arg(long, env = "AZUIFER_BIND", global = true)]
    bind: Option<IpAddr>,
    #[arg(long, env = "AZUIFER_PORT", global = true)]
    port: Option<u16>,
    #[arg(long, env = "AZUIFER_ADMIN_PORT", global = true)]
    admin_port: Option<u16>,
    #[arg(long, env = "AZUIFER_LOCATION", global = true)]
    location: Option<PathBuf>,
    #[arg(long, env = "AZUIFER_IN_MEMORY", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    in_memory: Option<bool>,
    #[arg(long, env = "AZUIFER_MEMORY_LIMIT", global = true)]
    memory_limit: Option<u64>,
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
    #[arg(long, env = "AZUIFER_UPLOAD_TIMEOUT_SECONDS", global = true)]
    upload_timeout_seconds: Option<u64>,
    #[arg(long, env = "AZUIFER_SKIP_API_VERSION_CHECK", global = true, num_args = 0..=1, require_equals = true, default_missing_value = "true")]
    skip_api_version_check: Option<bool>,
    /// `strict` (the default) rejects every unknown query parameter and `x-ms-*` header an
    /// operation does not implement; `lenient` also ignores the names on a short list and logs
    /// each one.
    #[arg(long, env = "AZUIFER_COMPATIBILITY_MODE", global = true, value_enum)]
    compatibility_mode: Option<crate::compat::Mode>,
    /// Comma-separated extra names `lenient` may ignore: `x-ms-*` names are headers, others
    /// are query parameters. Names that carry protocol meaning are refused.
    #[arg(long, env = "AZUIFER_COMPATIBILITY_ALLOW", global = true)]
    compatibility_allow: Option<String>,
    #[arg(long, env = "AZUIFER_SERVICES", global = true)]
    services: Option<String>,
    #[arg(long, env = "AZUIFER_QUEUE_PORT", global = true)]
    queue_port: Option<u16>,
    #[arg(long, env = "AZUIFER_TABLE_PORT", global = true)]
    table_port: Option<u16>,
    #[arg(long, env = "AZUIFER_DFS_PORT", global = true)]
    dfs_port: Option<u16>,
    /// Comma-separated configured accounts with the DFS namespace enabled.
    #[arg(long, env = "AZUIFER_HNS_ACCOUNTS", global = true)]
    hns_accounts: Option<String>,
    /// Comma-separated configured accounts with Blob versioning enabled.
    #[arg(long, env = "AZUIFER_VERSIONING_ACCOUNTS", global = true)]
    versioning_accounts: Option<String>,
    #[arg(long, env = "AZUIFER_FILE_PORT", global = true)]
    file_port: Option<u16>,
    /// Days a deleted Azure Files share stays restorable with Restore Share; 0 deletes at once.
    #[arg(long, env = "AZUIFER_SHARE_RETENTION_DAYS", global = true)]
    share_retention_days: Option<u32>,
    /// Comma-separated hosts (`host`, `host:port`, `*.domain`) that Copy Blob and the
    /// `...From URL` operations may read from other servers. Off by default.
    #[arg(long, env = "AZUIFER_ALLOW_EXTERNAL_COPY_SOURCES", global = true)]
    allow_external_copy_sources: Option<String>,
    #[command(flatten)]
    telemetry: telemetry::TelemetryOptions,
    #[command(flatten)]
    tls: crate::tls::TlsOptions,
    #[command(flatten)]
    oauth: crate::oauth::OAuthOptions,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Service {
    Blob,
    Queue,
    Table,
    Dfs,
    File,
}

impl Service {
    pub(crate) const ALL: [Self; 5] = [Self::Blob, Self::Queue, Self::Table, Self::Dfs, Self::File];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Queue => "queue",
            Self::Table => "table",
            Self::Dfs => "dfs",
            Self::File => "file",
        }
    }

    fn default_port(self) -> u16 {
        match self {
            Self::Blob => 10000,
            Self::Queue => 10001,
            Self::Table => 10002,
            Self::Dfs => 10003,
            Self::File => 10004,
        }
    }

    fn parse_list(value: &str) -> Result<BTreeSet<Self>> {
        Self::parse_names(value.split(',').map(str::trim))
    }

    /// A non-empty set of known service names, each named once.
    fn parse_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<BTreeSet<Self>> {
        let mut services = BTreeSet::new();
        for name in names {
            let service = Self::ALL
                .into_iter()
                .find(|service| service.name() == name)
                .with_context(|| format!("unknown service `{name}`"))?;
            ensure!(services.insert(service), "duplicate service `{name}`");
        }
        ensure!(
            !services.is_empty(),
            "services must name at least one service"
        );
        Ok(services)
    }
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
    upload_timeout_seconds: Option<u64>,
    skip_api_version_check: Option<bool>,
    compatibility_mode: Option<crate::compat::Mode>,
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
    otlp_endpoint: Option<String>,
    otlp_protocol: Option<telemetry::OtlpProtocol>,
    prometheus: Option<bool>,
    log_format: Option<telemetry::LogFormat>,
    log_file: Option<PathBuf>,
    tls: crate::tls::FileSettings,
    oauth: crate::oauth::FileSettings,
    accounts: Vec<AccountConfig>,
}

/// One `[[accounts]]` entry (ADR-0043). `hns` and `versioning` join the lists given by
/// `hns_accounts` and `versioning_accounts`; `services` limits the account to a subset of the
/// services the process runs.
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
}

impl AccountConfig {
    fn new(name: String, keys: Vec<String>) -> Self {
        Self {
            name,
            keys,
            hns: false,
            versioning: false,
            services: None,
        }
    }
}

/// The accounts the configuration defines and what each one enables.
struct Accounts {
    keys: HashMap<AccountName, Vec<Vec<u8>>>,
    hns: HashSet<AccountName>,
    versioning: HashSet<AccountName>,
    services: HashMap<AccountName, BTreeSet<Service>>,
}

#[derive(Deserialize)]
struct Manifest {
    api_version: String,
}

pub(crate) struct Config {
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
    pub(crate) upload_timeout: Duration,
    pub(crate) skip_api_version_check: bool,
    pub(crate) compat: crate::compat::Policy,
    pub(crate) accounts: HashMap<AccountName, Vec<Vec<u8>>>,
    /// The services an account is limited to; an account not listed has all of them.
    pub(crate) account_services: HashMap<AccountName, BTreeSet<Service>>,
    pub(crate) hns_accounts: HashSet<AccountName>,
    pub(crate) versioning_accounts: HashSet<AccountName>,
    pub(crate) share_retention_days: u32,
    pub(crate) external_copy_sources: crate::blob_external::Allowlist,
    pub(crate) tls: Option<crate::tls::Settings>,
    pub(crate) oauth: crate::oauth::OAuth,
    pub(crate) delegation: crate::delegation::Keys,
    pub(crate) api_version: ApiVersion,
    pub(crate) telemetry: telemetry::Settings,
}

fn read_file(path: Option<&PathBuf>) -> Result<FileConfig> {
    let Some(path) = path else {
        return Ok(FileConfig::default());
    };
    let text = std::fs::read_to_string(path).context("could not read configuration")?;
    toml::from_str::<FileConfig>(&text).map_err(|error| {
        anyhow::anyhow!(
            "invalid configuration TOML at byte {}",
            error.span().map_or(0, |span| span.start)
        )
    })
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
    pub(crate) fn compat_policy(&self) -> Result<crate::compat::Policy> {
        let file = read_file(self.config.as_ref())?;
        crate::compat::Policy::resolve(
            self.compatibility_mode.or(file.compatibility_mode),
            self.compatibility_allow
                .as_deref()
                .or(file.compatibility_allow.as_deref()),
        )
    }
}

impl Config {
    pub(crate) fn load(options: Options) -> Result<Self> {
        let file = read_file(options.config.as_ref())?;
        let binding = options
            .bind
            .or(file.bind)
            .unwrap_or(Ipv4Addr::LOCALHOST.into());
        let port = options.port.or(file.port).unwrap_or(10000);
        let admin_port = options.admin_port.or(file.admin_port).unwrap_or(10005);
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
        let ports = [
            (Service::Blob, port),
            (
                Service::Queue,
                service_port(Service::Queue, options.queue_port.or(file.queue_port)),
            ),
            (
                Service::Table,
                service_port(Service::Table, options.table_port.or(file.table_port)),
            ),
            (
                Service::Dfs,
                service_port(Service::Dfs, options.dfs_port.or(file.dfs_port)),
            ),
            (
                Service::File,
                service_port(Service::File, options.file_port.or(file.file_port)),
            ),
        ];
        let mut used = BTreeSet::new();
        for (service, port) in ports
            .iter()
            .filter(|(service, _)| services.contains(service))
            .chain([&(Service::Blob, admin_port)])
        {
            ensure!(
                *port == 0 || used.insert(*port),
                "service ports must differ ({} conflicts)",
                service.name()
            );
        }
        let address = |service: Service| {
            let port = ports
                .iter()
                .find_map(|(candidate, port)| (*candidate == service).then_some(*port))
                .unwrap_or(0);
            SocketAddr::new(binding, port)
        };
        let in_memory = options.in_memory.or(file.in_memory).unwrap_or(false);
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
        let memory_limit = options
            .memory_limit
            .or(file.memory_limit)
            .unwrap_or(64 * MIB);
        let max_blob_bytes = options
            .max_blob_bytes
            .or(file.max_blob_bytes)
            .unwrap_or(256 * MIB);
        let max_block_bytes = options
            .max_block_bytes
            .or(file.max_block_bytes)
            .unwrap_or(5000 * MIB);
        let max_assembled_blob_bytes = options
            .max_assembled_blob_bytes
            .or(file.max_assembled_blob_bytes)
            .unwrap_or(512 * MIB);
        ensure!(
            (1..=5000 * MIB).contains(&max_blob_bytes),
            "max-blob-bytes must be between 1 and 5242880000"
        );
        ensure!(
            (1..=5000 * MIB).contains(&max_block_bytes),
            "max-block-bytes must be between 1 and 5242880000"
        );
        ensure!(
            memory_limit > 0 && memory_limit <= 16 * 1024 * MIB,
            "memory-limit must be between 1 and 17179869184"
        );
        ensure!(
            (1..=16 * 1024 * MIB).contains(&max_assembled_blob_bytes),
            "max-assembled-blob-bytes must be between 1 and 17179869184"
        );
        let upload_timeout = options
            .upload_timeout_seconds
            .or(file.upload_timeout_seconds)
            .unwrap_or(60);
        ensure!(
            (1..=600).contains(&upload_timeout),
            "upload-timeout-seconds must be between 1 and 600"
        );

        let Accounts {
            keys: accounts,
            hns: account_hns,
            versioning: account_versioning,
            services: account_services,
        } = load_accounts(file.accounts, binding.is_loopback())?;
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
        let external_copy_sources = crate::blob_external::Allowlist::parse(
            &options
                .allow_external_copy_sources
                .or(file.allow_external_copy_sources)
                .unwrap_or_default(),
        )
        .context("invalid allow-external-copy-sources")?;
        let share_retention_days = options
            .share_retention_days
            .or(file.share_retention_days)
            .unwrap_or(0);
        ensure!(
            share_retention_days <= 365,
            "share-retention-days must be between 0 and 365"
        );
        let test_clock = options.test_clock.or(file.test_clock).unwrap_or(false);
        ensure!(
            !test_clock || binding.is_loopback(),
            "--test-clock requires loopback binding"
        );
        let fault_injection = options
            .fault_injection
            .or(file.fault_injection)
            .unwrap_or(false);
        ensure!(
            !fault_injection || binding.is_loopback(),
            "--fault-injection requires loopback binding"
        );
        let manifest: Manifest =
            serde_json::from_str(CONFORMANCE).context("invalid embedded protocol manifest")?;
        let api_version = ApiVersion::parse(&manifest.api_version)
            .map_err(|_| anyhow::anyhow!("invalid Blob API version in the protocol manifest"))?;
        Ok(Self {
            blob: address(Service::Blob),
            queue: address(Service::Queue),
            table: address(Service::Table),
            dfs: address(Service::Dfs),
            file: address(Service::File),
            services,
            admin: SocketAddr::new(binding, admin_port),
            location,
            memory_limit,
            max_blob_bytes,
            max_block_bytes,
            max_assembled_blob_bytes,
            test_clock,
            fault_injection,
            upload_timeout: Duration::from_secs(upload_timeout),
            skip_api_version_check: options
                .skip_api_version_check
                .or(file.skip_api_version_check)
                .unwrap_or(false),
            compat: crate::compat::Policy::resolve(
                options.compatibility_mode.or(file.compatibility_mode),
                options
                    .compatibility_allow
                    .as_deref()
                    .or(file.compatibility_allow.as_deref()),
            )?,
            accounts,
            account_services,
            hns_accounts,
            versioning_accounts,
            share_retention_days,
            external_copy_sources,
            tls: crate::tls::Settings::resolve(options.tls, file.tls)?,
            oauth: crate::oauth::OAuth::resolve(options.oauth, file.oauth, binding.is_loopback())?,
            delegation: crate::delegation::Keys::default(),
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

fn load_accounts(mut entries: Vec<AccountConfig>, loopback: bool) -> Result<Accounts> {
    let env_name = env_value("AZUIFER_ACCOUNT_NAME")?;
    if let Some(key) = env_value("AZUIFER_ACCOUNT_KEY")? {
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
    build_accounts(entries, loopback)
}

/// Data Lake runs on the hierarchical namespace, so an account cannot be limited to it
/// without having one.
fn check_service_limits(
    limits: &HashMap<AccountName, BTreeSet<Service>>,
    hns: &HashSet<AccountName>,
) -> Result<()> {
    for (account, services) in limits {
        ensure!(
            !services.contains(&Service::Dfs) || hns.contains(account),
            "account `{}` lists the dfs service but has no hierarchical namespace; set hns = true",
            account.as_str()
        );
    }
    Ok(())
}

fn build_accounts(entries: Vec<AccountConfig>, loopback: bool) -> Result<Accounts> {
    let mut result = Accounts {
        keys: HashMap::new(),
        hns: HashSet::new(),
        versioning: HashSet::new(),
        services: HashMap::new(),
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
                ensure!(
                    loopback || key != PUBLIC_DEV_KEY,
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
        if let Some(names) = &entry.services {
            let services = Service::parse_names(names.iter().map(String::as_str))
                .with_context(|| format!("invalid services for account `{}`", name.as_str()))?;
            result.services.insert(name.clone(), services);
        }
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
mod tests {
    use super::*;

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn accounts(toml: &str) -> Result<Accounts> {
        let file: FileConfig = toml::from_str(toml).unwrap();
        build_accounts(file.accounts, true)
    }

    fn name(text: &str) -> AccountName {
        AccountName::parse(text).unwrap()
    }

    #[test]
    fn an_account_with_only_a_name_and_keys_keeps_every_default() {
        let parsed = accounts(&format!(
            "[[accounts]]\nname = \"plain\"\nkeys = [\"{}\"]\n",
            key(1)
        ))
        .unwrap();
        assert!(parsed.keys.contains_key(&name("plain")));
        assert!(parsed.hns.is_empty() && parsed.versioning.is_empty());
        assert!(parsed.services.is_empty(), "no limit unless one is listed");
    }

    #[test]
    fn each_account_carries_its_own_namespace_versioning_and_services() {
        let parsed = accounts(&format!(
            "[[accounts]]\nname = \"lake\"\nkeys = [\"{0}\"]\nhns = true\nversioning = true\n\
             services = [\"dfs\", \"blob\"]\n\
             [[accounts]]\nname = \"queues\"\nkeys = [\"{0}\", \"{1}\"]\nservices = [\"queue\", \"table\"]\n\
             [[accounts]]\nname = \"off\"\nkeys = [\"{0}\"]\nhns = false\n",
            key(1),
            key(2)
        ))
        .unwrap();
        assert_eq!(parsed.keys.len(), 3);
        assert_eq!(parsed.keys[&name("queues")].len(), 2);
        assert!(parsed.hns == HashSet::from([name("lake")]));
        assert!(parsed.versioning == HashSet::from([name("lake")]));
        assert_eq!(
            parsed.services[&name("lake")],
            BTreeSet::from([Service::Blob, Service::Dfs])
        );
        assert_eq!(
            parsed.services[&name("queues")],
            BTreeSet::from([Service::Queue, Service::Table])
        );
        assert!(!parsed.services.contains_key(&name("off")));
    }

    #[test]
    fn a_bad_services_list_is_refused_with_the_account_it_belongs_to() {
        let refused = |services: &str| {
            let toml = format!(
                "[[accounts]]\nname = \"acct\"\nkeys = [\"{}\"]\nservices = {services}\n",
                key(1)
            );
            format!("{:#}", accounts(&toml).err().expect("refused"))
        };
        assert!(refused("[]").contains("at least one service"));
        assert!(refused("[\"blob\", \"blob\"]").contains("duplicate service `blob`"));
        let unknown = refused("[\"blob\", \"smtp\"]");
        assert!(unknown.contains("unknown service `smtp`"), "{unknown}");
        assert!(unknown.contains("account `acct`"), "{unknown}");
    }

    #[test]
    fn unknown_fields_and_wrong_types_are_refused_not_ignored() {
        let toml = |extra: &str| {
            format!(
                "[[accounts]]\nname = \"acct\"\nkeys = [\"{}\"]\n{extra}\n",
                key(1)
            )
        };
        for bad in [
            "hnss = true",
            "hns = \"yes\"",
            "versioning = 1",
            "services = \"blob\"",
        ] {
            assert!(
                toml::from_str::<FileConfig>(&toml(bad)).is_err(),
                "`{bad}` must not parse"
            );
        }
    }

    #[test]
    fn accounts_are_unique_and_their_keys_valid() {
        let entry =
            |name: &str, keys: &str| format!("[[accounts]]\nname = \"{name}\"\nkeys = {keys}\n");
        let one = format!("[\"{}\"]", key(1));
        let duplicate = format!("{}{}", entry("same", &one), entry("same", &one));
        assert!(format!("{:#}", accounts(&duplicate).err().unwrap()).contains("duplicate account"));
        let three = format!("[\"{0}\", \"{0}\", \"{0}\"]", key(1));
        assert!(accounts(&entry("many", &three)).is_err(), "one or two keys");
        assert!(accounts(&entry("none", "[]")).is_err());
        assert!(
            accounts(&entry(
                "short",
                &format!("[\"{}\"]", STANDARD.encode([1u8; 8]))
            ))
            .is_err()
        );
        assert!(accounts(&entry("bad", "[\"not base64!\"]")).is_err());
        assert!(
            accounts(&entry("Upper_Case", &one)).is_err(),
            "invalid account name"
        );
    }

    #[test]
    fn data_lake_needs_a_namespace() {
        let limits = HashMap::from([(name("lake"), BTreeSet::from([Service::Dfs]))]);
        assert!(check_service_limits(&limits, &HashSet::new()).is_err());
        assert!(check_service_limits(&limits, &HashSet::from([name("lake")])).is_ok());
        let blob_only = HashMap::from([(name("lake"), BTreeSet::from([Service::Blob]))]);
        assert!(check_service_limits(&blob_only, &HashSet::new()).is_ok());
    }
}
