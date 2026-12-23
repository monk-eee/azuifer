//! Declarative resource and fixture seeding from `azuifer.toml` (ADR-0062, ADR-0071).
//!
//! Each `[[accounts]]` block may declare `containers`, `queues`, `tables`, and `shares` to
//! ensure exist before listeners accept traffic. Every resource name is validated through the
//! owning service's domain type at configuration load (`azuifer config validate` and `serve`).
//! Startup seeding is strictly idempotent: already-existing resources and their data are kept
//! untouched across restarts.

mod fixtures;
pub(crate) use fixtures::{BlobSeed, FileSeed, FixtureInputs};
use fixtures::{BlobSpec, EntitySpec, FileSpec, MessageSpec};

use crate::config::{Config, Service};
use crate::error::FromAnyhow as _;
use crate::error::{Result, bail, ensure};
use axum::http::HeaderValue;
use azuifer_blob::{
    domain::{BlobWrite, ContainerCreate},
    store::Store as NamespaceStore,
};
use azuifer_core::domain::{
    AccountName, BlobKey, ContainerKey, ContainerName, ContentHeaders, ContentLength, Error,
    Metadata, PublicAccess, xml_safe,
};
use azuifer_files::{Protocol as ShareProtocol, ShareName};
use azuifer_queue::QueueName;
use azuifer_table::TableName;
use ohno::IntoAppError as _;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

const MAX_METADATA_BYTES: usize = 8 * 1024;
const MAX_SHARE_QUOTA_GIB: u64 = 102_400;

/// Raw TOML `containers` entry: either a plain name string or a detailed table.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum ContainerEntry {
    Name(String),
    Detailed(ContainerSpec),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ContainerSpec {
    name: String,
    public_access: Option<String>,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
    /// Version-level WORM support, which Azure sets when it creates the container (ADR-0068).
    #[serde(default)]
    immutable_storage_with_versioning: bool,
    #[serde(default)]
    blobs: Vec<BlobSpec>,
}

/// Raw TOML `queues` entry: either a plain name string or a detailed table.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum QueueEntry {
    Name(String),
    Detailed(QueueSpec),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct QueueSpec {
    name: String,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
    #[serde(default)]
    messages: Vec<MessageSpec>,
}

#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum TableEntry {
    Name(String),
    Detailed(TableSpec),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TableSpec {
    name: String,
    #[serde(default)]
    entities: Vec<EntitySpec>,
}

/// Raw TOML `shares` entry: either a plain name string or a detailed table.
#[derive(Deserialize)]
#[serde(untagged)]
pub(crate) enum ShareEntry {
    Name(String),
    Detailed(ShareSpec),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShareSpec {
    name: String,
    quota_gib: Option<u64>,
    protocol: Option<String>,
    #[serde(default)]
    metadata: BTreeMap<String, String>,
    #[serde(default)]
    files: Vec<FileSpec>,
}

/// Unvalidated seed lists collected from one `[[accounts]]` entry.
#[cfg_attr(test, derive(Default, Deserialize))]
#[cfg_attr(test, serde(default, deny_unknown_fields))]
pub(crate) struct RawAccountSeeds {
    pub(crate) containers: Vec<ContainerEntry>,
    pub(crate) queues: Vec<QueueEntry>,
    pub(crate) tables: Vec<TableEntry>,
    pub(crate) shares: Vec<ShareEntry>,
}

#[cfg(test)]
pub(crate) fn fuzz_seeds(input: &[u8], root: &std::path::Path) -> bool {
    let Ok(text) = std::str::from_utf8(input) else {
        return false;
    };
    let Ok(raw) = toml::from_str::<RawAccountSeeds>(text) else {
        return false;
    };
    let account = AccountName::parse("testaccount").unwrap();
    let mut inputs = FixtureInputs::new(root, &(16 << 20).into());
    let Ok(seeds) = parse_account_seeds(&account, raw, None, &mut inputs) else {
        return false;
    };
    let mut plan = SeedPlan::default();
    plan.push(account.clone(), seeds);
    plan.check_blobs(&HashSet::from([account]), 4096).is_ok()
}

/// Validated container seed entry.
#[derive(Clone)]
pub(crate) struct ContainerSeed {
    pub(crate) name: ContainerName,
    pub(crate) public_access: PublicAccess,
    pub(crate) metadata: Metadata,
    pub(crate) immutable_versioning: bool,
    pub(crate) blobs: Vec<BlobSeed>,
}

/// Validated queue seed entry.
#[derive(Clone)]
pub(crate) struct QueueSeed {
    pub(crate) name: QueueName,
    pub(crate) metadata: BTreeMap<String, String>,
    pub(crate) messages: Vec<azuifer_queue::NewMessage>,
}

#[derive(Clone)]
pub(crate) struct TableSeed {
    pub(crate) name: TableName,
    pub(crate) entities: Vec<azuifer_table::SeedEntity>,
}

/// Validated FileREST share seed entry.
#[derive(Clone)]
pub(crate) struct ShareSeed {
    pub(crate) name: ShareName,
    pub(crate) quota_gib: Option<u64>,
    pub(crate) protocol: ShareProtocol,
    pub(crate) metadata: BTreeMap<String, String>,
    pub(crate) files: Vec<FileSeed>,
}

/// All validated startup resource seeds for a single account.
#[derive(Clone, Default)]
pub(crate) struct AccountSeeds {
    pub(crate) containers: Vec<ContainerSeed>,
    pub(crate) queues: Vec<QueueSeed>,
    pub(crate) tables: Vec<TableSeed>,
    pub(crate) shares: Vec<ShareSeed>,
}

impl AccountSeeds {
    fn is_empty(&self) -> bool {
        self.containers.is_empty()
            && self.queues.is_empty()
            && self.tables.is_empty()
            && self.shares.is_empty()
    }
}

/// Validated startup resource seeds across all configured accounts, preserving config order.
#[derive(Clone, Default)]
pub(crate) struct SeedPlan {
    entries: Vec<(AccountName, AccountSeeds)>,
}

impl SeedPlan {
    pub(crate) fn push(&mut self, account: AccountName, seeds: AccountSeeds) {
        if !seeds.is_empty() {
            self.entries.push((account, seeds));
        }
    }

    pub(crate) fn accounts(&self) -> &[(AccountName, AccountSeeds)] {
        &self.entries
    }
}

/// Validates every seed entry on one account against its domain rules, uniqueness, and
/// optional per-account `services` restriction.
pub(crate) fn parse_account_seeds(
    account: &AccountName,
    raw: RawAccountSeeds,
    allowed_services: Option<&BTreeSet<Service>>,
    inputs: &mut FixtureInputs,
) -> Result<AccountSeeds> {
    let acct = account.as_str();
    let containers = parse_containers(acct, raw.containers, inputs)?;
    let queues = parse_queues(acct, raw.queues, inputs)?;
    let tables = parse_tables(acct, raw.tables, inputs)?;
    let shares = parse_shares(acct, raw.shares, inputs)?;

    if let Some(services) = allowed_services {
        if !containers.is_empty() {
            ensure!(
                services.contains(&Service::Blob) || services.contains(&Service::Dfs),
                "account `{acct}` seeds containers but excludes both `blob` and `dfs` from `services`"
            );
        }
        if !queues.is_empty() {
            ensure!(
                services.contains(&Service::Queue),
                "account `{acct}` seeds queues but excludes `queue` from `services`"
            );
        }
        if !tables.is_empty() {
            ensure!(
                services.contains(&Service::Table),
                "account `{acct}` seeds tables but excludes `table` from `services`"
            );
        }
        if !shares.is_empty() {
            ensure!(
                services.contains(&Service::File),
                "account `{acct}` seeds shares but excludes `file` from `services`"
            );
        }
    }

    Ok(AccountSeeds {
        containers,
        queues,
        tables,
        shares,
    })
}

fn parse_containers(
    account: &str,
    entries: Vec<ContainerEntry>,
    inputs: &mut FixtureInputs,
) -> Result<Vec<ContainerSeed>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let (raw_name, raw_access, raw_meta, immutable_versioning, blobs) = match entry {
            ContainerEntry::Name(name) => (name, None, BTreeMap::new(), false, Vec::new()),
            ContainerEntry::Detailed(spec) => (
                spec.name,
                spec.public_access,
                spec.metadata,
                spec.immutable_storage_with_versioning,
                spec.blobs,
            ),
        };
        let name = ContainerName::parse(&raw_name).map_err(|_| {
            ohno::app_err!("invalid container name `{raw_name}` in account `{account}`")
        })?;
        ensure!(
            seen.insert(name.as_str().to_owned()),
            "duplicate container `{raw_name}` in account `{account}`"
        );
        let public_access = match raw_access.as_deref() {
            None | Some("off") => PublicAccess::Private,
            Some("blob") => PublicAccess::Blob,
            Some("container") => PublicAccess::Container,
            Some(other) => bail!(
                "invalid public_access `{other}` for container `{raw_name}` in account `{account}` (expected \"off\", \"blob\", or \"container\")"
            ),
        };
        let metadata = validate_metadata(account, "container", name.as_str(), raw_meta)?;
        out.push(ContainerSeed {
            blobs: inputs.blobs(account, blobs).into_app_err_with(|| {
                format!("blob fixtures for container `{raw_name}` in account `{account}`")
            })?,
            name,
            public_access,
            metadata,
            immutable_versioning,
        });
    }
    Ok(out)
}

fn parse_queues(
    account: &str,
    entries: Vec<QueueEntry>,
    inputs: &mut FixtureInputs,
) -> Result<Vec<QueueSeed>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let (raw_name, raw_meta, messages) = match entry {
            QueueEntry::Name(name) => (name, BTreeMap::new(), Vec::new()),
            QueueEntry::Detailed(spec) => (spec.name, spec.metadata, spec.messages),
        };
        let name = QueueName::parse_checked(&raw_name).ok_or_else(|| {
            ohno::app_err!("invalid queue name `{raw_name}` in account `{account}`")
        })?;
        ensure!(
            seen.insert(name.as_str().to_owned()),
            "duplicate queue `{raw_name}` in account `{account}`"
        );
        let metadata = validate_metadata(account, "queue", name.as_str(), raw_meta)?;
        let messages = inputs.messages(messages).into_app_err_with(|| {
            format!("message fixtures for queue `{raw_name}` in account `{account}`")
        })?;
        out.push(QueueSeed {
            name,
            metadata,
            messages,
        });
    }
    Ok(out)
}

fn parse_tables(
    account: &str,
    entries: Vec<TableEntry>,
    inputs: &mut FixtureInputs,
) -> Result<Vec<TableSeed>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let (raw_name, entities) = match entry {
            TableEntry::Name(name) => (name, Vec::new()),
            TableEntry::Detailed(spec) => (spec.name, spec.entities),
        };
        let name = TableName::parse_checked(&raw_name).ok_or_else(|| {
            ohno::app_err!("invalid table name `{raw_name}` in account `{account}`")
        })?;
        ensure!(
            seen.insert(name.key()),
            "duplicate table `{raw_name}` in account `{account}`"
        );
        let entities = inputs.entities(entities).into_app_err_with(|| {
            format!("entity fixtures for table `{raw_name}` in account `{account}`")
        })?;
        out.push(TableSeed { name, entities });
    }
    Ok(out)
}

fn parse_shares(
    account: &str,
    entries: Vec<ShareEntry>,
    inputs: &mut FixtureInputs,
) -> Result<Vec<ShareSeed>> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let (raw_name, quota_gib, raw_protocol, raw_meta, files) = match entry {
            ShareEntry::Name(name) => (name, None, None, BTreeMap::new(), Vec::new()),
            ShareEntry::Detailed(spec) => (
                spec.name,
                spec.quota_gib,
                spec.protocol,
                spec.metadata,
                spec.files,
            ),
        };
        let name = ShareName::parse(&raw_name).map_err(|_| {
            ohno::app_err!("invalid share name `{raw_name}` in account `{account}`")
        })?;
        ensure!(
            seen.insert(name.as_str().to_owned()),
            "duplicate share `{raw_name}` in account `{account}`"
        );
        if let Some(quota) = quota_gib {
            ensure!(
                (1..=MAX_SHARE_QUOTA_GIB).contains(&quota),
                "invalid quota_gib {quota} for share `{raw_name}` in account `{account}` (expected 1..={MAX_SHARE_QUOTA_GIB})"
            );
        }
        let protocol = match raw_protocol.as_deref() {
            None => ShareProtocol::Smb,
            Some(value) => ShareProtocol::parse(value).map_err(|_| {
                ohno::app_err!(
                    "invalid protocol `{value}` for share `{raw_name}` in account `{account}` (expected \"SMB\" or \"NFS\")"
                )
            })?,
        };
        let metadata = validate_metadata(account, "share", name.as_str(), raw_meta)?;
        out.push(ShareSeed {
            files: inputs
                .files(account, protocol, files)
                .into_app_err_with(|| {
                    format!("file fixtures for share `{raw_name}` in account `{account}`")
                })?,
            name,
            quota_gib,
            protocol,
            metadata,
        });
    }
    Ok(out)
}

/// Validates Azure resource metadata (C# identifier keys, case-insensitive uniqueness,
/// XML-safe and HTTP-header-safe values, and the 8 KiB combined budget), returning lowercase
/// keys matching HTTP header normalization.
fn validate_metadata(
    account: &str,
    kind: &str,
    resource: &str,
    raw: BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut normalized = BTreeMap::new();
    let mut total_bytes = 0usize;
    for (key, value) in raw {
        let mut bytes = key.bytes();
        let valid_key = bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
        ensure!(
            valid_key,
            "invalid metadata key `{key}` for {kind} `{resource}` in account `{account}`"
        );
        ensure!(
            xml_safe(&value) && HeaderValue::from_str(&value).is_ok(),
            "invalid metadata value for key `{key}` on {kind} `{resource}` in account `{account}`"
        );
        total_bytes += key.len() + value.len();
        let lower = key.to_ascii_lowercase();
        ensure!(
            normalized.insert(lower, value).is_none(),
            "duplicate metadata key `{key}` for {kind} `{resource}` in account `{account}`"
        );
    }
    ensure!(
        total_bytes <= MAX_METADATA_BYTES,
        "metadata exceeds {MAX_METADATA_BYTES} bytes for {kind} `{resource}` in account `{account}`"
    );
    Ok(normalized)
}

/// Seeds configured Blob/DFS containers into the shared namespace store before listeners
/// accept traffic. Existing containers and their contents are left untouched.
pub(crate) async fn seed_containers(store: &NamespaceStore, config: &Config) -> Result<()> {
    for (account, seeds) in config.seeds.accounts() {
        if seeds.containers.is_empty() {
            continue;
        }
        let blob_active =
            config.services.contains(&Service::Blob) && config.serves(Service::Blob, account);
        let dfs_active = config.services.contains(&Service::Dfs)
            && config.serves(Service::Dfs, account)
            && config.hns_accounts.contains(account);
        if !blob_active && !dfs_active {
            azuifer_core::observability::record(azuifer_core::observability::SeedSkippedEvent {
                account: account.as_str(),
                count: seeds.containers.len() as u64,
            });
            continue;
        }
        for seed in &seeds.containers {
            let key = ContainerKey {
                account: account.clone(),
                name: seed.name.clone(),
            };
            let options = ContainerCreate {
                metadata: seed.metadata.clone(),
                public_access: seed.public_access,
                encryption: Default::default(),
            };
            match store.create_container(key.clone(), options).await {
                Ok(_) => {
                    if seed.immutable_versioning {
                        store
                            .enable_immutable_versioning(key.clone())
                            .await
                            .map_err(|error| ohno::app_err!("{error:?}"))?;
                    }
                    azuifer_core::observability::record(
                        azuifer_core::observability::SeedCreatedEvent {
                            kind: "container",
                            account: account.as_str(),
                            name: seed.name.as_str(),
                        },
                    );
                }
                Err(Error::ContainerExists) => azuifer_core::observability::record(
                    azuifer_core::observability::SeedPreservedEvent {
                        kind: "container",
                        account: account.as_str(),
                        name: seed.name.as_str(),
                    },
                ),
                Err(error) => {
                    return Err(ohno::app_err!("{error:?}")).into_app_err_with(|| {
                        format!(
                            "failed to seed container `{}` for account `{}`",
                            seed.name.as_str(),
                            account.as_str()
                        )
                    });
                }
            }
            for blob in &seed.blobs {
                seed_blob(store, &key, blob).await.map_err(|error| {
                    let error = match error {
                        Error::QuotaExceeded => azuifer_core::memory::SEED_FULL.to_owned(),
                        error => format!("{error:?}"),
                    };
                    ohno::app_err!(
                        "failed to seed blob `{}` in container `{}`: {error}",
                        blob.name.as_str(),
                        seed.name.as_str()
                    )
                })?;
            }
        }
    }

    Ok(())
}

async fn seed_blob(
    store: &NamespaceStore,
    container: &ContainerKey,
    blob: &BlobSeed,
) -> azuifer_core::domain::Result<()> {
    let data = &blob.data;
    let mut upload = store
        .begin_upload(ContentLength(data.bytes.len() as u64))
        .await?;
    upload.push(data.bytes.clone()).await?;
    store
        .ensure_blob(
            BlobKey {
                container: container.clone(),
                path: blob.name.clone(),
            },
            BlobWrite::seed(
                ContentHeaders {
                    content_type: data
                        .content_type
                        .clone()
                        .unwrap_or_else(|| "application/octet-stream".into()),
                    ..Default::default()
                },
                data.metadata.clone(),
                blob.tags.clone(),
            ),
            upload.finish(None).await?,
        )
        .await
}

pub(crate) async fn seed_queues(
    store: &azuifer_queue::Store,
    config: &crate::config::Config,
) -> crate::error::Result<()> {
    use ohno::IntoAppError as _;
    for (account, seeds) in config.seeds.accounts() {
        if seeds.queues.is_empty() || !config.serves(Service::Queue, account) {
            continue;
        }
        for seed in &seeds.queues {
            match store
                .create_queue_with_messages(
                    account.clone(),
                    seed.name.as_str().to_owned(),
                    seed.metadata.clone(),
                    seed.messages.clone(),
                )
                .await
            {
                Ok(azuifer_queue::Created::New) => azuifer_core::observability::record(
                    azuifer_core::observability::SeedCreatedEvent {
                        kind: "queue",
                        account: account.as_str(),
                        name: seed.name.as_str(),
                    },
                ),
                Ok(azuifer_queue::Created::Existing)
                | Err(azuifer_queue::QueueError::QueueAlreadyExists) => {
                    azuifer_core::observability::record(
                        azuifer_core::observability::SeedPreservedEvent {
                            kind: "queue",
                            account: account.as_str(),
                            name: seed.name.as_str(),
                        },
                    )
                }
                Err(error) => {
                    return Err(ohno::app_err!("{}", error.code())).into_app_err_with(|| {
                        format!(
                            "failed to seed queue `{}` for account `{}`",
                            seed.name.as_str(),
                            account.as_str()
                        )
                    });
                }
            }
        }
    }
    Ok(())
}

pub(crate) async fn seed_tables(
    store: &azuifer_table::Store,
    config: &crate::config::Config,
    now: std::time::SystemTime,
) -> crate::error::Result<()> {
    for (account, seeds) in config.seeds.accounts() {
        if seeds.tables.is_empty() || !config.serves(Service::Table, account) {
            continue;
        }
        for seed in &seeds.tables {
            azuifer_table::seed_table(store, account.clone(), &seed.name, &seed.entities, now)
                .await
                .app()?;
        }
    }
    Ok(())
}

pub(crate) async fn seed_shares(
    store: &azuifer_files::Store,
    config: &crate::config::Config,
) -> crate::error::Result<()> {
    for (account, seeds) in config.seeds.accounts() {
        if seeds.shares.is_empty() || !config.serves(Service::File, account) {
            continue;
        }
        for seed in &seeds.shares {
            let files: Vec<azuifer_files::SeedFile<'_>> =
                seed.files.iter().map(|f| f.as_seed_file()).collect();
            azuifer_files::seed_share(
                store,
                account.clone(),
                &seed.name,
                seed.protocol,
                seed.quota_gib,
                seed.metadata.clone(),
                &files,
            )
            .await
            .app()?;
        }
    }
    Ok(())
}
