mod append;
mod blobs;
mod block_content;
mod blocks;
#[cfg(test)]
mod cleanup_tests;
mod commit_tail;
mod containers;
mod copy;
mod deleted_containers;
mod dfs_acl;
mod dfs_data;
mod dfs_paths;
mod dfs_tree;
mod expiry;
mod immutability;
mod listing;
mod namespace;
mod page_history;
mod pages;
mod pending_copy;
mod prepared_upload;
mod probe;
mod read_pool;
mod readers;
mod recovery;
pub(crate) mod reset;
mod rows;
mod schema;
mod service;
mod snapshots;
mod tags;
mod uncommitted;
mod upload;

use crate::domain::BlobInfo;
use anyhow::Context as _;
use axum::body::Bytes;
use azuifer_core::clock::Clock;
use azuifer_core::domain::{BlobKey, ContainerKey, ContentLength, Entity, Error, Result};
use azuifer_core::extent_readers::Readers;
use azuifer_core::lease::{LeaseId, StoredLease};
use azuifer_core::memory::{Budget, Contents, Metadata};
use azuifer_core::runtime_metrics::{self, Access, Failure};
use azuifer_core::sqlite::{
    DirectoryLock, lock_directory, require_database, require_directory, require_file_if_present,
    sync_directory,
};
use azuifer_core::stamp::Ticks;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use readers::reclaim;
use rows::{blob_row, lease_row};
use rusqlite::{Connection, OptionalExtension as _, Row, params};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::{Seek as _, SeekFrom},
    ops::Range,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
};
use uuid::Uuid;

pub(crate) use append::Appended;
pub(crate) use containers::LeaseResult;
use containers::container_encryption;
pub(crate) use copy::SourceBytes;
pub(crate) use deleted_containers::ListedContainer;
pub(crate) use dfs_acl::{AclMode, RecursiveAcl, RecursiveOutcome};
pub(crate) use dfs_data::{Append, Flush, LeaseUse};
pub(crate) use dfs_paths::{
    AccessUpdate, Caller, CreatePath, DeletedPathsPage, Need, PathError, PathView, PropertyUpdate,
    Undeleted, parse_deleted_cursor,
};
pub(crate) use dfs_tree::Rename;
pub use immutability::{ContainerImmutabilityPolicy, ContainerPolicyError};
pub use pending_copy::HeldCopy;
pub use reset::EXTENT_IDS;
pub fn schema_version() -> i64 {
    schema::supported()
}
pub(crate) use pages::{PageRanges, PageWritten, RangeBody};
pub use reset::NamespaceReset;
pub(crate) use snapshots::{Deletion, ExtendedListing, Listed, Selected};
pub(crate) use tags::TaggedBlob;
pub(crate) use upload::body_error;
pub use upload::{Upload, Uploaded};
use upload::{UploadedData, staging_file};

#[derive(Clone)]
pub struct Store(Arc<Inner>);

struct Inner {
    db: Mutex<Connection>,
    mode: Mode,
    clock: Clock,
    hns_accounts: HashSet<azuifer_core::domain::AccountName>,
    pending_copies: pending_copy::Registry,
    expired_blocks: uncommitted::CleanUp,
    overdue: expiry::Sweep,
    deleted_history: expiry::Sweep,
}

enum Mode {
    Disk {
        extents: PathBuf,
        _lock: DirectoryLock,
        /// Extents that downloads in flight still read.
        readers: Arc<Readers>,
        read_pool: Box<read_pool::ReadPool>,
        leftovers: Leftovers,
    },
    Memory {
        contents: Contents,
        metadata: Metadata,
        leftovers: Leftovers,
    },
}

/// Unused content that could not be freed yet.
type Leftovers = Mutex<Vec<Uuid>>;

impl Mode {
    fn leftovers(&self) -> std::sync::MutexGuard<'_, Vec<Uuid>> {
        let (Self::Disk { leftovers, .. } | Self::Memory { leftovers, .. }) = self;
        leftovers.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Where the page ranges of a blob are found.
#[derive(Clone, Copy, Eq, PartialEq)]
enum ContentSource {
    Blob,
    /// A history row, by its `kind` and `state_id`.
    History(i64, i64),
}

pub(crate) enum Payload {
    Disk(File),
    Memory(Bytes),
    /// Sparse content of a page or append blob: extent slices and zero-filled holes.
    Ranges(RangeBody),
}

pub(crate) struct Download {
    pub(crate) info: BlobInfo,
    pub(crate) range: Option<Range<u64>>,
    pub(crate) payload: Option<Payload>,
    /// Header name and Base64 value of the checksum of the returned range.
    pub(crate) range_checksum: Option<(&'static str, String)>,
}

pub(crate) enum PathRead {
    File(Box<Download>),
    /// A directory, its user-defined properties (Blob metadata), and encryption metadata.
    Directory(
        Entity,
        azuifer_core::domain::Metadata,
        crate::blob::encryption::BlobEncryption,
    ),
}

impl Store {
    pub fn open(
        location: Option<&Path>,
        memory: impl Into<Budget>,
        clock: Clock,
        hns_accounts: HashSet<azuifer_core::domain::AccountName>,
    ) -> anyhow::Result<Self> {
        let (mut db, mode) = if let Some(root) = location {
            let lock = lock_directory(
                root,
                "azuifer.lock",
                "could not create the storage directory",
                "the storage directory is already in use",
            )?;
            let extents = root.join("content");
            fs::create_dir_all(&extents)?;
            require_directory(&extents)?;
            sync_directory(root)?;
            require_database(root, "metadata.sqlite3")?;
            let db = azuifer_core::sqlite::open_disk(
                &root.join("metadata.sqlite3"),
                "could not open metadata",
                "storage does not support SQLite WAL",
            )?;
            let readers = Arc::new(Readers::default());
            let read_pool =
                read_pool::ReadPool::open(&root.join("metadata.sqlite3"), readers.clone())
                    .context("could not open namespace WAL readers")?;
            (
                db,
                Mode::Disk {
                    extents,
                    _lock: lock,
                    readers,
                    read_pool: Box::new(read_pool),
                    leftovers: Mutex::default(),
                },
            )
        } else {
            let budget = memory.into();
            (
                azuifer_core::sqlite::open_memory()?,
                Mode::Memory {
                    metadata: Metadata::new(&budget),
                    contents: Contents::new(budget),
                    leftovers: Mutex::default(),
                },
            )
        };
        schema::migrate(&mut db).context("could not migrate metadata")?;
        db.set_prepared_statement_cache_capacity(CACHED_STATEMENTS);
        uncommitted::date_unknown(&db, clock.now_millis())
            .context("could not date uncommitted blocks")?;
        namespace::restore_parents(&mut db, &hns_accounts, clock.now_millis())?;
        block_content::purge_unreferenced(&db).context("could not recover block manifests")?;
        if let Mode::Disk { extents, .. } = &mode {
            recovery::recover(&db, extents).context("could not recover unreferenced content")?;
        }
        snapshots::purge_at_open(&db, &mode, clock.now_millis())
            .context("could not purge expired deleted content")?;
        pending_copy::fail_interrupted(&db, clock.now_millis())
            .map_err(|error| anyhow::anyhow!("could not close interrupted copies: {error:?}"))?;
        let inner = Arc::new(Inner {
            db: Mutex::new(db),
            mode,
            clock,
            hns_accounts,
            pending_copies: Default::default(),
            expired_blocks: Default::default(),
            overdue: expiry::Sweep::new("expired blobs or soft-deleted containers"),
            deleted_history: expiry::Sweep::new(
                "expired soft-deleted blobs, snapshots or versions",
            ),
        });
        runtime_metrics::register(
            Arc::downgrade(&inner) as std::sync::Weak<dyn runtime_metrics::Probe>
        );
        Ok(Self(inner))
    }

    fn hierarchical(&self, key: &ContainerKey) -> bool {
        self.0.hns_accounts.contains(&key.account)
    }

    /// Runs a metadata action on the blocking pool. The action receives the time
    /// read under the metadata lock, so lease evaluation matches the transaction.
    async fn run<T, F>(&self, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &Mode, i64) -> Result<T> + Send + 'static,
    {
        self.run_to(Access::Write, action).await
    }

    /// [`run`](Self::run) for what works with soft-deleted data: whatever has expired of it is
    /// removed first, or left for later when that fails.
    async fn run_after_purge<T, F>(&self, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &Mode, i64) -> Result<T> + Send + 'static,
    {
        let inner = self.0.clone();
        self.run(move |db, mode, now| {
            inner
                .deleted_history
                .run(now, || snapshots::purge(db, mode, now));
            action(db, mode, now)
        })
        .await
    }

    async fn run_to<T, F>(&self, access: Access, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &Mode, i64) -> Result<T> + Send + 'static,
    {
        let inner = self.0.clone();
        azuifer_core::exec::spawn_blocking(move || inner.run(access, action))
            .await
            .map_err(|_| internal("metadata operation did not complete"))?
    }
}

fn open_extent(dir: &Path, id: Uuid, length: u64, offset: u64) -> Result<File> {
    let path = extent(dir, id);
    require_file_if_present(&path).map_err(io_error)?;
    let mut file = File::open(path).map_err(io_error)?;
    if file.metadata().map_err(io_error)?.len() != length {
        return Err(internal("extent length does not match metadata"));
    }
    file.seek(SeekFrom::Start(offset)).map_err(io_error)?;
    Ok(file)
}

/// Part of an extent kept in memory.
fn memory_slice(contents: &Contents, id: Uuid, offset: u64, length: u64) -> Result<Bytes> {
    let bytes = contents
        .get(id)
        .ok_or_else(|| internal("in-memory content is missing"))?;
    let slice = usize::try_from(offset)
        .ok()
        .zip(usize::try_from(length).ok())
        .and_then(|(offset, length)| Some(offset..offset.checked_add(length)?))
        .filter(|range| range.end <= bytes.len())
        .ok_or_else(|| internal("in-memory content is shorter than its range"))?;
    Ok(bytes.slice(slice))
}

/// Statements that are compiled once per connection. Compiling is often dearer than running them.
trait Cached {
    fn cached_execute(&self, sql: &str, params: impl rusqlite::Params) -> rusqlite::Result<usize>;
    fn cached_row<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        read: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<T>;
}

impl Cached for Connection {
    fn cached_execute(&self, sql: &str, params: impl rusqlite::Params) -> rusqlite::Result<usize> {
        self.prepare_cached(sql)?.execute(params)
    }

    fn cached_row<T>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
        read: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<T> {
        self.prepare_cached(sql)?.query_row(params, read)
    }
}

/// How many statements the writer keeps. All services of the namespace together use fewer than twice
/// as many, and a busy server repeats a few dozen.
const CACHED_STATEMENTS: usize = 128;

fn blob_params(key: &BlobKey) -> [&str; 3] {
    [
        key.container.account.as_str(),
        key.container.name.as_str(),
        key.path.as_str(),
    ]
}

fn remove_staged(db: &Connection, key: &BlobKey) -> Result<Vec<Uuid>> {
    let mut dropped = uncommitted::discard(db, key)?;
    dropped.extend(dfs_data::drop_staged(db, key)?);
    Ok(dropped)
}

const BLOB_COLUMNS: &str = "id, modified, COALESCE(etag, id), created, length, content_type, \
    content_encoding, content_language, content_disposition, cache_control, md5, metadata, \
    access_tier, access_tier_changed, lease_id, lease_state, lease_duration, lease_expiry, \
    copy_id, copy_source, copy_completed, blob_type, sequence_number, append_count, sealed, \
    encryption_scope, cpk_sha256, copy_state";

/// The number of `BLOB_COLUMNS`; a query that selects more starts them at this index.
const BLOB_COLUMN_COUNT: usize = 28;

/// A blob row with its stored lease, for operations that must check or change it.
struct BlobRow {
    info: BlobInfo,
    lease: StoredLease,
}

/// Bytes ready to publish as a blob, with the digest computed while receiving them.
struct Content {
    length: ContentLength,
    data: UploadedData,
    computed_md5: Option<[u8; 16]>,
    origin: Origin,
}

/// Inputs to [`save_row`] that describe the blob metadata and content to publish.
struct RowWrite<'a> {
    id: Uuid,
    options: &'a crate::domain::BlobWrite,
    encryption: &'a crate::blob::encryption::BlobEncryption,
    length: ContentLength,
    computed_md5: Option<[u8; 16]>,
    origin: Origin,
}

/// Where a file came from, for a write that has to say so.
#[derive(Clone, Copy, Default)]
struct Origin {
    /// When it was created, if that was before this write.
    created: Option<u64>,
    /// Data Lake Path - Create made it (ADR-0085).
    data_lake: bool,
}

fn save_blob<'a>(
    db: &Connection,
    mode: &'a Mode,
    key: &BlobKey,
    options: &crate::domain::BlobWrite,
    encryption: &crate::blob::encryption::BlobEncryption,
    content: Content,
    now: i64,
) -> Result<(Entity, upload::Stored<'a>)> {
    let Content {
        length,
        data,
        computed_md5,
        origin,
    } = content;
    crate::blob::page::check_tier(crate::blob::page::BlobKind::Block, options.tier)?;
    let entity = save_row(
        db,
        key,
        RowWrite {
            id: data.id(),
            options,
            encryption,
            length,
            computed_md5,
            origin,
        },
        now,
    )?;
    let stored = data.persist(mode, entity.id)?;
    Ok((entity, stored))
}

/// Publishes the blob row and resets its type to a block blob; page and append callers set their
/// type afterwards. Content persistence is the caller's job.
fn save_row(db: &Connection, key: &BlobKey, write: RowWrite<'_>, now: i64) -> Result<Entity> {
    let RowWrite {
        id,
        options,
        encryption,
        length,
        computed_md5,
        origin,
    } = write;
    let entity = entity_with_id(now, id)?;
    let metadata = serde_json::to_string(&options.metadata)
        .map_err(|_| internal("could not encode metadata"))?;
    let [account, container, name] = blob_params(key);
    let md5 = options.md5.or(computed_md5);
    let tier = options.tier.map_or("", |tier| tier.name());
    let (copy_id, copy_source, copy_completed, copy_state) = options.copy.as_ref().map_or_else(
        || (String::new(), String::new(), 0, String::new()),
        |copy| {
            (
                copy.id.clone(),
                copy.source.clone(),
                entity.modified,
                copy.state.encode(),
            )
        },
    );
    db.cached_execute(
        "INSERT INTO blobs (account, container, name, id, etag, modified, created, length, \
            content_type, content_encoding, content_language, content_disposition, cache_control, \
            md5, metadata, access_tier, access_tier_changed, copy_id, copy_source, \
            copy_completed, encryption_scope, cpk_sha256, copy_state, dfs_created)
         VALUES (?1,?2,?3,?4,?4,?5,?22,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?23)
         ON CONFLICT(account,container,name) DO UPDATE SET
           id=excluded.id, etag=excluded.etag, modified=excluded.modified, created=excluded.created,
           length=excluded.length, content_type=excluded.content_type,
           content_encoding=excluded.content_encoding, content_language=excluded.content_language,
           content_disposition=excluded.content_disposition, cache_control=excluded.cache_control,
           md5=excluded.md5, metadata=excluded.metadata,
           access_tier=excluded.access_tier, access_tier_changed=excluded.access_tier_changed,
           copy_id=excluded.copy_id, copy_source=excluded.copy_source,
           copy_completed=excluded.copy_completed, copy_state=excluded.copy_state,
           encryption_scope=excluded.encryption_scope, cpk_sha256=excluded.cpk_sha256,
           blob_type=0, sequence_number=0, append_count=0, sealed=0,
           dfs_created=excluded.dfs_created",
        params![
            account,
            container,
            name,
            entity.id,
            sqlite_int(entity.modified)?,
            sqlite_int(length.0)?,
            options.headers.content_type,
            options.headers.encoding,
            options.headers.language,
            options.headers.disposition,
            options.headers.cache_control,
            md5.map_or_else(String::new, |md5| STANDARD.encode(md5)),
            metadata,
            tier,
            if options.tier.is_some() {
                sqlite_int(entity.modified)?
            } else {
                0
            },
            copy_id,
            copy_source,
            sqlite_int(copy_completed)?,
            encryption.stored_scope(),
            encryption.stored_cpk(),
            copy_state,
            sqlite_int(origin.created.unwrap_or(entity.modified))?,
            origin.data_lake,
        ],
    )
    .map_err(db_error)?;
    db.cached_execute(
        "DELETE FROM committed_blocks WHERE account=?1 AND container=?2 AND name=?3",
        blob_params(key),
    )
    .map_err(db_error)?;
    expiry::clear(db, key)?;
    Ok(entity)
}

fn container(db: &Connection, key: &ContainerKey) -> Result<Entity> {
    db.cached_row(
        "SELECT id,modified,COALESCE(etag, id) FROM containers WHERE account=?1 AND name=?2",
        params![key.account.as_str(), key.name.as_str()],
        entity_row,
    )
    .optional()
    .map_err(db_error)?
    .ok_or(Error::ContainerMissing)
}

fn blob(db: &Connection, key: &BlobKey, now: i64) -> Result<Option<BlobRow>> {
    Ok(stored_blob(db, key, now)?.filter(|row| !row.info.lifecycle.is_overdue(now)))
}

/// The blob even when it is past its expiry and not removed yet.
fn stored_blob(db: &Connection, key: &BlobKey, now: i64) -> Result<Option<BlobRow>> {
    let row = db
        .cached_row(
            &format!(
                "SELECT {BLOB_COLUMNS}, version_id FROM blobs
                 WHERE account=?1 AND container=?2 AND name=?3"
            ),
            params![
                key.container.account.as_str(),
                key.container.name.as_str(),
                key.path.as_str()
            ],
            |row| {
                let mut blob = blob_row(row, now)?;
                let version: i64 = row.get(BLOB_COLUMN_COUNT)?;
                blob.info.entity.version = (version != 0).then_some(Ticks(version));
                Ok(blob)
            },
        )
        .optional()
        .map_err(db_error)?;
    row.map(|row| tags::attach(db, key, row))
        .transpose()?
        .map(|row| expiry::attach(db, key, row))
        .transpose()
}

fn require_blob(db: &Connection, key: &BlobKey, now: i64) -> Result<BlobRow> {
    if let Some(blob) = blob(db, key, now)? {
        return Ok(blob);
    }
    container(db, &key.container)?;
    Err(Error::BlobMissing)
}

/// Reads `id, modified, etag` starting at column zero.
fn entity_row(row: &Row<'_>) -> rusqlite::Result<Entity> {
    Ok(Entity {
        id: row.get(0)?,
        modified: row_uint(row, 1)?,
        tag: row.get(2)?,
        version: None,
    })
}

fn row_uint(row: &Row<'_>, column: usize) -> rusqlite::Result<u64> {
    let value = row.get::<_, i64>(column)?;
    value
        .try_into()
        .map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}

fn sqlite_int(value: u64) -> Result<i64> {
    value
        .try_into()
        .map_err(|_| internal("number is outside the SQLite integer range"))
}

fn metadata_column(
    row: &Row<'_>,
    column: usize,
) -> rusqlite::Result<azuifer_core::domain::Metadata> {
    let json: String = row.get(column)?;
    serde_json::from_str(&json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })
}

fn new_entity(now: i64) -> Result<Entity> {
    entity_with_id(now, Uuid::new_v4())
}

fn entity_with_id(now: i64, id: Uuid) -> Result<Entity> {
    Ok(Entity {
        id,
        tag: id,
        modified: seconds(now)?,
        version: None,
    })
}

fn seconds(now: i64) -> Result<u64> {
    u64::try_from(now / 1000).map_err(|_| internal("system clock predates the epoch"))
}

/// Persists a lease change on a blob or container row.
fn write_lease(db: &Connection, table: &str, key: &[&str], lease: &StoredLease) -> Result<()> {
    let sql = if table == "blobs" {
        "UPDATE blobs SET lease_id=?1, lease_state=?2, lease_duration=?3, lease_expiry=?4
         WHERE account=?5 AND container=?6 AND name=?7"
    } else {
        "UPDATE containers SET lease_id=?1, lease_state=?2, lease_duration=?3, lease_expiry=?4
         WHERE account=?5 AND name=?6"
    };
    let id = lease.id.map(LeaseId::text);
    let kind = lease.kind.code();
    let mut values: Vec<&dyn rusqlite::ToSql> = vec![&id, &kind, &lease.duration, &lease.deadline];
    values.extend(key.iter().map(|part| part as &dyn rusqlite::ToSql));
    db.cached_execute(sql, values.as_slice())
        .map_err(db_error)?;
    Ok(())
}

fn extent(dir: &Path, id: Uuid) -> PathBuf {
    dir.join(format!("extent-{}", id.simple()))
}

fn db_error(error: rusqlite::Error) -> Error {
    tracing::error!(code = ?error.sqlite_error_code(), "metadata operation failed");
    runtime_metrics::database_failure(runtime_metrics::Store::Namespace, &error);
    if azuifer_core::sqlite::is_full(&error) {
        return Error::QuotaExceeded;
    }
    Error::Internal
}

fn io_error(error: std::io::Error) -> Error {
    tracing::error!(kind = ?error.kind(), "content operation failed");
    runtime_metrics::failure(runtime_metrics::Store::Namespace, Failure::Io);
    if error.kind() == std::io::ErrorKind::StorageFull {
        return Error::QuotaExceeded;
    }
    Error::Internal
}

fn internal(reason: &'static str) -> Error {
    tracing::error!(reason, "storage operation failed");
    runtime_metrics::failure(runtime_metrics::Store::Namespace, Failure::Internal);
    Error::Internal
}
