//! The SQLite settings every store shares: durable WAL on disk, enforced foreign keys, and
//! the refusal to open a database a newer release wrote (ADR-0034).
//!
//! The data-path guards, link detection, directory sync and locking, the newer-schema refusal
//! and the version-keyed migration runner come from `azuniverse-store` (ADR-0083); this module
//! adapts them to Azuifer's `io::Error` and `anyhow` seams and its own wording. Connection
//! opening stays here because the crate keeps it private.

use anyhow::{Context as _, Result};
use azuniverse_runtime::{keep_database_private, keep_private_or_warn, prepare_data_dir};
use azuniverse_store::StoreError;
pub use azuniverse_store::{DirectoryLock, Migration, Schema, is_link};
use rusqlite::Connection;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// What every service answers when there is no room for more.
pub const STORAGE_FULL: &str = "Storage is full. With --in-memory, raise --memory-limit or store data on disk with --location. With --location, free some disk space.";

/// The disk is full, or an in-memory database reached the memory budget.
pub fn is_full(error: &rusqlite::Error) -> bool {
    error.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull)
}

/// The product named in a newer-schema refusal.
const PRODUCT: &str = "Azuifer";

/// Keeps the guards' `io::Error` contract: an I/O failure surfaces unchanged (so `NotFound`
/// stays matchable), and a link refusal keeps Azuifer's wording.
fn io_error(error: StoreError) -> io::Error {
    match error {
        StoreError::Io { source, .. } => source,
        StoreError::Link { path } => io::Error::other(format!(
            "storage path {} is a link; Azuifer does not follow links in its data",
            path.display()
        )),
        other => io::Error::other(other),
    }
}

fn guard(result: std::result::Result<(), StoreError>) -> io::Result<()> {
    result.map_err(io_error)
}

pub fn require_directory(path: &Path) -> io::Result<()> {
    guard(azuniverse_store::require_directory(path))
}

/// A file that does not exist yet passes; one that exists must be a regular file.
pub fn require_file_if_present(path: &Path) -> io::Result<()> {
    guard(azuniverse_store::require_file_if_present(path))
}

/// The length of a regular file, looked up once. Anything else is refused.
pub fn regular_file_length(path: &Path) -> io::Result<u64> {
    let metadata = fs::symlink_metadata(path)?;
    if is_link(&metadata) {
        return Err(io_error(StoreError::Link { path: path.into() }));
    }
    if !metadata.is_file() {
        return Err(io_error(StoreError::NotAFile { path: path.into() }));
    }
    Ok(metadata.len())
}

/// Checks the database and its write-ahead and shared-memory files.
pub fn require_database(directory: &Path, file_name: &str) -> io::Result<()> {
    guard(azuniverse_store::require_database(directory, file_name))
}

/// Makes a new directory entry durable where the platform allows it.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    guard(azuniverse_store::sync_directory(path))
}

/// Creates a store's `directory`, refuses a link at it or at `lock_file`, takes the exclusive
/// lock on `lock_file` inside it and syncs the directory. The lock is held until the returned
/// guard drops. `created` and `in_use` are the store's own messages for a directory that cannot
/// be created and one another process holds.
pub fn lock_directory(
    directory: &Path,
    lock_file: &str,
    created: &'static str,
    in_use: &'static str,
) -> Result<DirectoryLock> {
    prepare_data_dir(directory).context(created)?;
    DirectoryLock::acquire(directory, lock_file).map_err(|error| match error {
        StoreError::Locked { .. } => anyhow::Error::new(error).context(in_use),
        other => io_error(other).into(),
    })
}

/// Like [`lock_directory`] for a folder that holds only this store's data: nobody else on this
/// computer may open it. A folder from an earlier version is tightened too.
pub fn lock_private_directory(
    directory: &Path,
    lock_file: &str,
    created: &'static str,
    in_use: &'static str,
) -> Result<DirectoryLock> {
    // Before `lock_directory`, which would warn that others can change a folder from an earlier
    // version.
    own_folder(directory).context(created)?;
    lock_directory(directory, lock_file, created, in_use)
}

/// Creates a folder that only the current user may open, or takes access to it away from others.
fn own_folder(directory: &Path) -> io::Result<()> {
    if !directory.exists() {
        prepare_data_dir(directory)?;
    }
    keep_private_or_warn(directory);
    Ok(())
}

/// Creates the `content` folder in `root` and takes access to it away from other users. Its
/// files aren't visited one by one: on Unix the folder is enough, and on Windows they get its
/// permissions.
pub fn private_content(root: &Path) -> io::Result<PathBuf> {
    let content = root.join("content");
    own_folder(&content)?;
    require_directory(&content)?;
    sync_directory(root)?;
    Ok(content)
}

/// Switches `path` to WAL and returns the journal mode SQLite reports, which is not "wal"
/// on file systems that cannot support it.
pub fn journal_mode(path: &Path) -> rusqlite::Result<String> {
    Connection::open(path).and_then(|db| enable_wal(&db))
}

fn enable_wal(db: &Connection) -> rusqlite::Result<String> {
    db.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
}

/// Opens a durable database: WAL, full synchronous writes and foreign keys. Only the current
/// user may open its files. `opening` and `refusal` are the store's own error messages.
pub fn open_disk(path: &Path, opening: &'static str, refusal: &'static str) -> Result<Connection> {
    let open = || -> Result<Connection> {
        let db = Connection::open(path).context(opening)?;
        anyhow::ensure!(enable_wal(&db)?.eq_ignore_ascii_case("wal"), refusal);
        Ok(db)
    };
    if keep_database_private(path).context(opening)? {
        // It is new, and SQLite replaces the side files when it switches an empty one to WAL.
        drop(open()?);
        keep_database_private(path).context(opening)?;
    }
    let db = open()?;
    db.pragma_update(None, "synchronous", "FULL")?;
    db.pragma_update(None, "foreign_keys", true)?;
    Ok(db)
}

pub fn open_memory() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    // Only possible before the first table; `memory::Metadata` gives unused pages back.
    db.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
    db.pragma_update(None, "foreign_keys", true)?;
    Ok(db)
}

pub use azuniverse_store::user_version;

/// Keeps a SQLite failure as the error itself, as Azuifer's stores reported it before.
fn store_error(error: StoreError) -> anyhow::Error {
    match error {
        StoreError::Sqlite(error) => error.into(),
        other => other.into(),
    }
}

/// Refuses a database whose schema is newer than `supported`.
pub fn check_known_schema(found: i64, supported: i64, store: &'static str) -> Result<()> {
    if found > supported {
        return Err(store_error(StoreError::NewerSchema {
            product: PRODUCT,
            store,
            found,
            supported,
        }));
    }
    Ok(())
}

/// Refuses a database stamped with a schema newer than this build reads.
pub fn require_known_schema(db: &Connection, supported: i64, store: &'static str) -> Result<()> {
    check_known_schema(user_version(db)?, supported, store)
}

/// A store's version-keyed migrations, named as Azuifer's in refusals.
pub const fn schema(store: &'static str, migrations: &'static [Migration]) -> Schema {
    Schema {
        product: PRODUCT,
        store,
        migrations,
    }
}

/// Refuses a newer database before changing anything, runs `base` (idempotent DDL that brings
/// an unstamped v0.1.0 database to version 0), then applies every migration above the stored
/// version, each in its own transaction with its `user_version` stamp.
pub fn migrate(db: &mut Connection, schema: &Schema, base: &str) -> Result<()> {
    schema
        .require_known(user_version(db)?)
        .map_err(store_error)?;
    db.execute_batch(base)?;
    schema.migrate(db).map_err(store_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_databases_use_wal_full_sync_and_foreign_keys() {
        let dir = tempfile::tempdir().unwrap();
        let db = open_disk(&dir.path().join("a.sqlite3"), "open", "no wal").unwrap();
        let pragma =
            |name: &str| -> i64 { db.pragma_query_value(None, name, |r| r.get(0)).unwrap() };
        assert_eq!(pragma("synchronous"), 2);
        assert_eq!(pragma("foreign_keys"), 1);
        assert_eq!(
            journal_mode(&dir.path().join("a.sqlite3"))
                .unwrap()
                .to_lowercase(),
            "wal"
        );
        let memory = open_memory().unwrap();
        let on: i64 = memory
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap();
        assert_eq!(on, 1);
    }

    #[test]
    fn migrate_refuses_a_newer_database_before_running_base_ddl() {
        const STEPS: &[Migration] = &[
            Migration::sql(1, "CREATE TABLE one (x)"),
            Migration::sql(4, "CREATE TABLE four (x)"),
        ];
        const SCHEMA: Schema = schema("Test", STEPS);
        let mut db = open_memory().unwrap();
        migrate(&mut db, &SCHEMA, "CREATE TABLE IF NOT EXISTS base (x)").unwrap();
        migrate(&mut db, &SCHEMA, "CREATE TABLE IF NOT EXISTS base (x)").unwrap();
        assert_eq!(user_version(&db).unwrap(), 4);

        let mut newer = open_memory().unwrap();
        newer.pragma_update(None, "user_version", 5).unwrap();
        let error = migrate(&mut newer, &SCHEMA, "CREATE TABLE base (x)")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains(
                "Test storage was written by a newer Azuifer (schema 5; this build reads up to 4)"
            ),
            "{error}"
        );
        let tables: i64 = newer
            .query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))
            .unwrap();
        assert_eq!((tables, user_version(&newer).unwrap()), (0, 5));
    }

    #[test]
    fn a_failing_migration_reports_the_sqlite_error_itself() {
        const SCHEMA: Schema = schema(
            "Test",
            &[Migration::sql(1, "INSERT INTO missing VALUES (1)")],
        );
        let mut db = open_memory().unwrap();
        let error = migrate(&mut db, &SCHEMA, "").unwrap_err();
        assert!(
            error.downcast_ref::<rusqlite::Error>().is_some(),
            "{error:#}"
        );
        assert_eq!(user_version(&db).unwrap(), 0);
    }

    #[test]
    fn guards_keep_io_kinds_and_azuifer_link_wording() {
        let root = tempfile::tempdir().unwrap();
        let missing = require_directory(&root.path().join("absent")).unwrap_err();
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
        #[cfg(unix)]
        {
            let link = root.path().join("link");
            std::os::unix::fs::symlink(root.path(), &link).unwrap();
            for error in [
                require_directory(&link).unwrap_err(),
                require_file_if_present(&link).unwrap_err(),
                regular_file_length(&link).unwrap_err(),
            ] {
                let error = error.to_string();
                assert!(
                    error.contains("is a link; Azuifer does not follow links in its data"),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn a_locked_directory_is_refused_with_the_store_wording_until_released() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("queue");
        let held = lock_directory(&dir, "q.lock", "create", "the queue is in use").unwrap();
        assert!(dir.join("q.lock").is_file());
        let error = lock_directory(&dir, "q.lock", "create", "the queue is in use").unwrap_err();
        assert_eq!(error.to_string(), "the queue is in use");
        drop(held);
        drop(lock_directory(&dir, "q.lock", "create", "the queue is in use").unwrap());

        fs::create_dir(dir.join("d.lock")).unwrap();
        let error = lock_directory(&dir, "d.lock", "create", "in use").unwrap_err();
        assert!(
            error.to_string().contains("must be a regular file"),
            "{error}"
        );
        fs::write(root.path().join("file"), b"x").unwrap();
        let error = lock_directory(
            &root.path().join("file"),
            "x.lock",
            "cannot create",
            "in use",
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "cannot create");
    }

    #[test]
    fn a_newer_schema_is_refused_with_the_store_name() {
        let db = open_memory().unwrap();
        db.pragma_update(None, "user_version", 5).unwrap();
        assert!(require_known_schema(&db, 5, "Queue").is_ok());
        let error = require_known_schema(&db, 4, "Queue")
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Queue storage was written by a newer Azuifer"),
            "{error}"
        );
    }
}
