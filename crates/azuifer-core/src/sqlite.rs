//! The SQLite settings every store shares: durable WAL on disk, enforced foreign keys, and
//! the refusal to open a database a newer release wrote (ADR-0034).

use anyhow::{Context as _, Result, ensure};
use rusqlite::Connection;
use std::{fs, io, path::Path};

/// The files SQLite keeps beside `<stem>.sqlite3` in write-ahead logging mode.
const SIDE_FILES: [&str; 2] = ["-wal", "-shm"];

pub fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    metadata.is_symlink()
}

fn refusal(path: &Path, what: &str) -> io::Error {
    io::Error::other(format!("storage path {} {what}", path.display()))
}

pub fn require_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if is_link(&metadata) {
        return Err(refusal(
            path,
            "is a link; Azuifer does not follow links in its data",
        ));
    }
    if !metadata.is_dir() {
        return Err(refusal(path, "must be a directory"));
    }
    Ok(())
}

/// A file that does not exist yet passes; one that exists must be a regular file.
pub fn require_file_if_present(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if is_link(&metadata) => Err(refusal(
            path,
            "is a link; Azuifer does not follow links in its data",
        )),
        Ok(metadata) if metadata.is_file() => Ok(()),
        Ok(_) => Err(refusal(path, "must be a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Checks the database and its write-ahead and shared-memory files.
pub fn require_database(directory: &Path, file_name: &str) -> io::Result<()> {
    require_file_if_present(&directory.join(file_name))?;
    for suffix in SIDE_FILES {
        require_file_if_present(&directory.join(format!("{file_name}{suffix}")))?;
    }
    Ok(())
}

/// Makes a new directory entry durable where the platform allows it.
pub fn sync_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(path)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Switches `path` to WAL and returns the journal mode SQLite reports, which is not "wal"
/// on file systems that cannot support it.
pub fn journal_mode(path: &Path) -> rusqlite::Result<String> {
    Connection::open(path).and_then(|db| enable_wal(&db))
}

fn enable_wal(db: &Connection) -> rusqlite::Result<String> {
    db.query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
}

/// Opens a durable database: WAL, full synchronous writes and foreign keys. `opening` and
/// `refusal` are the store's own error messages.
pub fn open_disk(path: &Path, opening: &'static str, refusal: &'static str) -> Result<Connection> {
    let db = Connection::open(path).context(opening)?;
    ensure!(enable_wal(&db)?.eq_ignore_ascii_case("wal"), refusal);
    db.pragma_update(None, "synchronous", "FULL")?;
    db.pragma_update(None, "foreign_keys", true)?;
    Ok(db)
}

pub fn open_memory() -> Result<Connection> {
    let db = Connection::open_in_memory()?;
    db.pragma_update(None, "foreign_keys", true)?;
    Ok(db)
}

pub fn user_version(db: &Connection) -> rusqlite::Result<i64> {
    db.pragma_query_value(None, "user_version", |row| row.get(0))
}

/// Refuses a database whose schema is newer than `supported`.
pub fn check_known_schema(found: i64, supported: i64, store: &str) -> Result<()> {
    ensure!(
        found <= supported,
        "the {store} storage was written by a newer Azuifer (schema {found}; this build reads up to \
         {supported}); run that release, or use another --location"
    );
    Ok(())
}

/// Refuses a database stamped with a schema newer than this build reads.
pub fn require_known_schema(db: &Connection, supported: i64, store: &str) -> Result<()> {
    check_known_schema(user_version(db)?, supported, store)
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
