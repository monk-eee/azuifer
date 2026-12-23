//! Listing-only metadata after the final retained version is purged (ADR-0074).
//! `content_id` preserves entity identity for the shared row reader, not a content pin.

use crate::store::Cached as _;
use crate::store::{blob_params, db_error};
use azuifer_core::{
    domain::{BlobKey, Result},
    stamp::Ticks,
};
use rusqlite::{Connection, params};

const GRACE_MS: i64 = 60_000;

pub(in crate::store) const SCHEMA: &str = "
CREATE TABLE deleted_version_roots (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    content_id BLOB NOT NULL, modified INTEGER NOT NULL, etag BLOB NOT NULL,
    created INTEGER NOT NULL, length INTEGER NOT NULL, content_type TEXT NOT NULL,
    content_encoding TEXT NOT NULL, content_language TEXT NOT NULL,
    content_disposition TEXT NOT NULL, cache_control TEXT NOT NULL, md5 TEXT NOT NULL,
    metadata TEXT NOT NULL, access_tier TEXT NOT NULL, access_tier_changed INTEGER NOT NULL,
    copy_id TEXT NOT NULL, copy_source TEXT NOT NULL, copy_completed INTEGER NOT NULL,
    blob_type INTEGER NOT NULL, sequence_number INTEGER NOT NULL, append_count INTEGER NOT NULL,
    sealed INTEGER NOT NULL, encryption_scope TEXT NOT NULL, cpk_sha256 TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (account, container, name),
    FOREIGN KEY (account, container) REFERENCES containers (account, name) ON DELETE CASCADE
) STRICT;
CREATE INDEX deleted_version_roots_expiry ON deleted_version_roots (expires_at);";

const COLUMNS: &str = "account, container, name, content_id, modified, etag, created, length,
    content_type, content_encoding, content_language, content_disposition, cache_control, md5,
    metadata, access_tier, access_tier_changed, copy_id, copy_source, copy_completed,
    blob_type, sequence_number, append_count, sealed, encryption_scope, cpk_sha256";

/// Called inside the deletion transaction before the last version row disappears.
pub(super) fn remember(db: &Connection, key: &BlobKey, state: Ticks, now: i64) -> Result<()> {
    let [account, container, name] = blob_params(key);
    db.cached_execute(
        &format!(
            "INSERT INTO deleted_version_roots ({COLUMNS}, expires_at)
             SELECT {COLUMNS}, ?5 FROM blob_history h
              WHERE h.account=?1 AND h.container=?2 AND h.name=?3 AND h.kind=2 AND h.state_id=?4
                AND NOT EXISTS (
                    SELECT 1 FROM blobs b
                     WHERE b.account=?1 AND b.container=?2 AND b.name=?3)
                AND NOT EXISTS (
                    SELECT 1 FROM blob_history other
                     WHERE other.account=?1 AND other.container=?2 AND other.name=?3
                       AND other.kind=2 AND other.state_id<>?4)
             ON CONFLICT(account, container, name) DO NOTHING"
        ),
        params![
            account,
            container,
            name,
            state.0,
            now.saturating_add(GRACE_MS)
        ],
    )
    .map_err(db_error)?;
    Ok(())
}

pub(super) fn clear(db: &Connection, key: &BlobKey) -> Result<()> {
    let [account, container, name] = blob_params(key);
    db.cached_execute(
        "DELETE FROM deleted_version_roots WHERE account=?1 AND container=?2 AND name=?3",
        params![account, container, name],
    )
    .map_err(db_error)?;
    Ok(())
}

pub(in crate::store) fn purge_expired(db: &Connection, now: i64) -> Result<()> {
    db.cached_execute(
        "DELETE FROM deleted_version_roots WHERE expires_at<=?1",
        [now],
    )
    .map_err(db_error)?;
    Ok(())
}
