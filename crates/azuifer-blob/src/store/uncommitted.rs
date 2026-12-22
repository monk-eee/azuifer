//! When uncommitted blocks expire (ADR-0086). Azure discards the staged blocks of a blob a week
//! after the last successful Put Block on it, so the deadline belongs to the blob, not to a block:
//! <https://learn.microsoft.com/rest/api/storageservices/put-block#remarks>.

use super::{Mode, blob_params, db_error, readers};
use azuifer_core::domain::{BlobKey, Result};
use rusqlite::{Connection, params};
use uuid::Uuid;

/// One row per blob with staged blocks, so that a Put Block moves the deadline of every block with
/// one write. `expires_at` is NULL only between the migration and [`date_unknown`].
pub(super) const SCHEMA: &str = "
CREATE TABLE staged_blobs (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    expires_at INTEGER,
    PRIMARY KEY (account, container, name),
    FOREIGN KEY (account, container) REFERENCES containers (account, name) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
CREATE INDEX staged_blobs_expiry ON staged_blobs (expires_at);
INSERT INTO staged_blobs (account, container, name)
    SELECT DISTINCT account, container, name FROM staged_blocks;";

const LIFETIME_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Earlier releases did not record when a block arrived. Those blocks get a full week from the
/// first start of this one.
pub(super) fn date_unknown(db: &Connection, now: i64) -> rusqlite::Result<usize> {
    db.execute(
        "UPDATE staged_blobs SET expires_at=?1 WHERE expires_at IS NULL",
        [now.saturating_add(LIFETIME_MS)],
    )
}

/// A Put Block succeeded: every staged block of the blob lives another week.
pub(super) fn extend(db: &Connection, key: &BlobKey, now: i64) -> Result<()> {
    let [account, container, name] = blob_params(key);
    db.prepare_cached(
        "INSERT INTO staged_blobs (account, container, name, expires_at) VALUES (?1,?2,?3,?4)
         ON CONFLICT(account, container, name) DO UPDATE SET expires_at=excluded.expires_at",
    )
    .map_err(db_error)?
    .execute(params![
        account,
        container,
        name,
        now.saturating_add(LIFETIME_MS)
    ])
    .map_err(db_error)?;
    Ok(())
}

/// The blob no longer has staged blocks.
pub(super) fn forget(db: &Connection, key: &BlobKey) -> Result<()> {
    db.prepare_cached("DELETE FROM staged_blobs WHERE account=?1 AND container=?2 AND name=?3")
        .map_err(db_error)?
        .execute(blob_params(key))
        .map_err(db_error)?;
    Ok(())
}

/// Removes the staged blocks whose week is over, also those in soft-deleted containers.
pub(super) fn sweep(db: &mut Connection, mode: &Mode, now: i64) -> Result<()> {
    let due: bool = db
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM staged_blobs WHERE expires_at<=?1)")
        .map_err(db_error)?
        .query_row([now], |row| row.get(0))
        .map_err(db_error)?;
    if !due {
        return Ok(());
    }
    let tx = db.transaction().map_err(db_error)?;
    let dropped: Vec<Uuid> = tx
        .prepare(
            "DELETE FROM staged_blocks WHERE (account, container, name) IN
                 (SELECT account, container, name FROM staged_blobs WHERE expires_at<=?1)
             RETURNING id",
        )
        .map_err(db_error)?
        .query_map([now], |row| row.get(0))
        .map_err(db_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_error)?;
    tx.execute("DELETE FROM staged_blobs WHERE expires_at<=?1", [now])
        .map_err(db_error)?;
    let mut files = Vec::new();
    for id in dropped {
        readers::retire(&tx, mode, id, &mut files)?;
    }
    tx.commit().map_err(db_error)?;
    readers::unlink(mode, files);
    Ok(())
}

#[cfg(test)]
mod tests;
