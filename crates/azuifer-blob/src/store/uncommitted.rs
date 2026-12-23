//! When uncommitted blocks expire (ADR-0086). Azure discards the staged blocks of a blob a week
//! after the last successful Put Block on it, so the deadline belongs to the blob, not to a block:
//! <https://learn.microsoft.com/rest/api/storageservices/put-block#remarks>.

use super::{Mode, blob_params, db_error, dfs_tree::subtree, readers};
use azuifer_core::domain::{BlobKey, ContainerKey, Result};
use rusqlite::{Connection, params};
use std::sync::{Mutex, PoisonError};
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

/// Whether the week of this blob's staged blocks is over, although they are still there because
/// removing them failed. Nothing may use them then.
pub(super) fn expired(db: &Connection, key: &BlobKey, now: i64) -> Result<bool> {
    let [account, container, name] = blob_params(key);
    db.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM staged_blobs
                       WHERE account=?1 AND container=?2 AND name=?3 AND expires_at<=?4)",
    )
    .map_err(db_error)?
    .query_row(params![account, container, name, now], |row| row.get(0))
    .map_err(db_error)
}

/// Deletes the staged blocks whose week is over, also those in soft-deleted containers, and returns
/// their content. With `within`, only those of a path and everything below it.
pub(super) fn discard(
    db: &Connection,
    within: Option<(&ContainerKey, &str)>,
    now: i64,
) -> Result<Vec<Uuid>> {
    let scope = "expires_at<=?1 AND (?2 IS NULL OR
        (account=?2 AND container=?3 AND (name=?4 OR (name>=?5 AND name<?6))))";
    let account = within.map(|(container, _)| container.account.as_str());
    let container = within.map(|(container, _)| container.name.as_str());
    let path = within.map(|(_, path)| path);
    let (low, high) = path.map(subtree).unwrap_or_default();
    let arguments = params![now, account, container, path, low, high];
    let dropped = db
        .prepare_cached(&format!(
            "DELETE FROM staged_blocks WHERE (account, container, name) IN
                 (SELECT account, container, name FROM staged_blobs WHERE {scope})
             RETURNING id"
        ))
        .map_err(db_error)?
        .query_map(arguments, |row| row.get(0))
        .map_err(db_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_error)?;
    db.prepare_cached(&format!("DELETE FROM staged_blobs WHERE {scope}"))
        .map_err(db_error)?
        .execute(arguments)
        .map_err(db_error)?;
    Ok(dropped)
}

/// Removes expired blocks before requests, and leaves them for later when that fails, for example
/// on a full disk: the request at hand may be the one that frees space.
#[derive(Default)]
pub(super) struct CleanUp {
    /// When the last attempt failed.
    failed: Mutex<Option<i64>>,
}

impl CleanUp {
    /// How long to leave a failed clean-up alone. Every attempt repeats the work that failed.
    const RETRY_MS: i64 = 10_000;

    /// Whether there is something to remove and it is time to try.
    pub(super) fn is_due(&self, db: &Connection, now: i64) -> Result<bool> {
        let failed = *self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        // Restoring a checkpoint can turn the clock back.
        if failed
            .is_some_and(|failed| (failed..failed.saturating_add(Self::RETRY_MS)).contains(&now))
        {
            return Ok(false);
        }
        db.prepare_cached("SELECT EXISTS(SELECT 1 FROM staged_blobs WHERE expires_at<=?1)")
            .map_err(db_error)?
            .query_row([now], |row| row.get(0))
            .map_err(db_error)
    }

    pub(super) fn run(&self, db: &mut Connection, mode: &Mode, now: i64) {
        let result = self.is_due(db, now).and_then(|due| {
            if due {
                sweep(db, mode, now)?;
            }
            Ok(due)
        });
        let mut failed = self.failed.lock().unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok(true) => *failed = None,
            Ok(false) => (),
            Err(error) => {
                if failed.replace(now).is_none() {
                    tracing::warn!(
                        ?error,
                        "could not remove expired uncommitted blocks; trying again later"
                    );
                }
            }
        }
    }
}

fn sweep(db: &mut Connection, mode: &Mode, now: i64) -> Result<()> {
    let tx = db.transaction().map_err(db_error)?;
    let mut files = Vec::new();
    for id in discard(&tx, None, now)? {
        readers::retire(&tx, id, &mut files)?;
    }
    tx.commit().map_err(db_error)?;
    readers::unlink(mode, files);
    Ok(())
}

#[cfg(test)]
mod tests;
