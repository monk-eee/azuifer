//! When uncommitted blocks expire (ADR-0086). Azure discards the staged blocks of a blob a week
//! after the last successful Put Block on it, so the newest block sets the deadline for all of them:
//! <https://learn.microsoft.com/rest/api/storageservices/put-block#remarks>.
//!
//! Each block's own row holds the time it arrived, so a Put Block writes nothing else for this.

use super::{Mode, blob_params, db_error, readers};
use crate::store::Cached as _;
use azuifer_core::domain::{BlobKey, ContainerKey, Result};
use rusqlite::{Connection, params};
use std::sync::{
    Mutex, PoisonError,
    atomic::{AtomicI64, Ordering},
};
use uuid::Uuid;

/// Kept deadlines in a table of their own, only in builds of main between v0.5.3 and v0.6.0. Every
/// Put Block had to write two more pages for it.
pub(super) const V15: &str = "
CREATE TABLE staged_blobs (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    expires_at INTEGER,
    PRIMARY KEY (account, container, name),
    FOREIGN KEY (account, container) REFERENCES containers (account, name) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;
CREATE INDEX staged_blobs_expiry ON staged_blobs (expires_at);
INSERT INTO staged_blobs (account, container, name)
    SELECT DISTINCT account, container, name FROM staged_blocks;";

/// Blocks of a directory from main keep their deadline, a week (604,800,000 ms) after they arrived.
/// Zero is an unknown time, only between the migration and [`date_unknown`].
pub(super) const V16: &str = "
ALTER TABLE staged_blocks ADD COLUMN staged_at INTEGER NOT NULL DEFAULT 0;
UPDATE staged_blocks SET staged_at = known.expires_at - 604800000
    FROM staged_blobs AS known
    WHERE known.expires_at IS NOT NULL AND known.account = staged_blocks.account
      AND known.container = staged_blocks.container AND known.name = staged_blocks.name;
DROP TABLE staged_blobs;";

const LIFETIME_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Blobs whose newest block arrived at this time or before have no usable blocks at `now`.
pub(super) fn cutoff(now: i64) -> i64 {
    now.saturating_sub(LIFETIME_MS)
}

/// Earlier releases did not record when a block arrived. Those blocks get a full week from the
/// first start of this one.
pub(super) fn date_unknown(db: &Connection, now: i64) -> rusqlite::Result<usize> {
    db.cached_execute(
        "UPDATE staged_blocks SET staged_at=?1 WHERE staged_at=0",
        [now],
    )
}

/// Deletes the staged blocks of one blob and returns their content.
pub(super) fn discard(db: &Connection, key: &BlobKey) -> Result<Vec<Uuid>> {
    db.prepare_cached(
        "DELETE FROM staged_blocks WHERE account=?1 AND container=?2 AND name=?3 RETURNING id",
    )
    .map_err(db_error)?
    .query_map(blob_params(key), |row| row.get(0))
    .map_err(db_error)?
    .collect::<rusqlite::Result<_>>()
    .map_err(db_error)
}

/// Deletes the staged blocks whose week is over, also those in soft-deleted containers, and returns
/// their content. With `names`, only those in a range of names of one container.
pub(super) fn discard_expired(
    db: &Connection,
    names: Option<(&ContainerKey, &str, &str)>,
    now: i64,
) -> Result<Vec<Uuid>> {
    let expired = "GROUP BY account, container, name HAVING MAX(staged_at)<=?1";
    let sql = |scope: &str| {
        format!(
            "DELETE FROM staged_blocks WHERE (account, container, name) IN
                 (SELECT account, container, name FROM staged_blocks {scope} {expired})
             RETURNING id"
        )
    };
    match names {
        None => db
            .prepare_cached(&sql(""))
            .map_err(db_error)?
            .query_map([cutoff(now)], |row| row.get(0))
            .map_err(db_error)?
            .collect::<rusqlite::Result<_>>(),
        Some((container, from, below)) => db
            .prepare_cached(&sql(
                "WHERE account=?2 AND container=?3 AND name>=?4 AND name<?5",
            ))
            .map_err(db_error)?
            .query_map(
                params![
                    cutoff(now),
                    container.account.as_str(),
                    container.name.as_str(),
                    from,
                    below
                ],
                |row| row.get(0),
            )
            .map_err(db_error)?
            .collect::<rusqlite::Result<_>>(),
    }
    .map_err(db_error)
}

/// Removes expired blocks before requests, and leaves them for later when that fails, for example
/// on a full disk: the request at hand may be the one that frees space.
///
/// Whoever reads staged blocks checks their time as well, so this only gives back space. It looks at
/// the table once at the start and then when the first deadline has passed; every request in between
/// costs a comparison.
pub(super) struct CleanUp {
    looked: AtomicI64,
    next: AtomicI64,
    /// Whether the current streak of failures has been logged.
    logged: Mutex<bool>,
}

impl Default for CleanUp {
    fn default() -> Self {
        Self {
            looked: AtomicI64::new(i64::MIN),
            next: AtomicI64::new(i64::MIN),
            logged: Mutex::default(),
        }
    }
}

impl CleanUp {
    /// How long to leave a failed clean-up alone. Every attempt repeats the work that failed.
    const RETRY_MS: i64 = 10_000;
    /// Abandoned uploads can end one after another, and each look reads all staged blocks. This keeps
    /// looking below one percent of the time, however many there are.
    const PAUSE_MS: i64 = 1_000;
    const PAUSE_FACTOR: u128 = 100;

    pub(super) fn is_due(&self, now: i64) -> bool {
        // Restoring a checkpoint can turn the clock back.
        now >= self.next.load(Ordering::Relaxed) || now < self.looked.load(Ordering::Relaxed)
    }

    /// The database was replaced.
    pub(super) fn look_again(&self) {
        self.next.store(i64::MIN, Ordering::Relaxed);
    }

    pub(super) fn run(&self, db: &mut Connection, mode: &Mode, now: i64) {
        if !self.is_due(now) {
            return;
        }
        let mut logged = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
        let started = std::time::Instant::now();
        let found = oldest(db);
        let pause = i64::try_from(started.elapsed().as_millis() * Self::PAUSE_FACTOR)
            .unwrap_or(i64::MAX)
            .max(Self::PAUSE_MS);
        let next = match found.and_then(|first| sweep(db, mode, first, now)) {
            Ok(oldest) => {
                *logged = false;
                // A block that arrives from now on expires in a week or later.
                let first = oldest.map_or(now, |newest| newest.min(now));
                first
                    .saturating_add(LIFETIME_MS)
                    .max(now.saturating_add(pause))
            }
            Err(error) => {
                if !std::mem::replace(&mut *logged, true) {
                    tracing::warn!(
                        ?error,
                        "could not remove expired uncommitted blocks; trying again later"
                    );
                }
                now.saturating_add(pause.max(Self::RETRY_MS))
            }
        };
        self.looked.store(now, Ordering::Relaxed);
        self.next.store(next, Ordering::Relaxed);
    }
}

/// When the newest block of the blob that expires next arrived.
fn oldest(db: &Connection) -> Result<Option<i64>> {
    db.prepare_cached(
        "SELECT MIN(newest) FROM (SELECT MAX(staged_at) AS newest FROM staged_blocks
                                  GROUP BY account, container, name)",
    )
    .map_err(db_error)?
    .query_row([], |row| row.get(0))
    .map_err(db_error)
}

/// Removes what has expired, if `first` says anything has. Returns what is the [`oldest`] then.
fn sweep(db: &mut Connection, mode: &Mode, first: Option<i64>, now: i64) -> Result<Option<i64>> {
    if first.is_none_or(|newest| newest > cutoff(now)) {
        return Ok(first);
    }
    let tx = db.transaction().map_err(db_error)?;
    let mut files = Vec::new();
    for id in discard_expired(&tx, None, now)? {
        readers::retire(&tx, id, &mut files)?;
    }
    let next = oldest(&tx)?;
    azuifer_core::durable::commit(tx).map_err(db_error)?;
    readers::unlink(mode, files);
    Ok(next)
}

#[cfg(test)]
mod tests;
