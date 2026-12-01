//! Live reset of the shared Blob and DFS namespace store (ADR-0063).

use super::{Mode, Store, db_error, extent};
use crate::domain::Result;
use serde::Serialize;
use std::{collections::HashSet, sync::PoisonError};
use uuid::Uuid;

/// Counts of rows cleared when resetting the shared Blob/DFS namespace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub(crate) struct NamespaceReset {
    pub(crate) containers: u64,
    pub(crate) blobs: u64,
    pub(crate) directories: u64,
}

impl Store {
    /// Clears all containers, blobs, directories, staged blocks/chunks, snapshots, versions,
    /// soft-deleted items, tags, lifecycle policies, and service properties in one metadata
    /// transaction while preserving startup `versioned_accounts` configuration.
    ///
    /// Disk extents are reclaimed through `Readers::reclaim` after commit so any download
    /// stream still in flight completes safely before unlinking.
    pub(crate) async fn reset(&self) -> Result<NamespaceReset> {
        self.run(|db, mode, _now| {
            let mut extents = HashSet::<Uuid>::new();
            if matches!(mode, Mode::Disk { .. }) {
                for sql in [
                    "SELECT id FROM blobs WHERE blob_type = 0",
                    "SELECT id FROM staged_blocks",
                    "SELECT DISTINCT extent FROM blob_ranges",
                    "SELECT DISTINCT content_id FROM blob_history WHERE blob_type = 0",
                    "SELECT DISTINCT extent FROM history_ranges",
                    "SELECT DISTINCT extent FROM dfs_staged",
                    "SELECT DISTINCT content_id FROM dfs_deleted_paths WHERE content_id IS NOT NULL",
                ] {
                    let mut query = db.prepare(sql).map_err(db_error)?;
                    let rows = query
                        .query_map([], |row| row.get::<_, Uuid>(0))
                        .map_err(db_error)?;
                    for row in rows {
                        extents.insert(row.map_err(db_error)?);
                    }
                }
            }

            let tx = db.transaction().map_err(db_error)?;
            let count = |sql: &str| -> Result<u64> {
                let raw: i64 = tx.query_row(sql, [], |row| row.get(0)).map_err(db_error)?;
                Ok(u64::try_from(raw).unwrap_or(0))
            };
            let cleared = NamespaceReset {
                containers: count("SELECT COUNT(*) FROM containers")?,
                blobs: count("SELECT COUNT(*) FROM blobs")?,
                directories: count("SELECT COUNT(*) FROM directories")?,
            };
            // `versioned_accounts` holds startup configuration, not user data, and stays intact.
            for sql in [
                "DELETE FROM dfs_staged_bytes",
                "DELETE FROM blob_extents",
                "DELETE FROM deleted_containers",
                "DELETE FROM account_settings",
                "DELETE FROM directories",
                "DELETE FROM containers",
            ] {
                tx.execute(sql, []).map_err(db_error)?;
            }
            tx.commit().map_err(db_error)?;

            if let Mode::Disk {
                extents: dir,
                pinned,
                readers,
                ..
            } = mode
            {
                pinned
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clear();
                for id in extents {
                    readers.reclaim(&extent(dir, id));
                }
            }
            Ok(cleared)
        })
        .await
    }
}
