//! Live reset of the shared Blob and DFS namespace store (ADR-0063).

use super::{Mode, Store, db_error, extent};
use crate::store::Cached as _;
use azuifer_core::domain::Result;
use serde::Serialize;
use uuid::Uuid;

pub const EXTENT_IDS: &str =
    "SELECT DISTINCT id FROM namespace_content_refs
     WHERE NOT EXISTS (SELECT 1 FROM block_contents WHERE block_contents.id=namespace_content_refs.id)";

/// Counts of rows cleared when resetting the shared Blob/DFS namespace.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct NamespaceReset {
    pub(crate) containers: u64,
    pub(crate) blobs: u64,
    pub(crate) directories: u64,
}

impl Store {
    /// Clears all containers, blobs, directories, staged blocks/chunks, snapshots, versions,
    /// soft-deleted items, tags, lifecycle policies, and service properties in one metadata
    /// transaction while preserving startup `versioned_accounts` configuration.
    ///
    /// Content is freed after the commit, and a download still in flight keeps what it reads.
    pub async fn reset(&self) -> Result<NamespaceReset> {
        self.run(|db, mode, _now| {
            let _readers = match mode {
                Mode::Disk { read_pool, .. } => Some(read_pool.pause()?),
                Mode::Memory { .. } => None,
            };
            let extents: Vec<Uuid> = db
                .prepare(EXTENT_IDS)
                .map_err(db_error)?
                .query_map([], |row| row.get(0))
                .map_err(db_error)?
                .collect::<rusqlite::Result<_>>()
                .map_err(db_error)?;

            let tx = db.transaction().map_err(db_error)?;
            let count = |sql: &str| -> Result<u64> {
                let raw: i64 = tx.cached_row(sql, [], |row| row.get(0)).map_err(db_error)?;
                Ok(u64::try_from(raw).unwrap_or(0))
            };
            let cleared = NamespaceReset {
                containers: count("SELECT COUNT(*) FROM containers")?,
                blobs: count("SELECT COUNT(*) FROM blobs")?,
                directories: count("SELECT COUNT(*) FROM directories")?,
            };
            // `versioned_accounts` holds startup configuration, not user data, and stays intact.
            for sql in [
                "DELETE FROM block_contents",
                "DELETE FROM deleted_containers",
                "DELETE FROM account_settings",
                "DELETE FROM directories",
                "DELETE FROM containers",
            ] {
                tx.cached_execute(sql, []).map_err(db_error)?;
            }
            azuifer_core::durable::commit(tx).map_err(db_error)?;

            for id in extents {
                match mode {
                    Mode::Disk {
                        extents, read_pool, ..
                    } => read_pool.reclaim(&extent(extents, id)),
                    Mode::Memory { contents, .. } => contents.remove(id),
                }
            }
            Ok(cleared)
        })
        .await
    }
}
