//! Metadata references decide when content can be passed to the shared reader tracker.

use super::{Mode, db_error, extent};
use azuifer_core::domain::Result;
use rusqlite::Connection;
use uuid::Uuid;

fn referenced(db: &Connection, id: Uuid) -> Result<bool> {
    db.prepare_cached("SELECT EXISTS(SELECT 1 FROM namespace_content_refs WHERE id=?1)")
        .map_err(db_error)?
        .query_row([id], |row| row.get(0))
        .map_err(db_error)
}

/// Called after commit, with the writer connection held. A manifest can own slices
/// of legacy content or of staged blocks shared by other manifests and readers.
pub(super) fn reclaim(db: &Connection, mode: &Mode, id: Uuid) -> Result<()> {
    let mut files = Vec::new();
    retire(db, mode, id, &mut files)?;
    unlink(mode, files);
    Ok(())
}

/// Remove unreachable metadata under the writer; never unlink until commit.
pub(super) fn retire(db: &Connection, mode: &Mode, id: Uuid, files: &mut Vec<Uuid>) -> Result<()> {
    if matches!(mode, Mode::Memory { .. }) || referenced(db, id)? {
        return Ok(());
    }
    let mut statement = db
        .prepare_cached("SELECT DISTINCT extent FROM block_content_ranges WHERE content_id=?1")
        .map_err(db_error)?;
    let slices = statement
        .query_map([id], |row| row.get::<_, Uuid>(0))
        .map_err(db_error)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(db_error)?;
    drop(statement);
    let deleted = db
        .prepare_cached("DELETE FROM block_contents WHERE id=?1")
        .map_err(db_error)?
        .execute([id])
        .map_err(db_error)?;
    if deleted == 0 {
        files.push(id);
    }
    for physical in slices {
        if !referenced(db, physical)? {
            files.push(physical);
        }
    }
    Ok(())
}

pub(super) fn unlink(mode: &Mode, files: Vec<Uuid>) {
    if let Mode::Disk {
        extents, read_pool, ..
    } = mode
    {
        for id in files {
            read_pool.reclaim(&extent(extents, id));
        }
    }
}
