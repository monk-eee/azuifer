//! Metadata references decide when content can be passed to the shared reader tracker.

use super::{Mode, db_error, extent};
use azuifer_core::domain::Result;
use rusqlite::Connection;
use uuid::Uuid;

fn referenced(db: &Connection, id: Uuid) -> Result<bool> {
    db.query_row(
        "SELECT EXISTS(SELECT 1 FROM namespace_content_refs WHERE id=?1)",
        [id],
        |row| row.get(0),
    )
    .map_err(db_error)
}

/// Called after commit, with the writer connection held. A manifest can own slices
/// of legacy content or of staged blocks shared by other manifests and readers.
pub(super) fn reclaim(db: &Connection, mode: &Mode, id: Uuid) -> Result<()> {
    let Mode::Disk {
        extents, read_pool, ..
    } = mode
    else {
        return Ok(());
    };
    if referenced(db, id)? {
        return Ok(());
    }
    let mut statement = db
        .prepare_cached("SELECT DISTINCT extent FROM block_content_ranges WHERE content_id=?1")
        .map_err(db_error)?;
    let files = statement
        .query_map([id], |row| row.get::<_, Uuid>(0))
        .map_err(db_error)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(db_error)?;
    drop(statement);
    db.execute("DELETE FROM block_contents WHERE id=?1", [id])
        .map_err(db_error)?;
    for physical in files.into_iter().chain(std::iter::once(id)) {
        if !referenced(db, physical)? {
            read_pool.reclaim(&extent(extents, physical));
        }
    }
    Ok(())
}
