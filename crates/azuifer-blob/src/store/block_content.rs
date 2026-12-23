//! Immutable block manifests keyed by content identity, independent of blob names.

use super::{Mode, db_error, internal, pages::RangeBody, row_uint, sqlite_int};
use crate::store::Cached as _;
use azuifer_core::{
    domain::Result,
    ranges::{Mapping, RangeMap, Segment},
};
use rusqlite::{Connection, OptionalExtension as _, params};
use std::ops::Range;
use uuid::Uuid;

pub(super) const SCHEMA: &str = "
CREATE TABLE block_contents (
    id BLOB NOT NULL PRIMARY KEY, length INTEGER NOT NULL CHECK (length >= 0)
) STRICT;
CREATE TABLE block_content_ranges (
    content_id BLOB NOT NULL,
    offset INTEGER NOT NULL CHECK (offset >= 0),
    length INTEGER NOT NULL CHECK (length > 0),
    extent BLOB NOT NULL, extent_offset INTEGER NOT NULL CHECK (extent_offset >= 0),
    PRIMARY KEY (content_id, offset),
    FOREIGN KEY (content_id) REFERENCES block_contents (id) ON DELETE CASCADE
) STRICT;
CREATE INDEX block_content_ranges_extent ON block_content_ranges (extent);
CREATE INDEX deleted_containers_expiry ON deleted_containers (expires_at);
CREATE VIEW namespace_content_refs AS
    SELECT id FROM blobs WHERE blob_type=0
    UNION ALL SELECT id FROM staged_blocks
    UNION ALL SELECT extent FROM blob_ranges
    UNION ALL SELECT content_id FROM blob_history WHERE blob_type=0
    UNION ALL SELECT extent FROM history_ranges
    UNION ALL SELECT extent FROM dfs_staged
    UNION ALL SELECT content_id FROM dfs_deleted_paths
        WHERE content_id IS NOT NULL AND blob_type=0
    UNION ALL SELECT extent FROM block_content_ranges;";

type Slice = (u64, Mapping<Uuid>);

pub(super) fn contains(db: &Connection, id: Uuid, length: u64) -> Result<bool> {
    let stored = db
        .cached_row(
            "SELECT length FROM block_contents WHERE id=?1",
            [id],
            |row| row_uint(row, 0),
        )
        .optional()
        .map_err(db_error)?;
    match stored {
        Some(stored) if stored != length => {
            Err(internal("block manifest length differs from blob"))
        }
        Some(_) => Ok(true),
        None => Ok(false),
    }
}

fn load_window(
    db: &Connection,
    id: Uuid,
    length: u64,
    window: Range<u64>,
) -> Result<RangeMap<Uuid>> {
    let mut statement = db
        .prepare_cached(
            "SELECT offset, length, extent, extent_offset FROM block_content_ranges
             WHERE content_id=?1 AND offset<?2 AND offset+length>?3 ORDER BY offset",
        )
        .map_err(db_error)?;
    let rows = statement
        .query_map(
            params![id, sqlite_int(window.end)?, sqlite_int(window.start)?],
            |row| {
                Ok((
                    row_uint(row, 0)?,
                    Mapping {
                        length: row_uint(row, 1)?,
                        extent: row.get(2)?,
                        extent_offset: row_uint(row, 3)?,
                    },
                ))
            },
        )
        .map_err(db_error)?
        .collect::<rusqlite::Result<Vec<Slice>>>()
        .map_err(db_error)?;
    let map = RangeMap::from_mappings(length, rows)
        .map_err(|_| internal("stored block manifest is inconsistent"))?;
    let segments = map
        .resolve(window.start, window.end - window.start)
        .map_err(|_| internal("block manifest window is invalid"))?;
    if segments
        .iter()
        .any(|segment| matches!(segment, Segment::Hole { .. }))
    {
        return Err(internal("stored block manifest has a hole"));
    }
    Ok(map)
}

/// Flattens a selected committed block to physical slices; legacy content is one extent.
pub(super) fn slices(
    db: &Connection,
    id: Uuid,
    length: u64,
    window: Range<u64>,
) -> Result<Vec<Slice>> {
    if window.start > window.end || window.end > length {
        return Err(internal("block range exceeds content length"));
    }
    if window.is_empty() {
        return Ok(Vec::new());
    }
    if !contains(db, id, length)? {
        return Ok(vec![(
            window.start,
            Mapping {
                extent: id,
                extent_offset: window.start,
                length: window.end - window.start,
            },
        )]);
    }
    load_window(db, id, length, window.clone())?
        .resolve(window.start, window.end - window.start)
        .map_err(|_| internal("block manifest window is invalid"))?
        .into_iter()
        .map(|segment| match segment {
            Segment::Data {
                offset,
                extent,
                extent_offset,
                length,
            } => Ok((
                offset,
                Mapping {
                    extent,
                    extent_offset,
                    length,
                },
            )),
            Segment::Hole { .. } => Err(internal("stored block manifest has a hole")),
        })
        .collect()
}

pub(super) fn save(
    db: &Connection,
    mode: &Mode,
    id: Uuid,
    length: u64,
    slices: Vec<Slice>,
) -> Result<()> {
    let map = RangeMap::from_mappings(length, slices)
        .map_err(|_| internal("new block manifest is inconsistent"))?;
    // Validate durable files before publishing references, without copying their bytes.
    RangeBody::open(mode, &map, 0, length)?;
    db.cached_execute(
        "INSERT INTO block_contents (id, length) VALUES (?1, ?2)",
        params![id, sqlite_int(length)?],
    )
    .map_err(db_error)?;
    let mut insert = db
        .prepare_cached(
            "INSERT INTO block_content_ranges
             (content_id, offset, length, extent, extent_offset) VALUES (?1,?2,?3,?4,?5)",
        )
        .map_err(db_error)?;
    for (offset, mapping) in map.mappings() {
        insert
            .execute(params![
                id,
                sqlite_int(offset)?,
                sqlite_int(mapping.length)?,
                mapping.extent,
                sqlite_int(mapping.extent_offset)?
            ])
            .map_err(db_error)?;
    }
    Ok(())
}

pub(super) fn body(
    db: &Connection,
    mode: &Mode,
    id: Uuid,
    length: u64,
    window: Range<u64>,
) -> Result<RangeBody> {
    let map = load_window(db, id, length, window.clone())?;
    RangeBody::open(mode, &map, window.start, window.end - window.start)
}

pub(super) fn purge_unreferenced(db: &Connection) -> rusqlite::Result<()> {
    db.cached_execute(
        "DELETE FROM block_contents WHERE NOT EXISTS
         (SELECT 1 FROM namespace_content_refs WHERE id=block_contents.id)",
        [],
    )?;
    Ok(())
}
