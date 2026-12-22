//! The new content of a file that DFS Flush Data publishes.

use super::Rows;
use crate::store::{
    BlobRow, Mode, RangeBody, UploadedData, block_content, internal, io_error, staging_file,
};
use azuifer_core::{domain::Result, memory, ranges::RangeMap};
use rusqlite::Connection;
use std::io::Write as _;

/// A download reads this much at a time. When the pieces of a file are smaller on average, opening
/// one file per piece costs more than reading it, so the flush copies them into one extent.
const SMALL_PIECE: u64 = 64 * 1024;

pub(super) enum Assembled {
    /// The extents already stored, in order. Nothing is copied, so publishing a large file does
    /// not hold the metadata lock while it is written a second time.
    Manifest(Rows),
    Built(UploadedData),
}

/// Builds the new content: the committed bytes followed by the chain of staged ranges.
pub(super) fn assemble(
    db: &Connection,
    mode: &Mode,
    old: &BlobRow,
    committed: u64,
    chain: &Rows,
) -> Result<Assembled> {
    let mut pieces = block_content::slices(db, old.info.entity.id, committed, 0..committed)?;
    pieces.extend(chain.iter().cloned());
    let length: u64 = pieces.iter().map(|(_, piece)| piece.length).sum();
    if pieces.len() == 1 || length / pieces.len() as u64 >= SMALL_PIECE {
        return Ok(Assembled::Manifest(pieces));
    }
    let body = |pieces: Rows| {
        let map = RangeMap::from_mappings(length, pieces)
            .map_err(|_| internal("staged ranges are inconsistent"))?;
        RangeBody::open(mode, &map, 0, length)
    };
    let data = match mode {
        Mode::Disk { extents, .. } => {
            let mut file = staging_file(extents).map_err(io_error)?;
            body(pieces)?.copy_into(|chunk| file.write_all(chunk))?;
            UploadedData::Disk(file)
        }
        Mode::Memory { contents, .. } => {
            let room = contents.budget().reserve(length);
            let Some((held, mut bytes)) = room.zip(memory::buffer(length)) else {
                return Ok(Assembled::Manifest(pieces));
            };
            body(pieces)?.copy_into(|chunk| bytes.write_all(chunk))?;
            UploadedData::Memory(memory::content(bytes, held))
        }
    };
    Ok(Assembled::Built(data))
}
