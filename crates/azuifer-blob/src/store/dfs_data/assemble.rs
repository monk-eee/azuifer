//! The new content of a file that DFS Flush Data publishes.

use super::Rows;
use crate::store::{
    BlobRow, ContentSource, Mode, UploadedData, block_content, db_error, extent, internal,
    io_error, open_extent, read_memory_slice, sqlite_int, staging_file,
};
use azuifer_core::domain::Result;
use rusqlite::{Connection, params};
use std::{
    fs,
    io::{Read as _, Seek as _, SeekFrom, Write},
};

/// A download reads this much at a time. When the pieces of a file are smaller on average, opening
/// one file per piece costs more than reading it, so the flush copies them into one extent.
const SMALL_PIECE: u64 = 64 * 1024;

pub(super) enum Assembled {
    /// The extents already on disk, in order. Nothing is copied, so publishing a large file does
    /// not hold the metadata lock while it is written a second time.
    Manifest(Rows),
    Built(UploadedData),
}

impl Assembled {
    pub(super) fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Built(data) => data.bytes(),
            Self::Manifest(_) => None,
        }
    }
}

/// Builds the new content: the committed bytes followed by the chain of staged ranges.
pub(super) fn assemble(
    db: &Connection,
    mode: &Mode,
    old: &BlobRow,
    committed: u64,
    chain: &Rows,
) -> Result<Assembled> {
    if matches!(mode, Mode::Disk { .. }) {
        let mut pieces = block_content::slices(db, old.info.entity.id, committed, 0..committed)?;
        pieces.extend(chain.iter().cloned());
        let length: u64 = pieces.iter().map(|(_, piece)| piece.length).sum();
        if pieces.len() == 1 || length / pieces.len() as u64 >= SMALL_PIECE {
            return Ok(Assembled::Manifest(pieces));
        }
    }
    let mut data = match mode {
        Mode::Disk { extents, .. } => UploadedData::Disk(staging_file(extents).map_err(io_error)?),
        Mode::Memory { .. } => UploadedData::Memory(Vec::new()),
    };
    let sink = data.writer()?;
    if committed > 0 {
        match mode {
            Mode::Disk { extents, .. } => {
                if block_content::contains(db, old.info.entity.id, committed)? {
                    block_content::body(db, mode, old.info.entity.id, committed, 0..committed)?
                        .copy_into(|chunk| sink.write_all(chunk))?;
                } else {
                    let file = open_extent(extents, old.info.entity.id, committed, 0)?;
                    copy_exact(file, committed, sink)?;
                }
            }
            Mode::Memory { .. } => {
                let bytes =
                    read_memory_slice(db, ContentSource::Blob, old.info.entity.id, 0, committed)?;
                sink.write_all(&bytes).map_err(io_error)?;
            }
        }
    }
    for (_, mapping) in chain {
        match mode {
            Mode::Disk { extents, .. } => {
                let mut file = fs::File::open(extent(extents, mapping.extent)).map_err(io_error)?;
                file.seek(SeekFrom::Start(mapping.extent_offset))
                    .map_err(io_error)?;
                copy_exact(file, mapping.length, sink)?;
            }
            Mode::Memory { .. } => {
                let bytes: Vec<u8> = db
                    .query_row(
                        "SELECT substr(bytes, ?2, ?3) FROM dfs_staged_bytes WHERE extent=?1",
                        params![
                            mapping.extent,
                            sqlite_int(mapping.extent_offset + 1)?,
                            sqlite_int(mapping.length)?
                        ],
                        |row| row.get(0),
                    )
                    .map_err(db_error)?;
                if bytes.len() as u64 != mapping.length {
                    return Err(internal("staged bytes are shorter than their range"));
                }
                sink.write_all(&bytes).map_err(io_error)?;
            }
        }
    }
    Ok(Assembled::Built(data))
}

fn copy_exact(file: fs::File, length: u64, sink: &mut dyn Write) -> Result<()> {
    let copied = std::io::copy(&mut file.take(length), sink).map_err(io_error)?;
    if copied != length {
        return Err(internal("extent ended early"));
    }
    Ok(())
}
