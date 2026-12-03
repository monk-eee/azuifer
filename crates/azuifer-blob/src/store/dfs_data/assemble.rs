//! Extent assembly and single-chunk hard-link adoption for DFS Flush Data.

use super::Rows;
use crate::store::{
    BlobRow, ContentSource, Mode, UploadedData, db_error, extent, internal, io_error, open_extent,
    read_memory_slice, sqlite_int, staging_file,
};
use azuifer_core::domain::Result;
use rusqlite::{Connection, params};
use std::{
    fs,
    io::{Read as _, Seek as _, SeekFrom, Write},
};
use uuid::Uuid;

pub(super) enum Assembled {
    /// The staged extent already holds exactly the new content.
    Adopt(Uuid),
    Built(UploadedData),
}

impl Assembled {
    pub(super) fn bytes(&mut self) -> Option<&[u8]> {
        match self {
            Self::Built(data) => data.bytes(),
            Self::Adopt(_) => None,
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
    if let Mode::Disk { extents, .. } = mode
        && committed == 0
        && let [(_, only)] = chain.as_slice()
        && only.extent_offset == 0
        && fs::metadata(extent(extents, only.extent)).is_ok_and(|meta| meta.len() == only.length)
    {
        return Ok(Assembled::Adopt(only.extent));
    }
    let mut data = match mode {
        Mode::Disk { extents, .. } => UploadedData::Disk(staging_file(extents).map_err(io_error)?),
        Mode::Memory { .. } => UploadedData::Memory(Vec::new()),
    };
    let sink = data.writer()?;
    if committed > 0 {
        match mode {
            Mode::Disk { extents, .. } => {
                if crate::store::block_content::contains(db, old.info.entity.id, committed)? {
                    crate::store::block_content::body(
                        db,
                        mode,
                        old.info.entity.id,
                        committed,
                        0..committed,
                    )?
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

/// Publishes the staged extent under the file's new content id without copying it.
/// The staged name is removed after the metadata commit, and a crash before it leaves
/// an unreferenced extent that recovery collects.
pub(super) fn link_extent(mode: &Mode, staged: Uuid, content: Uuid) -> Result<()> {
    let Mode::Disk { extents, .. } = mode else {
        return Err(internal("extent adoption needs the disk backend"));
    };
    let target = extent(extents, content);
    if fs::hard_link(extent(extents, staged), &target).is_err() {
        fs::copy(extent(extents, staged), &target).map_err(io_error)?;
    }
    fs::OpenOptions::new()
        .write(true)
        .open(&target)
        .and_then(|file| file.sync_all())
        .map_err(io_error)?;
    #[cfg(unix)]
    fs::File::open(extents)
        .and_then(|directory| directory.sync_all())
        .map_err(io_error)?;
    Ok(())
}
