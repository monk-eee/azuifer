//! Immutable content extents, staging, range-map persistence, and reclamation.

use super::{Env, Mode, Store, db_error, from_sql, internal, io_error, to_sql};
use crate::error::{Error, Result};
use axum::body::{Body, Bytes};
use azuifer_core::{
    checksum::{Checksum, Checksums, Hasher},
    extent_readers::{ExtentSlice, Piece, ReadBody},
    ranges::{Mapping, RangeMap, Segment},
    receive::{BodyError, Incoming, Receiver, Reservation},
};
use futures_util::stream::BoxStream;
use rusqlite::{Connection, params};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tempfile::TempPath;
use uuid::Uuid;

/// A request body being streamed into staging.
pub(crate) struct Upload {
    expected: u64,
    received: u64,
    sink: Sink,
}

enum Sink {
    Disk(Receiver<File>, TempPath),
    Memory(Receiver<Vec<u8>>, Reservation),
}

/// A fully received, checksum-verified body that is not yet an extent.
pub(crate) struct Staged {
    pub(crate) length: u64,
    pub(crate) checksums: Checksums,
    data: Data,
}

enum Data {
    Disk(TempPath, File),
    Memory(Vec<u8>),
}

/// Content that metadata may reference once it is [stored](Extent::store). Unless a committed
/// transaction [keeps](Extent::keep) it, dropping it removes its file.
pub(super) struct Extent {
    pub(super) id: String,
    pub(super) length: u64,
    bytes: Vec<u8>,
    path: Option<PathBuf>,
}

impl Store {
    pub(crate) async fn begin_upload(&self, length: u64) -> Result<Upload> {
        // Put Range answers with an MD5 whether or not the client sent one.
        let digests = Hasher::new();
        let sink = match &self.0.env.mode {
            Mode::Disk { extents, .. } => {
                let dir = extents.clone();
                let (file, path) = azuifer_core::exec::spawn_blocking(move || {
                    tempfile::Builder::new()
                        .prefix("incoming-")
                        .tempfile_in(dir)
                })
                .await
                .map_err(|_| internal("could not start upload"))?
                .map_err(io_error)?
                .into_parts();
                Sink::Disk(Receiver::to_disk(file, digests).map_err(io_error)?, path)
            }
            Mode::Memory { limit, in_flight } => {
                let held = in_flight
                    .reserve(length, *limit)
                    .ok_or(Error::InsufficientStorage)?;
                Sink::Memory(Receiver::new(Vec::new(), digests), held)
            }
        };
        Ok(Upload {
            expected: length,
            received: 0,
            sink,
        })
    }

    /// Receives a whole request body, failing only when nothing arrives for `idle`.
    pub(crate) async fn receive(&self, body: Body, length: u64, idle: Duration) -> Result<Upload> {
        let mut upload = self.begin_upload(length).await?;
        let mut body = Incoming::new(body, idle);
        while let Some(chunk) = body.chunk().await? {
            upload.push(chunk).await?;
        }
        Ok(upload)
    }
}

impl From<BodyError> for Error {
    fn from(error: BodyError) -> Self {
        match error {
            BodyError::Idle => Self::OperationTimedOut,
            BodyError::Broken | BodyError::TooLarge => Self::InvalidInput,
        }
    }
}

impl Upload {
    pub(crate) async fn append(&mut self, data: &[u8]) -> Result<()> {
        self.push(Bytes::copy_from_slice(data)).await
    }

    async fn push(&mut self, chunk: Bytes) -> Result<()> {
        self.received += chunk.len() as u64;
        if self.received > self.expected {
            return Err(Error::InvalidInput);
        }
        match &mut self.sink {
            Sink::Disk(receiver, _) => receiver.push(chunk).await,
            Sink::Memory(receiver, _) => receiver.push(chunk).await,
        }
        .map_err(io_error)
    }

    /// Verifies the length and the client's checksum, if it sent one.
    pub(crate) async fn finish(self, expected: Option<Checksum>) -> Result<Staged> {
        if self.received != self.expected {
            return Err(Error::InvalidInput);
        }
        let (data, hash) = match self.sink {
            Sink::Disk(receiver, path) => {
                let (file, hash) = receiver.finish().await.map_err(io_error)?;
                (Data::Disk(path, file), hash)
            }
            Sink::Memory(receiver, _held) => {
                let (bytes, hash) = receiver.finish().await.map_err(io_error)?;
                (Data::Memory(bytes), hash)
            }
        };
        let checksums = hash.finish(expected).map_err(|error| match error {
            azuifer_core::domain::Error::Md5Mismatch => Error::Md5Mismatch,
            azuifer_core::domain::Error::Crc64Mismatch => Error::Crc64Mismatch,
            _ => Error::Internal,
        })?;
        Ok(Staged {
            length: self.expected,
            checksums,
            data,
        })
    }
}

impl Staged {
    /// Makes the bytes a durable, reopenable extent (ADR-0004). On disk the file and its directory
    /// entry are synced here, before the caller takes the metadata lock, so one slow sync does not
    /// hold up every other request.
    pub(super) fn publish(self, mode: &Mode) -> Result<Extent> {
        let id = new_extent_id();
        let (bytes, path) = match (self.data, mode) {
            (Data::Disk(temp, file), Mode::Disk { extents, .. }) => {
                let path = extent_path(extents, &id);
                temp.persist_noclobber(&path)
                    .map_err(|error| io_error(error.error))?;
                (Vec::new(), Some((path, file)))
            }
            (Data::Memory(bytes), Mode::Memory { .. }) => (bytes, None),
            _ => return Err(internal("upload backend mismatch")),
        };
        let (path, file) = path.unzip();
        let extent = Extent {
            id,
            length: self.length,
            bytes,
            path,
        };
        if let (Some(file), Mode::Disk { extents, .. }) = (file, mode) {
            file.sync_all().map_err(io_error)?;
            azuifer_core::sqlite::sync_directory(extents).map_err(io_error)?;
        }
        Ok(extent)
    }
}

impl Extent {
    /// Adds the bytes to an in-memory database; a file is already where readers look for it.
    pub(super) fn store(&self, db: &Connection) -> Result<()> {
        if self.path.is_some() {
            return Ok(());
        }
        db.execute(
            "INSERT INTO extents (id, length, bytes) VALUES (?1, ?2, ?3)",
            params![self.id, to_sql(self.length)?, self.bytes],
        )
        .map(drop)
        .map_err(db_error)
    }

    pub(super) fn keep(mut self) {
        self.path = None;
    }
}

impl Drop for Extent {
    fn drop(&mut self) {
        if let Some(path) = &self.path
            && let Err(error) = std::fs::remove_file(path)
        {
            io_error(error);
        }
    }
}

pub(super) fn new_extent_id() -> String {
    Uuid::new_v4().simple().to_string()
}

/// Publishes a small zero-filled extent (`<= 2 * SECTOR`, used when `Clear Range` covers
/// a 512-byte sector only in part) durably to disk or into the in-memory `extents` table.
pub(super) fn publish_zeros(db: &Connection, mode: &Mode, id: &str, length: u64) -> Result<()> {
    let bytes = vec![0u8; usize::try_from(length).map_err(|_| internal("zero extent too large"))?];
    match mode {
        Mode::Disk { extents, .. } => {
            let mut temp = tempfile::Builder::new()
                .prefix("incoming-")
                .tempfile_in(extents)
                .map_err(io_error)?;
            std::io::Write::write_all(&mut temp, &bytes).map_err(io_error)?;
            let committed = temp
                .persist_noclobber(extent_path(extents, id))
                .map_err(|error| io_error(error.error))?;
            committed.sync_all().map_err(io_error)?;
            azuifer_core::sqlite::sync_directory(extents).map_err(io_error)
        }
        Mode::Memory { .. } => db
            .execute(
                "INSERT INTO extents (id, length, bytes) VALUES (?1, ?2, ?3)",
                params![id, to_sql(length)?, bytes],
            )
            .map(drop)
            .map_err(db_error),
    }
}

fn extent_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("extent-{id}"))
}

/// Fails with `InsufficientStorage` when in-memory extents exceed the configured limit.
pub(super) fn check_memory_quota(db: &Connection, mode: &Mode) -> Result<()> {
    if let Mode::Memory { limit, .. } = mode {
        let stored: i64 = db
            .query_row("SELECT COALESCE(SUM(length), 0) FROM extents", [], |row| {
                row.get(0)
            })
            .map_err(db_error)?;
        if from_sql(stored)? > *limit {
            return Err(Error::InsufficientStorage);
        }
    }
    Ok(())
}

pub(super) fn load_map(
    db: &Connection,
    share_id: i64,
    file_id: i64,
    length: u64,
) -> Result<RangeMap<String>> {
    load_window(db, share_id, file_id, length, 0..length)
}

/// The mappings of a file that overlap `window`, so touching a few megabytes of a large file does
/// not read its whole map. Stored ranges never overlap: only the last one starting at or before
/// the window can reach into it, and the primary key finds that one directly.
pub(super) fn load_window(
    db: &Connection,
    share_id: i64,
    file_id: i64,
    length: u64,
    window: Range<u64>,
) -> Result<RangeMap<String>> {
    let mut query = db
        .prepare_cached(
            "SELECT offset, length, extent, extent_offset FROM ranges
             WHERE share_id=?1 AND file_id=?2 AND offset<?4 AND offset+length>?3
               AND offset>=COALESCE((SELECT MAX(offset) FROM ranges
                   WHERE share_id=?1 AND file_id=?2 AND offset<=?3), 0)
             ORDER BY offset",
        )
        .map_err(db_error)?;
    let window = params![
        share_id,
        file_id,
        to_sql(window.start)?,
        to_sql(window.end)?
    ];
    let rows = query
        .query_map(window, |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })
        .map_err(db_error)?;
    let mut mappings = Vec::new();
    for row in rows {
        let (offset, mapping_length, extent, extent_offset) = row.map_err(db_error)?;
        mappings.push((
            from_sql(offset)?,
            Mapping {
                extent,
                extent_offset: from_sql(extent_offset)?,
                length: from_sql(mapping_length)?,
            },
        ));
    }
    RangeMap::from_mappings(length, mappings)
        .map_err(|_| internal("stored ranges are inconsistent"))
}

/// Applies the difference between two maps of one file as row changes.
pub(super) fn save_map(
    db: &Connection,
    share_id: i64,
    file_id: i64,
    old: &RangeMap<String>,
    new: &RangeMap<String>,
) -> Result<()> {
    let old_rows: BTreeMap<u64, &Mapping<String>> = old.mappings().collect();
    let new_rows: BTreeMap<u64, &Mapping<String>> = new.mappings().collect();
    let mut delete = db
        .prepare_cached("DELETE FROM ranges WHERE share_id=?1 AND file_id=?2 AND offset=?3")
        .map_err(db_error)?;
    for (offset, mapping) in &old_rows {
        if new_rows.get(offset) != Some(mapping) {
            delete
                .execute(params![share_id, file_id, to_sql(*offset)?])
                .map_err(db_error)?;
        }
    }
    let mut insert = db
        .prepare_cached(
            "INSERT INTO ranges (share_id, file_id, offset, length, extent, extent_offset)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .map_err(db_error)?;
    for (offset, mapping) in &new_rows {
        if old_rows.get(offset) != Some(mapping) {
            insert
                .execute(params![
                    share_id,
                    file_id,
                    to_sql(*offset)?,
                    to_sql(mapping.length)?,
                    mapping.extent,
                    to_sql(mapping.extent_offset)?
                ])
                .map_err(db_error)?;
        }
    }
    Ok(())
}

/// Extents that lost a reference inside a transaction. After the row changes, those with no
/// remaining reference anywhere (any file, any snapshot) are collectable.
#[derive(Default)]
pub(super) struct Reclaim(BTreeSet<String>);

impl Reclaim {
    pub(super) fn add_map(&mut self, map: &RangeMap<String>) {
        self.0.extend(map.extents().cloned());
    }

    /// Notes every extent of one file, or of a whole share when `file_id` is `None`, before
    /// its rows are deleted.
    pub(super) fn add_stored(
        &mut self,
        db: &Connection,
        share_id: i64,
        file_id: Option<i64>,
    ) -> Result<()> {
        let mut query = db
            .prepare_cached(
                "SELECT DISTINCT extent FROM ranges
                 WHERE share_id=?1 AND (?2 IS NULL OR file_id=?2)",
            )
            .map_err(db_error)?;
        let rows = query
            .query_map(params![share_id, file_id], |row| row.get::<_, String>(0))
            .map_err(db_error)?;
        for row in rows {
            self.0.insert(row.map_err(db_error)?);
        }
        Ok(())
    }

    /// Returns the unreferenced extents; in memory mode their bytes are removed here, in the
    /// same transaction, so the quota check sees the freed space.
    pub(super) fn finish(self, db: &Connection, mode: &Mode) -> Result<Vec<String>> {
        let mut free = Vec::new();
        for id in self.0 {
            let referenced: bool = db
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM ranges WHERE extent=?1)",
                    [&id],
                    |row| row.get(0),
                )
                .map_err(db_error)?;
            if !referenced {
                if matches!(mode, Mode::Memory { .. }) {
                    db.execute("DELETE FROM extents WHERE id=?1", [&id])
                        .map_err(db_error)?;
                }
                free.push(id);
            }
        }
        Ok(free)
    }
}

/// Retires unreferenced extents after commit; in-flight downloads keep their pins.
pub(super) fn discard(env: &Env, ids: &[String]) {
    if let Mode::Disk {
        extents, readers, ..
    } = &env.mode
    {
        for id in ids {
            readers.reclaim(&extent_path(extents, id));
        }
    }
}

/// Startup recovery: drops abandoned staging files and extents no range references.
pub(super) fn recover(db: &Connection, dir: &Path) -> anyhow::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let orphan = if name.starts_with("incoming-") {
            true
        } else if let Some(id) = name.strip_prefix("extent-") {
            !db.query_row(
                "SELECT EXISTS(SELECT 1 FROM ranges WHERE extent=?1)",
                [id],
                |row| row.get::<_, bool>(0),
            )?
        } else {
            false
        };
        if orphan && entry.file_type()?.is_file() {
            let bytes = entry.metadata()?.len();
            std::fs::remove_file(entry.path())?;
            azuifer_core::runtime_metrics::removed(
                azuifer_core::runtime_metrics::Removal::Recovered,
                bytes,
            );
        }
    }
    Ok(())
}

/// The bytes of a read: extent slices and zero-filled holes, streamed in order.
pub(crate) struct FileBody(ReadBody);

impl FileBody {
    pub(crate) fn empty() -> Self {
        Self(ReadBody::default())
    }

    /// Resolves `[offset, offset + length)` of a file's map into readable pieces.
    pub(super) fn open(
        db: &Connection,
        env: &Env,
        map: &RangeMap<String>,
        offset: u64,
        length: u64,
    ) -> Result<Self> {
        let segments = map
            .resolve(offset, length)
            .map_err(|_| internal("range overflow"))?;
        let mut pieces = Vec::with_capacity(segments.len());
        for segment in segments {
            pieces.push(match segment {
                Segment::Hole { length, .. } => Piece::Zeros(length),
                Segment::Data {
                    extent,
                    extent_offset,
                    length,
                    ..
                } => match &env.mode {
                    Mode::Disk { extents, .. } => {
                        let path = extent_path(extents, &extent);
                        azuifer_core::sqlite::require_file_if_present(&path).map_err(io_error)?;
                        let size = std::fs::metadata(&path).map_err(io_error)?.len();
                        if size < extent_offset + length {
                            return Err(internal("extent is shorter than its range"));
                        }
                        Piece::Disk(ExtentSlice {
                            path: Arc::from(path),
                            offset: extent_offset,
                            length,
                        })
                    }
                    Mode::Memory { .. } => {
                        let bytes: Vec<u8> = db
                            .query_row(
                                "SELECT substr(bytes, ?2, ?3) FROM extents WHERE id=?1",
                                params![extent, to_sql(extent_offset + 1)?, to_sql(length)?],
                                |row| row.get(0),
                            )
                            .map_err(db_error)?;
                        if bytes.len() as u64 != length {
                            return Err(internal("in-memory extent is shorter than its range"));
                        }
                        Piece::Memory(bytes)
                    }
                },
            });
        }
        let readers = match &env.mode {
            Mode::Disk { readers, .. } => Some(readers),
            Mode::Memory { .. } => None,
        };
        Ok(Self(ReadBody::new(pieces, readers)))
    }

    /// Reads everything into memory; callers bound the size (MD5 of a ranged read).
    pub(super) fn into_vec(self) -> Result<Vec<u8>> {
        self.0.into_vec().map_err(io_error)
    }

    pub(super) fn from_vec(bytes: Vec<u8>) -> Self {
        Self(ReadBody::new(vec![Piece::Memory(bytes)], None))
    }

    pub(crate) fn into_stream(self) -> BoxStream<'static, std::io::Result<Bytes>> {
        self.0.into_stream()
    }
}
