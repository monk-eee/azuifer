//! Request bodies on their way into the store: received and hashed (`azuifer_core::receive`), then
//! held as a staging file or bytes until a transaction publishes them.

use super::{Mode, Store, extent, internal, io_error};
use crate::protocol::UploadOptions;
use axum::body::{Body, Bytes};
use azuifer_core::{
    checksum::{Checksum, Checksums, Hasher},
    domain::{ContentLength, Error, Result},
    memory::{self, Budget, Reservation},
    receive::{BodyError, Incoming, Receiver},
};
use std::{fs::File, io::Write as _, path::Path, sync::Arc, time::Duration};
use tempfile::NamedTempFile;
use uuid::Uuid;

pub struct Upload {
    expected: ContentLength,
    received: u64,
    sink: Sink,
}

/// Bodies up to this size are collected and hashed right here, and written in one go straight to
/// where they stay. Handing over so little costs more than the work itself.
const COLLECT: u64 = 64 * 1024;

enum Sink {
    Small(Vec<u8>, Hasher),
    Disk(Receiver<File>, tempfile::TempPath),
    Memory(Receiver<Vec<u8>>, Reservation),
}

pub struct Uploaded {
    pub(super) length: ContentLength,
    pub(crate) checksums: Checksums,
    pub(super) data: UploadedData,
}

pub(super) enum UploadedData {
    /// For the disk, but not there yet.
    Small(Bytes),
    Disk(NamedTempFile),
    /// Already where readers look for it, under this ID; `path` is `None` in memory.
    Prepared {
        id: Uuid,
        path: Option<Arc<Path>>,
    },
    Memory(Bytes),
}

pub(crate) fn body_error(error: BodyError) -> Error {
    match error {
        BodyError::Idle => Error::Timeout,
        BodyError::Broken | BodyError::TooLarge => Error::InvalidLength,
    }
}

impl Store {
    /// Receives a whole request body, failing only when nothing arrives for `idle`.
    pub(crate) async fn receive(
        &self,
        body: Body,
        options: &UploadOptions,
        digests: Hasher,
        idle: Duration,
    ) -> Result<Uploaded> {
        let mut upload = self.begin_upload_with(options.length, digests).await?;
        let mut body = Incoming::new(body, idle);
        while let Some(chunk) = body.chunk().await.map_err(body_error)? {
            upload.push(chunk).await?;
        }
        upload.finish(options.checksum).await
    }

    pub async fn begin_upload(&self, length: ContentLength) -> Result<Upload> {
        self.begin_upload_with(length, Hasher::new()).await
    }

    async fn begin_upload_with(&self, length: ContentLength, digests: Hasher) -> Result<Upload> {
        let sink = match &self.0.mode {
            Mode::Disk { .. } if length.0 <= COLLECT => Sink::Small(Vec::new(), digests),
            Mode::Disk { extents, .. } => {
                let path = extents.clone();
                let temp = azuifer_core::exec::spawn_blocking(move || staging_file(&path))
                    .await
                    .map_err(|_| internal("could not start upload"))?
                    .map_err(io_error)?;
                let (file, path) = temp.into_parts();
                Sink::Disk(Receiver::to_disk(file, digests).map_err(io_error)?, path)
            }
            Mode::Memory { contents, .. } => {
                let (buffer, held) = reserve(contents.budget(), length.0)?;
                Sink::Memory(Receiver::new(buffer, digests), held)
            }
        };
        Ok(Upload {
            expected: length,
            received: 0,
            sink,
        })
    }
}

impl Upload {
    pub async fn append(&mut self, data: &[u8]) -> Result<()> {
        self.push(Bytes::copy_from_slice(data)).await
    }

    /// Like [`Self::append`], without copying.
    pub async fn push(&mut self, chunk: Bytes) -> Result<()> {
        self.received += chunk.len() as u64;
        if self.received > self.expected.0 {
            return Err(Error::InvalidLength);
        }
        match &mut self.sink {
            Sink::Small(bytes, _) => {
                bytes.extend_from_slice(&chunk);
                Ok(())
            }
            Sink::Disk(receiver, _) => receiver.push(chunk).await,
            Sink::Memory(receiver, _) => receiver.push(chunk).await,
        }
        .map_err(io_error)
    }

    pub async fn finish(self, expected: Option<Checksum>) -> Result<Uploaded> {
        if self.received != self.expected.0 {
            return Err(Error::InvalidLength);
        }
        let (data, hash) = match self.sink {
            Sink::Small(bytes, mut hash) => {
                hash.update(&bytes);
                (UploadedData::Small(bytes.into()), hash)
            }
            Sink::Disk(receiver, path) => {
                let (file, hash) = receiver.finish().await.map_err(io_error)?;
                (
                    UploadedData::Disk(NamedTempFile::from_parts(file, path)),
                    hash,
                )
            }
            Sink::Memory(receiver, held) => {
                let (bytes, hash) = receiver.finish().await.map_err(io_error)?;
                (UploadedData::Memory(memory::content(bytes, held)), hash)
            }
        };
        Ok(Uploaded {
            length: self.expected,
            checksums: hash.finish(expected)?,
            data,
        })
    }
}

impl UploadedData {
    pub(super) fn id(&self) -> Uuid {
        match self {
            Self::Prepared { id, .. } => *id,
            _ => Uuid::new_v4(),
        }
    }

    /// Puts the content where readers look for it, inside the transaction that refers to it. The caller
    /// holds the store's lock, so this must not wait for large flushes.
    pub(super) fn persist(self, mode: &Mode, id: Uuid) -> Result<Stored<'_>> {
        if matches!(&self, Self::Prepared { id: prepared, .. } if *prepared == id) {
            // `PendingExtent` looks after it.
            return Ok(Stored(None));
        }
        let stored = Stored(Some((mode, id)));
        match (self, mode) {
            (Self::Small(bytes), Mode::Disk { extents, .. }) => {
                write_extent(&extent(extents, id), &bytes).map_err(io_error)?;
                sync_directory(extents).map_err(io_error)?;
            }
            (Self::Disk(temp), Mode::Disk { extents, .. }) => {
                let committed = temp
                    .persist_noclobber(extent(extents, id))
                    .map_err(|error| io_error(error.error))?;
                azuifer_core::durable::sync_file_first(&committed).map_err(io_error)?;
                sync_directory(extents).map_err(io_error)?;
            }
            (Self::Memory(bytes), Mode::Memory { contents, .. }) => {
                contents.insert(id, bytes);
            }
            _ => return Err(internal("upload backend mismatch")),
        }
        Ok(stored)
    }
}

/// Writes new content to its final name and waits until it is on the disk. The caller removes it
/// again unless a transaction refers to it, and so does the next start.
pub(super) fn write_extent(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    azuifer_core::durable::sync_file_first(&file)
}

/// Makes new names in a directory durable. Windows does that with the file.
pub(super) fn sync_directory(directory: &Path) -> std::io::Result<()> {
    if cfg!(unix) {
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

/// Content stored inside a transaction. It is removed again unless the transaction commits.
#[must_use = "dropping this removes the content"]
pub(super) struct Stored<'a>(Option<(&'a Mode, Uuid)>);

impl Stored<'_> {
    /// Call this right after the commit, before anything that can fail.
    pub(super) fn keep(mut self) {
        self.0 = None;
    }
}

impl Drop for Stored<'_> {
    fn drop(&mut self) {
        if let Some((mode, id)) = self.0 {
            remove_unpublished(mode, id);
        }
    }
}

/// Removes content that no committed row has ever referred to.
pub(super) fn remove_unpublished(mode: &Mode, id: Uuid) {
    match mode {
        Mode::Disk { extents, .. } => {
            if let Err(error) = std::fs::remove_file(extent(extents, id))
                && error.kind() != std::io::ErrorKind::NotFound
            {
                io_error(error);
            }
        }
        Mode::Memory { contents, .. } => contents.remove(id),
    }
}

/// Room for `length` bytes in memory, paid for from the budget.
pub(super) fn reserve(budget: &Budget, length: u64) -> Result<(Vec<u8>, Reservation)> {
    let held = budget.reserve(length).ok_or(Error::QuotaExceeded)?;
    let buffer = memory::buffer(length).ok_or(Error::QuotaExceeded)?;
    Ok((buffer, held))
}

pub(super) fn staging_file(dir: &Path) -> std::io::Result<NamedTempFile> {
    tempfile::Builder::new()
        .prefix("incoming-")
        .tempfile_in(dir)
}
