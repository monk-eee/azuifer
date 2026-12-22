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
use std::{fs::File, path::Path, sync::Arc, time::Duration};
use tempfile::NamedTempFile;
use uuid::Uuid;

pub struct Upload {
    expected: ContentLength,
    received: u64,
    sink: Sink,
}

enum Sink {
    Disk(Receiver<File>, tempfile::TempPath),
    Memory(Receiver<Vec<u8>>, Reservation),
}

pub struct Uploaded {
    pub(super) length: ContentLength,
    pub(crate) checksums: Checksums,
    pub(super) data: UploadedData,
}

pub(super) enum UploadedData {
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

    async fn push(&mut self, chunk: Bytes) -> Result<()> {
        self.received += chunk.len() as u64;
        if self.received > self.expected.0 {
            return Err(Error::InvalidLength);
        }
        match &mut self.sink {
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

    pub(super) fn persist(self, mode: &Mode, id: Uuid) -> Result<()> {
        match (self, mode) {
            (Self::Disk(temp), Mode::Disk { extents, .. }) => {
                let committed = temp
                    .persist_noclobber(extent(extents, id))
                    .map_err(|error| io_error(error.error))?;
                committed.sync_all().map_err(io_error)?;
                #[cfg(unix)]
                File::open(extents)
                    .and_then(|directory| directory.sync_all())
                    .map_err(io_error)?;
                Ok(())
            }
            (Self::Prepared { id: prepared, .. }, _) if prepared == id => Ok(()),
            (Self::Memory(bytes), Mode::Memory { contents, .. }) => {
                contents.insert(id, bytes);
                Ok(())
            }
            _ => Err(internal("upload backend mismatch")),
        }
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
