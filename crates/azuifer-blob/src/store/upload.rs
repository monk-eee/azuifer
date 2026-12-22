//! Request bodies on their way into the store: received and hashed (`azuifer_core::receive`), then
//! held as a staging file or bytes until a transaction publishes them.

use super::{Mode, Store, extent, internal, io_error};
use crate::protocol::UploadOptions;
use axum::body::{Body, Bytes};
use azuifer_core::{
    checksum::{Checksum, Checksums, Hasher},
    domain::{ContentLength, Error, Result},
    receive::{BodyError, Incoming, Receiver, Reservation},
    sqlite::MAX_VALUE_BYTES,
};
use std::{fs::File, io::Write, path::Path, sync::Arc, time::Duration};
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
    Prepared { id: Uuid, path: Arc<Path> },
    Memory(Vec<u8>),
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
            Mode::Memory { limit, in_flight } => {
                if length.0 > MAX_VALUE_BYTES {
                    return Err(Error::MemoryValueTooLarge);
                }
                let held = in_flight
                    .reserve(length.0, *limit)
                    .ok_or(Error::QuotaExceeded)?;
                Sink::Memory(Receiver::new(Vec::new(), digests), held)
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
            Sink::Memory(receiver, _held) => {
                let (bytes, hash) = receiver.finish().await.map_err(io_error)?;
                (UploadedData::Memory(bytes), hash)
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

    pub(super) fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Memory(bytes) => Some(bytes),
            Self::Disk(_) | Self::Prepared { .. } => None,
        }
    }

    pub(super) fn writer(&mut self) -> Result<&mut dyn Write> {
        match self {
            Self::Memory(bytes) => Ok(bytes),
            Self::Disk(file) => Ok(file.as_file_mut()),
            Self::Prepared { .. } => Err(internal("prepared content is immutable")),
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
            (Self::Prepared { id: prepared, path }, Mode::Disk { extents, .. })
                if prepared == id && path.as_ref() == extent(extents, id).as_path() =>
            {
                Ok(())
            }
            (Self::Memory(_), Mode::Memory { .. }) => Ok(()),
            _ => Err(internal("upload backend mismatch")),
        }
    }
}

pub(super) fn staging_file(dir: &Path) -> std::io::Result<NamedTempFile> {
    tempfile::Builder::new()
        .prefix("incoming-")
        .tempfile_in(dir)
}
