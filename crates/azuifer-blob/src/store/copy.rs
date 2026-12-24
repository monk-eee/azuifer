use super::{
    Mode, Payload, Store, Uploaded, UploadedData, block_content, internal, io_error, memory_slice,
    open_extent, pages::open_body, snapshots, staging_file, upload::reserve,
};
use crate::{blob::snapshot::Selector, domain::BlobInfo};
use azuifer_core::conditions::Guard;
use azuifer_core::{
    checksum::Hasher,
    domain::{AccessTier, BlobKey, ByteRange, ContentLength, Error, Result},
    lease::{LeaseNeed, LeaseOwner},
    memory,
};
use rusqlite::Connection;
use std::io::Write as _;

/// The bytes and properties of a same-instance copy source.
pub(crate) struct SourceBytes {
    pub(crate) info: BlobInfo,
    pub(crate) upload: Uploaded,
}

impl Store {
    /// Reads a source blob (or a range of it) into a staged upload that Put Blob,
    /// Put Block, or a copy can publish. Source conditions and its lease are
    /// checked here; a failed condition is `SourceConditionNotMet`. A selector
    /// reads a snapshot or version instead of the current blob.
    pub(crate) async fn read_source(
        &self,
        key: BlobKey,
        selector: Option<Selector>,
        guard: Guard,
        range: Option<ByteRange>,
    ) -> Result<SourceBytes> {
        let plan = move |db: &mut Connection, mode: &Mode, now: i64| {
            let (row, source) = snapshots::resolve_source(db, &key, selector, now)?;
            if row.info.encryption.is_cpk() {
                return Err(Error::BlobUsesCustomerSpecifiedEncryption);
            }
            row.lease
                .check(guard.lease, LeaseNeed::Optional, LeaseOwner::Blob, now)?;
            guard
                .conditions
                .check_tags(Some(&row.info.tags))
                .map_err(|error| match error {
                    Error::ConditionNotMet => Error::SourceConditionNotMet,
                    other => other,
                })?;
            guard
                .conditions
                .check(Some(row.info.entity), false)
                .map_err(|error| match error {
                    Error::ConditionNotMet => Error::SourceConditionNotMet,
                    other => other,
                })?;
            let info = row.info;
            if matches!(info.tier, Some((AccessTier::Archive, _))) {
                return Err(Error::BlobArchived);
            }
            let window = match &range {
                Some(range) => range.resolve(info.length)?,
                None => 0..info.length.0,
            };
            let length = window.end - window.start;
            let id = info.entity.id;
            let content = if !info.kind.is_block() {
                let window = window.clone();
                Payload::Ranges(open_body(
                    db,
                    mode,
                    &key,
                    source.into(),
                    info.length.0,
                    window,
                )?)
            } else if block_content::contains(db, id, info.length.0)? {
                Payload::Ranges(block_content::body(db, mode, id, info.length.0, window)?)
            } else {
                match mode {
                    Mode::Disk { extents, .. } => {
                        Payload::Disk(open_extent(extents, id, info.length.0, window.start)?)
                    }
                    Mode::Memory { contents, .. } => {
                        Payload::Memory(memory_slice(contents, id, window.start, length)?)
                    }
                }
            };
            Ok((info, length, content))
        };
        let (info, length, content) = self.run_to(super::Access::Read, plan).await?;
        // The open file or the pinned extents outlive the source, so the copy itself runs without
        // the metadata lock and other requests go on while a large blob is copied.
        let inner = self.0.clone();
        let upload =
            azuifer_core::exec::spawn_blocking(move || stage(&inner.mode, length, content))
                .await
                .map_err(|_| internal("copy did not complete"))??;
        Ok(SourceBytes { info, upload })
    }
}

fn stage(mode: &Mode, length: u64, content: Payload) -> Result<Uploaded> {
    let mut hasher = Hasher::new();
    let data = match mode {
        Mode::Disk { extents, .. } => {
            let mut staged = staging_file(extents).map_err(io_error)?;
            content.copy_into(length, |chunk| {
                hasher.update(chunk);
                staged.write_all(chunk)
            })?;
            UploadedData::Disk(staged)
        }
        // The copy shares the memory of its source.
        Mode::Memory { .. } if let Payload::Memory(bytes) = &content => {
            hasher.update(bytes);
            UploadedData::Memory(bytes.clone())
        }
        Mode::Memory { contents, .. } => {
            let (mut bytes, held) = reserve(contents.budget(), length)?;
            content.copy_into(length, |chunk| {
                hasher.update(chunk);
                bytes.extend_from_slice(chunk);
                Ok(())
            })?;
            UploadedData::Memory(memory::content(bytes, held))
        }
    };
    Ok(Uploaded {
        length: ContentLength(length),
        checksums: hasher.finish(None)?,
        data,
    })
}
