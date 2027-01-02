use super::{
    BlobRow, Content, ContentSource, Download, Mode, PathRead, Payload, Store, Uploaded, blob,
    blob_params, container_encryption, db_error, internal, io_error, memory_slice, namespace,
    new_entity, open_extent, pages, reclaim, remove_staged, require_blob, save_blob, snapshots,
    sqlite_int, write_lease,
};
use crate::store::Cached as _;
use crate::store::Origin;
use crate::{
    blob::encryption::{
        BlobEncryption, EncryptionRequest, check_existing_write, check_read, resolve_create,
    },
    blob::page::PropertyChange,
    blob::snapshot::Removal,
    domain::{BlobRead, BlobWrite},
    store::{Deletion, LeaseResult},
};
use azuifer_core::conditions::{Conditions, Guard};
use azuifer_core::{
    checksum::Hasher,
    domain::{AccessTier, BlobKey, ContentHeaders, Entity, Error, Metadata, RangeChecksum, Result},
    extent_readers::{READ_AT_ONCE, append_file},
    lease::{LeaseAction, LeaseNeed, LeaseOwner},
};
use rusqlite::params;
use std::io::Read as _;

/// The largest range for which Azure computes a checksum on the fly.
const MAX_RANGE_CHECKSUM: u64 = 4 * 1024 * 1024;

/// Azure lets Put Blob, Set Blob Metadata, Snapshot Blob, Lease Blob and Delete Blob change a
/// destination that is still being copied (B-60); the other writers keep refusing it, because
/// no recording shows what Azure does for them (ADR-0068).
pub(super) fn check_copy_idle(row: &BlobRow) -> Result<()> {
    match &row.info.copy {
        Some(copy) if copy.state.is_pending() => Err(Error::PendingCopy),
        _ => Ok(()),
    }
}

/// Enforces create-only SAS (`sp=c` without `w`): creating a new blob is allowed,
/// overwriting an existing live blob is `403 AuthorizationPermissionMismatch` (ADR-0044).
pub(super) fn check_overwrite(create_only: bool, old: Option<&BlobRow>) -> Result<()> {
    if create_only && old.is_some() {
        return Err(Error::PermissionMismatch);
    }
    Ok(())
}

/// Checks a write's lease and conditions against the current blob, if any.
/// `exclusive` marks Put Blob and Put Block List, where `If-None-Match: *`
/// on an existing blob is `BlobAlreadyExists` rather than a failed condition.
pub(super) fn guard_write(
    guard: &Guard,
    old: Option<&BlobRow>,
    exclusive: bool,
    now: i64,
) -> Result<()> {
    // A replacing write (Put Blob) may overwrite a pending destination; in-place changes may not.
    if !exclusive && let Some(row) = old {
        check_copy_idle(row)?;
    }
    guard_ignoring_copy(guard, old, exclusive, now)
}

/// The same checks for the writers Azure lets change a destination that is still being copied.
pub(super) fn guard_ignoring_copy(
    guard: &Guard,
    old: Option<&BlobRow>,
    exclusive: bool,
    now: i64,
) -> Result<()> {
    match old {
        Some(row) => {
            row.lease
                .check(guard.lease, LeaseNeed::Required, LeaseOwner::Blob, now)?;
            row.info.lifecycle.check_write(now)?;
        }
        None if guard.lease.is_some() => return Err(Error::LeaseNotPresentBlob),
        None => (),
    }
    if exclusive && old.is_some() && guard.conditions.requires_absence() {
        return Err(Error::BlobAlreadyExists);
    }
    guard.conditions.check_tags(old.map(|row| &row.info.tags))?;
    guard
        .conditions
        .check(old.map(|row| row.info.entity), false)
}

/// Checks a delete of the current blob: a write\'s checks, and no legal hold or
/// unexpired immutability policy even in a versioned account.
pub(super) fn guard_delete(guard: &Guard, old: &BlobRow, now: i64) -> Result<()> {
    guard_ignoring_copy(guard, Some(old), false, now)?;
    old.info.lifecycle.protection.check_delete(now)
}

/// Creates the missing parent directories of a new blob inside the writer's
/// transaction, before its content is published, and rejects names that would
/// shadow a directory or sit under a file. Every writer of a new blob calls this
/// where Put Blob checks its guard; flat namespaces have no parents.
pub(super) fn ensure_parents(
    tx: &rusqlite::Connection,
    key: &BlobKey,
    hierarchical: bool,
    now: i64,
) -> Result<()> {
    if hierarchical {
        namespace::prepare_file(tx, key, now)
    } else {
        Ok(())
    }
}

pub(super) fn touch(db: &rusqlite::Connection, key: &BlobKey, now: i64) -> Result<Entity> {
    let entity = new_entity(now)?;
    db.cached_execute(
        "UPDATE blobs SET etag=?1, modified=?2 WHERE account=?3 AND container=?4 AND name=?5",
        params![
            entity.id,
            sqlite_int(entity.modified)?,
            blob_params(key)[0],
            blob_params(key)[1],
            blob_params(key)[2]
        ],
    )
    .map_err(db_error)?;
    Ok(entity)
}

impl Payload {
    /// Hands over the `size` bytes of a read in chunks.
    pub(super) fn copy_into(
        self,
        size: u64,
        mut sink: impl FnMut(&[u8]) -> std::io::Result<()>,
    ) -> Result<()> {
        match self {
            Self::Memory(bytes) => sink(&bytes).map_err(io_error),
            Self::Ranges(body) => body.copy_into(sink),
            Self::Disk(file) => {
                let mut file = file.take(size);
                let mut buffer = vec![0; size.min(256 * 1024) as usize];
                let mut copied = 0;
                loop {
                    let read = file.read(&mut buffer).map_err(io_error)?;
                    if read == 0 {
                        break;
                    }
                    copied += read as u64;
                    sink(&buffer[..read]).map_err(io_error)?;
                }
                if copied != size {
                    return Err(internal("content changed during a read"));
                }
                Ok(())
            }
        }
    }

    fn into_vec(self, size: u64) -> Result<Vec<u8>> {
        match self {
            Self::Memory(bytes) => Ok(bytes.into()),
            Self::Ranges(body) => body.into_vec(),
            Self::Disk(file) => {
                let mut bytes = Vec::with_capacity(size as usize);
                append_file(file, size, &mut bytes).map_err(io_error)?;
                Ok(bytes)
            }
        }
    }
}

/// Checks the lease and read conditions of a blob (or a retained snapshot or
/// version) row and opens the requested bytes. `source` says where the
/// in-memory backend keeps them.
pub(super) fn read_row(
    db: &rusqlite::Connection,
    mode: &Mode,
    now: i64,
    row: BlobRow,
    key: &BlobKey,
    options: &BlobRead,
    source: ContentSource,
) -> Result<Download> {
    check_read(&row.info.encryption, options.customer_key.as_ref())?;
    row.lease.check(
        options.guard.lease,
        LeaseNeed::Optional,
        LeaseOwner::Blob,
        now,
    )?;
    options
        .guard
        .conditions
        .check(Some(row.info.entity), true)?;
    options.guard.conditions.check_tags(Some(&row.info.tags))?;
    let info = row.info;
    if options.with_body && matches!(info.tier, Some((AccessTier::Archive, _))) {
        return Err(Error::BlobArchived);
    }
    let range = options
        .range
        .as_ref()
        .map(|range| range.resolve(info.length))
        .transpose()?;
    let mut payload = None;
    if options.with_body
        && info.kind.is_block()
        && super::block_content::contains(db, info.entity.id, info.length.0)?
    {
        let window = range.clone().unwrap_or(0..info.length.0);
        payload = Some(Payload::Ranges(super::block_content::body(
            db,
            mode,
            info.entity.id,
            info.length.0,
            window,
        )?));
    } else if options.with_body && !info.kind.is_block() {
        let window = range.clone().unwrap_or(0..info.length.0);
        payload = Some(Payload::Ranges(pages::open_body(
            db,
            mode,
            key,
            source.into(),
            info.length.0,
            window,
        )?));
    } else if options.with_body {
        let offset = range.as_ref().map_or(0, |range| range.start);
        payload = Some(match mode {
            Mode::Disk { extents, .. } => {
                Payload::Disk(open_extent(extents, info.entity.id, info.length.0, offset)?)
            }
            Mode::Memory { contents, .. } => {
                let size = range
                    .as_ref()
                    .map_or(info.length.0, |range| range.end - range.start);
                Payload::Memory(memory_slice(contents, info.entity.id, offset, size)?)
            }
        });
    }
    let mut range_checksum = None;
    if let Some(kind) = options.range_checksum
        && let Some(range) = &range
        && let Some(body) = payload.take()
    {
        let size = range.end - range.start;
        if size > MAX_RANGE_CHECKSUM {
            return Err(Error::InvalidHeader);
        }
        let bytes = body.into_vec(size)?;
        let mut hasher = Hasher::new();
        hasher.update(&bytes);
        let checksums = hasher.finish(None)?;
        range_checksum = Some(match kind {
            RangeChecksum::Md5 => checksums.source_response(None),
            RangeChecksum::Crc64 => checksums.response(None),
        });
        payload = Some(Payload::Memory(bytes.into()));
    }
    let size = range
        .as_ref()
        .map_or(info.length.0, |range| range.end - range.start);
    if size <= READ_AT_ONCE && matches!(mode, Mode::Disk { .. }) {
        payload = match payload {
            Some(body @ (Payload::Disk(_) | Payload::Ranges(_))) => {
                Some(Payload::Memory(body.into_vec(size)?.into()))
            }
            other => other,
        };
    }
    Ok(Download {
        info,
        range,
        payload,
        range_checksum,
    })
}

impl Store {
    pub(crate) async fn put_blob(
        &self,
        key: BlobKey,
        options: BlobWrite,
        upload: Uploaded,
    ) -> Result<(Entity, BlobEncryption)> {
        self.write_blob(key, options, upload, false).await
    }

    pub async fn ensure_blob(
        &self,
        key: BlobKey,
        options: BlobWrite,
        upload: Uploaded,
    ) -> Result<()> {
        self.write_blob(key, options, upload, true).await.map(drop)
    }

    async fn write_blob(
        &self,
        key: BlobKey,
        options: BlobWrite,
        upload: Uploaded,
        keep_existing: bool,
    ) -> Result<(Entity, BlobEncryption)> {
        let (upload, pending) = self.prepare_upload(upload).await?;
        let hierarchical = self.hierarchical(&key.container);
        self.run(move |db, mode, now| {
            let tx = db.transaction().map_err(db_error)?;
            super::expiry::make_way(&tx, mode, &key, now)?;
            let container_enc = container_encryption(&tx, &key.container)?;
            let encryption = resolve_create(&container_enc, &options.encryption)?;
            if hierarchical {
                namespace::prepare_file(&tx, &key, now)?;
            }
            let old = blob(&tx, &key, now)?;
            if keep_existing && let Some(row) = &old {
                return Ok((row.info.entity, row.info.encryption.clone()));
            }
            check_overwrite(options.create_only, old.as_ref())?;
            // Azure refuses a second copy onto a pending destination but lets Put Blob replace it.
            if options.copy.is_some()
                && let Some(row) = old.as_ref()
            {
                check_copy_idle(row)?;
            }
            guard_write(&options.guard, old.as_ref(), true, now)?;
            let protection = options.protection.resolve(now)?;
            let mut discard = remove_staged(&tx, &key)?;
            // A snapshot or version keeps the old ranges, so retire them only after it archived.
            let version =
                snapshots::begin_write(&tx, &key, old.as_ref(), snapshots::Change::Content, now)?;
            if let Some(old) = &old {
                discard.extend(pages::retire(&tx, &key, old.info.kind)?);
            }
            let content = Content {
                length: upload.length,
                data: upload.data,
                computed_md5: upload.checksums.md5,
                origin: Origin::default(),
            };
            let (entity, stored) = save_blob(&tx, mode, &key, &options, &encryption, content, now)?;
            let created = snapshots::Created::new(&options.tags, protection);
            let entity = snapshots::finish_write(&tx, &key, entity, version, Some(created))?;
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            stored.keep();
            if let Some(pending) = pending {
                pending.commit();
            }
            if let Some(old) = old {
                reclaim(db, mode, old.info.entity.id);
            }
            for id in discard {
                reclaim(db, mode, id);
            }
            Ok((entity, encryption))
        })
        .await
    }

    pub(crate) async fn read_path(&self, key: BlobKey, options: BlobRead) -> Result<PathRead> {
        let hierarchical = self.hierarchical(&key.container);
        self.read(move |db, mode, now| {
            if hierarchical
                && let Some(entity) = namespace::directory(db, &key.container, key.path.as_str())?
            {
                let encryption =
                    namespace::directory_encryption(db, &key.container, key.path.as_str())?;
                check_read(&encryption, options.customer_key.as_ref())?;
                if options.guard.lease.is_some() {
                    return Err(Error::LeaseNotPresentBlob);
                }
                options.guard.conditions.check(Some(entity), true)?;
                if options.range.is_some() {
                    return Err(Error::InvalidRange(0));
                }
                let metadata =
                    namespace::directory_metadata(db, &key.container, key.path.as_str())?;
                return Ok(PathRead::Directory(entity, metadata, encryption));
            }
            let row = require_blob(db, &key, now)?;
            read_row(db, mode, now, row, &key, &options, ContentSource::Blob)
                .map(|download| PathRead::File(Box::new(download)))
        })
        .await
    }

    /// The content type, kind and length of the live blob at `key`; `None` when there is none,
    /// as for a directory.
    pub(crate) async fn blob_summary(
        &self,
        key: BlobKey,
    ) -> Result<Option<(String, crate::blob::page::BlobKind, u64)>> {
        self.read(move |db, _, now| {
            Ok(blob(db, &key, now)?.map(|row| {
                (
                    row.info.headers.content_type,
                    row.info.kind,
                    row.info.length.0,
                )
            }))
        })
        .await
    }

    /// Delete Blob or DFS Delete Path. A directory is removed only when empty;
    /// everything else goes through the snapshot-aware delete.
    pub(crate) async fn delete_path(
        &self,
        key: BlobKey,
        guard: Guard,
        removal: Removal,
    ) -> Result<Deletion> {
        if self.hierarchical(&key.container) && removal.selector.is_none() {
            let (directory_key, directory_guard) = (key.clone(), guard.clone());
            let removed = self
                .run(move |db, mode, now| {
                    let tx = db.transaction().map_err(db_error)?;
                    let Some(entity) = namespace::directory(
                        &tx,
                        &directory_key.container,
                        directory_key.path.as_str(),
                    )?
                    else {
                        return Ok(false);
                    };
                    if directory_guard.lease.is_some() {
                        return Err(Error::LeaseNotPresentBlob);
                    }
                    directory_guard.conditions.check(Some(entity), false)?;
                    super::expiry::make_way(&tx, mode, &directory_key, now)?;
                    let discard = namespace::remove_empty_directory(&tx, &directory_key)?;
                    azuifer_core::durable::commit(tx).map_err(db_error)?;
                    for id in discard {
                        reclaim(db, mode, id);
                    }
                    Ok(true)
                })
                .await?;
            if removed {
                return Ok(Deletion::Permanent);
            }
        }
        self.delete_blob(key, guard, removal).await
    }

    /// Set Blob Properties. When `replace` is true every content property is
    /// overwritten, so properties absent from the request are cleared. A page
    /// blob's `change` resizes it or updates its sequence number; the result is
    /// the blob's sequence number when it is a page blob.
    pub(crate) async fn set_blob_properties(
        &self,
        key: BlobKey,
        headers: ContentHeaders,
        md5: Option<[u8; 16]>,
        replace: bool,
        guard: Guard,
        change: PropertyChange,
    ) -> Result<(Entity, Option<u64>)> {
        self.run(move |db, mode, now| {
            let tx = db.transaction().map_err(db_error)?;
            let old = require_blob(&tx, &key, now)?;
            guard_write(&guard, Some(&old), false, now)?;
            let version =
                snapshots::begin_write(&tx, &key, Some(&old), snapshots::Change::Properties, now)?;
            let (sequence, free) = pages::apply_change(&tx, &key, &old.info, change)?;
            let entity = touch(&tx, &key, now)?;
            let entity = snapshots::finish_write(&tx, &key, entity, version, None)?;
            if replace {
                let [account, container, name] = blob_params(&key);
                tx.cached_execute(
                    "UPDATE blobs SET content_type=?1, content_encoding=?2, content_language=?3,
                        content_disposition=?4, cache_control=?5, md5=?6
                     WHERE account=?7 AND container=?8 AND name=?9",
                    params![
                        headers.content_type,
                        headers.encoding,
                        headers.language,
                        headers.disposition,
                        headers.cache_control,
                        md5.map_or_else(String::new, |md5| {
                            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, md5)
                        }),
                        account,
                        container,
                        name
                    ],
                )
                .map_err(db_error)?;
            }
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            pages::discard(db, mode, &free);
            Ok((entity, sequence))
        })
        .await
    }

    pub(crate) async fn set_blob_metadata(
        &self,
        key: BlobKey,
        metadata: Metadata,
        guard: Guard,
        encryption: EncryptionRequest,
    ) -> Result<(Entity, BlobEncryption)> {
        self.run(move |db, _, now| {
            let tx = db.transaction().map_err(db_error)?;
            let container_enc = container_encryption(&tx, &key.container)?;
            let old = require_blob(&tx, &key, now)?;
            let effective =
                check_existing_write(&container_enc, &old.info.encryption, &encryption)?;
            guard_ignoring_copy(&guard, Some(&old), false, now)?;
            let json = serde_json::to_string(&metadata)
                .map_err(|_| internal("could not encode metadata"))?;
            let version =
                snapshots::begin_write(&tx, &key, Some(&old), snapshots::Change::Properties, now)?;
            let entity = touch(&tx, &key, now)?;
            let entity = snapshots::finish_write(&tx, &key, entity, version, None)?;
            let [account, container, name] = blob_params(&key);
            tx.cached_execute(
                "UPDATE blobs SET metadata=?1 WHERE account=?2 AND container=?3 AND name=?4",
                params![json, account, container, name],
            )
            .map_err(db_error)?;
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            Ok((entity, effective))
        })
        .await
    }

    /// Set Blob Tier on the current blob, a snapshot, or a version (ADR-0052).
    /// Returns true when the current blob was archived, which Azure answers with
    /// 202 because rehydration is asynchronous; here it completes immediately.
    /// Archived snapshots and non-current versions cannot be rehydrated in place.
    pub(crate) async fn set_blob_tier(
        &self,
        key: BlobKey,
        selector: Option<crate::blob::snapshot::Selector>,
        tier: AccessTier,
        guard: Guard,
    ) -> Result<bool> {
        use crate::blob::snapshot::Selector;
        self.run(move |db, _, now| {
            let tx = db.transaction().map_err(db_error)?;
            let (old, history) = match selector {
                None => (require_blob(&tx, &key, now)?, None),
                Some(Selector::Version(version)) => {
                    if let Some(row) = blob(&tx, &key, now)?
                        && row.info.entity.version == Some(version)
                    {
                        (row, None)
                    } else {
                        let mut row = snapshots::find_version(&tx, &key, version, now)?
                            .ok_or_else(|| snapshots::missing(&tx, &key))?;
                        row.info.tags = super::tags::load(&tx, &key, version.0)?;
                        (row, Some((2_i64, version.0)))
                    }
                }
                Some(Selector::Snapshot(time)) => {
                    let row = snapshots::find_snapshot(&tx, &key, time, now)?
                        .ok_or_else(|| snapshots::missing(&tx, &key))?;
                    (row, Some((1_i64, time.0)))
                }
            };
            if history.is_some() && !old.info.kind.is_block() {
                return Err(Error::Page(crate::blob::page::PageError::InvalidBlobType));
            }
            check_copy_idle(&old)?;
            crate::blob::page::check_tier(old.info.kind, Some(tier)).map_err(
                |error| match error {
                    Error::InvalidHeader => Error::IncompatibleBlobTier,
                    other => other,
                },
            )?;
            old.lease
                .check(guard.lease, LeaseNeed::Optional, LeaseOwner::Blob, now)?;
            guard.conditions.check(Some(old.info.entity), false)?;
            guard.conditions.check_tags(Some(&old.info.tags))?;
            let was_archived = matches!(old.info.tier, Some((AccessTier::Archive, _)));
            if history.is_some() && was_archived && tier != AccessTier::Archive {
                return Err(Error::Ext(
                    crate::blob::lifecycle::LifecycleError::BlobOperationNotSupported,
                ));
            }
            let [account, container, name] = blob_params(&key);
            let changed = sqlite_int(super::seconds(now)?)?;
            match history {
                None => {
                    tx.cached_execute(
                        "UPDATE blobs SET access_tier=?1, access_tier_changed=?2
                         WHERE account=?3 AND container=?4 AND name=?5",
                        params![tier.name(), changed, account, container, name],
                    )
                    .map_err(db_error)?;
                }
                Some((kind, state_id)) => {
                    tx.cached_execute(
                        "UPDATE blob_history SET access_tier=?1, access_tier_changed=?2
                         WHERE account=?3 AND container=?4 AND name=?5 AND kind=?6 AND state_id=?7",
                        params![
                            tier.name(),
                            changed,
                            account,
                            container,
                            name,
                            kind,
                            state_id
                        ],
                    )
                    .map_err(db_error)?;
                }
            }
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            Ok(was_archived && tier != AccessTier::Archive)
        })
        .await
    }

    pub(crate) async fn lease_blob(
        &self,
        key: BlobKey,
        action: LeaseAction,
        conditions: Conditions,
    ) -> Result<LeaseResult> {
        self.run(move |db, _, now| {
            let tx = db.transaction().map_err(db_error)?;
            let row = require_blob(&tx, &key, now)?;
            conditions.check(Some(row.info.entity), false)?;
            conditions.check_tags(Some(&row.info.tags))?;
            let outcome = row.lease.apply(action, now)?;
            write_lease(&tx, "blobs", &blob_params(&key), &outcome.lease)?;
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            Ok(LeaseResult {
                entity: row.info.entity,
                id: outcome.id,
                break_seconds: outcome.break_seconds,
            })
        })
        .await
    }
}
