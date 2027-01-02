use super::{
    RowWrite, Store, Uploaded, blob, blob_params,
    blobs::{check_overwrite, guard_write},
    block_content, container, container_encryption, db_error, internal, namespace, reclaim,
    remove_staged, row_uint, save_row, snapshots, sqlite_int, uncommitted,
};
use crate::store::Origin;
use crate::{
    blob::encryption::{BlobEncryption, EncryptionRequest, resolve_create},
    blob::page::require_block,
    domain::BlobWrite,
};
use azuifer_core::conditions::Guard;
use azuifer_core::{
    domain::{
        BlobKey, BlockId, BlockList, BlockListKind, BlockSelection, BlockSource, ContentLength,
        Entity, Error, Result,
    },
    lease::{LeaseId, LeaseNeed, LeaseOwner},
};
use rusqlite::{Connection, OptionalExtension as _, params};
use std::collections::HashMap;
use uuid::Uuid;

const MAX_STAGED_BLOCKS: u32 = 100_000;

#[cfg(test)]
mod tests;

struct BlockRange {
    extent: Uuid,
    extent_length: u64,
    offset: u64,
    length: u64,
    cpk_sha256: Option<String>,
}

fn check_block_cpk(block_cpk: Option<&str>, commit_cpk: Option<&str>) -> Result<()> {
    match (block_cpk, commit_cpk) {
        (None, None) => Ok(()),
        (Some(a), Some(b)) if a == b => Ok(()),
        (Some(_), Some(_)) => Err(Error::BlobCustomerSpecifiedEncryptionMismatch),
        (Some(_), None) => Err(Error::BlobUsesCustomerSpecifiedEncryption),
        (None, Some(_)) => Err(Error::BlobDoesNotUseCustomerSpecifiedEncryption),
    }
}

impl Store {
    pub(crate) async fn put_block(
        &self,
        key: BlobKey,
        block: BlockId,
        upload: Uploaded,
        lease: Option<LeaseId>,
        create_only: bool,
        encryption: EncryptionRequest,
    ) -> Result<BlobEncryption> {
        let (upload, pending) = self.prepare_upload(upload).await?;
        let hierarchical = self.hierarchical(&key.container);
        self.run(move |db, mode, now| {
            let tx = db.transaction().map_err(db_error)?;
            super::expiry::make_way(&tx, mode, &key, now)?;
            let container_enc = container_encryption(&tx, &key.container)?;
            let effective = resolve_create(&container_enc, &encryption)?;
            if hierarchical {
                namespace::validate_staged_path(&tx, &key, now)?;
            }
            match blob(&tx, &key, now)? {
                Some(row) => {
                    check_overwrite(create_only, Some(&row))?;
                    require_block(row.info.kind)?;
                    super::blobs::check_copy_idle(&row)?;
                    row.lease
                        .check(lease, LeaseNeed::Required, LeaseOwner::Blob, now)?;
                    if hierarchical {
                        namespace::check_block_target(&tx, &key)?;
                    }
                }
                None if lease.is_some() => return Err(Error::LeaseNotPresentBlob),
                None => (),
            }
            let [account, container, name] = blob_params(&key);
            let (mut width, mut count, newest): (Option<u32>, u32, Option<i64>) = tx
                .prepare_cached(
                    "SELECT MIN(width), COUNT(*), MAX(staged_at) FROM staged_blocks
                     WHERE account=?1 AND container=?2 AND name=?3",
                )
                .map_err(db_error)?
                .query_row([account, container, name], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(db_error)?;
            // Otherwise the new block would give expired ones another week.
            let mut replaced = Vec::new();
            if newest.is_some_and(|newest| newest <= uncommitted::cutoff(now)) {
                replaced = uncommitted::discard(&tx, &key)?;
                (width, count) = (None, 0);
            }
            if width.is_some_and(|width| width as usize != block.width) {
                return Err(Error::BlockIdWidthMismatch);
            }
            let existing: Option<Uuid> = tx
                .prepare_cached(
                    "SELECT id FROM staged_blocks
                     WHERE account=?1 AND container=?2 AND name=?3 AND block_id=?4",
                )
                .map_err(db_error)?
                .query_row([account, container, name, block.as_str()], |row| row.get(0))
                .optional()
                .map_err(db_error)?;
            if existing.is_none() && count >= MAX_STAGED_BLOCKS {
                return Err(Error::BlockCountExceeded);
            }
            replaced.extend(existing);
            let id = upload.data.id();
            tx.prepare_cached(
                "INSERT INTO staged_blocks (account, container, name, block_id, width, id, length,
                    encryption_scope, cpk_sha256, staged_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
                 ON CONFLICT(account,container,name,block_id) DO UPDATE SET
                    id=excluded.id, length=excluded.length,
                    encryption_scope=excluded.encryption_scope, cpk_sha256=excluded.cpk_sha256,
                    staged_at=excluded.staged_at",
            )
            .map_err(db_error)?
            .execute(params![
                account,
                container,
                name,
                block.as_str(),
                block.width as u32,
                id,
                sqlite_int(upload.length.0)?,
                effective.stored_scope(),
                effective.stored_cpk(),
                now
            ])
            .map_err(db_error)?;
            let stored = upload.data.persist(mode, id)?;
            let commit = super::commit_tail::Timer::start(mode);
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            stored.keep();
            commit.finish("stage_commit");
            if let Some(pending) = pending {
                pending.commit();
            }
            for old in replaced {
                reclaim(db, mode, old);
            }
            Ok(effective)
        })
        .await
    }

    /// Commits a block list; returns the new blob's entity, encryption and length.
    pub(crate) async fn commit_blocks(
        &self,
        key: BlobKey,
        options: BlobWrite,
        blocks: Vec<BlockSelection>,
        limit: u64,
    ) -> Result<(Entity, BlobEncryption, u64)> {
        let hierarchical = self.hierarchical(&key.container);
        self.run(move |db, mode, now| {
            let metadata = super::commit_tail::Timer::start(mode);
            let tx = db.transaction().map_err(db_error)?;
            super::expiry::make_way(&tx, mode, &key, now)?;
            let container_enc = container_encryption(&tx, &key.container)?;
            let encryption = resolve_create(&container_enc, &options.encryption)?;
            if hierarchical {
                namespace::prepare_file(&tx, &key, now)?;
            }
            let old = blob(&tx, &key, now)?;
            check_overwrite(options.create_only, old.as_ref())?;
            guard_write(&options.guard, old.as_ref(), true, now)?;
            if hierarchical {
                namespace::check_block_target(&tx, &key)?;
            }
            let protection = options.protection.resolve(now)?;
            if let Some(old) = &old {
                require_block(old.info.kind)?;
            }
            let staged: HashMap<_, _> = staged(&tx, &key, now)?.into_iter().collect();
            let committed: HashMap<_, _> = if let Some(old) = &old {
                committed(
                    &tx,
                    &key,
                    old.info.entity.id,
                    old.info.length.0,
                    old.info.encryption.cpk_sha256.clone(),
                )?
                .into_iter()
                .collect()
            } else {
                HashMap::new()
            };
            let mut total = 0u64;
            let mut resolved = Vec::with_capacity(blocks.len());
            for block in &blocks {
                let id = block.id.as_str();
                let range = match block.source {
                    BlockSource::Committed => committed.get(id),
                    BlockSource::Uncommitted => staged.get(id),
                    BlockSource::Latest => staged.get(id).or_else(|| committed.get(id)),
                }
                .ok_or(Error::InvalidBlockList)?;
                check_block_cpk(
                    range.cpk_sha256.as_deref(),
                    encryption.cpk_sha256.as_deref(),
                )?;
                let offset = total;
                total = total
                    .checked_add(range.length)
                    .filter(|total| *total <= limit)
                    .ok_or(Error::TooLarge)?;
                resolved.push((id, offset, range));
            }
            let version =
                snapshots::begin_write(&tx, &key, old.as_ref(), snapshots::Change::Content, now)?;
            crate::blob::page::check_tier(crate::blob::page::BlobKind::Block, options.tier)?;
            let mut slices = Vec::new();
            for (_, offset, block) in &resolved {
                let end = block
                    .offset
                    .checked_add(block.length)
                    .ok_or_else(|| internal("block range overflow"))?;
                for (source_offset, mapping) in block_content::slices(
                    &tx,
                    block.extent,
                    block.extent_length,
                    block.offset..end,
                )? {
                    slices.push((offset + (source_offset - block.offset), mapping));
                }
            }
            let id = Uuid::new_v4();
            block_content::save(&tx, mode, id, total, slices)?;
            let entity = save_row(
                &tx,
                &key,
                RowWrite {
                    id,
                    options: &options,
                    encryption: &encryption,
                    length: ContentLength(total),
                    computed_md5: None,
                    origin: Origin::default(),
                },
                now,
            )?;
            let created = snapshots::Created::new(&options.tags, protection);
            let entity = snapshots::finish_write(&tx, &key, entity, version, Some(created))?;
            let discard = remove_staged(&tx, &key)?;
            {
                let [account, container, name] = blob_params(&key);
                let mut insert = tx
                    .prepare("INSERT INTO committed_blocks VALUES (?1,?2,?3,?4,?5,?6,?7)")
                    .map_err(db_error)?;
                for (index, (id, offset, block)) in resolved.into_iter().enumerate() {
                    insert
                        .execute(params![
                            account,
                            container,
                            name,
                            index as u32,
                            id,
                            sqlite_int(offset)?,
                            sqlite_int(block.length)?
                        ])
                        .map_err(db_error)?;
                }
            }
            let mut files = Vec::new();
            if let Some(old) = old {
                super::readers::retire(&tx, old.info.entity.id, &mut files)?;
            }
            for id in discard {
                super::readers::retire(&tx, id, &mut files)?;
            }
            metadata.finish("list_metadata");
            let commit = super::commit_tail::Timer::start(mode);
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            commit.finish("list_commit");
            let unlink = super::commit_tail::Timer::start(mode);
            super::readers::unlink(mode, files);
            unlink.finish("list_unlink");
            Ok((entity, encryption, total))
        })
        .await
    }

    pub(crate) async fn blocks(
        &self,
        key: BlobKey,
        kind: BlockListKind,
        guard: Guard,
    ) -> Result<BlockList> {
        let hierarchical = self.hierarchical(&key.container);
        self.read(move |db, _, now| {
            container(db, &key.container)?;
            if hierarchical {
                namespace::validate_staged_path(db, &key, now)?;
            }
            let row = blob(db, &key, now)?;
            let uncommitted = if kind == BlockListKind::Committed {
                None
            } else if super::expiry::is_overdue(db, &key, now)? {
                // They go with the blob.
                Some(Vec::new())
            } else {
                Some(staged(db, &key, now)?)
            };
            if row.is_none() && uncommitted.as_ref().is_none_or(Vec::is_empty) {
                return Err(Error::BlobMissing);
            }
            let blob = row.as_ref().map(|row| &row.info);
            if let Some(blob) = blob {
                require_block(blob.kind)?;
            }
            if let Some(row) = &row {
                row.lease
                    .check(guard.lease, LeaseNeed::Optional, LeaseOwner::Blob, now)?;
            } else if guard.lease.is_some() {
                return Err(Error::LeaseNotPresentBlob);
            }
            let entity = blob.map(|blob| blob.entity);
            guard.conditions.check(entity, true)?;
            guard.conditions.check_tags(blob.map(|blob| &blob.tags))?;
            let committed = if kind == BlockListKind::Uncommitted {
                None
            } else if let Some(blob) = blob {
                Some(committed(
                    db,
                    &key,
                    blob.entity.id,
                    blob.length.0,
                    blob.encryption.cpk_sha256.clone(),
                )?)
            } else {
                Some(Vec::new())
            };
            let describe = |entries: Vec<(String, BlockRange)>| {
                entries
                    .into_iter()
                    .map(|(name, block)| (name, ContentLength(block.length)))
                    .collect()
            };
            Ok(BlockList {
                entity,
                length: blob.map_or(ContentLength(0), |blob| blob.length),
                committed: committed.map(describe),
                uncommitted: uncommitted.map(describe),
            })
        })
        .await
    }
}

/// The staged blocks of a blob, or none when their week is over.
fn staged(db: &Connection, key: &BlobKey, now: i64) -> Result<Vec<(String, BlockRange)>> {
    let mut newest = i64::MIN;
    let blocks: Vec<_> = db
        .prepare_cached(
            "SELECT block_id, id, length, cpk_sha256, staged_at FROM staged_blocks
             WHERE account=?1 AND container=?2 AND name=?3 ORDER BY block_id",
        )
        .map_err(db_error)?
        .query_map(blob_params(key), |row| {
            let length = row_uint(row, 2)?;
            let cpk: String = row.get(3)?;
            newest = newest.max(row.get(4)?);
            Ok((
                row.get(0)?,
                BlockRange {
                    extent: row.get(1)?,
                    length,
                    extent_length: length,
                    offset: 0,
                    cpk_sha256: (!cpk.is_empty()).then_some(cpk),
                },
            ))
        })
        .map_err(db_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_error)?;
    Ok(if newest > uncommitted::cutoff(now) {
        blocks
    } else {
        Vec::new()
    })
}

fn committed(
    db: &Connection,
    key: &BlobKey,
    id: Uuid,
    extent_length: u64,
    cpk_sha256: Option<String>,
) -> Result<Vec<(String, BlockRange)>> {
    let mut query = db
        .prepare(
            "SELECT block_id, offset, length FROM committed_blocks
         WHERE account=?1 AND container=?2 AND name=?3 ORDER BY position",
        )
        .map_err(db_error)?;
    query
        .query_map(blob_params(key), |row| {
            Ok((
                row.get(0)?,
                BlockRange {
                    extent: id,
                    extent_length,
                    offset: row_uint(row, 1)?,
                    length: row_uint(row, 2)?,
                    cpk_sha256: cpk_sha256.clone(),
                },
            ))
        })
        .map_err(db_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_error)
}
