//! HNS path soft delete, deleted-path listing, and `Undelete Path` (ADR-0067).
//!
//! When the account enables `DeleteRetentionPolicy`, DFS `Delete Path` archives files and
//! directories into `dfs_deleted_paths` with a unique Windows FILETIME `deletion_id` and
//! retains them until `expires_at` on the shared clock (`--test-clock`, ADR-0012).
//! Recursive directory deletes link descendants through `parent_deletion_id` so restoring
//! the directory restores its deleted subtree in one transaction without resurrecting
//! earlier independently deleted paths.

use super::{Caller, Need, PathResult, check_access, located};
use crate::store::Cached as _;
use crate::{
    blob::encryption::BlobEncryption,
    blob::lifecycle::LifecycleError,
    blob::page::BlobKind,
    store::{
        Mode, Store, blob_params, blobs::guard_delete, container, db_error, immutability,
        remove_staged, require_blob, row_uint, snapshots,
    },
};
use azuifer_core::conditions::Guard;
use azuifer_core::{
    domain::{
        AccessTier, BlobKey, ContainerKey, ContentHeaders, ContentLength, Entity, Error, Result,
    },
    posix::PathKind,
    stamp::Ticks,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rusqlite::{Connection, OptionalExtension as _, params};
use uuid::Uuid;

const DAY_MS: i64 = 86_400_000;
const CURSOR_PREFIX: &str = "~del1:";

/// Result of DFS `Delete Path` (single path or one recursive batch).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DeleteOutcome {
    /// Set when a recursive delete requires another batch call.
    pub(crate) continuation: Option<String>,
    /// Unique soft-delete identifier when `DeleteRetentionPolicy` is enabled.
    /// During a multi-batch recursive delete this is embedded in the continuation token
    /// and surfaced as `x-ms-deletion-id` only once the target path itself is removed.
    pub(crate) deletion_id: Option<String>,
}

/// One soft-deleted path returned by deleted-path listings.
pub(crate) struct DeletedPath {
    pub(crate) name: String,
    pub(crate) deletion_id: String,
    pub(crate) is_directory: bool,
    pub(crate) entity: Entity,
    pub(crate) created: u64,
    pub(crate) length: ContentLength,
    pub(crate) headers: ContentHeaders,
    pub(crate) md5: String,
    pub(crate) crc64: String,
    pub(crate) kind: BlobKind,
    pub(crate) tier: Option<(AccessTier, u64)>,
    pub(crate) encryption: BlobEncryption,
    pub(crate) deleted_at: u64,
    pub(crate) expires_at: i64,
    pub(crate) remaining_days: u64,
}

/// One page of soft-deleted paths with an optional opaque continuation token.
pub(crate) struct DeletedPathsPage {
    pub(crate) items: Vec<DeletedPath>,
    pub(crate) next: String,
}

/// Metadata of a path restored by `Undelete Path`.
pub(crate) struct Undeleted {
    pub(crate) entity: Entity,
    pub(crate) kind: PathKind,
    pub(crate) encryption: BlobEncryption,
}

/// Parses an opaque continuation token produced by [`Store::list_deleted_paths`].
pub(crate) fn parse_deleted_cursor(marker: &str) -> Result<(String, String)> {
    if marker.len() > 5462 {
        return Err(Error::InvalidQuery);
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(marker)
        .map_err(|_| Error::InvalidQuery)?;
    let text = String::from_utf8(decoded).map_err(|_| Error::InvalidQuery)?;
    let rest = text
        .strip_prefix(CURSOR_PREFIX)
        .ok_or(Error::InvalidQuery)?;
    let (deletion_id, name) = rest.split_once(':').ok_or(Error::InvalidQuery)?;
    if deletion_id.is_empty() || name.is_empty() {
        return Err(Error::InvalidQuery);
    }
    Ok((name.to_owned(), deletion_id.to_owned()))
}

fn encode_deleted_cursor(name: &str, deletion_id: &str) -> String {
    URL_SAFE_NO_PAD.encode(format!("{CURSOR_PREFIX}{deletion_id}:{name}"))
}

/// Mints a unique numeric Windows FILETIME `deletion_id` for `(account, container, name)`.
pub(in crate::store) fn unique_deletion_id(
    db: &Connection,
    key: &ContainerKey,
    name: &str,
    now: i64,
) -> Result<String> {
    let mut ticks = Ticks::from_millis(now).filetime()?;
    loop {
        let candidate = ticks.to_string();
        let taken: bool = db
            .cached_row(
                "SELECT EXISTS(
                    SELECT 1 FROM dfs_deleted_paths
                    WHERE account=?1 AND container=?2
                      AND ((name=?3 AND deletion_id=?4) OR parent_deletion_id=?4)
                )",
                params![key.account.as_str(), key.name.as_str(), name, candidate],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        if !taken {
            return Ok(candidate);
        }
        ticks = ticks.checked_add(1).ok_or(Error::Internal)?;
    }
}

/// Context shared while archiving soft-deleted DFS paths in one transaction.
pub(in crate::store) struct ArchiveContext<'a> {
    pub(in crate::store) parent_deletion_id: &'a str,
    pub(in crate::store) now: i64,
    pub(in crate::store) retention: i64,
}

/// Soft-deletes a live file into `dfs_deleted_paths`, pinning its disk extent.
pub(in crate::store) fn archive_file(
    tx: &Connection,
    ctx: &ArchiveContext<'_>,
    key: &BlobKey,
    guard: &Guard,
    released: &mut Vec<Uuid>,
) -> PathResult<String> {
    let old = require_blob(tx, key, ctx.now)?;
    immutability::check_file_container_policy(tx, &key.container, old.info.created, ctx.now)?;
    guard_delete(guard, &old, ctx.now)?;
    let deletion_id = unique_deletion_id(tx, &key.container, key.path.as_str(), ctx.now)?;
    let [account, container_name, name] = blob_params(key);
    tx.cached_execute(
        "INSERT INTO dfs_deleted_paths (
            account, container, name, deletion_id, is_directory, parent_deletion_id,
            content_id, etag, modified, created, length,
            content_type, content_encoding, content_language, content_disposition, cache_control,
            md5, metadata, access_tier, access_tier_changed,
            blob_type, sequence_number, append_count, sealed,
            posix_owner, posix_group, posix_acl, posix_sticky,
            encryption_scope, cpk_sha256, bytes, dfs_created, deleted_at, expires_at
         )
         SELECT account, container, name, ?4, 0, ?5,
            id, COALESCE(etag, id), modified, created, length,
            content_type, content_encoding, content_language, content_disposition, cache_control,
            md5, metadata, access_tier, access_tier_changed,
            blob_type, sequence_number, append_count, sealed,
            posix_owner, posix_group, posix_acl, posix_sticky,
            encryption_scope, cpk_sha256, bytes, dfs_created, ?6, ?7
         FROM blobs WHERE account=?1 AND container=?2 AND name=?3",
        params![
            account,
            container_name,
            name,
            deletion_id,
            ctx.parent_deletion_id,
            ctx.now,
            ctx.now + ctx.retention,
        ],
    )
    .map_err(db_error)?;
    released.extend(remove_staged(tx, key)?);
    tx.cached_execute(
        "DELETE FROM blob_tags WHERE account=?1 AND container=?2 AND name=?3 AND state=0",
        params![account, container_name, name],
    )
    .map_err(db_error)?;
    tx.cached_execute("DELETE FROM blobs WHERE id=?1", [old.info.entity.id])
        .map_err(db_error)?;
    Ok(deletion_id)
}

/// Soft-deletes a live directory (already emptied of children) into `dfs_deleted_paths`.
pub(in crate::store) fn archive_directory(
    tx: &Connection,
    ctx: &ArchiveContext<'_>,
    key: &BlobKey,
    explicit_deletion_id: Option<String>,
    released: &mut Vec<Uuid>,
) -> PathResult<String> {
    let deletion_id = match explicit_deletion_id {
        Some(id) => id,
        None => unique_deletion_id(tx, &key.container, key.path.as_str(), ctx.now)?,
    };
    let [account, container_name, name] = blob_params(key);
    tx.cached_execute(
        "INSERT INTO dfs_deleted_paths (
            account, container, name, deletion_id, is_directory, parent_deletion_id,
            content_id, etag, modified, created, length,
            metadata, posix_owner, posix_group, posix_acl, posix_sticky,
            encryption_scope, cpk_sha256, deleted_at, expires_at
         )
         SELECT account, container, name, ?4, 1, ?5,
            NULL, etag, modified, modified, 0,
            metadata, posix_owner, posix_group, posix_acl, posix_sticky,
            encryption_scope, cpk_sha256, ?6, ?7
         FROM directories WHERE account=?1 AND container=?2 AND name=?3",
        params![
            account,
            container_name,
            name,
            deletion_id,
            ctx.parent_deletion_id,
            ctx.now,
            ctx.now + ctx.retention,
        ],
    )
    .map_err(db_error)?;
    released.extend(remove_staged(tx, key)?);
    tx.cached_execute(
        "DELETE FROM directories WHERE account=?1 AND container=?2 AND name=?3",
        params![account, container_name, name],
    )
    .map_err(db_error)?;
    Ok(deletion_id)
}

fn restore_file_row(
    tx: &Connection,
    account: &str,
    container_name: &str,
    name: &str,
    deletion_id: &str,
) -> Result<()> {
    tx.cached_execute(
        "INSERT INTO blobs (
            account, container, name, id, etag, modified, created, length,
            content_type, content_encoding, content_language, content_disposition, cache_control,
            md5, metadata, access_tier, access_tier_changed,
            blob_type, sequence_number, append_count, sealed,
            posix_owner, posix_group, posix_acl, posix_sticky,
            encryption_scope, cpk_sha256, bytes, dfs_created
         )
         SELECT account, container, name, content_id, etag, modified, created, length,
            content_type, content_encoding, content_language, content_disposition, cache_control,
            md5, metadata, access_tier, access_tier_changed,
            blob_type, sequence_number, append_count, sealed,
            posix_owner, posix_group, posix_acl, posix_sticky,
            encryption_scope, cpk_sha256, bytes, dfs_created
         FROM dfs_deleted_paths
         WHERE account=?1 AND container=?2 AND name=?3 AND deletion_id=?4",
        params![account, container_name, name, deletion_id],
    )
    .map_err(db_error)?;
    Ok(())
}

fn restore_directory_row(
    tx: &Connection,
    account: &str,
    container_name: &str,
    name: &str,
    deletion_id: &str,
) -> Result<()> {
    tx.cached_execute(
        "INSERT INTO directories (
            account, container, name, id, modified, etag,
            posix_owner, posix_group, posix_acl, posix_sticky,
            metadata, encryption_scope, cpk_sha256
         )
         SELECT account, container, name, etag, modified, etag,
            posix_owner, posix_group, posix_acl, posix_sticky,
            metadata, encryption_scope, cpk_sha256
         FROM dfs_deleted_paths
         WHERE account=?1 AND container=?2 AND name=?3 AND deletion_id=?4",
        params![account, container_name, name, deletion_id],
    )
    .map_err(db_error)?;
    Ok(())
}

fn deleted_row(row: &rusqlite::Row<'_>, now: i64) -> rusqlite::Result<DeletedPath> {
    let tag: Uuid = row.get(4)?;
    let modified = row_uint(row, 5)?;
    let created = row_uint(row, 6)?;
    let expires_at: i64 = row.get(17)?;
    let tier: String = row.get(22)?;
    let tier = if tier.is_empty() {
        None
    } else {
        let value = AccessTier::parse(&tier).map_err(|_| {
            rusqlite::Error::FromSqlConversionFailure(
                22,
                rusqlite::types::Type::Text,
                "invalid stored access tier".into(),
            )
        })?;
        Some((value, row_uint(row, 23)?))
    };
    Ok(DeletedPath {
        name: row.get(0)?,
        deletion_id: row.get(1)?,
        is_directory: row.get(2)?,
        entity: Entity {
            id: row.get::<_, Option<Uuid>>(3)?.unwrap_or(tag),
            tag,
            modified,
            version: None,
        },
        created: if created == 0 { modified } else { created },
        length: ContentLength(row_uint(row, 7)?),
        headers: crate::store::rows::content_headers(row, 8)?,
        md5: row.get(13)?,
        crc64: String::new(),
        encryption: BlobEncryption::from_stored(row.get(14)?, row.get(15)?),
        deleted_at: row_uint(row, 16)? / 1000,
        expires_at,
        remaining_days: expires_at.abs_diff(now).div_ceil(DAY_MS as u64),
        kind: BlobKind::from_stored(row.get(18)?, row.get(19)?, row.get(20)?, row.get(21)?),
        tier,
    })
}

fn retained_crc64(db: &Connection, mode: &Mode, item: &DeletedPath) -> Result<String> {
    if crate::store::block_content::contains(db, item.entity.id, item.length.0)? {
        let body = crate::store::block_content::body(
            db,
            mode,
            item.entity.id,
            item.length.0,
            0..item.length.0,
        )?;
        let mut hasher = azuifer_core::checksum::Hasher::declared(None);
        body.copy_into(|chunk| {
            hasher.update(chunk);
            Ok(())
        })?;
        return Ok(hasher.finish(None)?.crc64_text());
    }
    let result = match mode {
        Mode::Disk { extents, .. } => azuifer_core::checksum::read_crc64(
            crate::store::open_extent(extents, item.entity.id, item.length.0, 0)?,
        ),
        Mode::Memory { contents, .. } => azuifer_core::checksum::read_crc64(
            &*crate::store::memory_slice(contents, item.entity.id, 0, item.length.0)?,
        ),
    };
    result.map_err(crate::store::io_error)
}

impl Store {
    /// Lists deleted HNS paths including children archived by a recursive delete.
    pub(crate) async fn list_deleted_paths(
        &self,
        key: ContainerKey,
        prefix: String,
        after: Option<(String, String)>,
        limit: u32,
        caller: Caller,
    ) -> Result<DeletedPathsPage> {
        self.run_after_purge(move |db, mode, now| {
            let tx = db.transaction().map_err(db_error)?;
            check_access(&tx, &caller, &key, None, Need::LIST, now)?;
            container(&tx, &key)?;
            let (after_name, after_id) = after.unwrap_or_default();
            let mut query = tx
                .prepare(
                    "SELECT name, deletion_id, is_directory, content_id, etag, modified, created,
                            length, content_type, content_encoding, content_language, content_disposition,
                            cache_control, md5, encryption_scope, cpk_sha256, deleted_at, expires_at,
                            blob_type, sequence_number, append_count, sealed, access_tier, access_tier_changed
                     FROM dfs_deleted_paths
                     WHERE account=?1 AND container=?2
                       AND expires_at > ?3 AND instr(name, ?4)=1
                       AND (name > ?5 OR (name = ?5 AND deletion_id > ?6))
                     ORDER BY name ASC, deletion_id ASC
                     LIMIT ?7",
                )
                .map_err(db_error)?;
            let rows: Vec<_> = query
                .query_map(
                    params![
                        key.account.as_str(),
                        key.name.as_str(),
                        now,
                        prefix,
                        after_name,
                        after_id,
                        limit + 1,
                    ],
                    |row| deleted_row(row, now),
                )
                .map_err(db_error)?
                .collect::<rusqlite::Result<_>>()
                .map_err(db_error)?;
            drop(query);
            let more = rows.len() > limit as usize;
            let mut items = Vec::with_capacity(rows.len().min(limit as usize));
            for mut item in rows.into_iter().take(limit as usize) {
                if !item.is_directory && item.kind.is_block() {
                    item.crc64 = retained_crc64(&tx, mode, &item)?;
                }
                items.push(item);
            }
            let next = if more {
                items.last().map_or_else(String::new, |item| {
                    encode_deleted_cursor(&item.name, &item.deletion_id)
                })
            } else {
                String::new()
            };
            Ok(DeletedPathsPage { items, next })
        })
        .await
    }

    /// Restores a soft-deleted file or directory (and any subtree archived with it).
    pub(crate) async fn undelete_path(
        &self,
        key: BlobKey,
        deletion_id: String,
        caller: Caller,
    ) -> Result<Undeleted> {
        self.run_after_purge(move |db, mode, now| {
            let tx = db.transaction().map_err(db_error)?;
            check_access(
                &tx,
                &caller,
                &key.container,
                Some(key.path.as_str()),
                Need::REPLACE,
                now,
            )?;
            crate::store::expiry::make_way(&tx, mode, &key, now)?;
            let mut released = Vec::new();
            container(&tx, &key.container)?;
            let [account, container_name, name] = blob_params(&key);
            let target = tx
                .cached_row(
                    "SELECT is_directory, content_id, etag, modified, encryption_scope, cpk_sha256,
                            COALESCE(NULLIF(parent_deletion_id, ''), deletion_id)
                     FROM dfs_deleted_paths
                     WHERE account=?1 AND container=?2 AND name=?3 AND deletion_id=?4
                       AND expires_at > ?5",
                    params![account, container_name, name, deletion_id, now],
                    |row| {
                        Ok((
                            row.get::<_, bool>(0)?,
                            row.get::<_, Option<Uuid>>(1)?,
                            row.get::<_, Uuid>(2)?,
                            row_uint(row, 3)?,
                            BlobEncryption::from_stored(row.get(4)?, row.get(5)?),
                            row.get::<_, String>(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(db_error)?;
            let Some((is_dir, content_id, etag, modified, encryption, group)) = target else {
                return Err(Error::Ext(LifecycleError::SoftDeletedBlobNotFound));
            };
            if let Some((parent, _)) = name.rsplit_once('/') {
                match located(&tx, &key.container, parent, now)? {
                    None => return Err(Error::Ext(LifecycleError::DeletedPathParentNotFound)),
                    Some(found) if found.kind != PathKind::Directory => {
                        return Err(Error::Ext(LifecycleError::RestorePathConflict));
                    }
                    Some(_) => (),
                }
            }
            if located(&tx, &key.container, name, now)?.is_some() {
                return Err(Error::Ext(LifecycleError::RestorePathAlreadyExists));
            }
            let kind = if is_dir {
                // A listed child has its own deletion ID but shares the root's archive group.
                let (low, high) = crate::store::dfs_tree::subtree(name);
                let mut child_query = tx
                    .prepare(
                        "SELECT name, deletion_id, is_directory, content_id
                         FROM dfs_deleted_paths
                         WHERE account=?1 AND container=?2 AND parent_deletion_id=?3
                           AND name>=?4 AND name<?5
                         ORDER BY is_directory DESC, name ASC",
                    )
                    .map_err(db_error)?;
                let children: Vec<(String, String, i64, Option<Uuid>)> = child_query
                    .query_map(params![account, container_name, group, low, high], |row| {
                        Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                    })
                    .map_err(db_error)?
                    .collect::<rusqlite::Result<_>>()
                    .map_err(db_error)?;
                drop(child_query);
                for (child_name, _, _, _) in &children {
                    if located(&tx, &key.container, child_name, now)?.is_some() {
                        return Err(Error::Ext(LifecycleError::RestorePathAlreadyExists));
                    }
                }
                restore_directory_row(&tx, account, container_name, name, &deletion_id)?;
                for (child_name, child_del_id, child_is_dir, child_content) in children {
                    if child_is_dir != 0 {
                        restore_directory_row(
                            &tx,
                            account,
                            container_name,
                            &child_name,
                            &child_del_id,
                        )?;
                    } else {
                        restore_file_row(&tx, account, container_name, &child_name, &child_del_id)?;
                        if let Some(id) = child_content {
                            released.push(id);
                        }
                    }
                }
                tx.cached_execute(
                    "DELETE FROM dfs_deleted_paths
                     WHERE account=?1 AND container=?2
                       AND ((name=?3 AND deletion_id=?4) OR (parent_deletion_id=?5 AND name>=?6 AND name<?7))",
                    params![account, container_name, name, deletion_id, group, low, high],
                )
                .map_err(db_error)?;
                PathKind::Directory
            } else {
                restore_file_row(&tx, account, container_name, name, &deletion_id)?;
                if let Some(id) = content_id {
                    released.push(id);
                }
                tx.cached_execute(
                    "DELETE FROM dfs_deleted_paths
                     WHERE account=?1 AND container=?2 AND name=?3 AND deletion_id=?4",
                    params![account, container_name, name, deletion_id],
                )
                .map_err(db_error)?;
                PathKind::File
            };
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            snapshots::release(db, mode, &released);
            Ok(Undeleted {
                entity: Entity {
                    id: content_id.unwrap_or(etag),
                    tag: etag,
                    modified,
                    version: None,
                },
                kind,
                encryption,
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{domain::ContainerCreate, store::dfs_paths::CreatePath};
    use azuifer_core::{
        clock::Clock,
        service_props::{Retention, ServiceProperties},
    };
    use azuifer_core::{
        domain::{
            AccountName, BlobPath, ContainerName, ContentHeaders, Metadata, PageRequest,
            PublicAccess,
        },
        posix::Creation,
    };
    use std::collections::HashSet;

    fn account() -> AccountName {
        AccountName::parse("acct").unwrap()
    }

    fn container_key() -> ContainerKey {
        ContainerKey {
            account: account(),
            name: ContainerName::parse("lake").unwrap(),
        }
    }

    fn blob_key(path: &str) -> BlobKey {
        BlobKey {
            container: container_key(),
            path: BlobPath::parse(path.to_owned()).unwrap(),
        }
    }

    #[tokio::test]
    async fn multi_batch_recursive_soft_delete_links_all_descendants_and_restores_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let clock = Clock::new();
        let mut hns = HashSet::new();
        hns.insert(account());
        let store = Store::open(Some(dir.path()), 0, clock, hns).unwrap();
        store
            .create_container(
                container_key(),
                ContainerCreate {
                    metadata: Metadata::new(),
                    public_access: PublicAccess::Private,
                    encryption: Default::default(),
                },
            )
            .await
            .unwrap();
        store
            .set_service_properties(
                account(),
                ServiceProperties {
                    delete_retention: Some(Retention {
                        enabled: true,
                        days: Some(7),
                        allow_permanent_delete: None,
                    }),
                    ..ServiceProperties::default()
                },
            )
            .await
            .unwrap();

        for path in [
            "root/a.txt",
            "root/b.txt",
            "root/sub/c.txt",
            "root/sub/d.txt",
        ] {
            store
                .create_path(CreatePath {
                    key: blob_key(path),
                    kind: PathKind::File,
                    guard: Guard::default(),
                    headers: ContentHeaders::default(),
                    properties: Metadata::new(),
                    creation: Creation::default(),
                    default_owner: None,
                    lease: None,
                    expiry: None,
                    encryption: Default::default(),
                })
                .await
                .unwrap();
        }

        // Delete with batch=2 so the 5 descendants + root take multiple batches.
        let mut parent_id: Option<String> = None;
        let mut batches = 0usize;
        let final_id = loop {
            batches += 1;
            let outcome = store
                .delete_tree(blob_key("root"), Guard::default(), 2, true, parent_id)
                .await
                .unwrap();
            if outcome.continuation.is_some() {
                // Committed descendants are visible; the live root is not yet a tombstone.
                let mid = store
                    .list_deleted_paths(
                        container_key(),
                        String::new(),
                        None,
                        100,
                        Caller::Superuser,
                    )
                    .await
                    .unwrap();
                assert!(
                    !mid.items.is_empty() && mid.items.iter().all(|i| i.name.starts_with("root/"))
                );
                parent_id = outcome.deletion_id;
            } else {
                break outcome.deletion_id.expect("final batch emits deletion_id");
            }
        };
        assert!(batches >= 3, "expected >= 3 batches, got {batches}");

        let listed = store
            .list_deleted_paths(container_key(), String::new(), None, 100, Caller::Superuser)
            .await
            .unwrap();
        assert_eq!(listed.items.len(), 6);
        assert_eq!(listed.items[0].name, "root");
        assert_eq!(listed.items[0].deletion_id, final_id);

        // Restoring `root` restores the directory and all 5 descendants in one transaction.
        let restored = store
            .undelete_path(blob_key("root"), final_id, Caller::Superuser)
            .await
            .unwrap();
        assert_eq!(restored.kind, PathKind::Directory);
        let (_, paths) = store
            .list_paths(
                container_key(),
                None,
                true,
                PageRequest::parse(None, None, None).unwrap(),
            )
            .await
            .unwrap();
        let names: Vec<String> = paths.items.into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            names,
            vec![
                "root",
                "root/a.txt",
                "root/b.txt",
                "root/sub",
                "root/sub/c.txt",
                "root/sub/d.txt",
            ]
        );

        // Soft-delete again, then verify reset() reclaims all pinned extents on disk.
        let mut parent_id = None;
        loop {
            let outcome = store
                .delete_tree(blob_key("root"), Guard::default(), 10, true, parent_id)
                .await
                .unwrap();
            if outcome.continuation.is_none() {
                break;
            }
            parent_id = outcome.deletion_id;
        }
        store.reset().await.unwrap();
        let remaining_extents = std::fs::read_dir(dir.path().join("content"))
            .unwrap()
            .filter_map(std::result::Result::ok)
            .filter(|e| e.file_name().to_string_lossy().starts_with("extent-"))
            .count();
        assert_eq!(remaining_extents, 0, "reset() leaked soft-deleted extents");
    }

    /// It holds no content, so nothing but its row shows that there is something to remove.
    #[tokio::test]
    async fn an_expired_empty_directory_is_removed() {
        let clock = Clock::new();
        let store = Store::open(None, 1 << 20, clock.clone(), HashSet::from([account()])).unwrap();
        let retention = ServiceProperties {
            delete_retention: Some(Retention {
                enabled: true,
                days: Some(7),
                allow_permanent_delete: None,
            }),
            ..ServiceProperties::default()
        };
        store
            .set_service_properties(account(), retention)
            .await
            .unwrap();
        let container = ContainerCreate {
            metadata: Metadata::new(),
            public_access: PublicAccess::Private,
            encryption: Default::default(),
        };
        store
            .create_container(container_key(), container)
            .await
            .unwrap();
        store
            .create_path(CreatePath {
                key: blob_key("empty"),
                kind: PathKind::Directory,
                guard: Guard::default(),
                headers: ContentHeaders::default(),
                properties: Metadata::new(),
                creation: Creation::default(),
                default_owner: None,
                lease: None,
                expiry: None,
                encryption: Default::default(),
            })
            .await
            .unwrap();
        store
            .delete_tree(blob_key("empty"), Guard::default(), 10, true, None)
            .await
            .unwrap();
        for (days, left) in [(6, 1), (1, 0)] {
            clock.advance(std::time::Duration::from_secs(days * 24 * 3600));
            store
                .list_deleted_paths(container_key(), String::new(), None, 100, Caller::Superuser)
                .await
                .unwrap();
            let rows: i64 = store
                .run(|db, _, _| {
                    db.query_row("SELECT COUNT(*) FROM dfs_deleted_paths", [], |row| {
                        row.get(0)
                    })
                    .map_err(db_error)
                })
                .await
                .unwrap();
            assert_eq!(rows, left);
        }
    }
}
