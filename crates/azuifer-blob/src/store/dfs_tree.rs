//! DFS Delete Path (recursive, in bounded batches) and Rename Path (ADR-0003, ADR-0020).
//!
//! A rename is one metadata transaction that rewrites the path prefix of the source
//! and every descendant in every table that names paths, so a concurrent Blob or DFS
//! listing sees the old tree or the new tree, never a partial move.

use super::{
    Mode, Store, blob, container, container_encryption, db_error,
    dfs_paths::{DeleteOutcome, PathError, PathResult, located, soft_delete, touch_path},
    immutability, namespace, remove_staged, snapshots, sqlite_int, uncommitted,
};
use crate::{
    blob::encryption::{BlobEncryption, EncryptionRequest, check_existing_write},
    blob::snapshot::DeleteSnapshots,
};
use azuifer_core::conditions::Guard;
use azuifer_core::{
    domain::{BlobKey, ContainerKey, Entity, Error, Metadata, Result},
    lease::{LeaseNeed, LeaseOwner},
    posix::PathKind,
};
use rusqlite::{Connection, params};
use uuid::Uuid;

#[cfg(test)]
mod tests;

/// The tables that key rows by container path. Child tables of `blobs` and `blob_history`
/// either cascade the rename or are rewritten with the foreign keys deferred.
const PATH_TABLES: [&str; 8] = [
    "blobs",
    "directories",
    "staged_blocks",
    "committed_blocks",
    "blob_history",
    "history_blocks",
    "history_ranges",
    "blob_tags",
];

/// Those of them whose foreign key to a renamed row has no `ON UPDATE CASCADE`.
const UNCASCADED: [&str; 3] = ["committed_blocks", "history_blocks", "history_ranges"];

pub(crate) struct Rename {
    pub(crate) source: BlobKey,
    pub(crate) destination: BlobKey,
    pub(crate) source_guard: Guard,
    pub(crate) destination_guard: Guard,
    /// `x-ms-properties` on the rename request replaces the moved path's properties.
    pub(crate) properties: Option<Metadata>,
    /// Requested encryption scope or customer-provided key (ADR-0067).
    pub(crate) encryption: EncryptionRequest,
}

/// The names below `path`: `path/` up to (excluding) `path0`, since '0' follows '/'.
/// The filesystem root (an empty path) holds every name.
pub(super) fn subtree(path: &str) -> (String, String) {
    if path.is_empty() {
        return (String::new(), "\u{10FFFF}\u{10FFFF}".to_owned());
    }
    (format!("{path}/"), format!("{path}0"))
}

fn check_protected(
    db: &Connection,
    key: &ContainerKey,
    path: &str,
    versions: bool,
    now: i64,
) -> Result<()> {
    let (low, high) = subtree(path);
    immutability::check_tree(
        db,
        key,
        immutability::Scope {
            path,
            low: &low,
            high: &high,
            versions,
        },
        now,
    )
}

fn has_active_lease(db: &Connection, key: &ContainerKey, path: &str, now: i64) -> Result<bool> {
    let (low, high) = subtree(path);
    db.query_row(
        &format!(
            "SELECT EXISTS(SELECT 1 FROM blobs WHERE account=?1 AND container=?2
                AND (name=?3 OR (name>=?4 AND name<?5))
                AND ((lease_state=1 AND (lease_duration<0 OR ?6<lease_expiry))
                  OR (lease_state=2 AND ?6<lease_expiry))
                AND {})",
            super::expiry::blob_lasts("blobs", "?6")
        ),
        params![
            key.account.as_str(),
            key.name.as_str(),
            path,
            low,
            high,
            now
        ],
        |row| row.get(0),
    )
    .map_err(db_error)
}

struct DeleteTreeOptions {
    batch: usize,
    recursive: bool,
    parent_deletion_id: Option<String>,
}

impl Store {
    /// Rename Path: moves a file or directory (with its subtree) within a filesystem,
    /// replacing an existing destination file or empty directory of the same kind.
    pub(crate) async fn rename_path(
        &self,
        request: Rename,
    ) -> PathResult<(Entity, BlobEncryption)> {
        self.run_path(move |db, mode, now| rename(db, mode, now, request))
            .await
    }

    /// Delete Path: removes a file, or a directory with its subtree when `recursive`.
    /// When `DeleteRetentionPolicy` is enabled, archives removed paths into `dfs_deleted_paths`.
    /// A subtree goes in batches of up to `batch` entries, deepest first, and the path
    /// last; a continuation marker is returned while entries remain, and the caller
    /// repeats the request with it. A non-empty directory without `recursive` is
    /// `DirectoryNotEmpty` and stays as it was.
    pub(crate) async fn delete_tree(
        &self,
        key: BlobKey,
        guard: Guard,
        batch: usize,
        recursive: bool,
        parent_deletion_id: Option<String>,
    ) -> PathResult<DeleteOutcome> {
        let options = DeleteTreeOptions {
            batch,
            recursive,
            parent_deletion_id,
        };
        self.run_path(move |db, mode, now| delete_tree(db, mode, now, &key, &guard, options))
            .await
    }
}

fn rename(
    db: &mut Connection,
    mode: &Mode,
    now: i64,
    request: Rename,
) -> PathResult<(Entity, BlobEncryption)> {
    let Rename {
        source,
        destination,
        source_guard,
        destination_guard,
        properties,
        encryption,
    } = request;
    let tx = db.transaction().map_err(db_error)?;
    super::expiry::make_way(&tx, mode, &destination, now)?;
    container(&tx, &source.container)?;
    let (from, to) = (source.path.as_str(), destination.path.as_str());
    let container_key = &source.container;
    let found = located(&tx, container_key, from, now)?.ok_or(PathError::SourceNotFound)?;
    source_guard
        .conditions
        .check(Some(found.entity), false)
        .map_err(|error| match error {
            Error::ConditionNotMet => Error::SourceConditionNotMet,
            other => other,
        })?;
    let stored_enc = if found.kind == PathKind::File {
        let row = blob(&tx, &source, now)?.ok_or(PathError::SourceNotFound)?;
        row.lease.check(
            source_guard.lease,
            LeaseNeed::Required,
            LeaseOwner::Blob,
            now,
        )?;
        row.info.encryption
    } else {
        if source_guard.lease.is_some() {
            return Err(Error::LeaseNotPresentBlob.into());
        }
        if has_active_lease(&tx, container_key, from, now)? {
            return Err(Error::LeaseIdMissing.into());
        }
        namespace::directory_encryption(&tx, container_key, from)?
    };
    let container_enc = container_encryption(&tx, container_key)?;
    let effective = if encryption != EncryptionRequest::None || properties.is_some() {
        check_existing_write(&container_enc, &stored_enc, &encryption)?
    } else {
        stored_enc
    };
    if from == to {
        return if found.kind == PathKind::File {
            Ok((found.entity, effective))
        } else {
            Err(PathError::InvalidRenameSource)
        };
    }
    if to.starts_with(&format!("{from}/")) {
        return Err(PathError::InvalidRenameSource);
    }
    check_protected(&tx, container_key, from, true, now)?;
    let (src_low, src_high) = subtree(from);
    immutability::check_tree_container_policy(&tx, container_key, from, &src_low, &src_high, now)?;
    if let Some((parent, _)) = to.rsplit_once('/') {
        match located(&tx, container_key, parent, now)? {
            Some(directory) if directory.kind == PathKind::Directory => (),
            Some(_) => return Err(Error::PathConflict.into()),
            None => return Err(PathError::DestinationParentNotFound),
        }
    }
    let existing = located(&tx, container_key, to, now)?;
    if existing.is_some() && destination_guard.conditions.requires_absence() {
        return Err(Error::BlobAlreadyExists.into());
    }
    destination_guard
        .conditions
        .check(existing.as_ref().map(|found| found.entity), false)?;
    let mut released: Vec<Uuid> = Vec::new();
    match &existing {
        Some(target) if target.kind != found.kind => return Err(PathError::RenameTypeMismatch),
        Some(target) if target.kind == PathKind::File => {
            if let Some(dest) = blob(&tx, &destination, now)? {
                immutability::check_file_container_policy(
                    &tx,
                    container_key,
                    dest.info.created,
                    now,
                )?;
            }
            let guard = Guard {
                lease: destination_guard.lease,
                ..Guard::default()
            };
            snapshots::delete_current(
                &tx,
                &destination,
                &guard,
                DeleteSnapshots::Include,
                now,
                &mut released,
            )?;
        }
        Some(_) => {
            if destination_guard.lease.is_some() {
                return Err(Error::LeaseNotPresentBlob.into());
            }
            released.extend(namespace::remove_empty_directory(&tx, &destination)?);
        }
        None if destination_guard.lease.is_some() => {
            return Err(Error::LeaseNotPresentBlob.into());
        }
        None => (),
    }
    // SQLite throws away every compiled statement of the connection for this, so only when needed.
    if has_uncascaded_children(&tx, container_key, from, &src_high)? {
        tx.execute_batch("PRAGMA defer_foreign_keys = ON")
            .map_err(db_error)?;
    }
    released.extend(join_staged(&tx, container_key, from, to, now)?);
    for table in PATH_TABLES {
        // `from` and everything below it lie between `from` and `from0`, and so does `from-other`.
        tx.prepare_cached(&format!(
            "UPDATE {table} SET name = ?3 || substr(name, length(?4)+1)
             WHERE account=?1 AND container=?2 AND name>=?4 AND name<?6 AND (name=?4 OR name>=?5)"
        ))
        .map_err(db_error)?
        .execute(params![
            container_key.account.as_str(),
            container_key.name.as_str(),
            to,
            from,
            src_low,
            src_high
        ])
        .map_err(db_error)?;
    }
    let mut entity = found.entity;
    if found.kind == PathKind::Directory {
        entity = touch_path(&tx, container_key, to, PathKind::Directory, now)?;
    }
    if let Some(properties) = properties {
        let json = serde_json::to_string(&properties)
            .map_err(|_| super::internal("could not encode metadata"))?;
        let table = if found.kind == PathKind::Directory {
            "directories"
        } else {
            "blobs"
        };
        tx.execute(
            &format!(
                "UPDATE {table} SET metadata=?1 WHERE account=?2 AND container=?3 AND name=?4"
            ),
            params![
                json,
                container_key.account.as_str(),
                container_key.name.as_str(),
                to
            ],
        )
        .map_err(db_error)?;
        if found.kind == PathKind::File {
            entity = touch_path(&tx, container_key, to, PathKind::File, now)?;
        }
    }
    azuifer_core::durable::commit(tx).map_err(db_error)?;
    snapshots::release(db, mode, &released);
    Ok((entity, effective))
}

/// Whether rows refer to a path between `from` and `below` that a rename does not carry along by
/// itself. Their foreign keys can only hold again once all tables are rewritten.
fn has_uncascaded_children(
    db: &Connection,
    container: &ContainerKey,
    from: &str,
    below: &str,
) -> Result<bool> {
    let rows = |table: &str| {
        format!(
            "EXISTS(SELECT 1 FROM {table} WHERE account=?1 AND container=?2 AND name>=?3 AND name<?4)"
        )
    };
    let sql = UNCASCADED.map(rows).join(" OR ");
    db.prepare_cached(&format!("SELECT {sql}"))
        .map_err(db_error)?
        .query_row(
            [
                container.account.as_str(),
                container.name.as_str(),
                from,
                below,
            ],
            |row| row.get(0),
        )
        .map_err(db_error)
}

/// Prepares blocks that already wait under the new name for joining the renamed ones, and returns the
/// content that is no longer used. Of two blocks with the same ID the renamed one stays, as after a
/// second Put Block, and takes over the later time of the two. Expired blocks must not join, because
/// the newest block sets the deadline of all.
fn join_staged(
    db: &Connection,
    container: &ContainerKey,
    from: &str,
    to: &str,
    now: i64,
) -> Result<Vec<Uuid>> {
    let (_, from_end) = subtree(from);
    let (to_low, to_end) = subtree(to);
    let (account, name) = (container.account.as_str(), container.name.as_str());
    let waiting: bool = db
        .prepare_cached(
            "SELECT EXISTS(SELECT 1 FROM staged_blocks
                           WHERE account=?1 AND container=?2 AND name>=?3 AND name<?4)",
        )
        .map_err(db_error)?
        .query_row([account, name, to, to_end.as_str()], |row| row.get(0))
        .map_err(db_error)?;
    if !waiting {
        return Ok(Vec::new());
    }
    let mut dropped = uncommitted::discard_expired(db, Some((container, from, &from_end)), now)?;
    dropped.extend(uncommitted::discard_expired(
        db,
        Some((container, to, &to_end)),
        now,
    )?);
    db.execute(
        "UPDATE staged_blocks SET staged_at = waiting.staged_at
             FROM staged_blocks AS waiting
             WHERE waiting.account=?1 AND waiting.container=?2
               AND waiting.name>=?3 AND waiting.name<?6 AND (waiting.name=?3 OR waiting.name>=?5)
               AND staged_blocks.account=?1 AND staged_blocks.container=?2
               AND staged_blocks.name = ?4 || substr(waiting.name, length(?3)+1)
               AND staged_blocks.block_id = waiting.block_id
               AND staged_blocks.staged_at < waiting.staged_at",
        params![account, name, to, from, to_low, to_end],
    )
    .map_err(db_error)?;
    let replaced: Vec<Uuid> = db
        .prepare(
            "DELETE FROM staged_blocks
             WHERE account=?1 AND container=?2 AND name>=?3 AND name<?6 AND (name=?3 OR name>=?5)
               AND EXISTS(SELECT 1 FROM staged_blocks AS renamed
                          WHERE renamed.account=?1 AND renamed.container=?2
                            AND renamed.name = ?4 || substr(staged_blocks.name, length(?3)+1)
                            AND renamed.block_id = staged_blocks.block_id)
             RETURNING id",
        )
        .map_err(db_error)?
        .query_map(params![account, name, to, from, to_low, to_end], |row| {
            row.get(0)
        })
        .map_err(db_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_error)?;
    dropped.extend(replaced);
    Ok(dropped)
}

fn delete_tree(
    db: &mut Connection,
    mode: &Mode,
    now: i64,
    key: &BlobKey,
    guard: &Guard,
    options: DeleteTreeOptions,
) -> PathResult<DeleteOutcome> {
    let DeleteTreeOptions {
        batch,
        recursive,
        parent_deletion_id,
    } = options;
    let tx = db.transaction().map_err(db_error)?;
    container(&tx, &key.container)?;
    let retention = snapshots::retention(&tx, &key.container.account)?;
    let path = key.path.as_str();
    let found = located(&tx, &key.container, path, now)?.ok_or(Error::BlobMissing)?;
    let mut released: Vec<Uuid> = Vec::new();
    let mut remaining = false;
    let deletion_id;
    if found.kind == PathKind::File {
        if parent_deletion_id.is_some() {
            return Err(Error::InvalidQuery.into());
        }
        if let Some(retention) = retention {
            let ctx = soft_delete::ArchiveContext {
                parent_deletion_id: "",
                now,
                retention,
            };
            deletion_id = Some(soft_delete::archive_file(
                &tx,
                &ctx,
                key,
                guard,
                &mut released,
            )?);
        } else {
            if let Some(file) = blob(&tx, key, now)? {
                immutability::check_file_container_policy(
                    &tx,
                    &key.container,
                    file.info.created,
                    now,
                )?;
            }
            snapshots::delete_current(
                &tx,
                key,
                guard,
                DeleteSnapshots::Include,
                now,
                &mut released,
            )?;
            deletion_id = None;
        }
    } else {
        if guard.lease.is_some() {
            return Err(Error::LeaseNotPresentBlob.into());
        }
        guard.conditions.check(Some(found.entity), false)?;
        super::expiry::make_way(&tx, mode, key, now)?;
        if recursive {
            // Before the first batch, so a protected file deep in the tree stops the whole
            // delete rather than a later batch of it.
            check_protected(&tx, &key.container, path, false, now)?;
            let (low, high) = subtree(path);
            immutability::check_tree_container_policy(&tx, &key.container, path, &low, &high, now)?;
            // Azure removes a leased file below the directory without its lease ID (D-26).
            tx.execute(
                "UPDATE blobs SET lease_id=NULL, lease_state=0, lease_duration=0, lease_expiry=0
                 WHERE account=?1 AND container=?2 AND name>=?3 AND name<?4 AND lease_state<>0",
                params![
                    key.container.account.as_str(),
                    key.container.name.as_str(),
                    low,
                    high
                ],
            )
            .map_err(db_error)?;
        }
        let (low, high) = subtree(path);
        let limit = sqlite_int(if recursive { batch as u64 } else { 0 })?;
        let entries: Vec<(String, bool)> = {
            let mut query = tx
                .prepare(
                    "SELECT name, directory FROM namespace_entries
                     WHERE account=?1 AND container=?2 AND name>=?3 AND name<?4
                     ORDER BY name DESC LIMIT ?5",
                )
                .map_err(db_error)?;
            let rows = query
                .query_map(
                    params![
                        key.container.account.as_str(),
                        key.container.name.as_str(),
                        low,
                        high,
                        limit + 1
                    ],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .map_err(db_error)?;
            rows.collect::<rusqlite::Result<_>>().map_err(db_error)?
        };
        remaining = entries.len() > if recursive { batch } else { 0 };
        if remaining && !recursive {
            return Err(Error::DirectoryNotEmpty.into());
        }
        if let Some(retention) = retention {
            let dir_deletion_id = match parent_deletion_id {
                Some(id) => {
                    let taken: bool = tx
                        .query_row(
                            "SELECT EXISTS(
                                SELECT 1 FROM dfs_deleted_paths
                                WHERE account=?1 AND container=?2 AND name=?3 AND deletion_id=?4
                            )",
                            params![
                                key.container.account.as_str(),
                                key.container.name.as_str(),
                                path,
                                id
                            ],
                            |row| row.get(0),
                        )
                        .map_err(db_error)?;
                    if taken {
                        return Err(Error::InvalidQuery.into());
                    }
                    id
                }
                None => soft_delete::unique_deletion_id(&tx, &key.container, path, now)?,
            };
            let child_ctx = soft_delete::ArchiveContext {
                parent_deletion_id: &dir_deletion_id,
                now,
                retention,
            };
            for (name, directory) in entries.into_iter().take(batch) {
                let child = BlobKey {
                    container: key.container.clone(),
                    path: azuifer_core::domain::BlobPath::parse(name)?,
                };
                if directory {
                    soft_delete::archive_directory(&tx, &child_ctx, &child, None, &mut released)?;
                } else {
                    soft_delete::archive_file(
                        &tx,
                        &child_ctx,
                        &child,
                        &Guard::default(),
                        &mut released,
                    )?;
                }
            }
            if !remaining {
                let root_ctx = soft_delete::ArchiveContext {
                    parent_deletion_id: "",
                    now,
                    retention,
                };
                soft_delete::archive_directory(
                    &tx,
                    &root_ctx,
                    key,
                    Some(dir_deletion_id.clone()),
                    &mut released,
                )?;
            }
            deletion_id = Some(dir_deletion_id);
        } else {
            for (name, directory) in entries.into_iter().take(batch) {
                let child = BlobKey {
                    container: key.container.clone(),
                    path: azuifer_core::domain::BlobPath::parse(name.clone())?,
                };
                if directory {
                    tx.execute(
                        "DELETE FROM directories WHERE account=?1 AND container=?2 AND name=?3",
                        params![
                            key.container.account.as_str(),
                            key.container.name.as_str(),
                            name
                        ],
                    )
                    .map_err(db_error)?;
                    released.extend(remove_staged(&tx, &child)?);
                } else {
                    snapshots::delete_current(
                        &tx,
                        &child,
                        &Guard::default(),
                        DeleteSnapshots::Include,
                        now,
                        &mut released,
                    )?;
                }
            }
            if !remaining {
                released.extend(namespace::remove_empty_directory(&tx, key)?);
            }
            deletion_id = None;
        }
    }
    azuifer_core::durable::commit(tx).map_err(db_error)?;
    snapshots::release(db, mode, &released);
    Ok(DeleteOutcome {
        continuation: remaining.then(|| path.to_owned()),
        deletion_id,
    })
}

/// Entities and kinds below a directory in name order, for recursive ACL batches.
pub(super) struct TreeEntry {
    pub(super) name: String,
    pub(super) kind: PathKind,
}

pub(super) fn tree_after(
    db: &Connection,
    key: &ContainerKey,
    root: &str,
    after: &str,
    limit: usize,
) -> Result<Vec<TreeEntry>> {
    let (low, high) = subtree(root);
    let start = if after.is_empty() || after < low.as_str() {
        low
    } else {
        format!("{after}\u{0}")
    };
    let mut query = db
        .prepare(
            "SELECT name, directory FROM namespace_entries
             WHERE account=?1 AND container=?2 AND name>=?3 AND name<?4
             ORDER BY name LIMIT ?5",
        )
        .map_err(db_error)?;
    let rows = query
        .query_map(
            params![
                key.account.as_str(),
                key.name.as_str(),
                start,
                high,
                sqlite_int(limit as u64)?
            ],
            |row| {
                let directory: bool = row.get(1)?;
                Ok(TreeEntry {
                    name: row.get(0)?,
                    kind: if directory {
                        PathKind::Directory
                    } else {
                        PathKind::File
                    },
                })
            },
        )
        .map_err(db_error)?;
    rows.collect::<rusqlite::Result<_>>().map_err(db_error)
}
