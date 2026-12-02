use super::{
    Store, db_error, entity_row, internal, lease_row, metadata_column, new_entity, reclaim,
    snapshots, sqlite_int, write_lease,
};
use crate::domain::{ContainerCreate, ContainerInfo};
use azuifer_core::conditions::Guard;
use azuifer_core::{
    domain::{
        AccountName, ContainerKey, Entity, Error, Metadata, Page, PageRequest, PublicAccess,
        Result, SignedIdentifier,
    },
    lease::{LeaseAction, LeaseId, LeaseNeed, LeaseOwner, StoredLease},
};
use rusqlite::{Connection, OptionalExtension as _, Row, params};
use uuid::Uuid;

pub(super) const CONTAINER_COLUMNS: &str = "id, modified, COALESCE(etag, id), metadata, public_access, acl, lease_id, lease_state, lease_duration, lease_expiry, default_encryption_scope, deny_encryption_scope_override, immutable_storage_with_versioning";

/// The number of `CONTAINER_COLUMNS`; a query that selects more starts them at this index.
pub(super) const CONTAINER_COLUMN_COUNT: usize = 13;

pub(crate) struct LeaseResult {
    pub(crate) entity: Entity,
    pub(crate) id: Option<LeaseId>,
    pub(crate) break_seconds: Option<u32>,
}

pub(super) struct ContainerRow {
    pub(super) info: ContainerInfo,
    pub(super) lease: StoredLease,
}

pub(super) fn container_row(row: &Row<'_>, now: i64) -> rusqlite::Result<ContainerRow> {
    let public: String = row.get(4)?;
    let acl: String = row.get(5)?;
    let identifiers = serde_json::from_str(&acl).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(error))
    })?;
    let lease = lease_row(row, 6)?;
    let encryption =
        crate::blob::encryption::ContainerEncryption::from_stored(row.get(10)?, row.get(11)?);
    Ok(ContainerRow {
        info: ContainerInfo {
            entity: entity_row(row)?,
            metadata: metadata_column(row, 3)?,
            public_access: PublicAccess::parse(&public).unwrap_or_default(),
            identifiers,
            lease: lease.view(now),
            encryption,
            immutable_versioning: row.get::<_, i64>(12)? != 0,
        },
        lease,
    })
}

pub(super) fn require_container(
    db: &Connection,
    key: &ContainerKey,
    now: i64,
) -> Result<ContainerRow> {
    db.query_row(
        &format!("SELECT {CONTAINER_COLUMNS} FROM containers WHERE account=?1 AND name=?2"),
        params![key.account.as_str(), key.name.as_str()],
        |row| container_row(row, now),
    )
    .optional()
    .map_err(db_error)?
    .ok_or(Error::ContainerMissing)
}

pub(super) fn container_encryption(
    db: &Connection,
    key: &ContainerKey,
) -> Result<crate::blob::encryption::ContainerEncryption> {
    db.query_row(
        "SELECT default_encryption_scope, deny_encryption_scope_override
         FROM containers WHERE account=?1 AND name=?2",
        params![key.account.as_str(), key.name.as_str()],
        |row| {
            Ok(crate::blob::encryption::ContainerEncryption::from_stored(
                row.get(0)?,
                row.get(1)?,
            ))
        },
    )
    .optional()
    .map_err(db_error)?
    .ok_or(Error::ContainerMissing)
}

fn touch(db: &Connection, key: &ContainerKey, now: i64) -> Result<Entity> {
    let entity = new_entity(now)?;
    db.execute(
        "UPDATE containers SET etag=?1, modified=?2 WHERE account=?3 AND name=?4",
        params![
            entity.id,
            sqlite_int(entity.modified)?,
            key.account.as_str(),
            key.name.as_str()
        ],
    )
    .map_err(db_error)?;
    Ok(entity)
}

fn lease_guard(row: &ContainerRow, guard: &Guard, need: LeaseNeed, now: i64) -> Result<()> {
    row.lease
        .check(guard.lease, need, LeaseOwner::Container, now)?;
    guard.conditions.check(Some(row.info.entity), false)
}

/// What a container erase leaves to clean up once its transaction commits.
pub(super) struct Erased {
    reclaimed: Vec<Uuid>,
    retained: Vec<Uuid>,
}

impl Erased {
    pub(super) fn finish(self, mode: &super::Mode) {
        snapshots::unpin_all(mode, &self.retained);
        for id in self.reclaimed.into_iter().chain(self.retained) {
            reclaim(mode, id);
        }
    }
}

/// Deletes a container row and everything under it, noting the content to reclaim.
pub(super) fn erase(
    tx: &Connection,
    mode: &super::Mode,
    account: &str,
    name: &str,
) -> Result<Erased> {
    let values = params![account, name];
    let mut reclaimed = if matches!(mode, super::Mode::Disk { .. }) {
        let mut statement = tx
            .prepare(
                "SELECT id FROM blobs WHERE account=?1 AND container=?2
                 UNION ALL SELECT id FROM staged_blocks WHERE account=?1 AND container=?2
                 UNION ALL SELECT DISTINCT extent FROM dfs_staged WHERE account=?1 AND container=?2",
            )
            .map_err(db_error)?;
        statement
            .query_map(values, |row| row.get::<_, Uuid>(0))
            .map_err(db_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(db_error)?
    } else {
        Vec::new()
    };
    let history_ranges = super::page_history::container_extents(tx, account, name)?;
    reclaimed.extend(super::pages::retire_container(tx, mode, account, name)?);
    let retained = snapshots::history_ids(tx, account, name)?;
    tx.execute(
        "DELETE FROM containers WHERE account=?1 AND name=?2",
        values,
    )
    .map_err(db_error)?;
    reclaimed.extend(super::page_history::free(tx, mode, history_ranges)?);
    let _ = super::dfs_data::free_extents(tx, mode, std::iter::empty())?;
    Ok(Erased {
        reclaimed,
        retained,
    })
}

impl Store {
    /// Marks a container as supporting version-level WORM. Azure sets this through Azure
    /// Resource Manager when it creates the container, so no Blob request can; startup
    /// seeding calls this right after it creates one (ADR-0068).
    pub(crate) async fn enable_immutable_versioning(&self, key: ContainerKey) -> Result<()> {
        self.run(move |db, _, _| {
            let changed = db
                .execute(
                    "UPDATE containers SET immutable_storage_with_versioning=1
                     WHERE account=?1 AND name=?2",
                    params![key.account.as_str(), key.name.as_str()],
                )
                .map_err(db_error)?;
            if changed == 0 {
                return Err(Error::ContainerMissing);
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn create_container(
        &self,
        key: ContainerKey,
        options: ContainerCreate,
    ) -> Result<Entity> {
        self.run(move |db, _, now| {
            let entity = new_entity(now)?;
            let metadata = serde_json::to_string(&options.metadata)
                .map_err(|_| internal("could not encode metadata"))?;
            let changed = db
                .execute(
                    "INSERT INTO containers (account, name, id, modified, etag, metadata, \
                        public_access, default_encryption_scope, deny_encryption_scope_override)
                     VALUES (?1, ?2, ?3, ?4, ?3, ?5, ?6, ?7, ?8) ON CONFLICT(account, name) DO NOTHING",
                    params![
                        key.account.as_str(),
                        key.name.as_str(),
                        entity.id,
                        sqlite_int(entity.modified)?,
                        metadata,
                        options.public_access.name().unwrap_or_default(),
                        options.encryption.stored_scope(),
                        i64::from(options.encryption.deny_override),
                    ],
                )
                .map_err(db_error)?;
            if changed == 0 {
                return Err(Error::ContainerExists);
            }
            Ok(entity)
        })
        .await
    }

    /// Container properties with an optional lease id that must match an active lease.
    pub(crate) async fn container(
        &self,
        key: ContainerKey,
        lease: Option<LeaseId>,
    ) -> Result<ContainerInfo> {
        self.run(move |db, _, now| {
            let row = require_container(db, &key, now)?;
            row.lease
                .check(lease, LeaseNeed::Optional, LeaseOwner::Container, now)?;
            Ok(row.info)
        })
        .await
    }

    /// Public access and stored access policies, read by authorization without a lease check.
    pub(crate) async fn container_access(
        &self,
        key: ContainerKey,
    ) -> Result<(PublicAccess, Vec<SignedIdentifier>)> {
        self.run(move |db, _, now| {
            let info = require_container(db, &key, now)?.info;
            Ok((info.public_access, info.identifiers))
        })
        .await
    }

    pub(crate) async fn set_container_metadata(
        &self,
        key: ContainerKey,
        metadata: Metadata,
        guard: Guard,
    ) -> Result<Entity> {
        self.run(move |db, _, now| {
            let tx = db.transaction().map_err(db_error)?;
            let row = require_container(&tx, &key, now)?;
            lease_guard(&row, &guard, LeaseNeed::Optional, now)?;
            let json = serde_json::to_string(&metadata)
                .map_err(|_| internal("could not encode metadata"))?;
            let entity = touch(&tx, &key, now)?;
            tx.execute(
                "UPDATE containers SET metadata=?1 WHERE account=?2 AND name=?3",
                params![json, key.account.as_str(), key.name.as_str()],
            )
            .map_err(db_error)?;
            tx.commit().map_err(db_error)?;
            Ok(entity)
        })
        .await
    }

    pub(crate) async fn set_container_acl(
        &self,
        key: ContainerKey,
        public_access: PublicAccess,
        identifiers: Vec<SignedIdentifier>,
        guard: Guard,
    ) -> Result<Entity> {
        self.run(move |db, _, now| {
            let tx = db.transaction().map_err(db_error)?;
            let row = require_container(&tx, &key, now)?;
            lease_guard(&row, &guard, LeaseNeed::Optional, now)?;
            let json = serde_json::to_string(&identifiers)
                .map_err(|_| internal("could not encode access policies"))?;
            let entity = touch(&tx, &key, now)?;
            tx.execute(
                "UPDATE containers SET public_access=?1, acl=?2 WHERE account=?3 AND name=?4",
                params![
                    public_access.name().unwrap_or_default(),
                    json,
                    key.account.as_str(),
                    key.name.as_str()
                ],
            )
            .map_err(db_error)?;
            tx.commit().map_err(db_error)?;
            Ok(entity)
        })
        .await
    }

    pub(crate) async fn lease_container(
        &self,
        key: ContainerKey,
        action: LeaseAction,
        guard: Guard,
    ) -> Result<LeaseResult> {
        self.run(move |db, _, now| {
            let tx = db.transaction().map_err(db_error)?;
            let row = require_container(&tx, &key, now)?;
            guard.conditions.check(Some(row.info.entity), false)?;
            let outcome = row.lease.apply(action, now).map_err(|error| match error {
                Error::LeaseMismatchLease => Error::LeaseMismatchContainerLease,
                other => other,
            })?;
            write_lease(
                &tx,
                "containers",
                &[key.account.as_str(), key.name.as_str()],
                &outcome.lease,
            )?;
            tx.commit().map_err(db_error)?;
            Ok(LeaseResult {
                entity: row.info.entity,
                id: outcome.id,
                break_seconds: outcome.break_seconds,
            })
        })
        .await
    }

    pub(crate) async fn delete_container(&self, key: ContainerKey, guard: Guard) -> Result<()> {
        self.run(move |db, mode, now| {
            let tx = db.transaction().map_err(db_error)?;
            let row = require_container(&tx, &key, now)?;
            lease_guard(&row, &guard, LeaseNeed::Required, now)?;
            if super::immutability::has_container_policy(&tx, &key)? {
                return Err(Error::Ext(
                    crate::blob::lifecycle::LifecycleError::ImmutableDueToPolicy,
                ));
            }
            super::immutability::check_container(&tx, &key, now)?;
            if let Some(retention) = snapshots::retention(&tx, &key.account)? {
                super::deleted_containers::retire(&tx, &key, retention, now)?;
                return tx.commit().map_err(db_error);
            }
            let erased = erase(&tx, mode, key.account.as_str(), key.name.as_str())?;
            tx.commit().map_err(db_error)?;
            erased.finish(mode);
            Ok(())
        })
        .await
    }

    /// DFS Delete File System: enforces container-level immutability with Azure's DFS
    /// `FilesystemImmutabilityPolicyLocked` error code before falling back to shared checks (ADR-0060).
    pub(crate) async fn delete_filesystem(
        &self,
        key: ContainerKey,
        guard: Guard,
    ) -> super::dfs_paths::PathResult<()> {
        self.run_path(move |db, mode, now| {
            let tx = db.transaction().map_err(db_error)?;
            let row = require_container(&tx, &key, now)?;
            lease_guard(&row, &guard, LeaseNeed::Required, now)?;
            if super::immutability::has_container_policy(&tx, &key)? {
                return Err(super::dfs_paths::PathError::FilesystemImmutabilityPolicyLocked);
            }
            super::immutability::check_container(&tx, &key, now)?;
            if let Some(retention) = snapshots::retention(&tx, &key.account)? {
                super::deleted_containers::retire(&tx, &key, retention, now)?;
                tx.commit().map_err(db_error)?;
                return Ok(());
            }
            let erased = erase(&tx, mode, key.account.as_str(), key.name.as_str())?;
            tx.commit().map_err(db_error)?;
            erased.finish(mode);
            Ok(())
        })
        .await
    }

    pub(crate) async fn list_containers(
        &self,
        account: AccountName,
        page: PageRequest,
    ) -> Result<Page<ContainerInfo>> {
        self.list_containers_filtered(account, page, false).await
    }

    /// Lists live containers; excludes system containers (`$logs`) unless `include_system` is set (ADR-0053).
    pub(crate) async fn list_containers_filtered(
        &self,
        account: AccountName,
        page: PageRequest,
        include_system: bool,
    ) -> Result<Page<ContainerInfo>> {
        self.run(move |db, _, now| {
            let mut query = db
                .prepare(&format!(
                    "SELECT {CONTAINER_COLUMNS}, name FROM containers
                     WHERE account=?1 AND name>?2 AND instr(name, ?3)=1 AND instr(name, '~')=0
                       AND (?5 OR name != '$logs')
                     ORDER BY name LIMIT ?4"
                ))
                .map_err(db_error)?;
            let rows = query
                .query_map(
                    params![
                        account.as_str(),
                        page.after,
                        page.prefix,
                        page.limit + 1,
                        include_system
                    ],
                    |row| {
                        Ok((
                            row.get(CONTAINER_COLUMN_COUNT)?,
                            container_row(row, now)?.info,
                        ))
                    },
                )
                .map_err(db_error)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(db_error)?;
            Ok(Page::from_rows(rows, page.limit))
        })
        .await
    }
}
