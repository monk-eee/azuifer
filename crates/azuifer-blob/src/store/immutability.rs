//! Immutability policies and legal holds on the current blob, retained versions,
//! and snapshots (ADR-0022, ADR-0039). A protected state refuses deletes (and
//! in-place writes on non-versioned accounts), and a container holding any
//! protected current blob, version, or snapshot cannot be deleted.

use super::{
    BlobRow, Store, blob, blob_params, db_error,
    dfs_paths::{PathError, PathResult},
    require_blob, snapshots,
};
use crate::store::Cached as _;
use crate::{
    blob::immutability::{PolicyMode, PolicyRequest, Protection},
    blob::lifecycle::LifecycleError,
    blob::snapshot::Selector,
};
use azuifer_core::conditions::Guard;
use azuifer_core::{
    domain::{BlobKey, ContainerKey, Entity, Error, Result},
    stamp::Ticks,
};
use rusqlite::{Connection, OptionalExtension as _, params};
use uuid::Uuid;

pub(crate) const MAX_CONTAINER_RETENTION_DAYS: u32 = 146_000;
const DAY_MILLIS: i64 = 86_400_000;

/// Container-level time-based retention policy configured via the admin control plane (ADR-0060).
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct ContainerImmutabilityPolicy {
    pub(crate) retention_days: u32,
    pub(crate) locked: bool,
    pub etag: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContainerPolicyError {
    NotFound,
    InvalidRetentionDays,
    Locked,
    PreconditionFailed,
    Storage(Error),
}

impl From<Error> for ContainerPolicyError {
    fn from(error: Error) -> Self {
        Self::Storage(error)
    }
}

enum Target {
    Current(Box<BlobRow>),
    History {
        kind: i64,
        state: Ticks,
        entity: Entity,
        protection: Protection,
    },
}

impl Target {
    fn entity(&self) -> Entity {
        match self {
            Self::Current(row) => row.info.entity,
            Self::History { entity, .. } => *entity,
        }
    }

    fn protection(&self) -> Protection {
        match self {
            Self::Current(row) => row.info.lifecycle.protection,
            Self::History { protection, .. } => *protection,
        }
    }
}

/// Resolves the current blob, a retained version, or a snapshot.
fn target(db: &Connection, key: &BlobKey, selector: Option<Selector>, now: i64) -> Result<Target> {
    match selector {
        None => Ok(Target::Current(Box::new(require_blob(db, key, now)?))),
        Some(Selector::Version(version)) => {
            if let Some(row) = blob(db, key, now)?
                && row.info.entity.version == Some(version)
            {
                return Ok(Target::Current(Box::new(row)));
            }
            let row = snapshots::find_version(db, key, version, now)?
                .ok_or_else(|| snapshots::missing(db, key))?;
            Ok(Target::History {
                kind: 2,
                state: version,
                entity: row.info.entity,
                protection: row.info.lifecycle.protection,
            })
        }
        Some(Selector::Snapshot(time)) => {
            let row = snapshots::find_snapshot(db, key, time, now)?
                .ok_or_else(|| snapshots::missing(db, key))?;
            Ok(Target::History {
                kind: 1,
                state: time,
                entity: row.info.entity,
                protection: row.info.lifecycle.protection,
            })
        }
    }
}

fn protection_error(held: Option<i64>) -> Result<()> {
    match held {
        None => Ok(()),
        Some(0) => Err(Error::Ext(LifecycleError::ImmutableDueToPolicy)),
        Some(_) => Err(Error::Ext(LifecycleError::ImmutableDueToLegalHold)),
    }
}

/// The names a protection check covers: all of a container, or one path and everything
/// below it (`low` and `high` bound the names under `path/`).
pub(super) struct Scope<'a> {
    pub(super) path: &'a str,
    pub(super) low: &'a str,
    pub(super) high: &'a str,
    /// Whether protected versions count, which they do when a name moves or goes for good.
    /// A delete that keeps versions leaves them alone; only protected snapshots stop it.
    pub(super) versions: bool,
}

/// Refuses to go on when a protected current blob, version, or snapshot is in `scope`
/// (the whole container when `None`). A legal hold is reported before a policy.
fn check_scope(
    db: &Connection,
    key: &ContainerKey,
    scope: Option<Scope<'_>>,
    now: i64,
) -> Result<()> {
    let (path, low, high, versions) = scope.map_or((None, "", "", true), |s| {
        (Some(s.path), s.low, s.high, s.versions)
    });
    let held: Option<i64> = db
        .cached_row(
            "SELECT legal_hold FROM (
                SELECT legal_hold FROM blob_lifecycle
                WHERE account=?1 AND container=?2
                  AND (?3 IS NULL OR name=?3 OR (name>=?4 AND name<?5))
                  AND (legal_hold=1 OR (immutability_mode<>'' AND immutable_until>?6))
                UNION ALL
                SELECT legal_hold FROM blob_history
                WHERE account=?1 AND container=?2 AND deleted_at IS NULL
                  AND (kind=1 OR ?7)
                  AND (?3 IS NULL OR name=?3 OR (name>=?4 AND name<?5))
                  AND (legal_hold=1 OR (immutability_mode<>'' AND immutable_until>?6))
             )
             ORDER BY legal_hold DESC LIMIT 1",
            params![
                key.account.as_str(),
                key.name.as_str(),
                path,
                low,
                high,
                now,
                versions
            ],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_error)?;
    protection_error(held)
}

/// Refuses to delete a container that holds any protected current blob, version,
/// or snapshot.
pub(super) fn check_container(db: &Connection, key: &ContainerKey, now: i64) -> Result<()> {
    check_scope(db, key, None, now)
}

/// Refuses to move or recursively delete a path while it, or anything below it, is
/// protected (ADR-0054). A protected file keeps its name, and so does every directory
/// above it.
pub(super) fn check_tree(
    db: &Connection,
    key: &ContainerKey,
    scope: Scope<'_>,
    now: i64,
) -> Result<()> {
    check_scope(db, key, Some(scope), now)
}

/// Reads the active container-level time-based retention policy, if any (ADR-0060).
pub(super) fn container_policy(
    db: &Connection,
    key: &ContainerKey,
) -> Result<Option<ContainerImmutabilityPolicy>> {
    let row: Option<(i64, i64, String)> = db
        .cached_row(
            "SELECT immutability_retention_days, immutability_locked, immutability_etag
             FROM containers WHERE account=?1 AND name=?2",
            params![key.account.as_str(), key.name.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()
        .map_err(db_error)?;
    Ok(row.and_then(|(days, locked, etag)| {
        u32::try_from(days)
            .ok()
            .filter(|days| *days > 0)
            .map(|retention_days| ContainerImmutabilityPolicy {
                retention_days,
                locked: locked != 0,
                etag,
            })
    }))
}

pub(super) fn has_container_policy(db: &Connection, key: &ContainerKey) -> Result<bool> {
    Ok(container_policy(db, key)?.is_some())
}

fn is_covered_by_container_policy(
    policy: &ContainerImmutabilityPolicy,
    created_secs: u64,
    now_ms: i64,
) -> bool {
    let created_ms = i64::try_from(created_secs)
        .unwrap_or(i64::MAX)
        .saturating_mul(1000);
    let retention_ms = i64::from(policy.retention_days).saturating_mul(DAY_MILLIS);
    created_ms.saturating_add(retention_ms) > now_ms
}

/// Refuses a DFS file mutation when the container's time-based retention policy still covers
/// the file (ADR-0060; live Azure `409 PathImmutableDueToPolicy`).
pub(super) fn check_file_container_policy(
    db: &Connection,
    key: &ContainerKey,
    created_secs: u64,
    now_ms: i64,
) -> PathResult<()> {
    if let Some(policy) = container_policy(db, key)?
        && is_covered_by_container_policy(&policy, created_secs, now_ms)
    {
        return Err(PathError::ImmutableDueToPolicy);
    }
    Ok(())
}

/// Refuses a DFS tree rename or recursive delete when the container's time-based retention
/// policy still covers any file at `path` or within `[low, high)` (ADR-0060).
pub(super) fn check_tree_container_policy(
    db: &Connection,
    key: &ContainerKey,
    path: &str,
    low: &str,
    high: &str,
    now_ms: i64,
) -> PathResult<()> {
    let Some(policy) = container_policy(db, key)? else {
        return Ok(());
    };
    let retention_ms = i64::from(policy.retention_days).saturating_mul(DAY_MILLIS);
    let cutoff_ms = now_ms.saturating_sub(retention_ms);
    let protected: bool = db
        .cached_row(
            &format!(
                "SELECT EXISTS(
                    SELECT 1 FROM blobs
                    WHERE account=?1 AND container=?2
                      AND (name=?3 OR (name>=?4 AND name<?5))
                      AND created * 1000 > ?6 AND {}
                )",
                super::expiry::blob_lasts("blobs", "?7")
            ),
            params![
                key.account.as_str(),
                key.name.as_str(),
                path,
                low,
                high,
                cutoff_ms,
                now_ms
            ],
            |row| row.get(0),
        )
        .map_err(db_error)?;
    if protected {
        return Err(PathError::ImmutableDueToPolicy);
    }
    Ok(())
}

/// Refuses Blob `Set Blob Expiry` / ADLS `Set Path Expiry` when the container's time-based
/// retention policy still covers the file (ADR-0060; live Azure `409 BlobImmutableDueToPolicy`).
pub(super) fn check_blob_expiry_policy(
    db: &Connection,
    key: &ContainerKey,
    created_secs: u64,
    now_ms: i64,
) -> Result<()> {
    if let Some(policy) = container_policy(db, key)?
        && is_covered_by_container_policy(&policy, created_secs, now_ms)
    {
        return Err(Error::Ext(LifecycleError::ImmutableDueToPolicy));
    }
    Ok(())
}

/// Refuses `x-ms-delete-snapshots: include|only` if any live snapshot of the blob
/// is protected by a legal hold or an unexpired immutability policy.
pub(super) fn check_blob_snapshots(db: &Connection, key: &BlobKey, now: i64) -> Result<()> {
    let [account, container, name] = blob_params(key);
    let held: Option<i64> = db
        .cached_row(
            "SELECT legal_hold FROM blob_history
             WHERE account=?1 AND container=?2 AND name=?3 AND kind=1 AND deleted_at IS NULL
               AND (legal_hold=1 OR (immutability_mode<>'' AND immutable_until>?4))
             ORDER BY legal_hold DESC LIMIT 1",
            params![account, container, name, now],
            |row| row.get(0),
        )
        .optional()
        .map_err(db_error)?;
    protection_error(held)
}

impl Store {
    async fn change_protection<F>(
        &self,
        key: BlobKey,
        selector: Option<Selector>,
        guard: Guard,
        change: F,
    ) -> Result<Protection>
    where
        F: FnOnce(Protection, i64) -> Result<Protection> + Send + 'static,
    {
        self.run(move |db, _, now| {
            let tx = db.transaction().map_err(db_error)?;
            let found = target(&tx, &key, selector, now)?;
            guard.conditions.check(Some(found.entity()), false)?;
            let protection = change(found.protection(), now)?;
            match found {
                Target::Current(row) => {
                    let mut lifecycle = row.info.lifecycle;
                    lifecycle.protection = protection;
                    super::expiry::write(&tx, &key, &lifecycle)?;
                }
                Target::History { kind, state, .. } => {
                    let [account, container, name] = blob_params(&key);
                    tx.cached_execute(
                        "UPDATE blob_history
                         SET immutable_until=?1, immutability_mode=?2, legal_hold=?3
                         WHERE account=?4 AND container=?5 AND name=?6 AND kind=?7 AND state_id=?8",
                        params![
                            protection.until,
                            protection.mode.map_or("", PolicyMode::name),
                            i64::from(protection.legal_hold),
                            account,
                            container,
                            name,
                            kind,
                            state.0,
                        ],
                    )
                    .map_err(db_error)?;
                }
            }
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            Ok(protection)
        })
        .await
    }

    pub(crate) async fn set_immutability_policy(
        &self,
        key: BlobKey,
        selector: Option<Selector>,
        request: PolicyRequest,
        guard: Guard,
    ) -> Result<Protection> {
        self.change_protection(key, selector, guard, move |current, now| {
            current.set_policy(request, now)
        })
        .await
    }

    pub(crate) async fn delete_immutability_policy(
        &self,
        key: BlobKey,
        selector: Option<Selector>,
        guard: Guard,
    ) -> Result<Protection> {
        self.change_protection(key, selector, guard, |current, now| {
            current.clear_policy(now)
        })
        .await
    }

    pub(crate) async fn set_legal_hold(
        &self,
        key: BlobKey,
        selector: Option<Selector>,
        hold: bool,
        guard: Guard,
    ) -> Result<Protection> {
        self.change_protection(key, selector, guard, move |current, _| {
            Ok(current.with_legal_hold(hold))
        })
        .await
    }

    /// Reads the container-level time-based retention policy for `key` (ADR-0060).
    pub async fn get_container_immutability_policy(
        &self,
        key: ContainerKey,
    ) -> std::result::Result<ContainerImmutabilityPolicy, ContainerPolicyError> {
        self.read(move |db, _, _| {
            let Some(policy) = container_policy(db, &key)? else {
                return Ok(Err(ContainerPolicyError::NotFound));
            };
            Ok(Ok(policy))
        })
        .await?
    }

    /// Creates or updates a container-level time-based retention policy (ADR-0060).
    pub async fn set_container_immutability_policy(
        &self,
        key: ContainerKey,
        retention_days: u32,
        locked: bool,
        if_match: Option<String>,
    ) -> std::result::Result<ContainerImmutabilityPolicy, ContainerPolicyError> {
        if !(1..=MAX_CONTAINER_RETENTION_DAYS).contains(&retention_days) {
            return Err(ContainerPolicyError::InvalidRetentionDays);
        }
        self.run(move |db, _, _| {
            let tx = db.transaction().map_err(db_error)?;
            let row: Option<(i64, i64, String)> = tx
                .cached_row(
                    "SELECT immutability_retention_days, immutability_locked, immutability_etag
                     FROM containers WHERE account=?1 AND name=?2",
                    params![key.account.as_str(), key.name.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(db_error)?;
            let Some((existing_days, existing_locked, existing_etag)) = row else {
                return Ok(Err(ContainerPolicyError::NotFound));
            };
            if let Some(expected) = if_match.as_deref()
                && expected != "*"
                && (existing_days <= 0 || existing_etag != expected)
            {
                return Ok(Err(ContainerPolicyError::PreconditionFailed));
            }
            if existing_days > 0 && existing_locked != 0 {
                let current_days = u32::try_from(existing_days).unwrap_or(u32::MAX);
                if !locked || retention_days < current_days {
                    return Ok(Err(ContainerPolicyError::Locked));
                }
            }
            let etag = format!("\"{}\"", Uuid::new_v4().simple());
            tx.cached_execute(
                "UPDATE containers
                 SET immutability_retention_days=?1, immutability_locked=?2, immutability_etag=?3
                 WHERE account=?4 AND name=?5",
                params![
                    i64::from(retention_days),
                    i64::from(locked),
                    &etag,
                    key.account.as_str(),
                    key.name.as_str(),
                ],
            )
            .map_err(db_error)?;
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            Ok(Ok(ContainerImmutabilityPolicy {
                retention_days,
                locked,
                etag,
            }))
        })
        .await?
    }

    /// Removes an unlocked container-level time-based retention policy (ADR-0060).
    pub async fn delete_container_immutability_policy(
        &self,
        key: ContainerKey,
        if_match: Option<String>,
    ) -> std::result::Result<(), ContainerPolicyError> {
        self.run(move |db, _, _| {
            let tx = db.transaction().map_err(db_error)?;
            let row: Option<(i64, i64, String)> = tx
                .cached_row(
                    "SELECT immutability_retention_days, immutability_locked, immutability_etag
                     FROM containers WHERE account=?1 AND name=?2",
                    params![key.account.as_str(), key.name.as_str()],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
                .map_err(db_error)?;
            let Some((existing_days, existing_locked, existing_etag)) = row else {
                return Ok(Err(ContainerPolicyError::NotFound));
            };
            if existing_days <= 0 {
                return Ok(Err(ContainerPolicyError::NotFound));
            }
            if let Some(expected) = if_match.as_deref()
                && expected != "*"
                && existing_etag != expected
            {
                return Ok(Err(ContainerPolicyError::PreconditionFailed));
            }
            if existing_locked != 0 {
                return Ok(Err(ContainerPolicyError::Locked));
            }
            tx.cached_execute(
                "UPDATE containers
                 SET immutability_retention_days=0, immutability_locked=0, immutability_etag=''
                 WHERE account=?1 AND name=?2",
                params![key.account.as_str(), key.name.as_str()],
            )
            .map_err(db_error)?;
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            Ok(Ok(()))
        })
        .await?
    }
}
