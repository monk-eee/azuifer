//! Per-blob lifecycle rows and Set Blob Expiry. A blob past its expiry is removed
//! lazily, before the next metadata action, on the shared clock (ADR-0012). That can
//! fail, so whoever looks for blobs checks the time as well, and every operation (Blob
//! and DFS alike) sees the blob as gone (ADR-0086).

use super::{
    BlobRow, Caller, Mode, Need, Store, blob_params, db_error, dfs_paths, namespace, require_blob,
    snapshots, stored_blob,
};
use crate::store::Cached as _;
use crate::{
    blob::expiry::ExpiryOption,
    blob::immutability::{PolicyMode, Protection},
    blob::lifecycle::{Incremental, Lifecycle, LifecycleError},
};
use azuifer_core::conditions::Guard;
use azuifer_core::{
    domain::{AccountName, BlobKey, BlobPath, ContainerKey, ContainerName, Entity, Error, Result},
    lease::{LeaseNeed, LeaseOwner},
    stamp::Ticks,
};
use rusqlite::{Connection, OptionalExtension as _, Row, params};
use std::{
    collections::HashMap,
    sync::{
        LazyLock,
        atomic::{AtomicI64, Ordering},
    },
};
use uuid::Uuid;

const COLUMNS: &str = "expires_at, immutable_until, immutability_mode, legal_hold, \
    incremental_source, incremental_destination";

fn lifecycle_row(row: &Row<'_>) -> rusqlite::Result<Lifecycle> {
    let mode: String = row.get(2)?;
    let source: Option<i64> = row.get(4)?;
    let destination: Option<i64> = row.get(5)?;
    Ok(Lifecycle {
        expires: row.get(0)?,
        protection: Protection {
            until: row.get(1)?,
            mode: PolicyMode::from_stored(&mode),
            legal_hold: row.get::<_, i64>(3)? != 0,
        },
        versioned: false,
        incremental: source
            .zip(destination)
            .map(|(source, destination)| Incremental {
                source: Ticks(source),
                destination: Ticks(destination),
            }),
    })
}

/// A clean-up before requests that waits when it fails, for example on a full disk: the request at
/// hand may be the one that frees space.
pub(super) struct Sweep {
    what: &'static str,
    /// When the last attempt failed, or [`Self::NEVER`].
    failed_at: AtomicI64,
    #[cfg(test)]
    pub(super) broken: std::sync::atomic::AtomicBool,
}

impl Sweep {
    const RETRY_MS: i64 = 10_000;
    const NEVER: i64 = i64::MIN;

    pub(super) const fn new(what: &'static str) -> Self {
        Self {
            what,
            failed_at: AtomicI64::new(Self::NEVER),
            #[cfg(test)]
            broken: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Whether it failed a moment ago. Restoring a checkpoint can turn the clock back.
    pub(super) fn waits(&self, now: i64) -> bool {
        let failed = self.failed_at.load(Ordering::Relaxed);
        (failed..failed.saturating_add(Self::RETRY_MS)).contains(&now)
    }

    pub(super) fn run(&self, now: i64, work: impl FnOnce() -> Result<()>) {
        if self.waits(now) {
            return;
        }
        #[cfg(test)]
        let work = || {
            if self.broken.load(Ordering::Relaxed) {
                return Err(super::internal("injected"));
            }
            work()
        };
        match work() {
            Ok(()) => self.failed_at.store(Self::NEVER, Ordering::Relaxed),
            Err(error) => {
                if self.failed_at.swap(now, Ordering::Relaxed) == Self::NEVER {
                    tracing::warn!(?error, "could not remove {}; trying again later", self.what);
                }
            }
        }
    }
}

/// SQL that holds for the blob with the lifecycle row `of`, or none, unless
/// [`Lifecycle::is_overdue`] at the parameter `now`.
pub(super) fn lasts(of: &str, now: &str) -> String {
    format!(
        "({of}.expires_at IS NULL OR {of}.expires_at>{now} OR {of}.legal_hold<>0
          OR ({of}.immutability_mode<>'' AND COALESCE({of}.immutable_until, 0)>{now}))"
    )
}

/// The lifecycle rows of the blobs to remove at `?1`. A protected blob stays, except on an account
/// that keeps versions, where it becomes one.
pub(super) static DUE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "FROM blob_lifecycle l
         WHERE l.expires_at IS NOT NULL AND l.expires_at<=?1 AND instr(l.container, '~')=0
           AND (NOT {} OR EXISTS(SELECT 1 FROM versioned_accounts v WHERE v.account=l.account))",
        lasts("l", "?1")
    )
});

/// The same as [`lasts`] for a row of `blobs`.
pub(super) fn blob_lasts(of: &str, now: &str) -> String {
    let lasts = lasts("l", now);
    format!(
        "NOT EXISTS (SELECT 1 FROM blob_lifecycle l
                     WHERE l.account={of}.account AND l.container={of}.container
                       AND l.name={of}.name AND NOT {lasts})"
    )
}

fn stored(db: &Connection, key: &BlobKey) -> Result<Option<Lifecycle>> {
    db.prepare_cached(&format!(
        "SELECT {COLUMNS} FROM blob_lifecycle WHERE account=?1 AND container=?2 AND name=?3"
    ))
    .map_err(db_error)?
    .query_row(blob_params(key), lifecycle_row)
    .optional()
    .map_err(db_error)
}

pub(super) fn is_overdue(db: &Connection, key: &BlobKey, now: i64) -> Result<bool> {
    Ok(stored(db, key)?.is_some_and(|lifecycle| lifecycle.is_overdue(now)))
}

/// Loads the lifecycle state of a blob read for a single-blob operation.
pub(super) fn attach(db: &Connection, key: &BlobKey, mut row: BlobRow) -> Result<BlobRow> {
    if let Some(mut lifecycle) = stored(db, key)? {
        if lifecycle.protection.has_policy() || lifecycle.protection.legal_hold {
            lifecycle.versioned = snapshots::is_versioned(db, key.container.account.as_str())?;
        }
        row.info.lifecycle = lifecycle;
    }
    Ok(row)
}

/// The lifecycle state of every blob of a container that has any, by blob name, for listings.
pub(super) fn load_container(
    db: &Connection,
    account: &str,
    container: &str,
) -> Result<HashMap<String, Lifecycle>> {
    let mut query = db
        .prepare_cached(&format!(
            "SELECT {COLUMNS}, name FROM blob_lifecycle WHERE account=?1 AND container=?2"
        ))
        .map_err(db_error)?;
    query
        .query_map(params![account, container], |row| {
            Ok((row.get::<_, String>(6)?, lifecycle_row(row)?))
        })
        .map_err(db_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_error)
}

/// Writes the whole lifecycle state of a blob, which must exist.
pub(super) fn write(db: &Connection, key: &BlobKey, lifecycle: &Lifecycle) -> Result<()> {
    let [account, container, name] = blob_params(key);
    let protection = &lifecycle.protection;
    db.cached_execute(
        "INSERT INTO blob_lifecycle (account, container, name, expires_at, immutable_until,
            immutability_mode, legal_hold, incremental_source, incremental_destination)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(account, container, name) DO UPDATE SET
            expires_at=excluded.expires_at, immutable_until=excluded.immutable_until,
            immutability_mode=excluded.immutability_mode, legal_hold=excluded.legal_hold,
            incremental_source=excluded.incremental_source,
            incremental_destination=excluded.incremental_destination",
        params![
            account,
            container,
            name,
            lifecycle.expires,
            protection.until,
            protection.mode.map_or("", PolicyMode::name),
            i64::from(protection.legal_hold),
            lifecycle
                .incremental
                .map(|incremental| incremental.source.0),
            lifecycle
                .incremental
                .map(|incremental| incremental.destination.0),
        ],
    )
    .map_err(db_error)?;
    Ok(())
}

/// Marks a blob as an incremental copy destination after a copy finished.
pub(super) fn write_incremental(
    db: &Connection,
    key: &BlobKey,
    incremental: Incremental,
) -> Result<()> {
    let [account, container, name] = blob_params(key);
    db.cached_execute(
        "INSERT INTO blob_lifecycle (account, container, name, incremental_source,
            incremental_destination)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(account, container, name) DO UPDATE SET
            incremental_source=excluded.incremental_source,
            incremental_destination=excluded.incremental_destination",
        params![
            account,
            container,
            name,
            incremental.source.0,
            incremental.destination.0
        ],
    )
    .map_err(db_error)?;
    Ok(())
}

/// Forgets the lifecycle state of a blob that a write replaced.
pub(super) fn clear(db: &Connection, key: &BlobKey) -> Result<()> {
    let [account, container, name] = blob_params(key);
    db.prepare_cached("DELETE FROM blob_lifecycle WHERE account=?1 AND container=?2 AND name=?3")
        .map_err(db_error)?
        .execute(params![account, container, name])
        .map_err(db_error)?;
    Ok(())
}

/// Records the immutability policy and legal hold a blob is created with, leaving its other
/// lifecycle state as it is.
pub(super) fn set_protection(
    db: &Connection,
    key: &BlobKey,
    protection: &Protection,
) -> Result<()> {
    let [account, container, name] = blob_params(key);
    db.prepare_cached(
        "INSERT INTO blob_lifecycle (account, container, name, immutable_until,
            immutability_mode, legal_hold)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(account, container, name) DO UPDATE SET
            immutable_until=excluded.immutable_until,
            immutability_mode=excluded.immutability_mode, legal_hold=excluded.legal_hold",
    )
    .map_err(db_error)?
    .execute(params![
        account,
        container,
        name,
        protection.until,
        protection.mode.map_or("", PolicyMode::name),
        i64::from(protection.legal_hold),
    ])
    .map_err(db_error)?;
    Ok(())
}

/// Clears only the immutability policy and legal hold of the current blob after
/// a versioned write retires the previous version into `blob_history` (ADR-0039).
pub(super) fn clear_protection(db: &Connection, key: &BlobKey) -> Result<()> {
    let [account, container, name] = blob_params(key);
    db.prepare_cached(
        "UPDATE blob_lifecycle SET immutable_until=NULL, immutability_mode='', legal_hold=0
         WHERE account=?1 AND container=?2 AND name=?3",
    )
    .map_err(db_error)?
    .execute(params![account, container, name])
    .map_err(db_error)?;
    Ok(())
}

fn blob_key(account: &str, container: &str, name: &str) -> Option<BlobKey> {
    Some(BlobKey {
        container: ContainerKey {
            account: AccountName::parse(account).ok()?,
            name: ContainerName::parse(container).ok()?,
        },
        path: BlobPath::parse(name.to_owned()).ok()?,
    })
}

/// Removes expired blobs and soft-deleted containers. Runs before each metadata action. What one
/// part cannot remove does not keep the others from trying.
pub(super) fn sweep(db: &mut Connection, mode: &Mode, now: i64) -> Result<()> {
    let roots = snapshots::roots::purge_expired(db, now);
    let containers = super::deleted_containers::purge(db, mode, now);
    let blobs = remove_due(db, mode, now);
    roots.and(containers).and(blobs)
}

fn remove_due(db: &mut Connection, mode: &Mode, now: i64) -> Result<()> {
    let due: Vec<(String, String, String)> = {
        let mut query = db
            .prepare_cached(&format!(
                "SELECT l.account, l.container, l.name {} LIMIT 100",
                *DUE
            ))
            .map_err(db_error)?;
        query
            .query_map([now], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(db_error)?
            .collect::<rusqlite::Result<_>>()
            .map_err(db_error)?
    };
    if due.is_empty() {
        return Ok(());
    }
    let tx = db.transaction().map_err(db_error)?;
    let mut released = Vec::new();
    for (account, container, name) in due {
        let Some(key) = blob_key(&account, &container, &name) else {
            clear_raw(&tx, &account, &container, &name)?;
            continue;
        };
        remove(&tx, &key, now, &mut released)?;
    }
    azuifer_core::durable::commit(tx).map_err(db_error)?;
    snapshots::release(db, mode, &released);
    Ok(())
}

fn remove(db: &Connection, key: &BlobKey, now: i64, released: &mut Vec<Uuid>) -> Result<()> {
    match stored_blob(db, key, now)? {
        Some(row) => snapshots::expire(db, key, &row, now, released),
        None => clear(db, key),
    }
}

/// Removes expired blobs that [`sweep`] had to leave at `key`, above it and below it. Comes first in
/// a transaction that puts something there, which must not mix with what is left of them.
pub(super) fn make_way(db: &Connection, mode: &Mode, key: &BlobKey, now: i64) -> Result<()> {
    let [account, container, name] = blob_params(key);
    let names: Vec<String> = db
        .prepare_cached(
            "SELECT name FROM blob_lifecycle INDEXED BY blob_lifecycle_expiry
             WHERE expires_at IS NOT NULL AND expires_at<=?4 AND account=?1 AND container=?2
               AND (name=?3 OR instr(name, ?3 || '/')=1 OR instr(?3, name || '/')=1)",
        )
        .map_err(db_error)?
        .query_map(params![account, container, name, now], |row| row.get(0))
        .map_err(db_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_error)?;
    let mut released = Vec::new();
    for name in names {
        let key = BlobKey {
            container: key.container.clone(),
            path: BlobPath::parse(name)?,
        };
        remove(db, &key, now, &mut released)?;
    }
    // Freed with the next request, unless something still uses them because this one failed.
    mode.leftovers().extend(released);
    Ok(())
}

fn clear_raw(db: &Connection, account: &str, container: &str, name: &str) -> Result<()> {
    db.cached_execute(
        "DELETE FROM blob_lifecycle WHERE account=?1 AND container=?2 AND name=?3",
        params![account, container, name],
    )
    .map_err(db_error)?;
    Ok(())
}

impl Store {
    /// Makes every clean-up of expired data fail from now on.
    #[cfg(test)]
    pub(super) fn break_clean_up(&self) {
        self.0.overdue.broken.store(true, Ordering::Relaxed);
        self.0.deleted_history.broken.store(true, Ordering::Relaxed);
    }

    /// Set Blob Expiry / ADLS Gen2 Set Path Expiry: sets, moves, or removes the
    /// deadline after which the blob is gone. On HNS accounts, enforces POSIX write
    /// access and rejects existing directories rather than answering `BlobNotFound`.
    pub(crate) async fn set_expiry(
        &self,
        key: BlobKey,
        option: ExpiryOption,
        guard: Guard,
        caller: Caller,
    ) -> Result<Entity> {
        let hierarchical = self.hierarchical(&key.container);
        self.run(move |db, _, now| {
            let tx = db.transaction().map_err(db_error)?;
            if hierarchical {
                dfs_paths::check_access(
                    &tx,
                    &caller,
                    &key.container,
                    Some(key.path.as_str()),
                    Need::WRITE,
                    now,
                )?;
                if namespace::directory(&tx, &key.container, key.path.as_str())?.is_some() {
                    return Err(Error::Ext(LifecycleError::ExpiryNotSupportedForDirectory));
                }
            }
            let row = require_blob(&tx, &key, now)?;
            row.lease
                .check(guard.lease, LeaseNeed::Required, LeaseOwner::Blob, now)?;
            super::immutability::check_blob_expiry_policy(
                &tx,
                &key.container,
                row.info.created,
                now,
            )?;
            let mut lifecycle = row.info.lifecycle;
            lifecycle.expires = option.deadline(row.info.created, now)?;
            write(&tx, &key, &lifecycle)?;
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            Ok(row.info.entity)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{blob::immutability::PolicyRequest, domain::ContainerCreate};
    use azuifer_core::{
        clock::Clock,
        domain::{ContentLength, Metadata, PublicAccess},
    };
    use std::time::Duration;

    const MINUTE: i64 = 60_000;

    fn key(name: &str) -> BlobKey {
        blob_key("acct", "box", name).unwrap()
    }

    async fn put(store: &Store, name: &str, minutes: i64) {
        let upload = store.begin_upload(ContentLength(0)).await.unwrap();
        let upload = upload.finish(None).await.unwrap();
        let options = snapshots::tests::options();
        store.put_blob(key(name), options, upload).await.unwrap();
        let expiry = ExpiryOption::RelativeToNow((minutes * MINUTE).unsigned_abs());
        store
            .set_expiry(key(name), expiry, Guard::default(), Caller::Superuser)
            .await
            .unwrap();
    }

    async fn hold(store: &Store, name: &str, on: bool) {
        store
            .set_legal_hold(key(name), None, on, Guard::default())
            .await
            .unwrap();
    }

    /// The names still stored, and whether the next read would have to clean up first.
    async fn stored_names(store: &Store) -> (Vec<String>, bool) {
        let inner = store.0.clone();
        store
            .run(move |db, _, now| {
                let mut query = db
                    .prepare("SELECT name FROM blobs ORDER BY name")
                    .map_err(db_error)?;
                let names = query
                    .query_map([], |row| row.get(0))
                    .map_err(db_error)?
                    .collect::<rusqlite::Result<_>>()
                    .map_err(db_error)?;
                Ok((
                    names,
                    super::super::read_pool::maintenance_due(db, &inner, now)?,
                ))
            })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn protected_blobs_do_not_keep_others_from_being_removed() {
        let clock = Clock::new();
        let store = Store::open(None, 1 << 24, clock.clone(), Default::default()).unwrap();
        let container = ContainerCreate {
            metadata: Metadata::new(),
            public_access: PublicAccess::Private,
            encryption: Default::default(),
        };
        store
            .create_container(key("x").container, container)
            .await
            .unwrap();
        // More than one clean-up looks at, all due before the last one.
        let held: Vec<String> = (0..101).map(|i| format!("held-{i:03}")).collect();
        for name in &held {
            put(&store, name, 1).await;
            hold(&store, name, true).await;
        }
        put(&store, "policy", 1).await;
        let policy = PolicyRequest {
            until: clock.now_millis() + 10 * MINUTE,
            mode: PolicyMode::Unlocked,
        };
        store
            .set_immutability_policy(key("policy"), None, policy, Guard::default())
            .await
            .unwrap();
        put(&store, "unprotected", 2).await;

        clock.advance(Duration::from_secs(5 * 60));
        let mut left = held;
        left.push("policy".into());
        assert_eq!(stored_names(&store).await, (left.clone(), false));

        hold(&store, "held-100", false).await;
        clock.advance(Duration::from_secs(10 * 60));
        left.retain(|name| name != "held-100" && name != "policy");
        assert_eq!(stored_names(&store).await, (left, false));

        // Where versions are kept, a held blob becomes one.
        store.enable_versioning(vec!["acct".into()]).await.unwrap();
        for _ in 0..2 {
            stored_names(&store).await;
        }
        assert_eq!(stored_names(&store).await, (Vec::new(), false));
    }
}
