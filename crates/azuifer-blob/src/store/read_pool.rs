//! Bounded WAL snapshots and the gap between a metadata read and its content pins.

use super::{Inner, Mode, Store, db_error, extent, internal};
use crate::store::Cached as _;
use azuifer_core::runtime_metrics::Access;
use azuifer_core::{domain::Result, extent_readers::Readers};
use rusqlite::{Connection, OpenFlags};
use std::{
    collections::{BTreeSet, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::Duration,
};
use uuid::Uuid;

/// One connection per core: a read is SQLite work on the calling thread, so fewer would leave cores
/// idle and more would only take turns. A read past that waits for a connection, never fails.
fn capacity() -> usize {
    std::thread::available_parallelism().map_or(4, usize::from)
}

struct State {
    idle: Vec<Connection>,
    active: BTreeSet<u64>,
    generation: u64,
    paused: bool,
    garbage: VecDeque<(u64, PathBuf)>,
}

pub(super) struct ReadPool {
    state: Mutex<State>,
    changed: Condvar,
    readers: Arc<Readers>,
    unlinks: Arc<Mutex<Option<Vec<PathBuf>>>>,
}

impl ReadPool {
    pub(super) fn open(path: &Path, readers: Arc<Readers>) -> anyhow::Result<Self> {
        let capacity = capacity();
        let mut idle = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            let db = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            db.pragma_update(None, "query_only", true)?;
            db.busy_timeout(Duration::ZERO)?;
            idle.push(db);
        }
        Ok(Self {
            state: Mutex::new(State {
                idle,
                active: BTreeSet::new(),
                generation: 0,
                paused: false,
                garbage: VecDeque::new(),
            }),
            changed: Condvar::new(),
            readers,
            unlinks: Arc::default(),
        })
    }

    fn acquire(&self) -> Result<Lease<'_>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if !state.paused && !state.idle.is_empty() {
                let generation = state
                    .generation
                    .checked_add(1)
                    .ok_or_else(|| internal("read pool generation overflow"))?;
                if let Some(connection) = state.idle.pop() {
                    state.generation = generation;
                    state.active.insert(generation);
                    return Ok(Lease {
                        pool: self,
                        generation,
                        connection: Some(connection),
                    });
                }
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Called only after committed metadata no longer references this file.
    pub(super) fn reclaim(&self, path: &Path) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if !state.active.is_empty() {
            let generation = state.generation;
            state.garbage.push_back((generation, path.to_owned()));
            return;
        }
        drop(state);
        self.readers.reclaim(path);
    }

    /// With the writer held, no new read transaction can see the retired metadata.
    /// Leave active read plans on the epoch path. Offload at most one multi-file
    /// batch; a saturated collector applies backpressure to the next writer.
    pub(super) fn unlink(&self, dir: &Path, ids: Vec<Uuid>) {
        if ids.len() > 1
            && self
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .active
                .is_empty()
            && let Ok(mut slot) = self.unlinks.try_lock()
            && slot.is_none()
        {
            *slot = Some(ids.into_iter().map(|id| extent(dir, id)).collect());
            let slot = self.unlinks.clone();
            let readers = self.readers.clone();
            drop(azuifer_core::exec::spawn_blocking(move || {
                let mut batch = slot.lock().unwrap_or_else(PoisonError::into_inner);
                drain(&mut batch, &readers);
                *batch = None;
            }));
            return;
        }
        for id in ids {
            self.reclaim(&extent(dir, id));
        }
    }

    /// The caller holds the writer connection before draining read transactions.
    pub(super) fn pause(&self) -> Result<Paused<'_>> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while state.paused {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        state.paused = true;
        while !state.active.is_empty() {
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        self.drain_unlinks();
        Ok(Paused(self))
    }

    fn drain_unlinks(&self) {
        let mut batch = self.unlinks.lock().unwrap_or_else(PoisonError::into_inner);
        // Only the scheduled worker frees its slot, even if restore did its work.
        drain(&mut batch, &self.readers);
    }
}

// Hold the slot through physical reclamation: restore cannot reuse a path
// between checking its pins and the old collector deleting it.
fn drain(batch: &mut Option<Vec<PathBuf>>, readers: &Readers) {
    if let Some(paths) = batch {
        for path in paths.drain(..) {
            readers.reclaim(&path);
        }
    }
}

struct Lease<'a> {
    pool: &'a ReadPool,
    generation: u64,
    connection: Option<Connection>,
}

impl Lease<'_> {
    fn connection(&mut self) -> Result<&mut Connection> {
        self.connection
            .as_mut()
            .ok_or_else(|| internal("missing read connection"))
    }
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut state = self
            .pool
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(connection) = self.connection.take() {
            state.idle.push(connection);
            state.active.remove(&self.generation);
        }
        // Newer readers cannot see a retired reference and must not starve collection.
        let oldest = state.active.first().copied();
        while state
            .garbage
            .front()
            .is_some_and(|(generation, _)| oldest.is_none_or(|oldest| *generation < oldest))
        {
            if let Some((_, path)) = state.garbage.pop_front() {
                self.pool.readers.reclaim(&path);
            }
        }
        self.pool.changed.notify_all();
    }
}

pub(super) struct Paused<'a>(&'a ReadPool);

impl Drop for Paused<'_> {
    fn drop(&mut self) {
        self.0
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .paused = false;
        self.0.changed.notify_all();
    }
}

fn maintenance_due(db: &Connection, inner: &Inner, now: i64) -> Result<bool> {
    if super::pending_copy::has_due(&inner.pending_copies, now)? || inner.expired_blocks.is_due(now)
    {
        return Ok(true);
    }
    if inner.overdue.waits(now) {
        return Ok(false);
    }
    db.cached_row(
        "SELECT EXISTS(SELECT 1 FROM blob_lifecycle
                       WHERE expires_at IS NOT NULL AND expires_at<=?1 AND instr(container, '~')=0)
             OR EXISTS(SELECT 1 FROM deleted_containers WHERE expires_at<=?1)
             OR EXISTS(SELECT 1 FROM deleted_version_roots WHERE expires_at<=?1)",
        [now],
        |row| row.get(0),
    )
    .map_err(db_error)
}

impl Inner {
    pub(super) fn run<T>(
        &self,
        access: Access,
        action: impl FnOnce(&mut Connection, &Mode, i64) -> Result<T>,
    ) -> Result<T> {
        let wait = super::commit_tail::Timer::start(&self.mode);
        let mut db = azuifer_core::runtime_metrics::lock(
            azuifer_core::runtime_metrics::Store::Namespace,
            &self.db,
            access,
        );
        wait.finish("writer_wait");
        super::readers::retry_leftovers(&db, &self.mode);
        let now = self.clock.now_millis();
        self.overdue
            .run(now, || super::expiry::sweep(&mut db, &self.mode, now));
        self.expired_blocks.run(&mut db, &self.mode, now);
        super::pending_copy::complete_due(&mut db, &self.mode, &self.pending_copies, now)?;
        let Mode::Memory { metadata, .. } = &self.mode else {
            return action(&mut db, &self.mode, now);
        };
        metadata.bound(&db).map_err(db_error)?;
        let result = action(&mut db, &self.mode, now);
        metadata.settle(&db);
        result
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        if let Mode::Disk { read_pool, .. } = &mut self.mode {
            read_pool.drain_unlinks();
            // Close the writer last so it checkpoints the WAL before releasing the directory lock.
            read_pool
                .state
                .get_mut()
                .unwrap_or_else(PoisonError::into_inner)
                .idle
                .clear();
        }
    }
}

impl Store {
    pub(super) async fn read<T, F>(&self, action: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&Connection, &Mode, i64) -> Result<T> + Send + 'static,
    {
        let inner = self.0.clone();
        azuifer_core::exec::spawn_blocking(move || {
            let Mode::Disk { read_pool, .. } = &inner.mode else {
                return inner.run(Access::Read, |db, mode, now| action(db, mode, now));
            };
            let mut lease = read_pool.acquire()?;
            let tx = lease.connection()?.transaction().map_err(db_error)?;
            let now = inner.clock.now_millis();
            if maintenance_due(&tx, &inner, now)? {
                drop(tx);
                drop(lease);
                return inner.run(Access::Write, |db, mode, now| action(db, mode, now));
            }
            let result = action(&tx, &inner.mode, now);
            tx.rollback().map_err(db_error)?;
            result
        })
        .await
        .map_err(|_| internal("read operation did not complete"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cached_read_connection_observes_a_restored_database() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("metadata.sqlite3");
        let backup = directory.path().join("backup.sqlite3");
        let mut db = Connection::open(&database).unwrap();
        db.pragma_update(None, "journal_mode", "WAL").unwrap();
        db.execute_batch("CREATE TABLE items (value INTEGER); INSERT INTO items VALUES (1);")
            .unwrap();
        db.backup(
            rusqlite::MAIN_DB,
            &backup,
            None::<fn(rusqlite::backup::Progress)>,
        )
        .unwrap();
        let pool = ReadPool::open(&database, Arc::default()).unwrap();
        let mut leases: Vec<_> = (0..capacity()).map(|_| pool.acquire().unwrap()).collect();
        for lease in &mut leases {
            assert_eq!(
                lease
                    .connection()
                    .unwrap()
                    .prepare_cached("SELECT value FROM items")
                    .unwrap()
                    .query_row([], |row| row.get::<_, i64>(0))
                    .unwrap(),
                1
            );
        }
        drop(leases);
        db.execute("UPDATE items SET value=2", []).unwrap();
        let paused = pool.pause().unwrap();
        db.restore(
            rusqlite::MAIN_DB,
            &backup,
            None::<fn(rusqlite::backup::Progress)>,
        )
        .unwrap();
        drop(paused);
        let mut leases: Vec<_> = (0..capacity()).map(|_| pool.acquire().unwrap()).collect();
        for lease in &mut leases {
            assert_eq!(
                lease
                    .connection()
                    .unwrap()
                    .prepare_cached("SELECT value FROM items")
                    .unwrap()
                    .query_row([], |row| row.get::<_, i64>(0))
                    .unwrap(),
                1
            );
        }
    }

    #[test]
    fn newer_read_plans_do_not_delay_collection_of_an_older_epoch() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("metadata.sqlite3");
        let db = Connection::open(&database).unwrap();
        db.pragma_update(None, "journal_mode", "WAL").unwrap();
        let pool = ReadPool::open(&database, Arc::default()).unwrap();
        let old = pool.acquire().unwrap();
        let path = directory.path().join("retired");
        std::fs::write(&path, b"old content").unwrap();
        pool.reclaim(&path);
        assert!(path.exists());
        let newer = pool.acquire().unwrap();
        drop(old);
        assert!(
            !path.exists(),
            "later snapshots must not starve reclamation"
        );
        drop(newer);
    }

    #[tokio::test]
    async fn a_panicking_operation_is_rolled_back_and_later_ones_work() {
        use crate::domain::ContainerCreate;
        use azuifer_core::{
            clock::Clock,
            domain::{AccountName, ContainerKey, ContainerName, PublicAccess},
        };

        let key = |name: &str| ContainerKey {
            account: AccountName::parse("testaccount").unwrap(),
            name: ContainerName::parse(name).unwrap(),
        };
        let create = || ContainerCreate {
            metadata: Default::default(),
            public_access: PublicAccess::Private,
            encryption: Default::default(),
        };
        let count = |db: &Connection| {
            db.query_row("SELECT count(*) FROM containers", [], |row| {
                row.get::<_, i64>(0)
            })
            .map_err(db_error)
        };
        let directory = tempfile::tempdir().unwrap();
        for location in [None, Some(directory.path())] {
            let store = Store::open(location, 1 << 20, Clock::new(), Default::default()).unwrap();
            store.create_container(key("one"), create()).await.unwrap();
            // More than there are read connections, so that none is lost.
            for _ in 0..=capacity() {
                let read: Result<()> = store
                    .read(move |db, _, _| {
                        count(db)?;
                        panic!("in the middle of a read")
                    })
                    .await;
                assert!(read.is_err());
            }
            let written: Result<()> = store
                .run(|db, _, _| {
                    let tx = db.transaction().map_err(db_error)?;
                    tx.execute("DELETE FROM containers", []).map_err(db_error)?;
                    panic!("halfway through a transaction")
                })
                .await;
            assert!(written.is_err());
            assert_eq!(store.read(move |db, _, _| count(db)).await.unwrap(), 1);
            store.create_container(key("two"), create()).await.unwrap();
            assert_eq!(store.read(move |db, _, _| count(db)).await.unwrap(), 2);
        }
    }
}
