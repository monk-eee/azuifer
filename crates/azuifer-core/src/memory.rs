//! The memory `--in-memory` may use, and the content it keeps (ADR-0084).
//!
//! Every service draws on one [`Budget`]. Content lives outside the databases, once, together with
//! the [`Reservation`] that pays for it: from the moment an upload announces its length, through its
//! commit, until the last row, download and checkpoint that uses it is gone. Nothing copies it on
//! the way, so what is reserved is what the process holds.

use axum::body::Bytes;
use rusqlite::Connection;
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
};
use uuid::Uuid;

/// Metadata up to this size is not charged, so that a small `--memory-limit` for a test bounds the
/// content exactly.
const FREE_METADATA: u64 = 4 << 20;

/// Why a fixture could not be stored. The process keeps every fixture for resets, and an in-memory
/// store holds its own copy; so does a checkpoint of the state before a reset.
pub const SEED_FULL: &str = "there is no room left to store it. With --in-memory, fixtures take twice \
    their size, and a checkpoint keeps the data from before a reset: raise --memory-limit, use less \
    data, or restore or delete the checkpoint. With --location, the disk is full";

#[derive(Clone)]
pub struct Budget(Arc<Shared>);

struct Shared {
    limit: u64,
    held: AtomicU64,
}

impl From<u64> for Budget {
    fn from(limit: u64) -> Self {
        Self(Arc::new(Shared {
            limit,
            held: AtomicU64::new(0),
        }))
    }
}

impl Budget {
    /// Holds `length` bytes until the reservation is dropped, or returns `None` when they do not
    /// fit beside everything else that is held.
    pub fn reserve(&self, length: u64) -> Option<Reservation> {
        self.0
            .held
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                held.checked_add(length)
                    .filter(|total| *total <= self.0.limit)
            })
            .ok()?;
        Some(Reservation {
            budget: self.clone(),
            length,
        })
    }

    /// A reservation of nothing, to [grow](Reservation::grow).
    pub fn empty(&self) -> Reservation {
        Reservation {
            budget: self.clone(),
            length: 0,
        }
    }

    pub fn limit(&self) -> u64 {
        self.0.limit
    }

    fn free(&self) -> u64 {
        self.0
            .limit
            .saturating_sub(self.0.held.load(Ordering::Relaxed))
    }
}

pub struct Reservation {
    budget: Budget,
    length: u64,
}

impl Reservation {
    /// Adds `length` bytes, or returns false and changes nothing when they do not fit.
    pub fn grow(&mut self, length: u64) -> bool {
        let Some(mut more) = self.budget.reserve(length) else {
            return false;
        };
        self.length += std::mem::take(&mut more.length);
        true
    }

    /// Follows something that has already grown or shrunk.
    fn resize(&mut self, length: u64) {
        let held = &self.budget.0.held;
        if length >= self.length {
            held.fetch_add(length - self.length, Ordering::Relaxed);
        } else {
            held.fetch_sub(self.length - length, Ordering::Relaxed);
        }
        self.length = length;
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.resize(0);
    }
}

/// Bytes whose memory is paid for as long as any part of them is in use.
pub fn content(bytes: Vec<u8>, held: Reservation) -> Bytes {
    struct Paid {
        bytes: Vec<u8>,
        _held: Reservation,
    }
    impl AsRef<[u8]> for Paid {
        fn as_ref(&self) -> &[u8] {
            &self.bytes
        }
    }
    Bytes::from_owner(Paid { bytes, _held: held })
}

/// A buffer of exactly `length` bytes, which the caller has reserved. Growing a vector instead
/// would hold up to three times as much for a moment.
pub fn buffer(length: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(usize::try_from(length).ok()?)
        .ok()?;
    Some(bytes)
}

/// The content of one in-memory store by extent ID, as the content directory is on disk.
pub struct Contents {
    budget: Budget,
    extents: Mutex<HashMap<Uuid, Bytes>>,
}

impl Contents {
    pub fn new(budget: Budget) -> Self {
        Self {
            budget,
            extents: Mutex::default(),
        }
    }

    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Bytes>> {
        self.extents.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn insert(&self, id: Uuid, bytes: Bytes) {
        self.lock().insert(id, bytes);
    }

    pub fn get(&self, id: Uuid) -> Option<Bytes> {
        self.lock().get(&id).cloned()
    }

    /// The bytes stay in memory, and paid for, until the last download that uses them ends.
    pub fn remove(&self, id: Uuid) {
        self.lock().remove(&id);
    }

    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Charges the size of an in-memory database, and stops SQLite from growing it past the budget.
///
/// This runs around every action, and SQLite compiles a pragma anew each time, so it asks only
/// after rows have changed.
pub struct Metadata(Mutex<Charge>);

struct Charge {
    held: Reservation,
    /// Bytes per page, which never changes once the database has a table.
    page_size: Option<u64>,
    /// The page limit SQLite has now.
    max_pages: Option<u64>,
    /// The number of pages, and SQLite's count of changed rows when it was read. That count never
    /// goes down, not even when a transaction is rolled back.
    counted: Option<(u64, u64)>,
    /// The count of changed rows up to which everything is charged.
    settled: Option<u64>,
}

impl Charge {
    /// The pages in the database, and the bytes in each.
    fn pages(&mut self, db: &Connection) -> rusqlite::Result<(u64, u64)> {
        let size = match self.page_size {
            Some(size) => size,
            None => *self.page_size.insert(pragma(db, "page_size")?.max(512)),
        };
        let changes = db.total_changes();
        let pages = match self.counted {
            Some((at, pages)) if at == changes => pages,
            _ => self.count(db)?,
        };
        Ok((pages, size))
    }

    fn count(&mut self, db: &Connection) -> rusqlite::Result<u64> {
        let pages = pragma(db, "page_count")?;
        self.counted = Some((db.total_changes(), pages));
        Ok(pages)
    }
}

impl Metadata {
    pub fn new(budget: &Budget) -> Self {
        Self(Mutex::new(Charge {
            held: budget.empty(),
            page_size: None,
            max_pages: None,
            counted: None,
            settled: None,
        }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Charge> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Before an action: what the database may grow to. An action that needs more fails with
    /// `SQLITE_FULL` and changes nothing.
    pub fn bound(&self, db: &Connection) -> rusqlite::Result<()> {
        let mut charge = self.lock();
        let (pages, size) = charge.pages(db)?;
        let unpaid = FREE_METADATA.saturating_sub(pages * size);
        let grow = charge.held.budget.free().saturating_add(unpaid);
        let max_pages = (pages + grow / size).min(u64::from(u32::MAX) - 1);
        if charge.max_pages != Some(max_pages) {
            db.pragma_update(
                None,
                "max_page_count",
                i64::try_from(max_pages).unwrap_or(i64::MAX),
            )?;
            charge.max_pages = Some(max_pages);
        }
        Ok(())
    }

    /// After an action, whose changes are already committed: a failure here may not fail it. The
    /// next action tries again.
    pub fn settle(&self, db: &Connection) {
        if let Err(error) = self.try_settle(db) {
            tracing::warn!(%error, "could not give back unused metadata memory; trying again later");
        }
    }

    /// After the whole database was replaced, which SQLite doesn't count as changed rows.
    pub fn replaced(&self, db: &Connection) {
        let mut charge = self.lock();
        charge.counted = None;
        charge.settled = None;
        drop(charge);
        self.settle(db);
    }

    fn try_settle(&self, db: &Connection) -> rusqlite::Result<()> {
        let mut charge = self.lock();
        let changes = db.total_changes();
        if charge.settled == Some(changes) {
            return Ok(());
        }
        let (mut pages, size) = charge.pages(db)?;
        // SQLite keeps the pages of deleted rows. Once they are most of a large database, give the
        // memory back; doing it sooner would move pages around for little.
        if pages * size > FREE_METADATA {
            let unused = pragma(db, "freelist_count")?;
            if unused * size > FREE_METADATA && unused > pages / 2 {
                // Each step frees one page.
                let mut vacuum = db.prepare("PRAGMA incremental_vacuum")?;
                let mut freed = vacuum.query([])?;
                while freed.next()?.is_some() {}
                pages = charge.count(db)?;
            }
        }
        charge
            .held
            .resize((pages * size).saturating_sub(FREE_METADATA));
        charge.settled = Some(changes);
        Ok(())
    }
}

fn pragma(db: &Connection, name: &str) -> rusqlite::Result<u64> {
    db.pragma_query_value(None, name, |row| row.get::<_, i64>(0))
        .map(|value| u64::try_from(value).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_held_shares_one_limit_and_gives_it_back() {
        let budget = Budget::from(10);
        let blobs = Contents::new(budget.clone());
        let files = Contents::new(budget.clone());
        let id = Uuid::new_v4();
        blobs.insert(id, content(vec![1; 6], budget.reserve(6).unwrap()));
        assert!(files.budget().reserve(5).is_none(), "stored content counts");
        let upload = files.budget().reserve(4).unwrap();
        assert!(blobs.budget().reserve(1).is_none(), "uploads count");
        assert!(budget.reserve(u64::MAX).is_none());
        drop(upload);

        let download = blobs.get(id).unwrap().slice(2..4);
        blobs.remove(id);
        assert!(budget.reserve(5).is_none(), "a download still uses it");
        assert_eq!(download, [1, 1].as_slice());
        drop(download);
        assert!(budget.reserve(10).is_some());
    }

    #[test]
    fn metadata_is_charged_and_cannot_outgrow_the_budget() {
        let budget = Budget::from(8 << 20);
        let metadata = Metadata::new(&budget);
        let db = crate::sqlite::open_memory().unwrap();
        db.execute_batch("CREATE TABLE items (value BLOB)").unwrap();
        let add = |size: i64| {
            metadata.bound(&db).unwrap();
            let added = db.execute("INSERT INTO items VALUES (zeroblob(?1))", [size]);
            metadata.settle(&db);
            added
        };
        add(3 << 20).unwrap();
        assert!(budget.reserve(8 << 20).is_some(), "the first part is free");
        add(5 << 20).unwrap();
        assert!(budget.reserve(5 << 20).is_none(), "the rest is not");
        assert!(budget.reserve(3 << 20).is_some());
        let refused = add(5 << 20).unwrap_err();
        assert_eq!(
            refused.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DiskFull)
        );
        let content = budget.reserve(3 << 20).unwrap();
        assert!(add(2 << 20).is_err(), "content leaves less for metadata");
        drop(content);
        add(2 << 20).unwrap();
        metadata.bound(&db).unwrap();
        db.execute("DELETE FROM items", []).unwrap();
        metadata.settle(&db);
        assert!(budget.reserve(8 << 20).is_some(), "deleted rows give back");
        drop(metadata);
        assert!(budget.reserve(8 << 20).is_some());
    }

    /// What is remembered between actions must never differ from what SQLite would answer.
    #[test]
    fn the_page_limit_is_exact_whatever_happened_since_the_last_action() {
        let budget = Budget::from(4 << 20);
        let metadata = Metadata::new(&budget);
        let mut db = crate::sqlite::open_memory().unwrap();
        db.execute_batch("CREATE TABLE items (id INTEGER PRIMARY KEY, value BLOB)")
            .unwrap();
        let mut saved = crate::sqlite::open_memory().unwrap();
        let copy = |from: &Connection, to: &mut Connection| {
            rusqlite::backup::Backup::new(from, to)
                .and_then(|copy| copy.step(-1))
                .unwrap()
        };
        copy(&db, &mut saved);
        let mut content = Vec::new();
        let mut refused = false;
        let ask = |db: &Connection, name: &str| -> u64 {
            db.pragma_query_value(None, name, |row| row.get::<_, i64>(0))
                .unwrap()
                .try_into()
                .unwrap()
        };
        for step in 0..400_u32 {
            metadata.bound(&db).unwrap();
            let (pages, size) = (ask(&db, "page_count"), ask(&db, "page_size"));
            let grow = budget.free() + FREE_METADATA.saturating_sub(pages * size);
            let limit = ask(&db, "max_page_count");
            assert_eq!(limit, pages + grow / size, "step {step}");
            let value = [(step * 7919) % 300_000];
            let tx = db.transaction().unwrap();
            let added = tx.execute("INSERT INTO items (value) VALUES (zeroblob(?1))", value);
            refused |= added.is_err();
            match step % 45 {
                2 | 5 => _ = tx.rollback(),
                3 | 30 => drop(tx),
                44 => {
                    tx.execute("DELETE FROM items WHERE id % 3 <> 0", [])
                        .unwrap();
                    let _ = tx.commit();
                }
                // Running out of room may already have ended the transaction.
                _ => _ = tx.commit(),
            }
            metadata.settle(&db);
            let used = ask(&db, "page_count") * size;
            assert_eq!(
                metadata.lock().held.length,
                used.saturating_sub(FREE_METADATA)
            );
            // Between two actions: content comes and goes, and a checkpoint is taken or restored.
            match step % 40 {
                10 => content.extend(budget.reserve(1 << 20)),
                20 => content.clear(),
                30 if step % 80 == 30 => _ = copy(&db, &mut saved),
                30 => {
                    copy(&saved, &mut db);
                    metadata.replaced(&db);
                }
                _ => {}
            }
        }
        assert!(refused, "the limit was never reached");
    }
}
