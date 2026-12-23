//! Waiting until data is on the disk.
//!
//! On Windows only one flush runs at a time. Each one also writes what the rest of the volume has
//! pending, so they get in each other's way: on a hosted runner one thread flushes about 3,000 small
//! files a second, two threads together 600 and eight 350. Taking turns keeps the 3,000. SQLite
//! flushes in every commit, so commits take their turn too. On Linux flushes that overlap are the
//! faster ones, and nothing waits here.
//!
//! Lock a store before taking a turn, never the other way round, and don't take a second turn while
//! holding one. A long flush keeps everyone waiting, so large uploads flush in small steps.

use rusqlite::Transaction;
use std::{
    fs::File,
    io,
    sync::{Mutex, MutexGuard, PoisonError},
};

fn turn() -> Option<MutexGuard<'static, ()>> {
    static TURN: Mutex<()> = Mutex::new(());
    cfg!(windows).then(|| TURN.lock().unwrap_or_else(PoisonError::into_inner))
}

/// Returns once the content and the metadata of `file` are on the disk.
pub fn sync_file(file: &File) -> io::Result<()> {
    let _turn = turn();
    file.sync_all()
}

/// Returns once the content of `file` so far is on the disk.
pub fn sync_data(file: &File) -> io::Result<()> {
    let _turn = turn();
    file.sync_data()
}

/// Commits, which with a database on disk returns once the change is there.
pub fn commit(transaction: Transaction<'_>) -> rusqlite::Result<()> {
    let _turn = turn();
    transaction.commit()
}
