//! What happens to a store after a panic in the middle of an operation.
//!
//! The runtime fails the request and keeps running, so the store has to be put right: later requests
//! would otherwise be refused until someone restarts Azuifer. If it can't be put right, the process
//! stops and says why.

use crate::{
    exec,
    runtime_metrics::{self, Failure, Store},
};
use rusqlite::Connection;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Ends the process with `reason`, because it can't put its state right while it runs.
///
/// The runtime stops after a panic in any task (ADR-0082), so this needs no way back to the server.
/// If Azuifer ever survives panics in single requests (Azuniverse's ADR-0019), this has to stay
/// outside of them, as a task of its own.
pub fn stop(reason: String) {
    tracing::error!(reason, "stopping");
    drop(exec::spawn(
        async move { panic!("Azuifer stops: {reason}") },
    ));
}

/// What a store keeps behind its lock.
pub trait Guarded {
    /// Undoes what a panicked operation had not committed. Unwinding has already dropped its
    /// `Transaction`, so there is rarely anything left to do.
    fn roll_back(&self) -> rusqlite::Result<()>;
}

impl Guarded for Connection {
    fn roll_back(&self) -> rusqlite::Result<()> {
        if self.is_autocommit() {
            return Ok(());
        }
        self.execute_batch("ROLLBACK")
    }
}

/// Takes over from an operation that panicked while it held `mutex`. What it had not committed is
/// gone, as after a crash.
///
/// # Panics
///
/// If that fails: a write in the transaction that is still open would be reported as saved and then
/// disappear. The process is stopping by then.
pub(crate) fn take_over<'a, T: Guarded>(
    store: Store,
    mutex: &'a Mutex<T>,
    poisoned: PoisonError<MutexGuard<'a, T>>,
) -> MutexGuard<'a, T> {
    let guard = poisoned.into_inner();
    runtime_metrics::failure(store, Failure::Panic);
    let store = store.name();
    if let Err(error) = guard.roll_back() {
        stop(format!(
            "an operation on the {store} store panicked and could not be rolled back: {error}"
        ));
        panic!("the {store} store can't be used any more");
    }
    mutex.clear_poison();
    tracing::error!(
        store,
        "an operation panicked and was rolled back; the store carries on"
    );
    guard
}
