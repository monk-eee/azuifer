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
pub fn stop(reason: String) {
    tracing::error!(reason, "stopping");
    drop(exec::spawn(
        async move { panic!("Azuifer stops: {reason}") },
    ));
}

/// What a store keeps behind its lock.
pub trait Guarded {
    fn connection(&self) -> &Connection;
}

impl Guarded for Connection {
    fn connection(&self) -> &Connection {
        self
    }
}

/// Takes over from an operation that panicked while it held `mutex`. What it had not committed is
/// gone, as after a crash: unwinding has already dropped its transaction.
pub(crate) fn take_over<'a, T: Guarded>(
    store: Store,
    mutex: &'a Mutex<T>,
    poisoned: PoisonError<MutexGuard<'a, T>>,
) -> MutexGuard<'a, T> {
    let guard = poisoned.into_inner();
    mutex.clear_poison();
    runtime_metrics::failure(store, Failure::Panic);
    let store = store.name();
    let db = guard.connection();
    if !db.is_autocommit()
        && let Err(error) = db.execute_batch("ROLLBACK")
    {
        stop(format!(
            "an operation on the {store} store panicked and could not be rolled back: {error}"
        ));
    } else {
        tracing::error!(
            store,
            "an operation panicked and was rolled back; the store carries on"
        );
    }
    guard
}
