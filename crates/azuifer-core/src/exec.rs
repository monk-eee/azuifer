//! The execution seam (ADR-0078 Phase 1): how Azuifer spawns tasks, offloads blocking work, waits
//! with a deadline, bounds concurrency and streams files.
//!
//! Service crates call this module instead of naming a runtime, so they carry no direct `tokio`
//! dependency. Task spawning goes through [`anyspawn::Spawner`]; the timer, semaphore and file
//! adapters are the Tokio primitives the HTTP stack already requires, kept in one place so a
//! native `arty` replacement changes this file rather than every service.

use anyspawn::Spawner;
use std::future::Future;

pub use anyspawn::{JoinError, JoinHandle};
pub use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt},
    net::lookup_host,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, sleep, timeout, timeout_at},
};
pub use tokio_util::io::ReaderStream;

/// The spawner for work on the runtime that is current at the call.
pub fn spawner() -> Spawner {
    Spawner::new_tokio(None)
}

/// Runs `work` as a task. Dropping the handle lets it run to completion.
pub fn spawn<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> JoinHandle<T> {
    spawner().spawn(work)
}

/// Runs blocking `work` (SQLite, the file system) off the async threads.
pub fn spawn_blocking<T, F>(work: F) -> JoinHandle<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    spawner().spawn_blocking(work)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn blocking_work_returns_its_value_and_a_panic_becomes_an_error() {
        assert_eq!(spawn_blocking(|| 6 * 7).await.unwrap(), 42);
        let failed = spawn_blocking(|| -> u8 { panic!("expected by the test") }).await;
        assert!(failed.unwrap_err().is_panic());
    }

    #[tokio::test]
    async fn a_dropped_handle_leaves_the_task_running() {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        drop(spawn(async move {
            sleep(Duration::from_millis(20)).await;
            let _ = sender.send(7);
        }));
        assert_eq!(receiver.await.unwrap(), 7);
    }
}
