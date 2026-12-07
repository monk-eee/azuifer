//! The execution seam (ADR-0078 Phase 1, ADR-0082, ADR-0083): how Azuifer spawns tasks, offloads
//! blocking work, waits with a deadline, bounds concurrency and streams files.
//!
//! Service crates call this module instead of naming a runtime, so they carry no direct `tokio`
//! dependency. The spawning seam is `azuniverse_runtime::exec`, the one implementation that
//! `crate::boot`'s `arty` runtime registers its workers with: on a worker, [`spawn`] keeps a task
//! on the calling worker, [`spawn_balanced`] spreads independent work such as connections across
//! every worker, and [`spawn_blocking`] runs on `arty`'s blocking pool. Outside `arty` (for example
//! under `#[tokio::test]`) the same calls fall back to the ambient Tokio runtime. Tokio stays the
//! socket and timer reactor, so the timer, semaphore and file adapters are its primitives.

pub use azuniverse_runtime::exec::{
    JoinError, JoinHandle, install_arty, spawn, spawn_balanced, spawn_blocking, spawner,
};
pub use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt},
    net::lookup_host,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, sleep, timeout, timeout_at},
};
pub use tokio_util::io::ReaderStream;

#[cfg(test)]
mod tests {
    use super::*;
    use arty::runtime::{
        Runtime,
        policy::{MonitorPolicy, WorkersPolicy},
    };
    use std::{collections::BTreeSet, time::Duration};

    fn thread_name() -> String {
        std::thread::current().name().unwrap_or_default().to_owned()
    }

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

    #[test]
    fn installed_arty_workers_run_spawned_balanced_and_blocking_work() {
        let runtime = Runtime::builder()
            .name("exec-test")
            .workers(WorkersPolicy::exactly(2))
            .monitor(MonitorPolicy::disabled())
            .build()
            .unwrap();
        let (spawned, balanced, blocking, nested) = runtime
            .scheduler()
            .block_on(async |cx| {
                install_arty(&cx).await.unwrap();
                let spawned = spawn(async { thread_name() }).await.unwrap();
                let mut balanced = BTreeSet::new();
                for _ in 0..4 {
                    balanced.insert(spawn_balanced(async { thread_name() }).await.unwrap());
                }
                let blocking = spawn_blocking(thread_name).await.unwrap();
                let nested = spawn_blocking(|| spawn(async { thread_name() }))
                    .await
                    .unwrap()
                    .await
                    .unwrap();
                (spawned, balanced, blocking, nested)
            })
            .unwrap();
        runtime.stop().unwrap();
        assert!(spawned.starts_with("exec-test-async-"), "{spawned}");
        assert_eq!(balanced.len(), 2, "{balanced:?}");
        assert!(
            balanced
                .iter()
                .all(|name| name.starts_with("exec-test-async-"))
        );
        assert!(blocking.starts_with("exec-test-blocking-"), "{blocking}");
        assert!(nested.starts_with("exec-test-async-"), "{nested}");
    }
}
