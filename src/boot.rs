//! Starts the runtime Azuifer runs on (ADR-0082) through `azuniverse_runtime::boot` (ADR-0083).
//! `arty` owns execution with one async worker per core (`WorkersPolicy::all()`) and a shared
//! blocking pool of up to 512 threads, and every task, connection and blocking offload goes through
//! `azuifer_core::exec` onto them. A one-thread Tokio runtime (`azuifer-reactor`) is only the
//! passive socket and timer reactor: `arty_tokio` enters it on each worker so Tokio I/O and timers
//! wake `arty` tasks, until `microsoft/oxidizer` ships native `arty` network drivers.

use crate::error::Result;
use azuniverse_runtime::BootOptions;
use std::{
    future::Future,
    sync::{Arc, Condvar, Mutex, PoisonError},
};

/// `arty` starts one blocking thread and adds the next only when more than five jobs come on each.
/// Eight uploads would share two threads and wait for each other's disk writes, so this many are
/// started right away. More wait for work without using a core.
const BLOCKING_THREADS: usize = 32;

/// Counts a job when it starts, or when a runtime that stops early drops it unused.
struct Arrival(Arc<(Mutex<usize>, Condvar)>);

impl Drop for Arrival {
    fn drop(&mut self) {
        *self.0.0.lock().unwrap_or_else(PoisonError::into_inner) += 1;
        self.0.1.notify_all();
    }
}

/// Grows the blocking pool, which never shrinks, with jobs that end once enough have arrived.
fn start_blocking_threads() {
    let arrived = Arc::new((Mutex::new(0), Condvar::new()));
    for _ in 0..=5 * (BLOCKING_THREADS - 1) {
        let arrival = Arrival(arrived.clone());
        drop(azuifer_core::exec::spawn_blocking(move || {
            let arrived = arrival.0.clone();
            drop(arrival);
            let count = arrived.0.lock().unwrap_or_else(PoisonError::into_inner);
            drop(
                arrived
                    .1
                    .wait_while(count, |count| *count < BLOCKING_THREADS),
            );
        }));
    }
}

/// Runs the future that `factory` builds on an `arty` worker until it completes and returns its
/// output, with one worker per available core and the Seismograph monitor on only when `monitor`
/// is set. The future is built on the worker, so it need not be `Send`. When it completes, the
/// runtime stops: pending tasks are cancelled and started blocking work finishes first.
pub(crate) fn block_on<FF, F, R>(monitor: bool, factory: FF) -> Result<R>
where
    FF: FnOnce() -> F + Send,
    F: Future<Output = R>,
    R: Send + 'static,
{
    let options = BootOptions::new("azuifer").with_seismograph_monitor(monitor);
    azuniverse_runtime::boot::block_on_with(&options, |_| {
        start_blocking_threads();
        factory()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    fn thread_name() -> String {
        std::thread::current().name().unwrap_or_default().to_owned()
    }

    #[test]
    fn tasks_and_blocking_work_run_on_arty_with_the_tokio_reactor() {
        let (root, spawned, balanced, blocking, reactor_in_blocking) = block_on(false, || async {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            let spawned = azuifer_core::exec::spawn(async {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                thread_name()
            })
            .await
            .unwrap();
            let mut balanced = std::collections::BTreeSet::new();
            for _ in 0..8 {
                let worker = azuifer_core::exec::spawn_balanced(async { thread_name() });
                balanced.insert(worker.await.unwrap());
            }
            let (blocking, reactor) = azuifer_core::exec::spawn_blocking(|| {
                (thread_name(), tokio::runtime::Handle::try_current().is_ok())
            })
            .await
            .unwrap();
            (thread_name(), spawned, balanced, blocking, reactor)
        })
        .unwrap();
        assert!(root.starts_with("azuifer-async-"), "{root}");
        assert!(spawned.starts_with("azuifer-async-"), "{spawned}");
        assert!(
            balanced
                .iter()
                .all(|name| name.starts_with("azuifer-async-")),
            "{balanced:?}"
        );
        // One worker per core: balanced work must not collapse onto a single worker.
        if std::thread::available_parallelism().is_ok_and(|cores| cores.get() > 1) {
            assert!(balanced.len() > 1, "{balanced:?}");
        }
        assert!(blocking.starts_with("azuifer-blocking-"), "{blocking}");
        assert!(reactor_in_blocking);
    }

    #[test]
    fn requests_that_wait_for_the_disk_do_not_wait_for_each_other() {
        let waiting = Arc::new((Mutex::new(0), Condvar::new()));
        block_on(false, move || async move {
            let jobs: Vec<_> = (0..BLOCKING_THREADS)
                .map(|_| {
                    let waiting = waiting.clone();
                    azuifer_core::exec::spawn_blocking(move || {
                        let mut count = waiting.0.lock().unwrap();
                        *count += 1;
                        waiting.1.notify_all();
                        let limit = std::time::Duration::from_secs(20);
                        let all = waiting
                            .1
                            .wait_timeout_while(count, limit, |count| *count < BLOCKING_THREADS);
                        !all.unwrap().1.timed_out()
                    })
                })
                .collect();
            for job in jobs {
                assert!(job.await.unwrap(), "every job runs at the same time");
            }
        })
        .unwrap();
    }

    #[test]
    fn stopping_lets_started_blocking_work_finish() {
        let finished = Arc::new(AtomicBool::new(false));
        block_on(false, {
            let finished = finished.clone();
            move || async move {
                let (started, running) = tokio::sync::oneshot::channel();
                drop(azuifer_core::exec::spawn_blocking(move || {
                    let _ = started.send(());
                    std::thread::sleep(std::time::Duration::from_millis(50));
                    finished.store(true, Ordering::SeqCst);
                }));
                running.await.unwrap();
            }
        })
        .unwrap();
        assert!(finished.load(Ordering::SeqCst));
    }
}
