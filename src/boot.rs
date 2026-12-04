//! Starts the runtime Azuifer runs on (ADR-0082). `arty` owns execution with one async worker per
//! core, and every task, connection and blocking offload goes through `azuifer_core::exec` onto
//! those workers and `arty`'s blocking pool. A one-thread Tokio runtime is only the passive socket
//! and timer reactor: `arty_tokio` enters it on each worker so Tokio I/O and timers wake `arty`
//! tasks, until `microsoft/oxidizer` ships native `arty` network drivers.

use crate::error::Result;
use arty::runtime::{
    Runtime,
    policy::{BlockingPoolPolicy, MonitorPolicy, WorkersPolicy},
};
use arty_tokio::TokioCompatExt as _;
use ohno::IntoAppError as _;
use std::future::Future;

/// Tokio's default blocking-thread limit, kept so offloaded SQLite and file work has the same
/// concurrency it had before `arty` ran it.
const BLOCKING_THREADS: usize = 512;

/// The Seismograph monitor policy: an emulator opens no diagnostics socket unless profiling asks.
fn monitor_policy(monitor: bool) -> MonitorPolicy {
    if monitor {
        MonitorPolicy::enabled()
    } else {
        MonitorPolicy::disabled()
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
    let reactor = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name("azuifer-reactor")
        .enable_all()
        .build()
        .into_app_err("could not start the I/O reactor")?;
    let runtime = Runtime::builder()
        .name("azuifer")
        .workers(WorkersPolicy::all())
        .blocking_pool(BlockingPoolPolicy::shared().max(BLOCKING_THREADS))
        .monitor(monitor_policy(monitor))
        .tokio_compat_with(reactor.handle())
        .build()
        .into_app_err("could not start the runtime")?;
    let result = runtime.scheduler().block_on(move |cx| async move {
        azuifer_core::exec::install_arty(&cx).await?;
        Ok::<_, arty::task::JoinError>(factory().await)
    });
    // The workers stop before the reactor their tasks registered with is dropped. The server has
    // already stopped; a failure to join idle workers changes nothing for the caller.
    let _ = runtime.stop();
    drop(reactor);
    result
        .into_app_err("the runtime stopped before the server finished")?
        .into_app_err("could not register the runtime workers")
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
        let (root, spawned, blocking, reactor_in_blocking) = block_on(false, || async {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            let spawned = azuifer_core::exec::spawn(async {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                thread_name()
            })
            .await
            .unwrap();
            let (blocking, reactor) = azuifer_core::exec::spawn_blocking(|| {
                (thread_name(), tokio::runtime::Handle::try_current().is_ok())
            })
            .await
            .unwrap();
            (thread_name(), spawned, blocking, reactor)
        })
        .unwrap();
        assert!(root.starts_with("azuifer-async-"), "{root}");
        assert!(spawned.starts_with("azuifer-async-"), "{spawned}");
        assert!(blocking.starts_with("azuifer-blocking-"), "{blocking}");
        assert!(reactor_in_blocking);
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
