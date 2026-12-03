//! Starts the runtime Azuifer runs on (ADR-0078 Phase 1): an `arty` runtime whose worker enters a
//! Tokio context through `arty_tokio`, because the HTTP, TLS and signal stack still needs Tokio's
//! reactor. The Tokio runtime does the I/O and the worker drives the service future.

use crate::error::Result;
use arty::{
    runtime::{
        Runtime,
        policy::{MonitorPolicy, WorkersPolicy},
    },
    task::Context as TaskContext,
};
use arty_tokio::TokioCompatExt as _;
use ohno::IntoAppError as _;
use std::future::Future;

/// Runs the future that `factory` builds to completion and returns its output. The future is
/// built on the worker, so it need not be `Send`.
pub(crate) fn block_on<FF, F, R>(factory: FF) -> Result<R>
where
    FF: FnOnce(TaskContext) -> F + Send,
    F: Future<Output = R>,
    R: Send + 'static,
{
    let tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .into_app_err("could not start the I/O runtime")?;
    let runtime = Runtime::builder()
        .workers(WorkersPolicy::exactly(1))
        // An emulator must not open a diagnostics socket; Seismograph stays off.
        .monitor(MonitorPolicy::disabled())
        .tokio_compat_with(tokio.handle())
        .build()
        .into_app_err("could not start the runtime")?;
    let result = runtime
        .scheduler()
        .block_on(factory)
        .into_app_err("the runtime stopped before the server finished");
    // The server has already stopped; a failure to join idle workers changes nothing for the caller.
    let _ = runtime.stop();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_worker_can_use_tokio_timers_tasks_and_blocking_offload() {
        let sum = block_on(|_| async {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            let spawned = tokio::spawn(async { 20 }).await.unwrap();
            let blocking = azuifer_core::exec::spawn_blocking(|| 22).await.unwrap();
            spawned + blocking
        })
        .unwrap();
        assert_eq!(sum, 42);
    }
}
