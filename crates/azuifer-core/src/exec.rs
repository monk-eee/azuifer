//! The execution seam (ADR-0078 Phase 1, ADR-0082): how Azuifer spawns tasks, offloads blocking
//! work, waits with a deadline, bounds concurrency and streams files.
//!
//! Service crates call this module instead of naming a runtime, so they carry no direct `tokio`
//! dependency. On a worker of the `arty` runtime that `azuifer` boots, [`spawn`] keeps a task on
//! the calling worker, [`spawn_balanced`] spreads independent work such as connections across
//! every worker, and [`spawn_blocking`] runs on `arty`'s blocking pool. Outside `arty` (for example
//! under `#[tokio::test]`) the same calls fall back to the ambient Tokio runtime. Tokio stays the
//! socket and timer reactor, so the timer, semaphore and file adapters are its primitives.

use anyspawn::Spawner;
use arty::{
    core::ThreadAware as _,
    task::{Context, Scheduler},
};
use std::{
    cell::RefCell,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

pub use anyspawn::{JoinError, JoinHandle};
pub use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt},
    net::lookup_host,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, sleep, timeout, timeout_at},
};
pub use tokio_util::io::ReaderStream;

/// The `arty` scheduler bound to this thread and every worker of its runtime.
#[derive(Clone)]
struct Ambient {
    scheduler: Scheduler,
    workers: Arc<Workers>,
}

struct Workers {
    schedulers: Vec<Scheduler>,
    next: AtomicUsize,
}

impl Workers {
    fn next(&self) -> Option<&Scheduler> {
        let turn = self.next.fetch_add(1, Ordering::Relaxed);
        self.schedulers.get(turn % self.schedulers.len().max(1))
    }
}

thread_local! {
    static AMBIENT: RefCell<Option<Ambient>> = const { RefCell::new(None) };
}

fn ambient() -> Option<Ambient> {
    AMBIENT.with_borrow(Clone::clone)
}

/// Restores the previous ambient scheduler when dropped.
struct Entered(Option<Ambient>);

impl Drop for Entered {
    fn drop(&mut self) {
        let previous = self.0.take();
        AMBIENT.with_borrow_mut(|ambient| *ambient = previous);
    }
}

fn enter(ambient: Ambient) -> Entered {
    Entered(AMBIENT.with_borrow_mut(|current| current.replace(ambient)))
}

/// Binds every async worker of the `arty` runtime that `cx` runs on to this seam, so work spawned
/// on any of them stays on `arty`. Await it before starting work that spawns.
pub async fn install_arty(cx: &Context) -> Result<(), arty::task::JoinError> {
    let schedulers = cx
        .control()
        .workers()
        .map(|worker| {
            let mut scheduler = cx.scheduler().clone();
            scheduler.relocate(None, &worker);
            scheduler
        })
        .collect::<Vec<_>>();
    let workers = Arc::new(Workers {
        schedulers: schedulers.clone(),
        next: AtomicUsize::new(0),
    });
    let installs = schedulers
        .iter()
        .map(|scheduler| {
            let workers = workers.clone();
            scheduler.spawn(move |cx| {
                let ambient = Ambient {
                    scheduler: cx.scheduler().clone(),
                    workers,
                };
                AMBIENT.with_borrow_mut(|current| *current = Some(ambient));
                async {}
            })
        })
        .collect::<Vec<_>>();
    for install in installs {
        install.await?;
    }
    Ok(())
}

/// The spawner for work on the runtime that is current at the call: the calling `arty` worker,
/// or the ambient Tokio runtime outside `arty`.
pub fn spawner() -> Spawner {
    ambient().map_or_else(
        || Spawner::new_tokio(None),
        |ambient| Spawner::new_arty(ambient.scheduler),
    )
}

/// Runs `work` as a task on the calling worker. Dropping the handle lets it run to completion.
pub fn spawn<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> JoinHandle<T> {
    spawner().spawn(work)
}

/// Runs `work` as a task on the next `arty` worker in turn, so independent work such as accepted
/// connections spreads across cores. Outside `arty` it is [`spawn`].
pub fn spawn_balanced<T: Send + 'static>(
    work: impl Future<Output = T> + Send + 'static,
) -> JoinHandle<T> {
    match ambient()
        .as_ref()
        .and_then(|ambient| ambient.workers.next())
    {
        Some(scheduler) => Spawner::new_arty(scheduler.clone()).spawn(work),
        None => spawn(work),
    }
}

/// Runs blocking `work` (SQLite, the file system) off the async threads. On `arty`, the work runs
/// on its blocking pool with the caller's Tokio reactor and scheduler in scope, so it may still
/// spawn or use Tokio I/O.
pub fn spawn_blocking<T, F>(work: F) -> JoinHandle<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let Some(ambient) = ambient() else {
        return Spawner::new_tokio(None).spawn_blocking(work);
    };
    let reactor = tokio::runtime::Handle::try_current().ok();
    Spawner::new_arty(ambient.scheduler.clone()).spawn_blocking(move || {
        let _reactor = reactor.as_ref().map(tokio::runtime::Handle::enter);
        let _ambient = enter(ambient);
        work()
    })
}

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
