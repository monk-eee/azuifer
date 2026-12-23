"""Throwaway: times what a small write waits for, and tries two rules for large flushes."""
from pathlib import Path
import sys

core = Path(sys.argv[1], "crates/azuifer-core/src")


def change(path, *pairs):
    text = path.read_text(encoding="utf-8")
    for old, new in pairs:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


change(core / "lib.rs", ("pub mod prng;", "pub mod prng;\npub mod probe;"))
(core / "probe.rs").write_text('''#![allow(clippy::all, missing_docs)]
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

static SEEN: Mutex<BTreeMap<&'static str, Vec<f64>>> = Mutex::new(BTreeMap::new());

pub fn setting(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

pub fn record(label: &'static str, time: Duration) {
    static WRITER: OnceLock<()> = OnceLock::new();
    WRITER.get_or_init(|| {
        if let Some(path) = std::env::var_os("PROBE_OUT") {
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_millis(250));
                let mut text = String::new();
                for (label, values) in SEEN.lock().unwrap_or_else(|e| e.into_inner()).iter() {
                    let mut values = values.clone();
                    values.sort_by(f64::total_cmp);
                    let at = |share: f64| values[((values.len() as f64 * share) as usize).min(values.len() - 1)];
                    text += &format!("{label}|{}|{}|{}\\n", values.len(), at(0.5), at(0.99));
                }
                let _ = std::fs::write(&path, text);
            });
        }
    });
    SEEN.lock().unwrap_or_else(|e| e.into_inner()).entry(label).or_default().push(time.as_secs_f64() * 1000.0);
}
''', encoding="utf-8")
(core / "durable.rs").write_text('''#![allow(clippy::all, missing_docs)]
use crate::probe::{record, setting};
use rusqlite::Transaction;
use std::fs::File;
use std::io;
use std::sync::{Condvar, LazyLock, Mutex};
use std::time::Instant;

#[derive(Default)]
struct State { busy: bool, small: usize }
static STATE: Mutex<State> = Mutex::new(State { busy: false, small: 0 });
static CHANGED: Condvar = Condvar::new();
static PRIORITY: LazyLock<bool> = LazyLock::new(|| setting("PRIORITY", 0) == 1);

struct Turn(bool);
impl Drop for Turn {
    fn drop(&mut self) {
        if self.0 {
            STATE.lock().unwrap().busy = false;
            CHANGED.notify_all();
        }
    }
}

/// With PRIORITY, large flushes take turns on Linux too.
fn turn(small: bool) -> Turn {
    if !cfg!(windows) && (small || !*PRIORITY) {
        return Turn(false);
    }
    let mut state = STATE.lock().unwrap();
    if small {
        state.small += 1;
        state = CHANGED.wait_while(state, |s| s.busy).unwrap();
        state.small -= 1;
    } else {
        state = CHANGED.wait_while(state, |s| s.busy || *PRIORITY && s.small > 0).unwrap();
    }
    state.busy = true;
    Turn(true)
}

fn timed<T>(small: bool, wait: &'static str, flush: &'static str, work: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let _turn = turn(small);
    record(wait, started.elapsed());
    let started = Instant::now();
    let done = work();
    record(flush, started.elapsed());
    done
}

pub fn sync_file(file: &File) -> io::Result<()> {
    if file.metadata()?.len() > 1 << 20 {
        timed(false, "large: turn", "large: flush", || file.sync_all())
    } else {
        timed(true, "small file: turn", "small file: flush", || file.sync_all())
    }
}

pub fn sync_data(file: &File) -> io::Result<()> {
    timed(false, "large: turn", "large: flush", || file.sync_data())
}

pub fn commit(transaction: Transaction<'_>) -> rusqlite::Result<()> {
    timed(true, "commit: turn", "commit: flush", || transaction.commit())
}
''', encoding="utf-8")
change(core / "receive.rs",
    ("const UNSYNCED: usize = if cfg!(windows) { 8 << 20 } else { 64 << 20 };",
     "static UNSYNCED: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| crate::probe::setting(\"STEP\", if cfg!(windows) { 8 } else { 64 }) << 20);"),
    ("self.unsynced >= UNSYNCED", "self.unsynced >= *UNSYNCED"))
change(core / "exec.rs",
    ("spawn, spawn_balanced, spawn_blocking, spawner,", "spawn, spawn_balanced, spawner,"),
    ("pub use tokio::{", '''pub fn spawn_blocking<T: Send + 'static, F: FnOnce() -> T + Send + 'static>(work: F) -> JoinHandle<T> {
    let queued = std::time::Instant::now();
    azuniverse_runtime::exec::spawn_blocking(move || {
        crate::probe::record("any job: thread", queued.elapsed());
        work()
    })
}
pub use tokio::{'''))
change(core / "runtime_metrics.rs", ("    RUNTIME.locks[store as usize].acquire(mutex, || {})\n}",
    '''    let started = Instant::now();
    let guard = RUNTIME.locks[store as usize].acquire(mutex, || {});
    crate::probe::record("store lock", started.elapsed());
    guard
}'''))
change(Path(sys.argv[1], "crates/azuifer-blob/src/store/upload.rs"),
    ("        File::open(directory)?.sync_all()?;\n    }\n    Ok(())", '''        let started = std::time::Instant::now();
        File::open(directory)?.sync_all()?;
        azuifer_core::probe::record("directory: flush", started.elapsed());
    }
    Ok(())'''))
