"""Throwaway: rules for sharing the disk, chosen at start through the environment."""
from pathlib import Path
import sys

core = Path(sys.argv[1], "crates/azuifer-core/src")


def change(path, *pairs):
    text = path.read_text(encoding="utf-8")
    for old, new in pairs:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


(core / "durable.rs").write_text('''#![allow(clippy::all, missing_docs)]
use rusqlite::Transaction;
use std::fs::File;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Condvar, LazyLock, Mutex, MutexGuard};

fn setting(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}
pub static STEP: LazyLock<usize> = LazyLock::new(|| setting("STEP", 2) << 20);
static ROW: LazyLock<usize> = LazyLock::new(|| setting("ROW", 16));
static LOOK_AHEAD: LazyLock<bool> = LazyLock::new(|| setting("AHEAD", 0) == 1);
/// Linux: small flushes overlap each other, but not large ones.
static APART: LazyLock<bool> = LazyLock::new(|| setting("APART", 0) == 1);

#[derive(Clone, Copy, PartialEq)]
enum Size { Small, Large }
#[derive(Default)]
struct State { small: usize, large: bool, small_waiting: usize, large_waiting: usize, row: usize }
static STATE: Mutex<State> = Mutex::new(State { small: 0, large: false, small_waiting: 0, large_waiting: 0, row: 0 });
static SMALL: Condvar = Condvar::new();
static LARGE: Condvar = Condvar::new();
static COMING: AtomicUsize = AtomicUsize::new(0);

/// Someone waits for a store, and will probably commit.
pub fn coming() { COMING.fetch_add(1, SeqCst); }
pub fn arrived() {
    if COMING.fetch_sub(1, SeqCst) == 1 && *LOOK_AHEAD {
        wake(STATE.lock().unwrap());
    }
}

impl State {
    fn due(&self) -> bool { self.large_waiting > 0 && self.row >= *ROW }
    fn is_next(&self, size: Size) -> bool {
        match size {
            Size::Small => !self.large && !self.due() && (!cfg!(windows) || self.small == 0),
            Size::Large => !self.large && self.small == 0
                && (self.due() || self.small_waiting == 0 && !(*LOOK_AHEAD && COMING.load(SeqCst) > 0)),
        }
    }
}

fn wake(state: MutexGuard<'_, State>) {
    let large = state.large_waiting > 0 && state.is_next(Size::Large);
    let small = state.small_waiting > 0 && state.is_next(Size::Small);
    drop(state);
    if large { LARGE.notify_one(); }
    else if small { if cfg!(windows) { SMALL.notify_one() } else { SMALL.notify_all() } }
}

struct Turn(Option<Size>);
impl Drop for Turn {
    fn drop(&mut self) {
        let Some(size) = self.0 else { return };
        let mut state = STATE.lock().unwrap();
        match size { Size::Small => state.small -= 1, Size::Large => state.large = false }
        wake(state);
    }
}

fn turn(size: Size) -> Turn {
    if size == Size::Small && !cfg!(windows) && !*APART {
        // Never waits, but a large one gets its turn after so many.
        let mut state = STATE.lock().unwrap();
        state.row = if state.large_waiting > 0 { state.row + 1 } else { 0 };
        if state.due() { wake(state); }
        return Turn(None);
    }
    let mut state = STATE.lock().unwrap();
    match size {
        Size::Small => {
            state.small_waiting += 1;
            state = SMALL.wait_while(state, |s| !s.is_next(size)).unwrap();
            state.small_waiting -= 1;
            state.small += 1;
            state.row = if state.large_waiting > 0 { state.row + 1 } else { 0 };
        }
        Size::Large => {
            state.large_waiting += 1;
            state = LARGE.wait_while(state, |s| !s.is_next(size)).unwrap();
            state.large_waiting -= 1;
            state.large = true;
            state.row = 0;
        }
    }
    Turn(Some(size))
}

pub fn sync_file(file: &File) -> io::Result<()> {
    let _turn = turn(if file.metadata()?.len() > *STEP as u64 { Size::Large } else { Size::Small });
    file.sync_all()
}
pub fn sync_step(file: &File) -> io::Result<()> {
    let _turn = turn(Size::Large);
    file.sync_data()
}
pub fn commit(transaction: Transaction<'_>) -> rusqlite::Result<()> {
    let _turn = turn(Size::Small);
    transaction.commit()
}
''', encoding="utf-8")
change(core / "receive.rs", ("self.unsynced >= STEP", "self.unsynced >= *STEP"))
change(core / "runtime_metrics.rs",
    ("                blocked();\n                let guard = mutex.lock();",
     "                blocked();\n                crate::durable::coming();\n                let guard = mutex.lock();\n                crate::durable::arrived();"))
