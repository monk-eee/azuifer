//! Waiting until data is on the disk.
//!
//! On Windows only one flush runs at a time. Each one also writes what the rest of the volume has
//! pending, so they get in each other's way: on a hosted runner one thread flushes about 3,000 small
//! files a second, two threads together 600 and eight 350. Taking turns keeps the 3,000. SQLite
//! flushes in every commit, so commits take their turn too. On Linux small flushes that overlap are
//! the faster ones, so only large ones take turns there.
//!
//! A large flush keeps the disk busy, and everything else waits for it. Large uploads therefore
//! flush every [`STEP`], one at a time, and small flushes go first. That includes the ones about to
//! come: a commit takes its turn while it holds its store's lock, so the next commit still waits for
//! that lock ([`Coming`]). Without this, a large flush would go between any two commits.
//!
//! macOS keeps large steps without turns. There a flush also empties the drive's own cache, which can
//! take many milliseconds however little there is to write, so small steps could slow an upload down.
//!
//! Lock a store before taking a turn, never the other way round, and don't take a second turn while
//! holding one.

use rusqlite::Transaction;
use std::{
    fs::File,
    io,
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
};

/// How much of an upload may wait for the disk. Whatever is larger counts as a large flush.
pub const STEP: usize = if cfg!(target_vendor = "apple") {
    64 << 20
} else {
    2 << 20
};
/// So many small flushes may go before a large one that waits, or it might wait for ever.
const SMALL_IN_A_ROW: usize = 32;

static TURNS: Turns = Turns::new(cfg!(windows));

#[derive(Clone, Copy, Eq, PartialEq)]
enum Size {
    Small,
    Large,
}

struct Turns {
    /// Otherwise small flushes overlap everything, and are only counted.
    small_takes_turns: bool,
    state: Mutex<State>,
    /// Apart, so that a turn wakes only the one that is next. Hundreds may wait.
    small: Condvar,
    large: Condvar,
}

struct State {
    taken: bool,
    small_waiting: usize,
    large_waiting: usize,
    /// Operations that wait for a store and may commit next.
    coming: usize,
    /// Small ones since the last large one, while a large one waited.
    small_in_a_row: usize,
}

impl State {
    fn large_is_due(&self) -> bool {
        self.large_waiting > 0 && self.small_in_a_row >= SMALL_IN_A_ROW
    }

    fn is_next(&self, size: Size) -> bool {
        !self.taken
            && match size {
                Size::Small => !self.large_is_due(),
                Size::Large => self.large_is_due() || self.small_waiting + self.coming == 0,
            }
    }

    fn waiting(&mut self, size: Size) -> &mut usize {
        match size {
            Size::Small => &mut self.small_waiting,
            Size::Large => &mut self.large_waiting,
        }
    }
}

impl Turns {
    const fn new(small_takes_turns: bool) -> Self {
        Self {
            small_takes_turns,
            state: Mutex::new(State {
                taken: false,
                small_waiting: 0,
                large_waiting: 0,
                coming: 0,
                small_in_a_row: 0,
            }),
            small: Condvar::new(),
            large: Condvar::new(),
        }
    }

    fn queue(&self, size: Size) -> &Condvar {
        match size {
            Size::Small => &self.small,
            Size::Large => &self.large,
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&self, size: Size) -> Option<Turn<'_>> {
        let mut state = self.state();
        let waits = size == Size::Large || self.small_takes_turns;
        if waits {
            *state.waiting(size) += 1;
            state = self
                .queue(size)
                .wait_while(state, |state| !state.is_next(size))
                .unwrap_or_else(PoisonError::into_inner);
            *state.waiting(size) -= 1;
            state.taken = true;
        }
        state.small_in_a_row = match size {
            Size::Small if state.large_waiting > 0 => state.small_in_a_row + 1,
            _ => 0,
        };
        if waits {
            return Some(Turn(self));
        }
        self.wake_next(state);
        None
    }

    fn wake_next(&self, state: MutexGuard<'_, State>) {
        let next = if state.large_waiting > 0 && state.is_next(Size::Large) {
            &self.large
        } else {
            &self.small
        };
        drop(state);
        next.notify_one();
    }

    fn coming(&self) -> Coming<'_> {
        self.state().coming += 1;
        Coming(self)
    }
}

struct Turn<'a>(&'a Turns);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.taken = false;
        self.0.wake_next(state);
    }
}

/// Lasts while an operation waits for its store. Large flushes let it go first.
pub(crate) struct Coming<'a>(&'a Turns);

impl Coming<'_> {
    pub(crate) fn new() -> Self {
        TURNS.coming()
    }
}

impl Drop for Coming<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.coming -= 1;
        self.0.wake_next(state);
    }
}

fn turn(size: Size) -> Option<Turn<'static>> {
    if cfg!(target_vendor = "apple") {
        return None;
    }
    TURNS.take(size)
}

/// Returns once the content and the metadata of `file` are on the disk.
pub fn sync_file(file: &File) -> io::Result<()> {
    let size = if file.metadata()?.len() > STEP as u64 {
        Size::Large
    } else {
        Size::Small
    };
    let _turn = turn(size);
    file.sync_all()
}

/// Returns once the content of a large `file` so far is on the disk.
pub fn sync_step(file: &File) -> io::Result<()> {
    let _turn = turn(Size::Large);
    file.sync_data()
}

/// Commits, which with a database on disk returns once the change is there.
pub fn commit(transaction: Transaction<'_>) -> rusqlite::Result<()> {
    let _turn = turn(Size::Small);
    transaction.commit()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};

    fn until(condition: impl Fn() -> bool) {
        while !condition() {
            thread::yield_now();
        }
    }

    #[test]
    fn small_flushes_go_first_but_a_large_one_gets_its_turn() {
        let turns = Turns::new(true);
        let order = Mutex::new(Vec::new());
        let small = SMALL_IN_A_ROW + 4;
        thread::scope(|scope| {
            let first = turns.take(Size::Large);
            let (turns, seen) = (&turns, &order);
            let wait_for = |size, count| {
                scope.spawn(move || {
                    let _turn = turns.take(size);
                    seen.lock().unwrap().push(size == Size::Small);
                });
                until(|| *turns.state().waiting(size) == count);
            };
            wait_for(Size::Large, 1);
            for count in 1..=small {
                wait_for(Size::Small, count);
            }
            drop(first);
        });
        let order = order.into_inner().unwrap();
        assert_eq!(order.len(), small + 1);
        assert_eq!(order.iter().position(|small| !small), Some(SMALL_IN_A_ROW));
    }

    #[test]
    fn small_flushes_that_overlap_never_wait_and_still_let_a_large_one_go() {
        let turns = Turns::new(false);
        let coming = turns.coming();
        thread::scope(|scope| {
            let large = scope.spawn(|| drop(turns.take(Size::Large)));
            until(|| turns.state().large_waiting == 1);
            for _ in 1..SMALL_IN_A_ROW {
                assert!(turns.take(Size::Small).is_none());
            }
            thread::sleep(Duration::from_millis(20));
            assert!(!large.is_finished());
            turns.take(Size::Small);
            large.join().unwrap();
        });
        drop(coming);
    }

    #[test]
    fn a_large_flush_waits_for_whoever_waits_for_a_store() {
        let turns = Turns::new(true);
        let coming = [turns.coming(), turns.coming()];
        thread::scope(|scope| {
            let large = scope.spawn(|| drop(turns.take(Size::Large)));
            until(|| turns.state().large_waiting == 1);
            let [first, second] = coming;
            drop(first);
            drop(turns.take(Size::Small));
            thread::sleep(Duration::from_millis(20));
            assert!(!large.is_finished());
            drop(second);
            large.join().unwrap();
        });
    }
}
