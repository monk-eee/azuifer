//! Waiting until data is on the disk.
//!
//! On Windows only one flush runs at a time. Each one also writes what the rest of the volume has
//! pending, so they get in each other's way: on a hosted runner one thread flushes about 3,000 small
//! files a second, two threads together 600 and eight 350. Taking turns keeps the 3,000. SQLite
//! flushes in every commit, so commits take their turn too. On Linux small flushes that overlap are
//! the faster ones, so only large ones take turns there.
//!
//! A large flush keeps the disk busy, and everything else waits for it. Large uploads therefore
//! flush every [`STEP`], and small flushes go before large ones that wait.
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
const SMALL_IN_A_ROW: usize = 16;

static TURNS: Turns = Turns::new();

#[derive(Clone, Copy, Eq, PartialEq)]
enum Size {
    Small,
    Large,
}

struct Turns {
    state: Mutex<State>,
    /// Apart, so that a turn wakes only the one that is next. Hundreds may wait.
    small: Condvar,
    large: Condvar,
}

struct State {
    taken: bool,
    small_waiting: usize,
    large_waiting: usize,
    /// Small ones since the last large one, while a large one waited.
    small_in_a_row: usize,
}

impl State {
    fn is_next(&self, size: Size) -> bool {
        let large_is_due = self.large_waiting > 0 && self.small_in_a_row >= SMALL_IN_A_ROW;
        !self.taken
            && match size {
                Size::Small => !large_is_due,
                Size::Large => self.small_waiting == 0 || large_is_due,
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
    const fn new() -> Self {
        Self {
            state: Mutex::new(State {
                taken: false,
                small_waiting: 0,
                large_waiting: 0,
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

    fn take(&self, size: Size) -> Turn<'_> {
        let mut state = self.state();
        *state.waiting(size) += 1;
        state = self
            .queue(size)
            .wait_while(state, |state| !state.is_next(size))
            .unwrap_or_else(PoisonError::into_inner);
        *state.waiting(size) -= 1;
        state.taken = true;
        state.small_in_a_row = match size {
            Size::Small if state.large_waiting > 0 => state.small_in_a_row + 1,
            _ => 0,
        };
        Turn(self)
    }
}

struct Turn<'a>(&'a Turns);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.taken = false;
        let next = if state.is_next(Size::Large) {
            Size::Large
        } else {
            Size::Small
        };
        drop(state);
        self.0.queue(next).notify_one();
    }
}

fn turn(size: Size) -> Option<Turn<'static>> {
    let takes_turns = cfg!(windows) || size == Size::Large && !cfg!(target_vendor = "apple");
    takes_turns.then(|| TURNS.take(size))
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
    use std::thread;

    #[test]
    fn small_flushes_go_first_but_a_large_one_gets_its_turn() {
        let turns = Turns::new();
        let order = Mutex::new(Vec::new());
        let small = SMALL_IN_A_ROW + 4;
        let (turns, seen) = (&turns, &order);
        thread::scope(|scope| {
            let first = turns.take(Size::Large);
            let wait_for = |size, count| {
                scope.spawn(move || {
                    let _turn = turns.take(size);
                    seen.lock().unwrap().push(size == Size::Small);
                });
                while *turns.state().waiting(size) < count {
                    thread::yield_now();
                }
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
}
