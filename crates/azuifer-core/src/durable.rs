//! Waiting until data is on the disk.
//!
//! On Windows only one flush runs at a time. Each one also writes what the rest of the volume has
//! pending, so they get in each other's way: on a hosted runner one thread flushes about 3,000 small
//! files a second, two threads together 600 and eight 350. Taking turns keeps the 3,000. SQLite
//! flushes in every commit, so commits take their turn too. On Linux small flushes that overlap are
//! the faster ones, so only large ones take turns there.
//!
//! A large flush keeps the disk busy, and everything else waits for it. Large uploads therefore
//! flush every [`STEP`], one at a time, and small flushes go first. That includes one that is about to
//! come: a commit takes its turn while it holds its store's lock, so the next commit still waits for
//! that lock ([`Coming`]). Without this, a large flush would go between any two commits. Whoever waits
//! for a lock may only want to read, so this lasts for [`PAUSE`] after a small flush, not longer.
//!
//! macOS keeps large steps without turns. There a flush also empties the drive's own cache, which can
//! take many milliseconds however little there is to write, so small steps could slow an upload down.
//!
//! Lock a store before taking a turn, never the other way round, and don't take a second turn while
//! holding one. A large flush waits for others, so never start one while holding a store's lock: use
//! [`sync_file_first`] there.

use rusqlite::Transaction;
use std::{
    fs::File,
    io,
    sync::{Condvar, Mutex, MutexGuard, PoisonError},
    time::{Duration, Instant},
};

/// How much of an upload may wait for the disk. Whatever is larger counts as a large flush.
pub const STEP: usize = if cfg!(target_vendor = "apple") {
    64 << 20
} else {
    2 << 20
};
/// So many small flushes may go before a large one that waits, or it might wait for ever.
const SMALL_IN_A_ROW: usize = 16;
/// Small flushes may go first for this long. It matters on slow disks, where 16 take longer.
const LIMIT: Duration = Duration::from_millis(50);
/// How long after a small flush the next one may still come. Usually it takes well under 1 ms.
const PAUSE: Duration = Duration::from_millis(5);

static TURNS: Turns = Turns::new(cfg!(windows), PAUSE, LIMIT);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Size {
    Small,
    Large,
}

struct Turns {
    /// Otherwise small flushes overlap everything, and are only counted.
    small_takes_turns: bool,
    pause: Duration,
    limit: Duration,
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
    small_running: usize,
    /// When the last small flush ended.
    small_ended: Option<Instant>,
    /// Small ones since the last large one, while a large one waited.
    small_in_a_row: usize,
    /// Since when large ones let small ones go first.
    large_since: Option<Instant>,
    /// Small ones have gone first for long enough. A large one is awake or woken when this is set.
    large_is_next: bool,
}

/// Whether a large flush may start.
enum Large {
    Now,
    /// Unless something changes before that.
    After(Duration),
    /// Someone else has the turn, or goes first, and wakes it.
    WhenWoken,
}

impl State {
    /// What is left of `limit` for small flushes to go first.
    fn small_may_go_for(&self, limit: Duration) -> Option<Duration> {
        let waited = self
            .large_since
            .map_or(Duration::ZERO, |since| since.elapsed());
        let left = limit.checked_sub(waited).filter(|left| !left.is_zero());
        left.filter(|_| self.small_in_a_row < SMALL_IN_A_ROW && !self.large_is_next)
    }

    fn large(&self, turns: &Turns) -> Large {
        if self.taken {
            return Large::WhenWoken;
        }
        let Some(left) = self.small_may_go_for(turns.limit) else {
            return Large::Now;
        };
        if self.small_waiting > 0 {
            return Large::WhenWoken;
        }
        if self.coming == 0 {
            return Large::Now;
        }
        if self.small_running > 0 {
            return Large::After(left);
        }
        let ended = self.small_ended.map(|ended| ended.elapsed());
        match ended.and_then(|ended| turns.pause.checked_sub(ended)) {
            Some(pause) if !pause.is_zero() => Large::After(pause.min(left)),
            _ => Large::Now,
        }
    }
}

impl Turns {
    const fn new(small_takes_turns: bool, pause: Duration, limit: Duration) -> Self {
        Self {
            small_takes_turns,
            pause,
            limit,
            state: Mutex::new(State {
                taken: false,
                small_waiting: 0,
                large_waiting: 0,
                coming: 0,
                small_running: 0,
                small_ended: None,
                small_in_a_row: 0,
                large_since: None,
                large_is_next: false,
            }),
            small: Condvar::new(),
            large: Condvar::new(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn take(&self, size: Size) -> Turn<'_> {
        match size {
            Size::Small => self.take_small(),
            Size::Large => self.take_large(),
        }
        Turn(self, size)
    }

    fn take_small(&self) {
        let mut state = self.state();
        if self.small_takes_turns {
            state.small_waiting += 1;
            state = self
                .small
                .wait_while(state, |state| state.taken || state.large_is_next)
                .unwrap_or_else(PoisonError::into_inner);
            state.small_waiting -= 1;
            state.taken = true;
        }
        state.small_running += 1;
        if state.large_waiting > 0 {
            state.small_in_a_row += 1;
        }
        if !self.small_takes_turns {
            self.wake_next(state);
        }
    }

    fn take_large(&self) {
        let mut state = self.state();
        if state.large_waiting == 0 {
            state.large_since = Some(Instant::now());
        }
        state.large_waiting += 1;
        loop {
            state = match state.large(self) {
                Large::Now => break,
                Large::After(left) => {
                    let woken = self.large.wait_timeout(state, left);
                    woken.unwrap_or_else(PoisonError::into_inner).0
                }
                Large::WhenWoken => {
                    let woken = self.large.wait(state);
                    woken.unwrap_or_else(PoisonError::into_inner)
                }
            };
        }
        state.large_waiting -= 1;
        state.taken = true;
        state.small_in_a_row = 0;
        state.large_is_next = false;
    }

    /// Wakes a large flush also when it has to wait a little longer, so that it knows how long.
    fn wake_next(&self, mut state: MutexGuard<'_, State>) {
        let large = state.large_waiting > 0 && !matches!(state.large(self), Large::WhenWoken);
        if large && state.small_may_go_for(self.limit).is_none() {
            state.large_is_next = true;
        }
        drop(state);
        if large {
            self.large.notify_one();
        } else {
            self.small.notify_one();
        }
    }

    fn coming(&self) -> Coming<'_> {
        self.state().coming += 1;
        Coming(self)
    }
}

struct Turn<'a>(&'a Turns, Size);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let Self(turns, size) = *self;
        let mut state = turns.state();
        if size == Size::Small {
            state.small_running -= 1;
            state.small_ended = Some(Instant::now());
        } else {
            state.large_since = Some(Instant::now());
        }
        if size == Size::Large || turns.small_takes_turns {
            state.taken = false;
        }
        turns.wake_next(state);
    }
}

/// Lasts while an operation waits for its store.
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
    (!cfg!(target_vendor = "apple")).then(|| TURNS.take(size))
}

/// Returns once the content and the metadata of `file` are on the disk. Don't call this while holding
/// a store's lock.
pub fn sync_file(file: &File) -> io::Result<()> {
    let size = if file.metadata()?.len() > STEP as u64 {
        Size::Large
    } else {
        Size::Small
    };
    let _turn = turn(size);
    file.sync_all()
}

/// Like [`sync_file`], but goes before large flushes whatever the size, because others wait for the
/// lock that the caller holds.
pub fn sync_file_first(file: &File) -> io::Result<()> {
    let _turn = turn(Size::Small);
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

    const LONG: Duration = Duration::from_secs(3600);

    fn until(condition: impl Fn() -> bool) {
        while !condition() {
            thread::yield_now();
        }
    }

    #[test]
    fn small_flushes_go_first_but_a_large_one_gets_its_turn() {
        let turns = Turns::new(true, LONG, LONG);
        let order = Mutex::new(Vec::new());
        let small = SMALL_IN_A_ROW + 4;
        thread::scope(|scope| {
            let first = turns.take(Size::Large);
            let (turns, seen) = (&turns, &order);
            let start = |size| {
                scope.spawn(move || {
                    let _turn = turns.take(size);
                    seen.lock().unwrap().push(size);
                });
            };
            start(Size::Large);
            until(|| turns.state().large_waiting == 1);
            for count in 1..=small {
                start(Size::Small);
                until(|| turns.state().small_waiting == count);
            }
            drop(first);
        });
        let order = order.into_inner().unwrap();
        assert_eq!(order.len(), small + 1);
        let large = order.iter().position(|size| *size == Size::Large);
        assert_eq!(large, Some(SMALL_IN_A_ROW));
    }

    #[test]
    fn small_flushes_that_overlap_never_wait_and_still_let_a_large_one_go() {
        let turns = Turns::new(false, LONG, LONG);
        let _coming = turns.coming();
        drop(turns.take(Size::Small));
        thread::scope(|scope| {
            let large = scope.spawn(|| drop(turns.take(Size::Large)));
            until(|| turns.state().large_waiting == 1);
            for _ in 1..SMALL_IN_A_ROW {
                drop(turns.take(Size::Small));
            }
            thread::sleep(Duration::from_millis(20));
            assert!(!large.is_finished());
            let _running = turns.take(Size::Small);
            large.join().unwrap();
        });
    }

    #[test]
    fn a_large_flush_waits_for_the_next_small_one_but_not_for_long() {
        for small_takes_turns in [true, false] {
            let turns = Turns::new(small_takes_turns, Duration::from_millis(200), LONG);
            let coming = turns.coming();
            drop(turns.take(Size::Small));
            let started = Instant::now();
            drop(turns.take(Size::Large));
            assert!(started.elapsed() > Duration::from_millis(150));

            // Nobody is coming any more, so there is nothing to wait for.
            drop(turns.take(Size::Small));
            thread::scope(|scope| {
                let large = scope.spawn(|| drop(turns.take(Size::Large)));
                until(|| turns.state().large_waiting == 1 || large.is_finished());
                drop(coming);
                large.join().unwrap();
            });
            assert!(started.elapsed() < Duration::from_secs(10));
        }
    }

    #[test]
    fn small_flushes_go_first_only_for_a_while() {
        for small_takes_turns in [true, false] {
            let limit = Duration::from_millis(200);
            let turns = Turns::new(small_takes_turns, LONG, limit);
            let _coming = turns.coming();
            drop(turns.take(Size::Small));
            let _running = (!small_takes_turns).then(|| turns.take(Size::Small));
            let started = Instant::now();
            drop(turns.take(Size::Large));
            let waited = started.elapsed();
            assert!(waited > limit / 2 && waited < 50 * limit, "{waited:?}");
        }
    }

    /// Readers wait for a store's lock too, but never flush.
    #[test]
    fn readers_do_not_hold_up_large_flushes() {
        for small_takes_turns in [true, false] {
            let turns = Turns::new(small_takes_turns, LONG, LONG);
            let _readers = [turns.coming(), turns.coming(), turns.coming()];
            for _ in 0..1000 {
                drop(turns.take(Size::Large));
            }
        }
    }

    #[test]
    fn every_large_flush_gets_a_turn_among_writers_and_readers() {
        for small_takes_turns in [true, false] {
            let turns = Turns::new(small_takes_turns, PAUSE, LIMIT);
            let store = Mutex::new(());
            let stop = std::sync::atomic::AtomicBool::new(false);
            thread::scope(|scope| {
                for flushes in [true, true, true, false, false, false] {
                    let (turns, store, stop) = (&turns, &store, &stop);
                    scope.spawn(move || {
                        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                            let coming = turns.coming();
                            let _held = store.lock().unwrap();
                            drop(coming);
                            if flushes {
                                drop(turns.take(Size::Small));
                            }
                        }
                    });
                }
                let large: Vec<_> = (0..4)
                    .map(|_| scope.spawn(|| (0..100).for_each(|_| drop(turns.take(Size::Large)))))
                    .collect();
                for thread in large {
                    thread.join().unwrap();
                }
                stop.store(true, std::sync::atomic::Ordering::Relaxed);
            });
        }
    }
}
