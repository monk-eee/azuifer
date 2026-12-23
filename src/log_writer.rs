//! Writes log lines on a thread of their own, so that nobody waits for a slow terminal, a full disk or
//! a pipe that nobody reads.

use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tracing_subscriber::fmt::{
    MakeWriter,
    format::Writer,
    time::{FormatTime as _, SystemTime},
};

use crate::telemetry::LogFormat;

/// What may wait: a burst of a few thousand requests while the reader is merely slow. When it is full,
/// lines are dropped and counted until half of it is written, so that a slow reader gets a few long
/// gaps rather than a warning after every line.
const WAITING_BYTES: usize = 1 << 20;
/// How long a stopping server waits for the last lines to be written.
const FLUSH_LIMIT: Duration = Duration::from_secs(1);

enum Entry {
    Line(Vec<u8>),
    /// Stands where the dropped lines would have been.
    Dropped {
        since: String,
        lines: u64,
    },
}

impl Entry {
    fn cost(&self) -> usize {
        let text = match self {
            Self::Line(line) => line.len(),
            Self::Dropped { since, .. } => since.len(),
        };
        text + size_of::<Self>()
    }
}

#[derive(Default)]
struct Queue {
    waiting: VecDeque<Entry>,
    bytes: usize,
    /// Entries ever queued and ever written, so that a flush knows what it waits for.
    queued: u64,
    written: u64,
    closed: bool,
}

impl Queue {
    fn push(&mut self, entry: Entry) {
        self.bytes += entry.cost();
        self.queued += 1;
        self.waiting.push_back(entry);
    }
}

struct Shared {
    queue: Mutex<Queue>,
    changed: Condvar,
    limit: usize,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Ends the thread once nobody can log any more.
struct Handle(Arc<Shared>);

impl Drop for Handle {
    fn drop(&mut self) {
        self.0.lock().closed = true;
        self.0.changed.notify_all();
    }
}

#[derive(Clone)]
pub(crate) struct LogWriter(Arc<Handle>);

impl LogWriter {
    pub(crate) fn start(
        output: impl Write + Send + 'static,
        format: LogFormat,
    ) -> io::Result<Self> {
        Self::with_limit(output, format, WAITING_BYTES)
    }

    fn with_limit(
        output: impl Write + Send + 'static,
        format: LogFormat,
        limit: usize,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            queue: Mutex::default(),
            changed: Condvar::new(),
            limit,
        });
        let handle = Handle(shared.clone());
        // Not part of the runtime, because it may block for ever.
        std::thread::Builder::new()
            .name("azuifer-log".into())
            .spawn(move || write_entries(output, format, &shared))?;
        Ok(Self(Arc::new(handle)))
    }

    /// Waits until everything logged so far is written, but not for long.
    pub(crate) fn flush(&self) {
        let shared = &self.0.0;
        let queue = shared.lock();
        let last = queue.queued;
        let _ = shared
            .changed
            .wait_timeout_while(queue, FLUSH_LIMIT, |queue| queue.written < last);
    }
}

fn write_entries(mut output: impl Write, format: LogFormat, shared: &Shared) {
    let mut queue = shared.lock();
    loop {
        let Some(entry) = queue.waiting.pop_front() else {
            if queue.closed {
                return;
            }
            queue = shared
                .changed
                .wait(queue)
                .unwrap_or_else(PoisonError::into_inner);
            continue;
        };
        queue.bytes -= entry.cost();
        drop(queue);
        let text = match entry {
            Entry::Line(line) => line,
            Entry::Dropped { since, lines } => notice(&since, lines, format).into_bytes(),
        };
        // Nothing useful can be done about a failed write: this is where errors are reported.
        let _ = output.write_all(&text).and_then(|()| output.flush());
        queue = shared.lock();
        queue.written += 1;
        shared.changed.notify_all();
    }
}

/// The line that stands in for the dropped ones, in the format of the others.
fn notice(since: &str, lines: u64, format: LogFormat) -> String {
    let text =
        format!("dropped {lines} log lines because the log was not read or written fast enough");
    match format {
        LogFormat::Json => format!(
            "{{\"timestamp\":\"{since}\",\"level\":\"WARN\",\"fields\":{{\"message\":\"{text}\"}},\"target\":\"azuifer\"}}\n"
        ),
        LogFormat::Text => format!("{since}  WARN azuifer: {text}\n"),
    }
}

impl Write for LogWriter {
    /// `tracing-subscriber` hands over one whole line at a time.
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        let shared = &self.0.0;
        let entry = Entry::Line(line.to_vec());
        let mut queue = shared.lock();
        let room = queue.waiting.is_empty() || queue.bytes + entry.cost() <= shared.limit;
        let half_empty = queue.bytes <= shared.limit / 2;
        match queue.waiting.back_mut() {
            Some(Entry::Dropped { lines, .. }) if !(room && half_empty) => *lines += 1,
            _ if room => queue.push(entry),
            _ => {
                let mut since = String::new();
                let _ = SystemTime.format_time(&mut Writer::new(&mut since));
                queue.push(Entry::Dropped { since, lines: 1 });
            }
        }
        drop(queue);
        shared.changed.notify_all();
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl MakeWriter<'_> for LogWriter {
    type Writer = Self;

    fn make_writer(&self) -> Self {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{Receiver, channel};
    use std::time::Instant;

    /// Holds up every write until `wait` returns.
    struct Output<W> {
        wait: W,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl<W: FnMut()> Write for Output<W> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            (self.wait)();
            self.written.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn start(
        wait: impl FnMut() + Send + 'static,
        limit: usize,
    ) -> (LogWriter, impl Fn() -> String) {
        let written = Arc::new(Mutex::new(Vec::new()));
        let output = Output {
            wait,
            written: written.clone(),
        };
        let log = LogWriter::with_limit(output, LogFormat::Text, limit).unwrap();
        (log, move || {
            String::from_utf8(written.lock().unwrap().clone()).unwrap()
        })
    }

    fn until_released(permits: Receiver<()>) -> impl FnMut() + Send {
        move || {
            let _ = permits.recv();
        }
    }

    fn line(number: usize) -> String {
        format!("line {number:04}\n")
    }

    /// Lines of this size that fit into `count` lines' worth of waiting bytes.
    fn room_for(count: usize) -> usize {
        count * Entry::Line(line(0).into_bytes()).cost()
    }

    /// The numbers of the lines that were kept, and what the notices add up to.
    fn kept_and_dropped(text: &str) -> (Vec<usize>, usize) {
        let kept = text
            .lines()
            .filter_map(|line| line.strip_prefix("line ")?.parse().ok())
            .collect();
        let dropped = text
            .lines()
            .filter_map(|line| {
                line.split_once("dropped ")?
                    .1
                    .split(' ')
                    .next()?
                    .parse::<usize>()
                    .ok()
            })
            .sum::<usize>();
        (kept, dropped)
    }

    #[test]
    fn a_blocked_output_drops_lines_without_blocking_and_says_so_where_they_are_missing() {
        let (permit, permits) = channel();
        let (mut log, read) = start(until_released(permits), room_for(4));
        for number in 0..100 {
            log.write_all(line(number).as_bytes()).unwrap();
        }
        // From here on every write succeeds at once.
        drop(permit);
        log.flush();
        log.write_all(b"later\n").unwrap();
        log.flush();
        let text = read();
        let (kept, dropped) = kept_and_dropped(&text);
        // The writer may have taken one line before the queue filled up.
        assert!((4..=5).contains(&kept.len()), "{text}");
        assert_eq!(kept, (0..kept.len()).collect::<Vec<_>>(), "{text}");
        assert_eq!(dropped, 100 - kept.len(), "{text}");
        let lines: Vec<_> = text.lines().collect();
        assert!(
            lines[kept.len()].contains("WARN azuifer: dropped"),
            "{text}"
        );
        assert_eq!(lines[kept.len() + 1..], ["later"], "{text}");
    }

    #[test]
    fn a_flush_writes_a_full_queue_to_a_slow_output() {
        let slow = || std::thread::sleep(Duration::from_millis(2));
        let (mut log, read) = start(slow, room_for(20));
        for number in 0..100 {
            log.write_all(line(number).as_bytes()).unwrap();
        }
        log.flush();
        let text = read();
        let (kept, dropped) = kept_and_dropped(&text);
        assert!(kept.len() >= 20, "{text}");
        assert!(dropped > 0, "{text}");
        assert_eq!(kept.len() + dropped, 100, "{text}");
    }

    #[test]
    fn a_flush_gives_up_on_a_blocked_output() {
        let (_permit, permits) = channel();
        let (mut log, read) = start(until_released(permits), room_for(4));
        for number in 0..10 {
            log.write_all(line(number).as_bytes()).unwrap();
        }
        let started = Instant::now();
        log.flush();
        assert!(started.elapsed() >= FLUSH_LIMIT);
        assert!(started.elapsed() < 5 * FLUSH_LIMIT);
        assert_eq!(read(), "");
    }

    #[test]
    fn long_lines_take_the_room_of_many_short_ones() {
        let (permit, permits) = channel();
        let (mut log, read) = start(until_released(permits), 1000);
        // One line is always taken, however long.
        for size in [2000, 600, 600, 600] {
            log.write_all(format!("{}\n", "x".repeat(size)).as_bytes())
                .unwrap();
        }
        drop(permit);
        log.flush();
        let text = read();
        assert!(text.starts_with(&"x".repeat(2000)), "{text}");
        let (_, dropped) = kept_and_dropped(&text);
        let kept = text.lines().filter(|line| line.starts_with('x')).count();
        assert!(dropped >= 2, "{text}");
        assert_eq!(kept + dropped, 4, "{text}");
    }
}
