//! Writes log lines on a thread of their own, so that nobody waits for a slow terminal, a full disk or
//! a pipe that nobody reads.

use std::{
    backtrace::{Backtrace, BacktraceStatus},
    collections::VecDeque,
    io::{self, Write},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    time::Duration,
};
use tracing::{Level, Metadata};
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
/// How long lines are gathered after some were written. Waking a thread for every line would cost a busy
/// server a noticeable part of each request. An error, or a line after a quiet moment, doesn't wait.
const GATHER: Duration = Duration::from_millis(20);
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

#[derive(Default, Eq, PartialEq)]
enum Activity {
    #[default]
    Writing,
    /// Waits for more lines, but only for a moment.
    Gathering,
    /// Waits for the next line.
    Idle,
}

#[derive(Default)]
struct Queue {
    waiting: VecDeque<Entry>,
    bytes: usize,
    /// Entries ever queued and ever written, so that a flush knows what it waits for.
    queued: u64,
    written: u64,
    writer: Activity,
    /// How many threads wait in `flush`.
    flushing: usize,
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
    gather: Duration,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wake_writer(&self, mut queue: MutexGuard<'_, Queue>) {
        queue.writer = Activity::Writing;
        drop(queue);
        self.changed.notify_all();
    }
}

/// Ends the thread once nobody can log any more.
struct Handle(Arc<Shared>);

impl Drop for Handle {
    fn drop(&mut self) {
        let mut queue = self.0.lock();
        queue.closed = true;
        self.0.wake_writer(queue);
    }
}

#[derive(Clone)]
pub(crate) struct LogWriter {
    handle: Arc<Handle>,
    /// Whether these lines must not wait for others.
    urgent: bool,
}

impl LogWriter {
    pub(crate) fn start(
        output: impl Write + Send + 'static,
        format: LogFormat,
    ) -> io::Result<Self> {
        Self::with(output, format, WAITING_BYTES, GATHER)
    }

    fn with(
        output: impl Write + Send + 'static,
        format: LogFormat,
        limit: usize,
        gather: Duration,
    ) -> io::Result<Self> {
        let shared = Arc::new(Shared {
            queue: Mutex::default(),
            changed: Condvar::new(),
            limit,
            gather,
        });
        let handle = Handle(shared.clone());
        // Not part of the runtime, because it may block for ever.
        std::thread::Builder::new()
            .name("azuifer-log".into())
            .spawn(move || write_entries(output, format, &shared))?;
        Ok(Self {
            handle: Arc::new(handle),
            urgent: false,
        })
    }

    /// Reports panics here. Rust writes them straight to standard error, where a full pipe that
    /// nobody reads would hold up the panicking thread for ever, with every lock it has. Now it waits
    /// until the message is written, but not for long: the process may be about to end.
    pub(crate) fn catch_panics(&self) {
        let log = Self {
            urgent: true,
            ..self.clone()
        };
        std::panic::set_hook(Box::new(move |panic| {
            let thread = std::thread::current();
            let name = thread.name().unwrap_or("<unnamed>");
            let trace = Backtrace::capture();
            let text = match trace.status() {
                BacktraceStatus::Captured => format!("\nthread '{name}' {panic}\n{trace}\n"),
                _ => format!("\nthread '{name}' {panic}\n"),
            };
            let _ = log.clone().write_all(text.as_bytes());
            log.flush();
            // After these, Rust writes another line straight to standard error and then aborts.
            // There is no stable way to ask for them.
            if panic.payload().downcast_ref::<&str>().is_some_and(|text| {
                matches!(
                    *text,
                    "panic in a destructor during cleanup"
                        | "panic in a function that cannot unwind"
                )
            }) {
                std::process::abort();
            }
        }));
    }

    /// Waits until everything logged so far is written, but not for long.
    pub(crate) fn flush(&self) {
        let shared = &self.handle.0;
        let mut queue = shared.lock();
        let last = queue.queued;
        if queue.written == last {
            return;
        }
        queue.flushing += 1;
        shared.wake_writer(queue);
        let (mut queue, _) = shared
            .changed
            .wait_timeout_while(shared.lock(), FLUSH_LIMIT, |queue| queue.written < last)
            .unwrap_or_else(PoisonError::into_inner);
        queue.flushing -= 1;
    }
}

fn write_entries(mut output: impl Write, format: LogFormat, shared: &Shared) {
    let mut queue = shared.lock();
    loop {
        if queue.waiting.is_empty() {
            if queue.closed {
                return;
            }
            queue.writer = Activity::Idle;
            queue = shared
                .changed
                .wait_while(queue, |queue| queue.writer == Activity::Idle)
                .unwrap_or_else(PoisonError::into_inner);
        }
        while let Some(entry) = queue.waiting.pop_front() {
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
            if queue.flushing > 0 {
                shared.changed.notify_all();
            }
        }
        if !queue.closed {
            queue.writer = Activity::Gathering;
            (queue, _) = shared
                .changed
                .wait_timeout_while(queue, shared.gather, |queue| {
                    queue.writer == Activity::Gathering
                })
                .unwrap_or_else(PoisonError::into_inner);
            queue.writer = Activity::Writing;
        }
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
        let shared = &self.handle.0;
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
        let wake = match queue.writer {
            Activity::Writing => false,
            _ if self.urgent => true,
            // Early enough that a burst drops nothing.
            Activity::Gathering => queue.bytes > shared.limit / 2,
            Activity::Idle => true,
        };
        if wake {
            shared.wake_writer(queue);
        }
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

    /// An error may be the last thing this process says.
    fn make_writer_for(&self, event: &Metadata<'_>) -> Self {
        Self {
            urgent: *event.level() == Level::ERROR,
            ..self.clone()
        }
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
        start_gathering(wait, limit, GATHER)
    }

    fn start_gathering(
        wait: impl FnMut() + Send + 'static,
        limit: usize,
        gather: Duration,
    ) -> (LogWriter, impl Fn() -> String) {
        let written = Arc::new(Mutex::new(Vec::new()));
        let output = Output {
            wait,
            written: written.clone(),
        };
        let log = LogWriter::with(output, LogFormat::Text, limit, gather).unwrap();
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

    fn soon(condition: impl Fn() -> bool) {
        let started = Instant::now();
        while !condition() {
            assert!(started.elapsed() < Duration::from_secs(30));
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn only_the_first_line_a_flush_a_filling_queue_and_the_end_wake_the_writer() {
        let hour = Duration::from_secs(3600);
        let (mut log, read) = start_gathering(|| {}, room_for(8), hour);
        log.write_all(line(0).as_bytes()).unwrap();
        soon(|| read() == line(0));
        // Once this returns, the writer gathers.
        log.flush();
        log.write_all(line(1).as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(read(), line(0));
        log.flush();
        assert_eq!(read(), line(0) + &line(1));

        for number in 2..7 {
            log.write_all(line(number).as_bytes()).unwrap();
        }
        soon(|| read().ends_with(&line(6)));
        log.flush();
        log.write_all(line(7).as_bytes()).unwrap();
        drop(log);
        soon(|| read() == (0..8).map(line).collect::<String>());
    }

    #[test]
    fn an_error_is_written_at_once_with_the_lines_before_it() {
        let (log, read) = start_gathering(|| {}, WAITING_BYTES, Duration::from_secs(3600));
        let subscriber = tracing_subscriber::fmt()
            .with_writer(log.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!("first");
            soon(|| read().contains("first"));
            log.flush();
            tracing::info!("second");
            std::thread::sleep(Duration::from_millis(50));
            assert!(!read().contains("second"), "{}", read());
            tracing::error!("third");
            soon(|| read().ends_with("third\n"));
        });
        assert!(read().contains("second"), "{}", read());
    }

    #[test]
    fn gathered_lines_are_written_without_another_line_or_a_flush() {
        let (mut log, read) = start(|| {}, WAITING_BYTES);
        for number in 0..3 {
            log.write_all(line(number).as_bytes()).unwrap();
            soon(|| read().ends_with(&line(number)));
        }
    }

    #[test]
    fn a_panic_waits_for_nobody_who_does_not_read_and_is_reported_otherwise() {
        const CHILD: &str = "AZUIFER_PANIC_CHILD";
        const NAME: &str = "log_writer::tests::a_panic_waits_for_nobody_who_does_not_read_and_is_reported_otherwise";
        if let Some(mode) = std::env::var_os(CHILD) {
            let mut log = LogWriter::start(io::stderr(), LogFormat::Text).unwrap();
            log.catch_panics();
            // Unread, more than the pipe holds. Read, only what is surely written within the
            // flush limit: 20,000 lines may not be, and then the panic is rightly given up on.
            let lines = if mode == "unread" { 20_000 } else { 3 };
            for number in 0..lines {
                log.write_all(line(number).as_bytes()).unwrap();
            }
            let worker = std::thread::spawn(|| panic!("the last words"));
            assert!(worker.join().is_err());
            std::process::exit(7);
        }
        let start = |mode| {
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env(CHILD, mode)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut unread = start("unread");
        let started = Instant::now();
        let status = loop {
            if let Some(status) = unread.try_wait().unwrap() {
                break status;
            }
            if started.elapsed() > Duration::from_secs(60) {
                unread.kill().unwrap();
                panic!("the panic waited for a pipe that nobody reads");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(7));

        let read = start("read").wait_with_output().unwrap();
        assert_eq!(read.status.code(), Some(7));
        let text = String::from_utf8_lossy(&read.stderr);
        assert_eq!(text.matches("the last words").count(), 1, "{text}");
        assert!(
            text.starts_with(&(0..3).map(line).collect::<String>()),
            "{text}"
        );
    }
}
