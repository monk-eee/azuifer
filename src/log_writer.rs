//! Writes log lines on a thread of their own, so that nobody waits for a slow terminal, a full disk or
//! a pipe that nobody reads.

use std::{
    io::{self, Write},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, SyncSender, TrySendError, sync_channel},
    },
    time::Duration,
};
use tracing_subscriber::fmt::{
    MakeWriter,
    format::Writer,
    time::{FormatTime as _, SystemTime},
};

use crate::telemetry::LogFormat;

/// Lines that may wait: about half a megabyte of request log, enough for a burst while the reader is
/// merely slow. When it is full, new lines are dropped and counted.
const WAITING_LINES: usize = 1024;
/// How long a stopping server waits for the last lines to be written.
const FLUSH_LIMIT: Duration = Duration::from_secs(1);

enum Message {
    Line(Vec<u8>),
    Flush(SyncSender<()>),
}

#[derive(Clone)]
pub(crate) struct LogWriter {
    queue: SyncSender<Message>,
    dropped: Arc<AtomicU64>,
}

impl LogWriter {
    pub(crate) fn start(
        output: impl Write + Send + 'static,
        format: LogFormat,
    ) -> io::Result<Self> {
        Self::with_capacity(output, format, WAITING_LINES)
    }

    fn with_capacity(
        output: impl Write + Send + 'static,
        format: LogFormat,
        lines: usize,
    ) -> io::Result<Self> {
        let (queue, waiting) = sync_channel(lines);
        let dropped = Arc::new(AtomicU64::new(0));
        let count = dropped.clone();
        // Not part of the runtime: it ends when the last sender is gone, and may block for ever.
        std::thread::Builder::new()
            .name("azuifer-log".into())
            .spawn(move || write_lines(output, format, &waiting, &count))?;
        Ok(Self { queue, dropped })
    }

    /// Waits until everything logged so far is written, but not for long.
    pub(crate) fn flush(&self) {
        let (done, written) = sync_channel(1);
        // A full queue means that nobody is reading, so waiting would not help either.
        if self.queue.try_send(Message::Flush(done)).is_ok() {
            let _ = written.recv_timeout(FLUSH_LIMIT);
        }
    }
}

fn write_lines(
    mut output: impl Write,
    format: LogFormat,
    waiting: &Receiver<Message>,
    dropped: &AtomicU64,
) {
    for message in waiting {
        // Nothing useful can be done about a failed write: this is where errors are reported.
        match message {
            Message::Line(line) => {
                let _ = output.write_all(&line);
            }
            Message::Flush(done) => {
                let _ = output.flush();
                let _ = done.try_send(());
            }
        }
        let lost = dropped.swap(0, Ordering::Relaxed);
        if lost > 0 {
            let _ = output.write_all(notice(lost, format).as_bytes());
        }
    }
}

/// The line that stands in for the dropped ones, in the format of the others.
fn notice(lost: u64, format: LogFormat) -> String {
    let mut time = String::new();
    let _ = SystemTime.format_time(&mut Writer::new(&mut time));
    let text =
        format!("dropped {lost} log lines because the log was not read or written fast enough");
    match format {
        LogFormat::Json => format!(
            "{{\"timestamp\":\"{time}\",\"level\":\"WARN\",\"fields\":{{\"message\":\"{text}\"}},\"target\":\"azuifer\"}}\n"
        ),
        LogFormat::Text => format!("{time}  WARN azuifer: {text}\n"),
    }
}

impl Write for LogWriter {
    /// `tracing-subscriber` hands over one whole line at a time.
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        if let Err(TrySendError::Full(_)) = self.queue.try_send(Message::Line(line.to_vec())) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, mpsc};

    /// Blocks each write until the test lets it through.
    struct Blocked {
        permits: Receiver<()>,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Blocked {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            let _ = self.permits.recv();
            self.written.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_blocked_output_drops_lines_without_blocking_and_says_how_many() {
        let (permit, permits) = mpsc::channel();
        let written = Arc::new(Mutex::new(Vec::new()));
        let output = Blocked {
            permits,
            written: written.clone(),
        };
        let mut log = LogWriter::with_capacity(output, LogFormat::Text, 4).unwrap();
        for line in 0..100 {
            log.write_all(format!("line {line}\n").as_bytes()).unwrap();
        }
        // From here on every write succeeds at once.
        drop(permit);
        let read = || String::from_utf8(written.lock().unwrap().clone()).unwrap();
        while !read().contains("dropped") {
            std::thread::yield_now();
        }
        log.write_all(b"later\n").unwrap();
        log.flush();
        let text = read();
        let kept = text
            .lines()
            .filter(|line| line.starts_with("line "))
            .count();
        // The writer may have taken one line before the queue filled up.
        assert!((4..=5).contains(&kept), "{text}");
        assert!(
            text.starts_with("line 0\n") && text.contains("\nline 1\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!("dropped {} log lines", 100 - kept)),
            "{text}"
        );
        assert!(text.ends_with("later\n"), "{text}");
    }
}
