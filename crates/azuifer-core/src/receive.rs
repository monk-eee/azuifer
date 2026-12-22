//! Receiving request bodies: the idle timeout, and writing and hashing a body of any size with
//! the same small amount of memory (ADR-0084).

use crate::{checksum::Hasher, exec};
use axum::body::{Body, BodyDataStream, Bytes};
use futures_util::StreamExt as _;
use md5::{Digest as _, Md5};
use std::{
    fs::File,
    io,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

/// How much of a body is handed to the blocking pool at once. One batch is written while the next
/// arrives, so a transfer holds at most two, whatever its size.
const BATCH: usize = 1 << 20;
/// A client may send tiny chunks; each still costs a slot, so a batch is also cut by count.
const BATCH_CHUNKS: usize = 1024;
/// How far a body may run ahead of the disk. Without it the operating system keeps a whole upload in
/// its cache and the final sync writes it all, which takes twice as long and delays the answer.
const UNSYNCED: usize = 64 << 20;
/// Below this, handing MD5 to a second thread costs more than it saves.
const SPLIT: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyError {
    /// Nothing arrived for the whole idle timeout.
    Idle,
    /// The client disconnected or broke the framing.
    Broken,
    /// More bytes arrived than the caller accepts.
    TooLarge,
}

/// A request body that fails only when the client goes quiet. The clock restarts with every chunk
/// and never runs while Azuifer itself is busy, so a transfer that still moves is never cut off.
pub struct Incoming {
    data: BodyDataStream,
    idle: Duration,
}

impl Incoming {
    pub fn new(body: Body, idle: Duration) -> Self {
        Self {
            data: body.into_data_stream(),
            idle,
        }
    }

    pub async fn chunk(&mut self) -> Result<Option<Bytes>, BodyError> {
        exec::timeout(self.idle, self.data.next())
            .await
            .map_err(|_| BodyError::Idle)?
            .transpose()
            .map_err(|_| BodyError::Broken)
    }

    /// Reads a small document, such as XML, that has to be parsed whole.
    pub async fn collect(mut self, limit: usize) -> Result<Bytes, BodyError> {
        let mut document = Vec::new();
        while let Some(chunk) = self.chunk().await? {
            if chunk.len() > limit - document.len() {
                return Err(BodyError::TooLarge);
            }
            document.extend_from_slice(&chunk);
        }
        Ok(document.into())
    }
}

struct Writing<W: Send + 'static> {
    rest: exec::JoinHandle<io::Result<(W, Hasher)>>,
    md5: Option<exec::JoinHandle<Md5>>,
}

impl<W: io::Write + Send + 'static> Writing<W> {
    fn start(mut sink: W, mut hash: Hasher, batch: Vec<Bytes>, length: usize) -> Self {
        let batch = Arc::new(batch);
        let md5 = hash.md5.take_if(|_| length > SPLIT).map(|mut md5| {
            let batch = batch.clone();
            exec::spawn_blocking(move || {
                batch.iter().for_each(|chunk| md5.update(chunk));
                md5
            })
        });
        let rest = exec::spawn_blocking(move || {
            for chunk in batch.iter() {
                sink.write_all(chunk)?;
                hash.update(chunk);
            }
            Ok((sink, hash))
        });
        Self { rest, md5 }
    }

    async fn finish(self) -> io::Result<(W, Hasher)> {
        let (sink, mut hash) = self.rest.await.map_err(io::Error::other)??;
        if let Some(md5) = self.md5 {
            hash.md5 = Some(md5.await.map_err(io::Error::other)?);
        }
        Ok((sink, hash))
    }
}

enum State<W: Send + 'static> {
    Ready(W, Hasher),
    Writing(Writing<W>),
    /// A write failed, or the future driving it was dropped.
    Failed,
}

/// Writes a body to `W` and hashes it on the blocking pool while the next bytes arrive.
pub struct Receiver<W: Send + 'static> {
    state: State<W>,
    batch: Vec<Bytes>,
    batched: usize,
    writeback: Option<Writeback>,
}

/// Sends written bytes on to the disk while later ones arrive.
struct Writeback {
    file: Arc<File>,
    unsynced: usize,
    running: Option<exec::JoinHandle<io::Result<()>>>,
}

impl Writeback {
    async fn wrote(&mut self, length: usize) -> io::Result<()> {
        self.unsynced += length;
        if self.unsynced >= UNSYNCED {
            self.settle().await?;
            self.unsynced = 0;
            let file = self.file.clone();
            self.running = Some(exec::spawn_blocking(move || file.sync_data()));
        }
        Ok(())
    }

    /// The operating system reports a failed sync only once, so it has to be collected here.
    async fn settle(&mut self) -> io::Result<()> {
        match self.running.take() {
            Some(running) => running.await.map_err(io::Error::other)?,
            None => Ok(()),
        }
    }
}

impl Receiver<File> {
    /// Receives into a file, which the caller still has to sync before relying on it.
    pub fn to_disk(file: File, hash: Hasher) -> io::Result<Self> {
        let writeback = Writeback {
            file: Arc::new(file.try_clone()?),
            unsynced: 0,
            running: None,
        };
        Ok(Self {
            writeback: Some(writeback),
            ..Self::new(file, hash)
        })
    }
}

impl<W: io::Write + Send + 'static> Receiver<W> {
    pub fn new(sink: W, hash: Hasher) -> Self {
        Self {
            state: State::Ready(sink, hash),
            batch: Vec::new(),
            batched: 0,
            writeback: None,
        }
    }

    pub async fn push(&mut self, chunk: Bytes) -> io::Result<()> {
        self.batched += chunk.len();
        self.batch.push(chunk);
        if self.batched >= BATCH || self.batch.len() >= BATCH_CHUNKS {
            self.start_batch().await?;
        }
        Ok(())
    }

    /// Writes what is left and returns the sink with every byte in it, and the hashes.
    pub async fn finish(mut self) -> io::Result<(W, Hasher)> {
        if !self.batch.is_empty() {
            self.start_batch().await?;
        }
        let done = self.settle().await?;
        if let Some(writeback) = &mut self.writeback {
            writeback.settle().await?;
        }
        Ok(done)
    }

    async fn start_batch(&mut self) -> io::Result<()> {
        let (sink, hash) = self.settle().await?;
        let batch = std::mem::take(&mut self.batch);
        let length = std::mem::take(&mut self.batched);
        if let Some(writeback) = &mut self.writeback {
            writeback.wrote(length).await?;
        }
        self.state = State::Writing(Writing::start(sink, hash, batch, length));
        Ok(())
    }

    async fn settle(&mut self) -> io::Result<(W, Hasher)> {
        match std::mem::replace(&mut self.state, State::Failed) {
            State::Ready(sink, hash) => Ok((sink, hash)),
            State::Writing(writing) => writing.finish().await,
            State::Failed => Err(io::Error::other("an earlier write of this body failed")),
        }
    }
}

/// Bytes that `--in-memory` uploads in flight have announced. Stored content has its own count,
/// but a body is not stored until it is complete, so without this many large uploads at once
/// could each fit the limit and together exhaust the machine.
#[derive(Clone, Default)]
pub struct InFlight(Arc<AtomicU64>);

/// Gives its bytes back when the upload ends, however it ends.
pub struct Reservation {
    held: Arc<AtomicU64>,
    length: u64,
}

impl InFlight {
    /// Holds `length` bytes, or returns `None` when the uploads in flight would exceed `limit`.
    pub fn reserve(&self, length: u64, limit: u64) -> Option<Reservation> {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |held| {
                held.checked_add(length).filter(|total| *total <= limit)
            })
            .ok()?;
        Some(Reservation {
            held: self.0.clone(),
            length,
        })
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.held.fetch_sub(self.length, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checksum::Checksum;
    use std::sync::mpsc;

    fn chunks(count: usize, size: usize) -> Vec<Bytes> {
        (0..count)
            .map(|index| Bytes::from(vec![index as u8; size]))
            .collect()
    }

    #[tokio::test]
    async fn bodies_of_every_shape_arrive_whole_with_the_digests_of_their_bytes() {
        for (count, size) in [(0, 0), (1, 1), (3000, 1), (5, SPLIT + 1), (9, BATCH - 1)] {
            let parts = chunks(count, size);
            let whole = parts.concat();
            let mut receiver = Receiver::new(Vec::new(), Hasher::new());
            for part in parts {
                receiver.push(part).await.unwrap();
            }
            let (stored, hash) = receiver.finish().await.unwrap();
            assert!(stored == whole, "{count} chunks of {size}");
            let mut expected = Hasher::new();
            expected.update(&whole);
            let (seen, expected) = (hash.finish(None).unwrap(), expected.finish(None).unwrap());
            assert_eq!(seen.md5, expected.md5);
            assert_eq!(seen.crc64_text(), expected.crc64_text());
        }
    }

    #[test]
    fn an_md5_is_computed_only_for_a_request_that_declares_one() {
        let digest = |checksum| {
            Hasher::declared(checksum)
                .finish(None)
                .unwrap()
                .md5
                .is_some()
        };
        assert!(!digest(None));
        assert!(!digest(Some(Checksum::Crc64(1))));
        assert!(digest(Some(Checksum::Md5([0; 16]))));
    }

    struct Gate(mpsc::Receiver<()>);

    impl io::Write for Gate {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.recv().map_err(io::Error::other)?;
            Ok(data.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_slow_disk_stops_the_reader_after_two_batches() {
        let (open, gate) = mpsc::channel();
        let mut receiver = Receiver::new(Gate(gate), Hasher::declared(None));
        let batch = || Bytes::from(vec![0; BATCH]);
        receiver.push(batch()).await.unwrap();
        let mut second = Box::pin(receiver.push(batch()));
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second)
                .await
                .is_err(),
            "the second batch must wait for the first"
        );
        open.send(()).unwrap();
        second.await.unwrap();
        drop(open);
        assert!(receiver.finish().await.is_err(), "a failed write is kept");
    }

    #[test]
    fn uploads_in_flight_share_one_limit_and_give_it_back() {
        let held = InFlight::default();
        let first = held.reserve(6, 10).unwrap();
        assert!(held.reserve(5, 10).is_none());
        let second = held.reserve(4, 10).unwrap();
        drop(first);
        assert!(held.reserve(6, 10).is_some());
        assert!(held.reserve(u64::MAX, u64::MAX).is_none());
        drop(second);
        assert!(held.reserve(10, 10).is_some());
    }
}
