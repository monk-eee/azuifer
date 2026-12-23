//! Read plans keep immutable extent files alive after the metadata lock is released.

use crate::{
    memory::Contents,
    runtime_metrics::{self, Failure, Removal},
};
use axum::body::Bytes;
use futures_util::{
    StreamExt as _,
    stream::{self, BoxStream},
};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, Read as _, Seek as _, SeekFrom},
    path::Path,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

/// Each chunk costs a trip to the blocking pool. With this size and one chunk read ahead, a large
/// download is over half as fast again as with 64 KiB (docs/benchmarks.md) and holds two chunks.
const CHUNK: usize = 256 * 1024;

struct Reading {
    readers: usize,
    doomed: bool,
}

#[derive(Default)]
pub struct Readers(Mutex<HashMap<Arc<Path>, Reading>>);

impl Readers {
    fn lock(&self) -> MutexGuard<'_, HashMap<Arc<Path>, Reading>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Called after the metadata change commits and no stored reference remains.
    pub fn reclaim(&self, path: &Path) {
        if let Some(reading) = self.lock().get_mut(path) {
            reading.doomed = true;
            return;
        }
        remove(path);
    }

    /// Restore can make an immutable ID live again before an old download releases it.
    pub fn retain(&self, path: &Path) {
        let mut held = self.lock();
        if let Some(reading) = held.get_mut(path) {
            reading.doomed = false;
            if reading.readers == 0 {
                held.remove(path);
            }
        }
    }

    fn finish_reclaim(&self, paths: &[Arc<Path>]) {
        let mut held = self.lock();
        for path in paths {
            if held.get(path).is_some_and(|r| r.doomed && r.readers == 0) {
                remove(path);
                held.remove(path);
            }
        }
    }
}

struct Pins {
    readers: Arc<Readers>,
    paths: Vec<Arc<Path>>,
}

impl Pins {
    fn new(readers: &Arc<Readers>, paths: Vec<Arc<Path>>) -> Self {
        let mut held = readers.lock();
        for path in &paths {
            held.entry(path.clone())
                .or_insert(Reading {
                    readers: 0,
                    doomed: false,
                })
                .readers += 1;
        }
        Self {
            readers: readers.clone(),
            paths,
        }
    }
}

impl Drop for Pins {
    fn drop(&mut self) {
        let mut doomed = Vec::new();
        {
            let mut held = self.readers.lock();
            for path in &self.paths {
                let Some(reading) = held.get_mut(path) else {
                    continue;
                };
                reading.readers -= 1;
                if reading.readers == 0 {
                    if reading.doomed {
                        doomed.push(path.clone());
                    } else {
                        held.remove(path);
                    }
                }
            }
        }
        if !doomed.is_empty() {
            let readers = self.readers.clone();
            let cleanup = move || readers.finish_reclaim(&doomed);
            if tokio::runtime::Handle::try_current().is_ok() {
                // Not Tokio's own pool: a thread it starts from a worker keeps to that worker's core.
                drop(crate::exec::spawn_blocking(cleanup));
            } else {
                cleanup();
            }
        }
    }
}

fn remove(path: &Path) {
    let bytes = std::fs::metadata(path).map_or(0, |metadata| metadata.len());
    match std::fs::remove_file(path) {
        Ok(()) => runtime_metrics::removed(Removal::Reclaimed, bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            crate::observability::record(crate::observability::ExtentCleanupDeferredEvent {
                kind: format!("{:?}", error.kind()),
            });
            runtime_metrics::failure(runtime_metrics::Store::Content, Failure::Io);
        }
    }
}

/// Where a store keeps its extents, for a checkpoint to save or restore them.
pub enum ExtentHome<'a> {
    Disk(&'a Path, Option<&'a Readers>),
    Memory(&'a Contents),
}

/// Content up to this size is read together with its metadata, so that it leaves in one write with
/// the headers and needs no second turn on the blocking pool.
///
/// Do not raise this without measuring a Python client with eight threads on Windows, which is how the
/// Azure SDK for Python downloads in parallel. With 64 KiB it got 560 downloads of that size a second
/// instead of 1,530, because its threads then kept each other waiting for about 15 ms. Eight separate
/// processes don't have that problem and gain only 5% from 64 KiB.
pub const READ_AT_ONCE: u64 = 32 * 1024;

pub enum Piece {
    Disk(ExtentSlice),
    /// The next bytes of a file that is already open.
    Open(File, u64),
    Memory(Bytes),
    Zeros(u64),
}

impl Piece {
    fn length(&self) -> u64 {
        match self {
            Self::Disk(slice) => slice.length,
            Self::Open(_, length) | Self::Zeros(length) => *length,
            Self::Memory(bytes) => bytes.len() as u64,
        }
    }
}

pub struct ExtentSlice {
    pub path: Arc<Path>,
    pub offset: u64,
    pub length: u64,
}

impl ExtentSlice {
    fn open(&self) -> io::Result<File> {
        let mut file = File::open(&self.path)?;
        file.seek(SeekFrom::Start(self.offset))?;
        Ok(file)
    }
}

#[derive(Default)]
pub struct ReadBody {
    pieces: Vec<Piece>,
    pins: Option<Arc<Pins>>,
}

impl ReadBody {
    /// Plans and pins a read under the metadata lock. No descriptor is kept open.
    pub fn new(pieces: Vec<Piece>, readers: Option<&Arc<Readers>>) -> Self {
        let pins = readers.map(|readers| {
            Arc::new(Pins::new(
                readers,
                pieces
                    .iter()
                    .filter_map(|piece| match piece {
                        Piece::Disk(slice) => Some(slice.path.clone()),
                        _ => None,
                    })
                    .collect(),
            ))
        });
        Self { pieces, pins }
    }

    pub fn copy_into(self, mut sink: impl FnMut(&[u8]) -> io::Result<()>) -> io::Result<()> {
        let _held = self.pins;
        let longest = self.pieces.iter().map(Piece::length).max().unwrap_or(0);
        let mut buffer = vec![0; longest.min(CHUNK as u64) as usize];
        for piece in self.pieces {
            match piece {
                Piece::Disk(slice) => {
                    copy_file(slice.open()?, slice.length, &mut buffer, &mut sink)?;
                }
                Piece::Open(file, length) => copy_file(file, length, &mut buffer, &mut sink)?,
                Piece::Memory(bytes) => sink(&bytes)?,
                Piece::Zeros(mut left) => {
                    buffer.fill(0);
                    while left != 0 {
                        let len = left.min(CHUNK as u64) as usize;
                        sink(&buffer[..len])?;
                        left -= len as u64;
                    }
                }
            }
        }
        Ok(())
    }

    pub fn into_vec(self) -> io::Result<Vec<u8>> {
        let _held = self.pins;
        let length: u64 = self.pieces.iter().map(Piece::length).sum();
        let mut bytes = Vec::with_capacity(usize::try_from(length).map_err(io::Error::other)?);
        for piece in self.pieces {
            match piece {
                Piece::Disk(slice) => append_file(slice.open()?, slice.length, &mut bytes)?,
                Piece::Open(file, length) => append_file(file, length, &mut bytes)?,
                Piece::Memory(more) => bytes.extend_from_slice(&more),
                Piece::Zeros(length) => bytes.resize(bytes.len() + length as usize, 0),
            }
        }
        Ok(bytes)
    }

    pub fn into_stream(self) -> BoxStream<'static, io::Result<Bytes>> {
        stream::iter(self.pieces)
            .map(move |piece| match piece {
                Piece::Disk(slice) => read_ahead(DiskRead {
                    left: slice.length,
                    source: Source::Closed(slice),
                    _pins: self.pins.clone(),
                }),
                Piece::Open(file, left) => read_ahead(DiskRead {
                    left,
                    source: Source::Open(file),
                    _pins: None,
                }),
                Piece::Memory(bytes) => stream::once(async move { Ok(bytes) }).boxed(),
                Piece::Zeros(length) => stream::unfold(length, |left| async move {
                    let len = left.min(CHUNK as u64) as usize;
                    (len != 0).then(|| (Ok(Bytes::from(vec![0; len])), left - len as u64))
                })
                .boxed(),
            })
            .flatten()
            .boxed()
    }
}

/// Appends exactly `length` bytes of a file.
pub fn append_file(mut file: File, length: u64, bytes: &mut Vec<u8>) -> io::Result<()> {
    let start = bytes.len();
    // `read_to_end` would avoid the zeros, but starts with small reads.
    bytes.resize(
        start + usize::try_from(length).map_err(io::Error::other)?,
        0,
    );
    file.read_exact(&mut bytes[start..])
}

fn copy_file(
    mut file: File,
    mut left: u64,
    buffer: &mut [u8],
    sink: &mut impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    while left != 0 {
        let len = left.min(CHUNK as u64) as usize;
        file.read_exact(&mut buffer[..len])?;
        sink(&buffer[..len])?;
        left -= len as u64;
    }
    Ok(())
}

/// Reads the next chunk while the client takes the current one. Reading starts with the first
/// poll and stops one chunk ahead of a client that stops taking.
fn read_ahead(read: DiskRead) -> BoxStream<'static, io::Result<Bytes>> {
    type Reading = crate::exec::JoinHandle<io::Result<(Bytes, DiskRead)>>;
    enum Next {
        Start(DiskRead),
        Reading(Reading),
    }
    fn start(read: DiskRead) -> Option<Reading> {
        (read.left != 0).then(|| crate::exec::spawn_blocking(move || read.read_chunk()))
    }
    stream::try_unfold(Some(Next::Start(read)), |next| async move {
        let reading = match next {
            Some(Next::Start(read)) => start(read),
            Some(Next::Reading(reading)) => Some(reading),
            None => None,
        };
        let Some(reading) = reading else {
            return Ok(None);
        };
        let (bytes, read) = reading.await.map_err(io::Error::other)??;
        Ok(Some((bytes, start(read).map(Next::Reading))))
    })
    .boxed()
}

enum Source {
    Closed(ExtentSlice),
    Open(File),
}

// Each worker owns a pin until its file closes, even if the HTTP stream is cancelled
// while the blocking read is running. Fields drop in declaration order.
struct DiskRead {
    source: Source,
    left: u64,
    _pins: Option<Arc<Pins>>,
}

impl DiskRead {
    fn read_chunk(self) -> io::Result<(Bytes, Self)> {
        self.read().inspect_err(|_| {
            runtime_metrics::failure(runtime_metrics::Store::Content, Failure::Io);
        })
    }

    fn read(self) -> io::Result<(Bytes, Self)> {
        let Self {
            source,
            left,
            _pins,
        } = self;
        let mut file = match source {
            Source::Closed(slice) => slice.open()?,
            Source::Open(file) => file,
        };
        let mut bytes = vec![0; left.min(CHUNK as u64) as usize];
        file.read_exact(&mut bytes)?;
        let read = Self {
            left: left - bytes.len() as u64,
            source: Source::Open(file),
            _pins,
        };
        Ok((bytes.into(), read))
    }
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod tests {
    use super::*;

    fn open_extents(paths: &[Arc<Path>]) -> Vec<Arc<Path>> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            paths
                .iter()
                .filter(|path| {
                    std::fs::OpenOptions::new()
                        .read(true)
                        .share_mode(0)
                        .open(path)
                        .is_err()
                })
                .cloned()
                .collect()
        }
        #[cfg(target_os = "linux")]
        {
            let descriptors: Vec<_> = std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|entry| std::fs::read_link(entry.unwrap().path()).ok())
                .collect();
            paths
                .iter()
                .filter(|path| {
                    descriptors
                        .iter()
                        .any(|open| open.as_path() == path.as_ref())
                })
                .cloned()
                .collect()
        }
    }

    #[tokio::test]
    async fn a_paused_download_has_only_its_current_extent_open() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let paths: Vec<Arc<Path>> = (0..3)
            .map(|i| Arc::from(root.join(i.to_string())))
            .collect();
        let size = 2 * CHUNK + 1;
        for path in &paths {
            std::fs::write(path, vec![b'x'; size]).unwrap();
        }
        let pieces = paths
            .iter()
            .map(|path| {
                Piece::Disk(ExtentSlice {
                    path: path.clone(),
                    offset: 0,
                    length: size as u64,
                })
            })
            .collect();
        let mut stream = ReadBody::new(pieces, Some(&Arc::default())).into_stream();
        assert!(open_extents(&paths).is_empty());
        for path in &paths {
            assert_eq!(stream.next().await.unwrap().unwrap().len(), CHUNK);
            assert_eq!(open_extents(&paths).as_slice(), std::slice::from_ref(path));
            assert_eq!(stream.next().await.unwrap().unwrap().len(), CHUNK);
            assert_eq!(stream.next().await.unwrap().unwrap().len(), 1);
        }
        assert!(stream.next().await.is_none());
        assert!(open_extents(&paths).is_empty());
    }

    #[test]
    fn restored_extent_survives_the_last_reader_of_its_old_incarnation() {
        let dir = tempfile::tempdir().unwrap();
        let path: Arc<Path> = dir.path().join("immutable").into();
        std::fs::write(&path, b"saved").unwrap();
        let readers = Arc::new(Readers::default());
        let pins = Pins::new(&readers, vec![path.clone()]);
        readers.reclaim(&path);
        readers.retain(&path);
        drop(pins);
        assert_eq!(std::fs::read(&path).unwrap(), b"saved");
        readers.reclaim(&path);
        assert!(!path.exists());
    }
}
