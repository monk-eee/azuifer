//! A private, immutable set of online SQLite backups and their external content.

use crate::error::{Result, ensure};
use crate::{config::Service, store_guard as guard};
use axum::body::Bytes;
use azuifer_core::faults::SavedRules;
use azuifer_core::{
    extent_readers::{ExtentHome, Readers},
    memory::Contents,
};
use ohno::IntoAppError as _;
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fs, io,
    path::{Path, PathBuf},
    time::SystemTime,
};
use uuid::Uuid;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) enum Engine {
    Namespace,
    Files,
    Queue,
    Table,
}

impl Engine {
    pub(super) const ALL: [Self; 4] = [Self::Namespace, Self::Files, Self::Queue, Self::Table];

    fn name(self) -> &'static str {
        match self {
            Self::Namespace => "namespace",
            Self::Files => "file",
            Self::Queue => "queue",
            Self::Table => "table",
        }
    }

    pub(super) fn selected(self, services: &BTreeSet<Service>) -> bool {
        match self {
            Self::Namespace => {
                services.contains(&Service::Blob) || services.contains(&Service::Dfs)
            }
            Self::Files => services.contains(&Service::File),
            Self::Queue => services.contains(&Service::Queue),
            Self::Table => services.contains(&Service::Table),
        }
    }

    pub(super) fn layout(self, root: &Path) -> guard::Layout {
        let [ns, file, queue, table] = guard::layouts(root, crate::checkpoints::schema_versions());
        match self {
            Self::Namespace => ns,
            Self::Files => file,
            Self::Queue => queue,
            Self::Table => table,
        }
    }

    fn extents(self, db: &Connection) -> Result<BTreeSet<String>> {
        let ids: BTreeSet<String> = match self {
            Self::Namespace => db
                .prepare(azuifer_blob::store::EXTENT_IDS)?
                .query_map([], |r| r.get::<_, Uuid>(0))?
                .map(|r| r.map(|id| id.simple().to_string()))
                .collect::<rusqlite::Result<_>>()?,
            Self::Files => db
                .prepare("SELECT DISTINCT extent FROM ranges")?
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<rusqlite::Result<_>>()?,
            _ => BTreeSet::new(),
        };
        for id in &ids {
            ensure!(
                id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid stored extent identifier"
            );
        }
        Ok(ids)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Summary {
    pub created_at: String,
    pub services: Vec<String>,
    pub sqlite_bytes: u64,
    pub extent_bytes: u64,
    pub extent_count: u64,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Held {
    pub key: [String; 3],
    pub id: String,
    pub due: i64,
    pub md5: [u8; 16],
    pub length: u64,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Manifest {
    pub version: u8,
    pub summary: Summary,
    /// The offset of the test clock, if it is on.
    pub clock: Option<i64>,
    /// The time it stands at, in Unix milliseconds, if it is frozen.
    pub frozen_at: Option<i64>,
    pub faults: Option<SavedRules>,
    pub held: Vec<Held>,
}

pub(crate) struct Image {
    pub(super) meta: Manifest,
    pub(super) dir: Option<PathBuf>,
    databases: BTreeMap<Engine, Connection>,
    /// Content that an in-memory checkpoint shares with the stores.
    contents: BTreeMap<Engine, HashMap<Uuid, Bytes>>,
    held_bytes: Vec<Bytes>,
    /// Whether its databases have the schema of this version.
    pub(super) restorable: bool,
}

fn copy_db(source: &Connection, dest: &mut Connection) -> Result<()> {
    // Both connections are quiescent. Busy/Locked is an error, not a reason to spin.
    ensure!(
        Backup::new(source, dest)?.step(-1)? == StepResult::Done,
        "SQLite backup did not complete"
    );
    Ok(())
}

fn read_db(dir: &Path, engine: Engine) -> Result<Connection> {
    let filename = format!("{}.sqlite3", engine.name());
    guard::require_database(dir, &filename)?;
    Ok(Connection::open_with_flags(
        dir.join(filename),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )?)
}

fn reclaim(path: &Path, readers: Option<&Readers>) -> Result<()> {
    if let Some(readers) = readers {
        readers.reclaim(path);
    } else {
        match fs::remove_file(path) {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Never truncate or replace an extent: a read plan may still have the same immutable ID.
fn install(source: &Path, dest: &Path) -> Result<u64> {
    guard::require_file_if_present(source)?;
    let length = fs::metadata(source)?.len();
    guard::require_file_if_present(dest)?;
    match fs::hard_link(source, dest) {
        Ok(()) => (),
        Err(link_error) => {
            // Some filesystems reject linking before checking whether the destination
            // exists. An immutable extent installed on an earlier restore is reusable.
            match fs::metadata(dest) {
                Ok(existing) => {
                    ensure!(existing.len() == length, "existing extent length differs");
                    return Ok(length);
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            let mut staged = tempfile::NamedTempFile::new_in(
                dest.parent().into_app_err("missing extent directory")?,
            )?;
            ensure!(
                io::copy(&mut fs::File::open(source)?, staged.as_file_mut())? == length,
                "incomplete extent copy"
            );
            staged.as_file().sync_all()?;
            staged.persist_noclobber(dest).into_app_err_with(|| {
                format!("could not publish an extent copy after hard link failed: {link_error}")
            })?;
        }
    }
    Ok(length)
}

impl Image {
    pub(super) fn new(dir: Option<PathBuf>, services: &BTreeSet<Service>) -> Self {
        Self {
            dir,
            databases: BTreeMap::new(),
            contents: BTreeMap::new(),
            held_bytes: Vec::new(),
            restorable: true,
            meta: Manifest {
                version: 1,
                clock: None,
                frozen_at: None,
                faults: None,
                held: Vec::new(),
                summary: Summary {
                    created_at: azuifer_core::sas::format_time(SystemTime::now()),
                    services: services.iter().map(|s| s.name().to_owned()).collect(),
                    sqlite_bytes: 0,
                    extent_count: 0,
                    extent_bytes: 0,
                },
            },
        }
    }

    pub(super) fn open(dir: PathBuf) -> Result<Self> {
        guard::require_directory(&dir)?;
        let file = dir.join("state.json");
        guard::require_file_if_present(&file)?;
        let meta: Manifest = serde_json::from_reader(fs::File::open(file)?)?;
        ensure!(meta.version == 1, "unsupported checkpoint format");
        // A database that cannot be read is reported when somebody restores it.
        let restorable = Engine::ALL.into_iter().all(|engine| {
            read_db(&dir, engine)
                .and_then(|db| Ok(guard::user_version(&db)?))
                .map_or(true, |found| found == engine.layout(&dir).supported)
        });
        Ok(Self {
            dir: Some(dir),
            meta,
            databases: BTreeMap::new(),
            contents: BTreeMap::new(),
            held_bytes: Vec::new(),
            restorable,
        })
    }

    pub(super) fn seal(&self) -> Result<()> {
        if let Some(dir) = &self.dir {
            let mut file = fs::File::create_new(dir.join("state.json"))?;
            serde_json::to_writer(&mut file, &self.meta)?;
            file.sync_all()?;
            guard::sync_directory(dir)?;
        }
        Ok(())
    }

    pub(crate) fn capture(
        &mut self,
        engine: Engine,
        db: &Connection,
        extents: Option<ExtentHome<'_>>,
    ) -> Result<()> {
        let mut dest = match &self.dir {
            Some(dir) => Connection::open(dir.join(format!("{}.sqlite3", engine.name())))?,
            None => Connection::open_in_memory()?,
        };
        copy_db(db, &mut dest)?;
        let bytes: i64 = dest.query_row(
            "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
            [],
            |r| r.get(0),
        )?;
        self.meta.summary.sqlite_bytes += u64::try_from(bytes)?;
        if let Some(dir) = &self.dir {
            drop(dest);
            fs::OpenOptions::new()
                .write(true)
                .open(dir.join(format!("{}.sqlite3", engine.name())))?
                .sync_all()?;
            if let Some(ExtentHome::Disk(live, _)) = extents {
                guard::require_directory(live)?;
                let saved = dir.join(engine.name());
                fs::create_dir(&saved)?;
                for id in engine.extents(db)? {
                    let name = format!("extent-{id}");
                    self.meta.summary.extent_bytes +=
                        install(&live.join(&name), &saved.join(&name))?;
                    self.meta.summary.extent_count += 1;
                }
                guard::sync_directory(&saved)?;
            }
        } else {
            if let Some(ExtentHome::Memory(live)) = extents {
                let mut saved = HashMap::new();
                for id in engine.extents(db)? {
                    let id = Uuid::parse_str(&id)?;
                    let bytes = live.get(id).into_app_err("in-memory content is missing")?;
                    self.meta.summary.extent_bytes += bytes.len() as u64;
                    self.meta.summary.extent_count += 1;
                    saved.insert(id, bytes);
                }
                self.contents.insert(engine, saved);
            }
            self.databases.insert(engine, dest);
        }
        Ok(())
    }

    pub(crate) fn restore(
        &self,
        engine: Engine,
        db: &mut Connection,
        extents: Option<ExtentHome<'_>>,
    ) -> Result<()> {
        let disk;
        let source = if let Some(dir) = &self.dir {
            guard::require_directory(dir)?;
            disk = read_db(dir, engine)?;
            &disk
        } else {
            self.databases
                .get(&engine)
                .into_app_err("checkpoint lacks a running database")?
        };
        let integrity: String = source.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        ensure!(
            integrity == "ok",
            "checkpoint database failed integrity check"
        );
        ensure!(
            guard::user_version(source)? == guard::user_version(db)?,
            "checkpoint database schema version differs from the active store"
        );
        if let Some(ExtentHome::Memory(live)) = extents {
            return self.restore_memory(engine, source, db, live);
        }
        let (Some(dir), Some(ExtentHome::Disk(live, readers))) = (&self.dir, extents) else {
            return copy_db(source, db);
        };
        let saved = dir.join(engine.name());
        guard::require_directory(&saved)?;
        guard::require_directory(live)?;
        let needed = engine.extents(source)?;
        let old = engine.extents(db)?;
        // Until SQLite commits, the old rows still own their extents. Undo only the
        // additional live links, including those reactivated for an earlier download.
        let mut added = Vec::new();
        let mut apply = || -> Result<()> {
            for id in &needed {
                let name = format!("extent-{id}");
                let dest = live.join(&name);
                guard::require_file_if_present(&dest)?;
                if !old.contains(id) {
                    added.push(dest.clone());
                }
                if let Some(readers) = readers {
                    readers.retain(&dest);
                }
                install(&saved.join(name), &dest)?;
            }
            guard::sync_directory(live)?;
            copy_db(source, db)
        };
        if let Err(e) = apply() {
            for path in added {
                reclaim(&path, readers)
                    .into_app_err_with(|| format!("extent cleanup after {e:#}"))?;
            }
            return Err(e);
        }
        for id in old.difference(&needed) {
            reclaim(&live.join(format!("extent-{id}")), readers)?;
        }
        Ok(())
    }

    fn restore_memory(
        &self,
        engine: Engine,
        source: &Connection,
        db: &mut Connection,
        live: &Contents,
    ) -> Result<()> {
        let saved = self
            .contents
            .get(&engine)
            .into_app_err("checkpoint lacks in-memory content")?;
        let mut old = HashSet::new();
        for id in engine.extents(db)? {
            old.insert(Uuid::parse_str(&id)?);
        }
        for (id, bytes) in saved {
            live.insert(*id, bytes.clone());
        }
        // Until the copy commits, the old rows own the old content.
        let restored = copy_db(source, db);
        let (kept, dropped): (HashSet<Uuid>, _) = if restored.is_ok() {
            (saved.keys().copied().collect(), old)
        } else {
            (old, saved.keys().copied().collect())
        };
        for id in dropped.difference(&kept) {
            live.remove(*id);
        }
        restored
    }

    pub(crate) fn save_held(
        &mut self,
        held: Held,
        memory: Option<&Bytes>,
        file: Option<&Path>,
    ) -> Result<()> {
        match (&self.dir, memory, file) {
            (Some(dir), None, Some(path)) => {
                let dest = dir.join(format!("held-{}", self.meta.held.len()));
                ensure!(
                    install(path, &dest)? == held.length,
                    "incomplete pending copy"
                );
                fs::OpenOptions::new().write(true).open(dest)?.sync_all()?;
            }
            (Some(dir), Some(bytes), None) => {
                ensure!(bytes.len() as u64 == held.length, "incomplete pending copy");
                let mut dest =
                    fs::File::create_new(dir.join(format!("held-{}", self.meta.held.len())))?;
                io::Write::write_all(&mut dest, bytes)?;
                dest.sync_all()?;
            }
            (None, Some(bytes), None) => self.held_bytes.push(bytes.clone()),
            _ => ohno::bail!("pending copy backend mismatch"),
        }
        self.meta.held.push(held);
        Ok(())
    }

    pub(crate) fn held(&self) -> impl Iterator<Item = (usize, &Held)> {
        self.meta.held.iter().enumerate()
    }

    pub(crate) fn held_bytes(&self, i: usize) -> Result<Bytes> {
        self.held_bytes
            .get(i)
            .cloned()
            .into_app_err("missing pending copy bytes")
    }

    pub(crate) fn held_file(&self, i: usize) -> Result<fs::File> {
        let path = self
            .dir
            .as_ref()
            .into_app_err("missing checkpoint directory")?
            .join(format!("held-{i}"));
        guard::require_file_if_present(&path)?;
        Ok(fs::File::open(path)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installing_the_same_extent_twice_works_without_replacing_it() {
        let archive = tempfile::tempdir().unwrap();
        // The build and system temp directories may be on different volumes; a
        // cross-device hard link takes the copy path on both the first and later restores.
        let exe = std::env::current_exe().unwrap();
        let live = tempfile::tempdir_in(exe.parent().unwrap()).unwrap();
        let source = archive.path().join("saved");
        let dest = live.path().join("live");
        fs::write(&source, b"saved").unwrap();
        assert_eq!(install(&source, &dest).unwrap(), 5);
        assert_eq!(install(&source, &dest).unwrap(), 5);
        assert_eq!(fs::read(dest).unwrap(), b"saved");
    }

    fn services() -> BTreeSet<Service> {
        BTreeSet::from([Service::Queue])
    }

    fn database(version: i64) -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE t (x)").unwrap();
        db.pragma_update(None, "user_version", version).unwrap();
        db
    }

    #[test]
    fn a_manifest_that_is_missing_unreadable_or_from_another_format_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Image::open(dir.path().join("absent")).is_err());
        assert!(
            Image::open(dir.path().to_path_buf()).is_err(),
            "no state.json"
        );
        let state = dir.path().join("state.json");
        fs::write(&state, b"{ truncated").unwrap();
        assert!(Image::open(dir.path().to_path_buf()).is_err());

        let image = Image::new(Some(dir.path().to_path_buf()), &services());
        fs::remove_file(&state).unwrap();
        image.seal().unwrap();
        assert!(Image::open(dir.path().to_path_buf()).is_ok());
        assert!(image.seal().is_err(), "a sealed image is immutable");

        let text = fs::read_to_string(&state)
            .unwrap()
            .replace("\"version\":1", "\"version\":2");
        fs::write(&state, text).unwrap();
        let error = Image::open(dir.path().to_path_buf()).err().unwrap();
        assert!(error.to_string().contains("unsupported checkpoint format"));
    }

    #[test]
    fn restore_refuses_a_missing_damaged_or_differently_versioned_database() {
        let dir = tempfile::tempdir().unwrap();
        let mut image = Image::new(Some(dir.path().to_path_buf()), &services());
        let mut live = database(3);
        let missing = image.restore(Engine::Queue, &mut live, None).unwrap_err();
        assert!(missing.to_string().contains("queue.sqlite3"), "{missing:#}");

        image.capture(Engine::Queue, &database(3), None).unwrap();
        let other = image
            .restore(Engine::Queue, &mut database(4), None)
            .unwrap_err();
        assert!(other.to_string().contains("schema version differs"));
        image.restore(Engine::Queue, &mut live, None).unwrap();

        let path = dir.path().join("queue.sqlite3");
        let mut bytes = fs::read(&path).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle..].fill(0xAB);
        fs::write(&path, bytes).unwrap();
        assert!(image.restore(Engine::Queue, &mut live, None).is_err());

        let memory = Image::new(None, &services());
        let error = memory.restore(Engine::Queue, &mut live, None).unwrap_err();
        assert!(error.to_string().contains("lacks a running database"));
    }

    #[test]
    fn a_pending_copy_needs_the_matching_backend_and_a_complete_payload() {
        let held = |length| Held {
            key: ["a".into(), "b".into(), "c".into()],
            id: "id".into(),
            due: 0,
            md5: [0; 16],
            length,
        };
        let dir = tempfile::tempdir().unwrap();
        let mut disk = Image::new(Some(dir.path().to_path_buf()), &services());
        let mut memory = Image::new(None, &services());
        let payload = dir.path().join("payload");
        fs::write(&payload, b"abc").unwrap();

        assert!(
            disk.save_held(held(4), Some(&Bytes::from_static(b"abc")), None)
                .is_err()
        );
        assert!(memory.save_held(held(3), None, Some(&payload)).is_err());
        assert!(disk.save_held(held(4), None, Some(&payload)).is_err());
        assert!(disk.meta.held.is_empty() && memory.meta.held.is_empty());

        disk.save_held(held(3), None, Some(&payload)).unwrap();
        memory
            .save_held(held(3), Some(&Bytes::from_static(b"abc")), None)
            .unwrap();
        // Small ones are not in a file yet.
        disk.save_held(held(3), Some(&Bytes::from_static(b"abc")), None)
            .unwrap();
        for name in ["held-0", "held-1"] {
            assert_eq!(fs::read(dir.path().join(name)).unwrap(), b"abc");
        }
        assert_eq!(memory.held_bytes(0).unwrap(), b"abc".as_slice());
        assert!(memory.held_bytes(1).is_err());
        assert!(
            memory.held_file(0).is_err(),
            "memory images have no directory"
        );
        assert!(disk.held_file(2).is_err(), "no such payload");
        assert!(disk.held_file(0).is_ok());
    }

    #[test]
    fn stored_extent_identifiers_must_be_32_hex_digits() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE ranges (extent TEXT)")
            .unwrap();
        db.execute("INSERT INTO ranges VALUES ('../escape')", [])
            .unwrap();
        let error = Engine::Files.extents(&db).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid stored extent identifier")
        );
        db.execute("DELETE FROM ranges", []).unwrap();
        db.execute(
            "INSERT INTO ranges VALUES (?1)",
            [Uuid::nil().simple().to_string()],
        )
        .unwrap();
        assert_eq!(Engine::Files.extents(&db).unwrap().len(), 1);
        assert!(Engine::Queue.extents(&db).unwrap().is_empty());
    }

    #[test]
    fn an_existing_extent_of_another_length_is_never_reused_or_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("saved");
        let dest = dir.path().join("live");
        fs::write(&source, b"saved").unwrap();
        fs::write(&dest, b"other").unwrap();
        // The destination exists, so linking fails; equal lengths are reused untouched.
        assert_eq!(install(&source, &dest).unwrap(), 5);
        assert_eq!(fs::read(&dest).unwrap(), b"other");
        fs::write(&dest, b"longer").unwrap();
        assert!(install(&source, &dest).is_err());
        assert_eq!(fs::read(&dest).unwrap(), b"longer");
        assert!(install(&dir.path().join("absent"), &dir.path().join("x")).is_err());
    }

    #[test]
    fn reclaim_tolerates_a_missing_file_and_reports_other_failures() {
        let dir = tempfile::tempdir().unwrap();
        reclaim(&dir.path().join("absent"), None).unwrap();
        let file = dir.path().join("extent");
        fs::write(&file, b"x").unwrap();
        reclaim(&file, None).unwrap();
        assert!(!file.exists());
        let subdirectory = dir.path().join("dir");
        fs::create_dir(&subdirectory).unwrap();
        assert!(reclaim(&subdirectory, None).is_err());
    }
}
