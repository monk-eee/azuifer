//! A private, immutable set of online SQLite backups and their external content.

use crate::{config::Service, extent_readers::Readers, faults::SavedRules, store::guard};
use anyhow::{Context as _, Result, ensure};
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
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
        let [ns, file, queue, table] = guard::layouts(root);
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
                .prepare(crate::store::reset::EXTENT_IDS)?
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
    pub clock: Option<i64>,
    pub faults: Option<SavedRules>,
    pub held: Vec<Held>,
}

pub(crate) struct Image {
    pub(super) meta: Manifest,
    pub(super) dir: Option<PathBuf>,
    databases: BTreeMap<Engine, Connection>,
    held_bytes: Vec<Vec<u8>>,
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
                dest.parent().context("missing extent directory")?,
            )?;
            ensure!(
                io::copy(&mut fs::File::open(source)?, staged.as_file_mut())? == length,
                "incomplete extent copy"
            );
            staged.as_file().sync_all()?;
            staged.persist_noclobber(dest).with_context(|| {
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
            held_bytes: Vec::new(),
            meta: Manifest {
                version: 1,
                clock: None,
                faults: None,
                held: Vec::new(),
                summary: Summary {
                    created_at: crate::sas::format_time(SystemTime::now()),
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
        Ok(Self {
            dir: Some(dir),
            meta,
            databases: BTreeMap::new(),
            held_bytes: Vec::new(),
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
        extents: Option<&Path>,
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
            if let Some(live) = extents {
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
            self.databases.insert(engine, dest);
        }
        Ok(())
    }

    pub(crate) fn restore(
        &self,
        engine: Engine,
        db: &mut Connection,
        extents: Option<(&Path, Option<&Readers>)>,
    ) -> Result<()> {
        let disk;
        let source = if let Some(dir) = &self.dir {
            guard::require_directory(dir)?;
            disk = read_db(dir, engine)?;
            &disk
        } else {
            self.databases
                .get(&engine)
                .context("checkpoint lacks a running database")?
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
        let (Some(dir), Some((live, readers))) = (&self.dir, extents) else {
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
                reclaim(&path, readers).with_context(|| format!("extent cleanup after {e:#}"))?;
            }
            return Err(e);
        }
        for id in old.difference(&needed) {
            reclaim(&live.join(format!("extent-{id}")), readers)?;
        }
        Ok(())
    }

    pub(crate) fn save_held(
        &mut self,
        held: Held,
        memory: Option<&[u8]>,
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
            (None, Some(bytes), None) => self.held_bytes.push(bytes.to_vec()),
            _ => anyhow::bail!("pending copy backend mismatch"),
        }
        self.meta.held.push(held);
        Ok(())
    }

    pub(crate) fn held(&self) -> impl Iterator<Item = (usize, &Held)> {
        self.meta.held.iter().enumerate()
    }

    pub(crate) fn held_bytes(&self, i: usize) -> Result<Vec<u8>> {
        self.held_bytes
            .get(i)
            .cloned()
            .context("missing pending copy bytes")
    }

    pub(crate) fn held_file(&self, i: usize) -> Result<fs::File> {
        let path = self
            .dir
            .as_ref()
            .context("missing checkpoint directory")?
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
}
