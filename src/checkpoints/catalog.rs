use super::{
    ApiError,
    image::{Engine, Image, Summary},
    valid_name,
};
use crate::error::FromAnyhow as _;
use crate::error::{Result, ensure, within};
use crate::{admin_reset::ResetHandles, config::Service, store_guard as guard};
use azuifer_core::extent_readers::ExtentHome;
use azuniverse_runtime::{keep_database_private, keep_private_or_warn};
use ohno::IntoAppError as _;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};
use uuid::Uuid;

const HOME: &str = ".azuifer-checkpoints";

#[derive(Clone, Serialize, Deserialize)]
struct Index {
    format: u8,
    names: BTreeMap<String, String>,
    undo: Option<String>,
}

fn read_index(root: &Path) -> Result<Option<Index>> {
    let path = root.join("index.json");
    guard::require_file_if_present(&path)?;
    let index: Index = match File::open(path) {
        Ok(file) => serde_json::from_reader(file)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        index.format == 1 && index.names.len() <= 32 && index.names.keys().all(|n| valid_name(n)),
        "invalid checkpoint index"
    );
    for id in index.names.values().chain(index.undo.iter()) {
        image_dir(root, id)?;
    }
    Ok(Some(index))
}

/// Offline reset must not delete an unrelated directory just because its name matches.
pub(crate) fn owned_directory(location: &Path) -> Result<Option<PathBuf>> {
    let root = location.join(HOME);
    match fs::symlink_metadata(&root) {
        Ok(_) => guard::require_directory(&root)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    Ok(read_index(&root)?.map(|_| root))
}

struct Disk {
    root: PathBuf,
    _lock: File,
    index: Index,
    synced: bool,
}

fn image_dir(root: &Path, id: &str) -> Result<PathBuf> {
    ensure!(
        id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid checkpoint image ID"
    );
    Ok(root.join(format!("image-{id}")))
}

fn lock(path: &Path) -> Result<File> {
    guard::require_file_if_present(path)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?;
    file.try_lock()
        .into_app_err_with(|| format!("checkpoint operation cannot lock {}", path.display()))?;
    Ok(file)
}

impl Disk {
    fn open(location: &Path, enabled: bool) -> Result<Option<Self>> {
        let root = location.join(HOME);
        match fs::symlink_metadata(&root) {
            Ok(_) => {
                guard::require_directory(location)?;
                guard::require_directory(&root)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound && !enabled => return Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(location)?;
                guard::require_directory(location)?;
                let builder = fs::DirBuilder::new();
                #[cfg(unix)]
                let builder = {
                    use std::os::unix::fs::DirBuilderExt as _;
                    let mut builder = builder;
                    builder.mode(0o700);
                    builder
                };
                builder.create(&root)?;
                guard::sync_directory(location)?;
            }
            Err(e) => return Err(e.into()),
        }
        keep_private_or_warn(&root);
        if !enabled && read_index(&root)?.is_none() {
            return Ok(None);
        }
        let held = lock(&root.join("catalog.lock"))?;
        let index = read_index(&root)?;
        let fresh = index.is_none();
        if fresh {
            for entry in fs::read_dir(&root)? {
                ensure!(
                    entry?.file_name() == "catalog.lock",
                    "refusing to initialize a nonempty directory without a checkpoint index"
                );
            }
        }
        let mut disk = Self {
            root,
            _lock: held,
            index: index.unwrap_or_else(|| Index {
                format: 1,
                names: BTreeMap::new(),
                undo: None,
            }),
            synced: true,
        };
        if fresh {
            disk.publish(disk.index.clone())?;
        }
        if let Some(id) = disk.index.undo.clone() {
            disk.recover(location, &id)?;
        }
        // A crash before publishing a name, or after removing one, can leave an image.
        for entry in fs::read_dir(&disk.root)? {
            let entry = entry?;
            if let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_prefix("image-"))
                && image_dir(&disk.root, id).is_ok()
                && !disk.index.names.values().any(|kept| kept == id)
            {
                guard::require_directory(&entry.path())?;
                fs::remove_dir_all(entry.path())?;
            }
        }
        Ok(Some(disk))
    }

    fn publish(&mut self, next: Index) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(&self.root)?;
        serde_json::to_writer(file.as_file_mut(), &next)?;
        file.as_file().sync_all()?;
        file.persist(self.root.join("index.json"))?;
        self.index = next;
        self.synced = false;
        guard::sync_directory(&self.root)?;
        self.synced = true;
        Ok(())
    }

    fn journal(&mut self, undo: Option<String>) -> Result<()> {
        self.publish(Index {
            undo,
            ..self.index.clone()
        })
    }

    /// Replay the durable before-image under the normal service locks, *before* opening,
    /// recovering or seeding any store. Like store startup, it first tries to restrict access
    /// to store-owned folders, content and SQLite files, and warns if that fails. On Windows,
    /// access granted to named users and groups is preserved. Idempotent after interruption.
    fn recover(&mut self, location: &Path, id: &str) -> Result<()> {
        let image = Image::open(image_dir(&self.root, id)?)?;
        let services =
            Service::parse_names(image.meta.summary.services.iter().map(String::as_str)).app()?;
        let mut locked = Vec::new();
        for engine in Engine::ALL.into_iter().filter(|e| e.selected(&services)) {
            let layout = engine.layout(location);
            guard::require_directory(&layout.directory)?;
            // The data folder itself is the user's choice and stays as it is.
            if layout.directory != location {
                keep_private_or_warn(&layout.directory);
            }
            let held = lock(&layout.directory.join(layout.lock))?;
            if let Some(content) = &layout.content {
                keep_private_or_warn(content);
            }
            guard::require_database(&layout.directory, layout.database)?;
            let database = layout.directory.join(layout.database);
            // A missing database stays missing, so that opening it below fails as before.
            if fs::symlink_metadata(&database).is_ok() {
                keep_database_private(&database)?;
            }
            let db = Connection::open_with_flags(&database, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
            locked.push((engine, layout, db, held));
        }
        for (engine, layout, db, _) in &mut locked {
            image.restore(
                *engine,
                db,
                layout
                    .content
                    .as_deref()
                    .map(|dir| ExtentHome::Disk(dir, None)),
            )?;
        }
        self.journal(None)?;
        azuifer_core::observability::record(
            azuifer_core::observability::CheckpointRecoveredRestoreEvent,
        );
        Ok(())
    }
}

pub(super) struct Catalog {
    disk: Option<Disk>,
    named: BTreeMap<String, Image>,
}

impl Catalog {
    pub(super) fn open(location: Option<&Path>, enabled: bool, max: usize) -> Result<Self> {
        let disk = location
            .map(|p| Disk::open(p, enabled))
            .transpose()?
            .flatten();
        let mut named = BTreeMap::new();
        if enabled && let Some(disk) = &disk {
            ensure!(
                disk.index.names.len() <= max,
                "saved checkpoints exceed --max-checkpoints; raise the limit or delete checkpoints first"
            );
            for (name, id) in &disk.index.names {
                named.insert(name.clone(), Image::open(image_dir(&disk.root, id)?)?);
            }
        }
        Ok(Self { disk, named })
    }

    /// The name and summary of each checkpoint, and whether this version can restore it.
    pub(super) fn list(&self) -> impl Iterator<Item = (&str, &Summary, bool)> {
        self.named
            .iter()
            .map(|(n, i)| (n.as_str(), &i.meta.summary, i.restorable))
    }

    pub(super) fn synced(&self) -> bool {
        self.disk.as_ref().is_none_or(|d| d.synced)
    }

    fn capture(&self, h: &ResetHandles) -> Result<(String, Image)> {
        let id = Uuid::new_v4().simple().to_string();
        let dir = self
            .disk
            .as_ref()
            .map(|d| image_dir(&d.root, &id))
            .transpose()?;
        if let Some(dir) = &dir {
            fs::create_dir(dir)?;
        }
        let mut image = Image::new(dir, &h.running);
        let mut capture = || -> Result<()> {
            if let Some(s) = &h.namespace {
                s.with_checkpoint_source(|db, extents, held| {
                    within(|| {
                        image.capture(Engine::Namespace, db, Some(extents))?;
                        for (item, bytes, path) in held {
                            image.save_held(
                                super::image::Held {
                                    key: item.key.clone(),
                                    id: item.id.clone(),
                                    due: item.due,
                                    md5: item.md5,
                                    length: item.length,
                                },
                                *bytes,
                                *path,
                            )?;
                        }
                        Ok(())
                    })
                })
                .app()?;
            }
            if let Some(s) = &h.queue {
                s.with_db(|db| within(|| image.capture(Engine::Queue, db, None)))
                    .app()?;
            }
            if let Some(s) = &h.table {
                s.with_db(|db| within(|| image.capture(Engine::Table, db, None)))
                    .app()?;
            }
            if let Some(s) = &h.files {
                s.with_checkpoint_source(|db, extents| {
                    within(|| image.capture(Engine::Files, db, Some(extents)))
                })
                .app()?;
            }
            if h.config.test_clock {
                let clock = h.clock.state();
                image.meta.clock = Some(clock.offset_ms);
                image.meta.frozen_at = clock.frozen.then_some(clock.unix_ms);
            }
            image.meta.faults = h.faults.as_ref().map(|f| f.snapshot());
            image.seal()?;
            if let Some(disk) = &self.disk {
                guard::sync_directory(&disk.root)?;
            }
            Ok(())
        };
        if let Err(e) = capture() {
            discard(image)?;
            return Err(e);
        }
        Ok((id, image))
    }

    pub(super) fn create(
        &mut self,
        h: &ResetHandles,
        name: String,
        overwrite: bool,
    ) -> Result<Summary, ApiError> {
        if self.named.contains_key(&name) {
            if !overwrite {
                return Err(ApiError::Conflict("checkpoint already exists"));
            }
        } else if self.named.len() >= h.config.max_checkpoints {
            return Err(ApiError::Conflict("checkpoint count limit reached"));
        }
        let (id, image) = self.capture(h)?;
        if let Some(disk) = &mut self.disk {
            let mut index = disk.index.clone();
            index.names.insert(name.clone(), id);
            if let Err(e) = disk.publish(index) {
                if disk.synced {
                    discard(image)?;
                }
                return Err(e.into());
            }
        }
        let summary = image.meta.summary.clone();
        if let Some(old) = self.named.insert(name, image) {
            clean_up(old);
        }
        Ok(summary)
    }

    pub(super) fn delete(&mut self, name: &str) -> Result<(), ApiError> {
        if !self.named.contains_key(name) {
            return Err(ApiError::Missing);
        }
        if let Some(disk) = &mut self.disk {
            let mut index = disk.index.clone();
            index.names.remove(name);
            disk.publish(index)?;
        }
        clean_up(self.named.remove(name).ok_or(ApiError::Missing)?);
        Ok(())
    }

    pub(super) fn restore(
        &mut self,
        h: &ResetHandles,
        name: &str,
        healthy: &mut bool,
    ) -> Result<(), ApiError> {
        let image = self.named.get(name).ok_or(ApiError::Missing)?;
        let services = h.running.iter().map(|s| s.name()).collect::<Vec<_>>();
        if image.meta.summary.services != services
            || image.meta.clock.is_some() != h.config.test_clock
            || image.meta.faults.is_some() != h.faults.is_some()
        {
            return Err(ApiError::Conflict(
                "checkpoint services or test controls differ from this instance",
            ));
        }
        if !image.restorable {
            return Err(ApiError::Conflict(
                "this checkpoint was saved by another Azuifer version and can't be restored; delete it, or restore it with the version that saved it on a copy of the data folder from before the upgrade",
            ));
        }
        let (id, before) = self.capture(h)?;
        // Nothing may observe a partial restore, including after a cancelled HTTP call or
        // an I/O failure during rollback. Re-enable serving only once the journal is clear.
        *healthy = false;
        if let Some(disk) = &mut self.disk
            && let Err(e) = disk.journal(Some(id))
        {
            if disk.synced {
                *healthy = true;
                discard(before)?;
            }
            return Err(e.into());
        }
        let result = apply(h, image);
        if let Err(original) = &result {
            apply(h, &before).into_app_err_with(|| {
                format!("rollback failed after restore error: {original:#}")
            })?;
        }
        if let Some(disk) = &mut self.disk {
            disk.journal(None)?;
        }
        *healthy = true;
        clean_up(before);
        Ok(result?)
    }
}

fn apply(h: &ResetHandles, image: &Image) -> Result<()> {
    if let Some(s) = &h.namespace {
        let held: Vec<azuifer_blob::HeldCopy> = image
            .held()
            .map(|(_, item)| azuifer_blob::HeldCopy {
                key: item.key.clone(),
                id: item.id.clone(),
                due: item.due,
                md5: item.md5,
                length: item.length,
            })
            .collect();
        s.with_checkpoint_target(
            &h.config.versioning_accounts,
            held,
            |i| within(|| image.held_bytes(i)),
            |i, dst| within(|| Ok(std::io::copy(&mut image.held_file(i)?, dst)?)),
            |db, dir| within(|| image.restore(Engine::Namespace, db, Some(dir))),
        )
        .app()?;
    }
    if let Some(s) = &h.queue {
        s.with_db(|db| within(|| image.restore(Engine::Queue, db, None)))
            .app()?;
    }
    if let Some(s) = &h.table {
        s.with_db(|db| within(|| image.restore(Engine::Table, db, None)))
            .app()?;
    }
    if let Some(s) = &h.files {
        s.with_checkpoint_target(|db, extents| {
            within(|| image.restore(Engine::Files, db, Some(extents)))
        })
        .app()?;
    }
    if let (Some(faults), Some(saved)) = (&h.faults, &image.meta.faults) {
        faults.restore(saved).app()?;
    }
    if let Some(offset) = image.meta.clock {
        h.clock
            .restore(offset, image.meta.frozen_at)
            .map_err(|error| ohno::app_err!("the saved clock is not valid: {error:?}"))?;
    }
    Ok(())
}

/// Removes an image that nothing names any more. The change that dropped it is already published, so
/// a failure must not fail the request; opening the catalog removes what is left over.
fn clean_up(image: Image) {
    if let Err(error) = discard(image) {
        tracing::warn!(%error, "could not remove an unused checkpoint; the next start will");
    }
}

fn discard(image: Image) -> Result<()> {
    if let Some(dir) = image.dir {
        guard::require_directory(&dir)?;
        fs::remove_dir_all(dir)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn write_index(root: &Path, text: &str) {
        fs::create_dir_all(root).unwrap();
        fs::write(root.join("index.json"), text).unwrap();
    }

    fn index_with(names: &str, format: u8, undo: &str) -> String {
        format!(r#"{{"format":{format},"names":{{{names}}},"undo":{undo}}}"#)
    }

    #[test]
    fn an_index_is_validated_before_anything_in_it_is_trusted() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        assert!(read_index(root).unwrap().is_none());
        write_index(root, "{ truncated");
        assert!(read_index(root).is_err());
        let good = format!(r#""keep":"{ID}""#);
        write_index(root, &index_with(&good, 1, "null"));
        assert_eq!(read_index(root).unwrap().unwrap().names.len(), 1);
        for (why, text) in [
            ("format", index_with(&good, 2, "null")),
            (
                "name",
                index_with(&format!(r#""Bad Name":"{ID}""#), 1, "null"),
            ),
            ("image id", index_with(r#""keep":"../escape""#, 1, "null")),
            ("undo id", index_with(&good, 1, r#""short""#)),
        ] {
            write_index(root, &text);
            assert!(read_index(root).is_err(), "{why}");
        }
        let many: Vec<String> = (0..33).map(|i| format!(r#""n{i}":"{ID}""#)).collect();
        write_index(root, &index_with(&many.join(","), 1, "null"));
        assert!(read_index(root).is_err(), "more than 32 names");
    }

    #[test]
    fn offline_reset_only_owns_a_directory_that_holds_a_checkpoint_index() {
        let dir = tempfile::tempdir().unwrap();
        assert!(owned_directory(dir.path()).unwrap().is_none());
        let root = dir.path().join(HOME);
        fs::create_dir(&root).unwrap();
        assert!(owned_directory(dir.path()).unwrap().is_none(), "no index");
        write_index(&root, &index_with("", 1, "null"));
        assert_eq!(owned_directory(dir.path()).unwrap(), Some(root.clone()));
        write_index(&root, "garbage");
        assert!(owned_directory(dir.path()).is_err());
        fs::remove_dir_all(&root).unwrap();
        fs::write(&root, b"a file named like the directory").unwrap();
        assert!(owned_directory(dir.path()).is_err());
    }

    /// The files in `path` that another user of this computer can open.
    #[cfg(unix)]
    fn others_can_open(path: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt as _;
        fs::metadata(path).unwrap().permissions().mode() & 0o077 != 0
    }

    #[cfg(windows)]
    fn others_can_open(path: &Path) -> bool {
        let scratch = tempfile::tempdir().unwrap();
        let saved = scratch.path().join("saved");
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(["/save", &saved.to_string_lossy(), "/q"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let bytes = fs::read(saved).unwrap();
        let text: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let text = String::from_utf16(&text).unwrap();
        [";;;BU)", ";;;AU)", ";;;WD)"]
            .iter()
            .any(|group| text.contains(group))
    }

    /// Leaves `path` as an earlier version did on a shared computer.
    #[cfg(unix)]
    fn open_to_others(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = if path.is_dir() { 0o755 } else { 0o644 };
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(windows)]
    fn open_to_others(path: &Path) {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .args(["/grant", "*S-1-5-32-545:RX", "/q"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn recovering_an_interrupted_restore_first_closes_the_store_to_other_users() {
        let dir = tempfile::tempdir().unwrap();
        let location = dir.path();
        let layout = Engine::Queue.layout(location);
        fs::create_dir(&layout.directory).unwrap();
        let database = layout.directory.join(layout.database);
        let live = Connection::open(&database).unwrap();
        live.execute_batch("PRAGMA user_version = 3; CREATE TABLE rows (value TEXT);")
            .unwrap();
        let saved = Connection::open_in_memory().unwrap();
        saved
            .execute_batch(
                "PRAGMA user_version = 3; CREATE TABLE rows (value TEXT);
                 INSERT INTO rows VALUES ('saved');",
            )
            .unwrap();
        drop(live);

        let root = location.join(HOME);
        let image_path = image_dir(&root, ID).unwrap();
        fs::create_dir_all(&image_path).unwrap();
        let services = BTreeSet::from([Service::Queue]);
        let mut image = Image::new(Some(image_path), &services);
        image.capture(Engine::Queue, &saved, None).unwrap();
        image.seal().unwrap();
        write_index(&root, &index_with("", 1, &format!(r#""{ID}""#)));
        for path in [&layout.directory, &database] {
            open_to_others(path);
            assert!(others_can_open(path), "{}", path.display());
        }

        let disk = Disk::open(location, true).unwrap().unwrap();
        assert!(disk.index.undo.is_none(), "the restore was finished");
        drop(disk);
        for path in [&layout.directory, &database] {
            assert!(!others_can_open(path), "{}", path.display());
        }
        let restored = Connection::open(&database).unwrap();
        let value: String = restored
            .query_row("SELECT value FROM rows", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, "saved");
    }

    #[test]
    fn opening_a_catalog_creates_initializes_and_refuses_what_it_does_not_own() {
        let dir = tempfile::tempdir().unwrap();
        let location = dir.path().join("data");
        assert!(Disk::open(&location, false).unwrap().is_none());
        assert!(!location.exists(), "a disabled catalog creates nothing");

        let disk = Disk::open(&location, true).unwrap().unwrap();
        assert!(disk.index.names.is_empty() && disk.synced);
        assert!(location.join(HOME).join("index.json").exists());
        let busy = Disk::open(&location, true).err().unwrap();
        assert!(busy.to_string().contains("cannot lock"), "{busy:#}");
        drop(disk);
        assert!(
            Disk::open(&location, false).unwrap().is_some(),
            "an existing index stays managed"
        );

        let foreign = dir.path().join("foreign");
        fs::create_dir_all(foreign.join(HOME)).unwrap();
        fs::write(foreign.join(HOME).join("notes.txt"), b"mine").unwrap();
        let refused = Disk::open(&foreign, true).err().unwrap();
        assert!(
            refused.to_string().contains("nonempty directory"),
            "{refused:#}"
        );
        assert!(Disk::open(&foreign, false).unwrap().is_none());
        assert!(foreign.join(HOME).join("notes.txt").exists());
    }

    #[test]
    fn opening_removes_only_unnamed_images_left_by_a_crash() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join(HOME);
        let kept = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        write_index(
            &root,
            &index_with(&format!(r#""keep":"{kept}""#), 1, "null"),
        );
        for name in [
            format!("image-{kept}"),
            format!("image-{ID}"),
            "image-nothex".into(),
            "other".into(),
        ] {
            fs::create_dir(root.join(name)).unwrap();
        }
        drop(Disk::open(dir.path(), true).unwrap().unwrap());
        assert!(root.join(format!("image-{kept}")).exists());
        assert!(!root.join(format!("image-{ID}")).exists(), "orphan image");
        assert!(root.join("image-nothex").exists() && root.join("other").exists());
    }

    #[test]
    fn more_saved_checkpoints_than_the_limit_refuse_to_start() {
        let dir = tempfile::tempdir().unwrap();
        let mut disk = Disk::open(dir.path(), true).unwrap().unwrap();
        let mut index = disk.index.clone();
        for (name, id) in [("one", ID), ("two", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")] {
            fs::create_dir(image_dir(&disk.root, id).unwrap()).unwrap();
            index.names.insert(name.into(), id.into());
        }
        disk.publish(index).unwrap();
        drop(disk);
        let refused = Catalog::open(Some(dir.path()), true, 1).err().unwrap();
        assert!(refused.to_string().contains("exceed --max-checkpoints"));
    }

    #[test]
    fn publishing_keeps_the_previous_index_when_it_cannot_write() {
        let dir = tempfile::tempdir().unwrap();
        let mut disk = Disk::open(dir.path(), true).unwrap().unwrap();
        fs::remove_dir_all(&disk.root).unwrap();
        let mut next = disk.index.clone();
        next.undo = Some(ID.into());
        assert!(disk.publish(next).is_err());
        assert!(
            disk.index.undo.is_none(),
            "memory still matches the last durable index"
        );
    }

    /// A restore replaces the database behind SQLite's own count of changes.
    #[test]
    fn a_restored_database_counts_against_the_memory_limit_at_once() {
        use rusqlite::{Connection, backup::Backup};
        use std::collections::HashSet;

        let clock = azuifer_core::clock::Clock::new();
        let budget = azuifer_core::memory::Budget::from(8 << 20);
        let restore_larger = |db: &mut Connection| {
            let mut saved = Connection::open_in_memory()?;
            Backup::new(db, &mut saved)?.step(-1)?;
            saved.execute_batch("CREATE TABLE padding AS SELECT zeroblob(6 << 20)")?;
            Backup::new(&saved, db)?.step(-1)?;
            anyhow::Ok(())
        };
        let charged = |service: &str| {
            assert!(budget.reserve(budget.limit()).is_none(), "{service}");
        };

        let blobs =
            azuifer_blob::Store::open(None, budget.clone(), clock.clone(), HashSet::new()).unwrap();
        blobs
            .with_checkpoint_target(
                &HashSet::new(),
                [],
                |_| unreachable!(),
                |_, _| unreachable!(),
                |db, _| restore_larger(db),
            )
            .unwrap();
        charged("blob");
        drop(blobs);

        let queues = azuifer_queue::Store::open_within(None, &budget, clock.clone()).unwrap();
        queues.with_db(restore_larger).unwrap();
        charged("queue");
        drop(queues);

        let tables = azuifer_table::Store::open_within(None, &budget).unwrap();
        tables.with_db(restore_larger).unwrap();
        charged("table");
        drop(tables);

        let files = azuifer_files::Store::open(None, budget.clone(), clock).unwrap();
        files
            .with_checkpoint_target(|db, _| restore_larger(db))
            .unwrap();
        charged("file");
        drop(files);
        assert!(budget.reserve(budget.limit()).is_some());
    }
}
