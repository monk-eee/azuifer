use super::{
    ApiError,
    image::{Engine, Image, Summary},
    valid_name,
};
use crate::{admin_reset::ResetHandles, config::Service, store::guard};
use anyhow::{Context as _, Result, ensure};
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
        .with_context(|| format!("checkpoint operation cannot lock {}", path.display()))?;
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
    /// recovering or seeding any store. Idempotent if recovery itself was interrupted.
    fn recover(&mut self, location: &Path, id: &str) -> Result<()> {
        let image = Image::open(image_dir(&self.root, id)?)?;
        let services =
            Service::parse_names(image.meta.summary.services.iter().map(String::as_str))?;
        let mut locked = Vec::new();
        for engine in Engine::ALL.into_iter().filter(|e| e.selected(&services)) {
            let layout = engine.layout(location);
            guard::require_directory(&layout.directory)?;
            let held = lock(&layout.directory.join(layout.lock))?;
            guard::require_database(&layout.directory, layout.database)?;
            let db = Connection::open_with_flags(
                layout.directory.join(layout.database),
                OpenFlags::SQLITE_OPEN_READ_WRITE,
            )?;
            locked.push((engine, layout, db, held));
        }
        for (engine, layout, db, _) in &mut locked {
            image.restore(
                *engine,
                db,
                layout.content.as_deref().map(|dir| (dir, None)),
            )?;
        }
        self.journal(None)?;
        tracing::warn!("recovered interrupted checkpoint restore");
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

    pub(super) fn list(&self) -> impl Iterator<Item = (&str, &Summary)> {
        self.named
            .iter()
            .map(|(n, i)| (n.as_str(), &i.meta.summary))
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
                s.capture_checkpoint(&mut image)?;
            }
            if let Some(s) = &h.queue {
                s.capture_checkpoint(&mut image)?;
            }
            if let Some(s) = &h.table {
                s.capture_checkpoint(&mut image)?;
            }
            if let Some(s) = &h.files {
                s.capture_checkpoint(&mut image)?;
            }
            image.meta.clock = h.config.test_clock.then(|| h.clock.offset());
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
            discard(old)?;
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
        discard(self.named.remove(name).ok_or(ApiError::Missing)?)?;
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
            apply(h, &before)
                .with_context(|| format!("rollback failed after restore error: {original:#}"))?;
        }
        if let Some(disk) = &mut self.disk {
            disk.journal(None)?;
        }
        *healthy = true;
        discard(before)?;
        Ok(result?)
    }
}

fn apply(h: &ResetHandles, image: &Image) -> Result<()> {
    if let Some(s) = &h.namespace {
        s.restore_checkpoint(image, &h.config.versioning_accounts)?;
    }
    if let Some(s) = &h.queue {
        s.restore_checkpoint(image)?;
    }
    if let Some(s) = &h.table {
        s.restore_checkpoint(image)?;
    }
    if let Some(s) = &h.files {
        s.restore_checkpoint(image)?;
    }
    if let (Some(faults), Some(saved)) = (&h.faults, &image.meta.faults) {
        faults.restore(saved)?;
    }
    if let Some(offset) = image.meta.clock {
        h.clock.set_offset(offset);
    }
    Ok(())
}

fn discard(image: Image) -> Result<()> {
    if let Some(dir) = image.dir {
        guard::require_directory(&dir)?;
        fs::remove_dir_all(dir)?;
    }
    Ok(())
}
