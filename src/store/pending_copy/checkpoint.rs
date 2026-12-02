use super::{Staged, slot};
use crate::{
    checkpoints::image::{Engine, Held, Image},
    store::{Mode, Store, UploadedData, snapshots, staging_file},
};
use anyhow::{Result, ensure};
use azuifer_core::domain::{
    AccountName, BlobKey, BlobPath, ContainerKey, ContainerName, ContentLength,
};
use std::{
    collections::{HashMap, HashSet},
    io,
};

impl Store {
    pub(crate) fn capture_checkpoint(&self, image: &mut Image) -> Result<()> {
        let db = self
            .0
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("namespace lock poisoned"))?;
        let extents = match &self.0.mode {
            Mode::Disk { extents, .. } => Some(extents.as_path()),
            Mode::Memory { .. } => None,
        };
        image.capture(Engine::Namespace, &db, extents)?;
        let copies = self
            .0
            .pending_copies
            .lock()
            .map_err(|_| anyhow::anyhow!("pending copy lock poisoned"))?;
        for (key, staged) in copies.iter() {
            let item = Held {
                key: key.clone(),
                id: staged.id.clone(),
                due: staged.due,
                md5: staged.md5,
                length: staged.length.0,
            };
            match &staged.data {
                UploadedData::Memory(bytes) => image.save_held(item, Some(bytes), None)?,
                UploadedData::Disk(file) => image.save_held(item, None, Some(file.path()))?,
            }
        }
        Ok(())
    }

    pub(crate) fn restore_checkpoint(
        &self,
        image: &Image,
        versioned: &HashSet<AccountName>,
    ) -> Result<()> {
        let mut db = self
            .0
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("namespace lock poisoned"))?;
        let mut copies = self
            .0
            .pending_copies
            .lock()
            .map_err(|_| anyhow::anyhow!("pending copy lock poisoned"))?;
        let mut replacement = HashMap::new();
        for (i, item) in image.held() {
            let [account, container, path] = &item.key;
            let key = BlobKey {
                container: ContainerKey {
                    account: AccountName::parse(account)
                        .map_err(|_| anyhow::anyhow!("invalid pending copy account"))?,
                    name: ContainerName::parse(container)
                        .map_err(|_| anyhow::anyhow!("invalid pending copy container"))?,
                },
                path: BlobPath::parse(path.clone())
                    .map_err(|_| anyhow::anyhow!("invalid pending copy path"))?,
            };
            let data = match &self.0.mode {
                Mode::Disk { extents, .. } => {
                    let mut staged = staging_file(extents)?;
                    ensure!(
                        io::copy(&mut image.held_file(i)?, staged.as_file_mut())? == item.length,
                        "incomplete pending copy"
                    );
                    UploadedData::Disk(staged)
                }
                Mode::Memory { .. } => UploadedData::Memory(image.held_bytes(i)?),
            };
            let staged = Staged {
                key,
                id: item.id.clone(),
                due: item.due,
                md5: item.md5,
                data,
                length: ContentLength(item.length),
            };
            ensure!(
                replacement.insert(slot(&staged.key), staged).is_none(),
                "duplicate pending copy"
            );
        }
        let dir = match &self.0.mode {
            Mode::Disk {
                extents, readers, ..
            } => Some((extents.as_path(), Some(readers.as_ref()))),
            Mode::Memory { .. } => None,
        };
        image.restore(Engine::Namespace, &mut db, dir)?;
        // The copied versioning table mirrors startup options, not client-written state.
        snapshots::set_versioned_accounts(&mut db, versioned.iter().map(AccountName::as_str))?;
        if let Mode::Disk { pinned, .. } = &self.0.mode {
            pinned
                .lock()
                .map_err(|_| anyhow::anyhow!("extent pin lock poisoned"))?
                .clear();
            snapshots::load_pins(&db, &self.0.mode)?;
        }
        *copies = replacement;
        Ok(())
    }
}
