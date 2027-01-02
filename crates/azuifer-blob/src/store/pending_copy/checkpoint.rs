use super::{Staged, slot};
use crate::store::{Mode, Store, UploadedData, snapshots, staging_file};
use anyhow::{Result, ensure};
use axum::body::Bytes;
use azuifer_core::{
    domain::{AccountName, BlobKey, BlobPath, ContainerKey, ContainerName, ContentLength},
    extent_readers::ExtentHome,
    runtime_metrics,
};
use rusqlite::Connection;
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    path::Path,
    sync::PoisonError,
};

pub struct HeldCopy {
    pub key: [String; 3],
    pub id: String,
    pub due: i64,
    pub md5: [u8; 16],
    pub length: u64,
}

pub type HeldEntry<'a> = (HeldCopy, Option<&'a Bytes>, Option<&'a Path>);

impl Store {
    pub fn with_checkpoint_source(
        &self,
        f: impl FnOnce(&Connection, ExtentHome<'_>, &[HeldEntry<'_>]) -> Result<()>,
    ) -> Result<()> {
        let db = runtime_metrics::lock(
            runtime_metrics::Store::Namespace,
            &self.0.db,
            runtime_metrics::Access::Read,
        );
        let extents = match &self.0.mode {
            Mode::Disk { extents, .. } => ExtentHome::Disk(extents, None),
            Mode::Memory { contents, .. } => ExtentHome::Memory(contents),
        };
        let copies = self
            .0
            .pending_copies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let held: Vec<HeldEntry<'_>> = copies
            .iter()
            .map(|(key, staged)| {
                let item = HeldCopy {
                    key: key.clone(),
                    id: staged.id.clone(),
                    due: staged.due,
                    md5: staged.md5,
                    length: staged.length.0,
                };
                match &staged.data {
                    UploadedData::Memory(bytes) | UploadedData::Small(bytes) => {
                        (item, Some(bytes), None)
                    }
                    UploadedData::Disk(file) => (item, None, Some(file.path())),
                    UploadedData::Prepared { path, .. } => (item, None, path.as_deref()),
                }
            })
            .collect();
        f(&db, extents, &held)
    }

    pub fn with_checkpoint_target(
        &self,
        versioned: &HashSet<AccountName>,
        held_items: impl IntoIterator<Item = HeldCopy>,
        mut read_held_bytes: impl FnMut(usize) -> Result<Bytes>,
        mut copy_held_file: impl FnMut(usize, &mut File) -> Result<u64>,
        restore_db: impl FnOnce(&mut Connection, ExtentHome<'_>) -> Result<()>,
    ) -> Result<()> {
        let mut db = runtime_metrics::lock(
            runtime_metrics::Store::Namespace,
            &self.0.db,
            runtime_metrics::Access::Write,
        );
        let _readers =
            match &self.0.mode {
                Mode::Disk { read_pool, .. } => Some(read_pool.pause().map_err(|error| {
                    anyhow::anyhow!("could not pause namespace reads: {error:?}")
                })?),
                Mode::Memory { .. } => None,
            };
        let mut copies = self
            .0
            .pending_copies
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut replacement = HashMap::new();
        for (i, item) in held_items.into_iter().enumerate() {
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
                        copy_held_file(i, staged.as_file_mut())? == item.length,
                        "incomplete pending copy"
                    );
                    UploadedData::Disk(staged)
                }
                Mode::Memory { .. } => UploadedData::Memory(read_held_bytes(i)?),
            };
            let staged = Staged {
                key,
                id: item.id.clone(),
                due: item.due,
                md5: item.md5,
                data,
                length: ContentLength(item.length),
                completion: None,
            };
            ensure!(
                replacement.insert(slot(&staged.key), staged).is_none(),
                "duplicate pending copy"
            );
        }
        let dir = match &self.0.mode {
            Mode::Disk {
                extents, readers, ..
            } => ExtentHome::Disk(extents, Some(readers)),
            Mode::Memory { contents, .. } => ExtentHome::Memory(contents),
        };
        let restored = restore_db(&mut db, dir);
        if let Mode::Memory { metadata, .. } = &self.0.mode {
            metadata.replaced(&db);
        }
        restored?;
        self.0.expired_blocks.look_again();
        // The copied versioning table mirrors startup options, not client-written state.
        snapshots::set_versioned_accounts(&mut db, versioned.iter().map(AccountName::as_str))?;
        *copies = replacement;
        Ok(())
    }
}
