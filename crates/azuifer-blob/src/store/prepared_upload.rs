//! Durable incoming content is prepared before entering the metadata mutex.

use super::{Inner, Mode, Store, Uploaded, UploadedData, extent, internal, io_error};
use azuifer_core::{
    domain::Result,
    extent_readers::{ExtentSlice, Piece, ReadBody},
};
#[cfg(unix)]
use std::fs::File;
use std::{fs, path::Path, sync::Arc};
use uuid::Uuid;

/// Removes the content again unless a committed transaction refers to it.
pub(super) struct PendingExtent {
    owner: Arc<Inner>,
    id: Uuid,
    _pins: ReadBody,
    committed: bool,
}

impl PendingExtent {
    /// Call this right after the commit, before anything that can fail.
    pub(super) fn commit(mut self) {
        if let Mode::Disk {
            readers, extents, ..
        } = &self.owner.mode
        {
            readers.retain(&extent(extents, self.id));
        }
        self.committed = true;
    }
}

impl Drop for PendingExtent {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        match &self.owner.mode {
            Mode::Disk { extents, .. } => {
                if let Err(error) = fs::remove_file(extent(extents, self.id))
                    && error.kind() != std::io::ErrorKind::NotFound
                {
                    io_error(error);
                }
            }
            Mode::Memory { contents, .. } => contents.remove(self.id),
        }
    }
}

impl Store {
    pub(super) async fn prepare_upload(
        &self,
        upload: Uploaded,
    ) -> Result<(Uploaded, Option<PendingExtent>)> {
        if let Mode::Memory { contents, .. } = &self.0.mode {
            let UploadedData::Memory(bytes) = upload.data else {
                return Err(internal("upload backend mismatch"));
            };
            let id = Uuid::new_v4();
            contents.insert(id, bytes);
            let pending = PendingExtent {
                owner: self.0.clone(),
                id,
                _pins: ReadBody::default(),
                committed: false,
            };
            let data = UploadedData::Prepared { id, path: None };
            return Ok((Uploaded { data, ..upload }, Some(pending)));
        }
        let owner = self.0.clone();
        azuifer_core::exec::spawn_blocking(move || {
            let Mode::Disk {
                extents, readers, ..
            } = &owner.mode
            else {
                return Err(internal("upload backend mismatch"));
            };
            let Uploaded {
                length,
                checksums,
                data,
            } = upload;
            let UploadedData::Disk(temp) = data else {
                return Err(internal("upload backend mismatch"));
            };
            let id = Uuid::new_v4();
            let path: Arc<Path> = extent(extents, id).into();
            let pins = ReadBody::new(
                vec![Piece::Disk(ExtentSlice {
                    path: path.clone(),
                    offset: 0,
                    length: length.0,
                })],
                Some(readers),
            );
            let rename = super::commit_tail::Timer::start(&owner.mode);
            let file = temp
                .persist_noclobber(&path)
                .map_err(|error| io_error(error.error))?;
            let pending = PendingExtent {
                owner: owner.clone(),
                id,
                _pins: pins,
                committed: false,
            };
            rename.finish("upload_rename");
            let sync = super::commit_tail::Timer::start(&owner.mode);
            let synced = file.sync_all().map_err(io_error);
            drop(file);
            synced?;
            #[cfg(unix)]
            File::open(extents)
                .and_then(|directory| directory.sync_all())
                .map_err(io_error)?;
            sync.finish("upload_sync");
            Ok((
                Uploaded {
                    length,
                    checksums,
                    data: UploadedData::Prepared {
                        id,
                        path: Some(path),
                    },
                },
                Some(pending),
            ))
        })
        .await
        .map_err(|_| internal("could not prepare upload"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{BlobRead, BlobWrite, ContainerCreate};
    use azuifer_core::{
        clock::Clock,
        conditions::Guard,
        domain::{
            AccountName, BlobKey, BlobPath, ContainerKey, ContainerName, ContentLength, Metadata,
            PublicAccess,
        },
    };
    use std::{sync::mpsc, time::Duration};

    fn key() -> BlobKey {
        BlobKey {
            container: ContainerKey {
                account: AccountName::parse("acct").unwrap(),
                name: ContainerName::parse("box").unwrap(),
            },
            path: BlobPath::parse("data".to_owned()).unwrap(),
        }
    }

    fn options() -> BlobWrite {
        BlobWrite {
            headers: Default::default(),
            metadata: Metadata::new(),
            guard: Guard::default(),
            tier: None,
            copy: None,
            md5: None,
            tags: Default::default(),
            protection: Default::default(),
            create_only: false,
            encryption: Default::default(),
        }
    }

    async fn upload(store: &Store, bytes: &[u8]) -> Uploaded {
        let mut receiving = store
            .begin_upload(ContentLength(bytes.len() as u64))
            .await
            .unwrap();
        receiving.append(bytes).await.unwrap();
        receiving.finish(None).await.unwrap()
    }

    async fn read(store: &Store) -> (azuifer_core::domain::Entity, Vec<u8>) {
        let result = store
            .read_path(
                key(),
                BlobRead {
                    guard: Guard::default(),
                    range: None,
                    with_body: true,
                    range_checksum: None,
                    customer_key: None,
                },
            )
            .await
            .unwrap();
        let super::super::PathRead::File(download) = result else {
            panic!("expected a block blob");
        };
        let mut bytes = Vec::new();
        download
            .payload
            .unwrap()
            .copy_into(download.info.length.0, |chunk| {
                bytes.extend_from_slice(chunk);
                Ok(())
            })
            .unwrap();
        (download.info.entity, bytes)
    }

    fn extent_count(root: &Path) -> usize {
        fs::read_dir(root.join("content"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().starts_with("extent-"))
            .count()
    }

    #[tokio::test]
    async fn durable_preparation_does_not_wait_for_the_metadata_mutex() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            Store::open(Some(directory.path()), 0, Clock::new(), Default::default()).unwrap();
        let incoming = upload(&store, b"durable private bytes").await;
        let held = store.clone();
        let (entered, waiting) = mpsc::channel();
        let (release, released) = mpsc::channel();
        let blocker = std::thread::spawn(move || {
            let _guard = held.0.db.lock().unwrap();
            entered.send(()).unwrap();
            released.recv().unwrap();
        });
        waiting.recv_timeout(Duration::from_secs(10)).unwrap();
        let prepared =
            tokio::time::timeout(Duration::from_secs(10), store.prepare_upload(incoming)).await;
        release.send(()).unwrap();
        blocker.join().unwrap();
        let (prepared, pending) = prepared.unwrap().unwrap();
        let UploadedData::Prepared {
            path: Some(path), ..
        } = prepared.data
        else {
            panic!("expected a prepared disk extent");
        };
        assert_eq!(fs::read(&path).unwrap(), b"durable private bytes");
        drop(pending);
        assert!(!path.exists());
        assert_eq!(extent_count(directory.path()), 0);
    }

    #[tokio::test]
    async fn dfs_flush_preserves_adopted_and_assembled_bytes_without_private_extent_leaks() {
        for prefix in [b"".as_slice(), b"head".as_slice()] {
            let directory = tempfile::tempdir().unwrap();
            let hns = [key().container.account.clone()].into_iter().collect();
            let store = Store::open(Some(directory.path()), 0, Clock::new(), hns).unwrap();
            store
                .create_container(
                    key().container,
                    ContainerCreate {
                        metadata: Metadata::new(),
                        public_access: PublicAccess::Private,
                        encryption: Default::default(),
                    },
                )
                .await
                .unwrap();
            store
                .put_blob(key(), options(), upload(&store, prefix).await)
                .await
                .unwrap();
            let mut expected = prefix.to_vec();
            if !prefix.is_empty() {
                store
                    .append_path(super::super::Append {
                        key: key(),
                        position: expected.len() as u64,
                        upload: upload(&store, b"stage").await,
                        guard: Guard::default(),
                        lease: super::super::LeaseUse::Hold,
                        limit: 1024,
                        flush: false,
                        encryption: Default::default(),
                    })
                    .await
                    .unwrap();
                expected.extend_from_slice(b"stage");
            }
            store
                .append_path(super::super::Append {
                    key: key(),
                    position: expected.len() as u64,
                    upload: upload(&store, b"tail").await,
                    guard: Guard::default(),
                    lease: super::super::LeaseUse::Hold,
                    limit: 1024,
                    flush: true,
                    encryption: Default::default(),
                })
                .await
                .unwrap();
            expected.extend_from_slice(b"tail");
            assert_eq!(read(&store).await.1, expected);
            assert_eq!(extent_count(directory.path()), 1);
        }
    }

    #[tokio::test]
    async fn dfs_flush_references_large_pieces_instead_of_copying_them() {
        let directory = tempfile::tempdir().unwrap();
        let hns: std::collections::HashSet<_> =
            [key().container.account.clone()].into_iter().collect();
        let store = Store::open(Some(directory.path()), 0, Clock::new(), hns.clone()).unwrap();
        store
            .create_container(
                key().container,
                ContainerCreate {
                    metadata: Metadata::new(),
                    public_access: PublicAccess::Private,
                    encryption: Default::default(),
                },
            )
            .await
            .unwrap();
        store
            .put_blob(key(), options(), upload(&store, b"").await)
            .await
            .unwrap();
        let mut expected = Vec::new();
        for (byte, flush) in [(1, false), (2, true), (3, true)] {
            let piece = vec![byte; 100_000];
            store
                .append_path(super::super::Append {
                    key: key(),
                    position: expected.len() as u64,
                    upload: upload(&store, &piece).await,
                    guard: Guard::default(),
                    lease: super::super::LeaseUse::Hold,
                    limit: 1 << 20,
                    flush,
                    encryption: Default::default(),
                })
                .await
                .unwrap();
            expected.extend(piece);
        }
        assert!(read(&store).await.1 == expected);
        assert_eq!(extent_count(directory.path()), 3, "one extent per append");
        drop(store);
        let store = Store::open(Some(directory.path()), 0, Clock::new(), hns).unwrap();
        assert!(
            read(&store).await.1 == expected,
            "recovery keeps every piece"
        );
        store
            .put_blob(key(), options(), upload(&store, b"new").await)
            .await
            .unwrap();
        assert_eq!(extent_count(directory.path()), 1, "an overwrite frees them");
    }

    #[tokio::test]
    async fn rejected_rolled_back_and_skipped_uploads_preserve_only_the_committed_extent() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            Store::open(Some(directory.path()), 0, Clock::new(), Default::default()).unwrap();
        store
            .create_container(
                key().container,
                ContainerCreate {
                    metadata: Metadata::new(),
                    public_access: PublicAccess::Private,
                    encryption: Default::default(),
                },
            )
            .await
            .unwrap();
        let original = store
            .put_blob(key(), options(), upload(&store, b"original").await)
            .await
            .unwrap()
            .0;
        let mut refused = options();
        refused.create_only = true;
        assert!(matches!(
            store
                .put_blob(key(), refused, upload(&store, b"refused").await)
                .await,
            Err(azuifer_core::domain::Error::PermissionMismatch)
        ));
        store
            .ensure_blob(key(), options(), upload(&store, b"ignored").await)
            .await
            .unwrap();
        store
            .0
            .db
            .lock()
            .unwrap()
            .execute_batch(
                "CREATE TEMP TRIGGER refuse_update AFTER UPDATE OF id ON main.blobs
             BEGIN SELECT RAISE(ABORT, 'rejected test mutation'); END;",
            )
            .unwrap();
        assert!(matches!(
            store
                .put_blob(key(), options(), upload(&store, b"rolled back").await)
                .await,
            Err(azuifer_core::domain::Error::Internal)
        ));
        let (entity, bytes) = read(&store).await;
        assert_eq!(entity.id, original.id);
        assert_eq!(entity.tag, original.tag);
        assert_eq!(bytes, b"original");
        assert_eq!(extent_count(directory.path()), 1);
        drop(store);
        let reopened =
            Store::open(Some(directory.path()), 0, Clock::new(), Default::default()).unwrap();
        let (entity, bytes) = read(&reopened).await;
        assert_eq!(entity.tag, original.tag);
        assert_eq!(bytes, b"original");
    }
}
