use super::*;
use crate::{
    blob::snapshot::{DeleteSnapshots, Removal, Selector},
    domain::{BlobRead, ContainerCreate},
    store::{ContentSource, Download, PathRead, Payload},
};
use azuifer_core::{
    clock::Clock,
    domain::{AccountName, BlobPath, ContainerKey, ContainerName, PublicAccess},
};
use std::{collections::BTreeSet, io::Read as _, path::Path};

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
        metadata: Default::default(),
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

fn files(root: &Path) -> BTreeSet<std::ffi::OsString> {
    std::fs::read_dir(root.join("content"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect()
}

fn selection(id: &str, source: BlockSource) -> BlockSelection {
    BlockSelection {
        id: BlockId::parse(id).unwrap(),
        source,
    }
}

async fn staged(store: &Store, id: &str, bytes: &[u8]) {
    store
        .put_block(
            key(),
            BlockId::parse(id).unwrap(),
            upload(store, bytes).await,
            None,
            false,
            EncryptionRequest::default(),
        )
        .await
        .unwrap();
}

async fn read(store: &Store) -> Vec<u8> {
    bytes(download(store).await)
}

fn reading() -> BlobRead {
    BlobRead {
        guard: Guard::default(),
        range: None,
        with_body: true,
        range_checksum: None,
        customer_key: None,
    }
}

async fn download(store: &Store) -> Download {
    let PathRead::File(download) = store.read_path(key(), reading()).await.unwrap() else {
        panic!("expected file");
    };
    *download
}

fn bytes(download: Download) -> Vec<u8> {
    match download.payload.unwrap() {
        Payload::Ranges(body) => body.into_vec().unwrap(),
        Payload::Memory(bytes) => bytes.to_vec(),
        Payload::Disk(mut file) => {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            bytes
        }
    }
}

async fn open(root: &Path) -> Store {
    let store = Store::open(Some(root), 0, Clock::new(), Default::default()).unwrap();
    store
        .create_container(
            key().container,
            ContainerCreate {
                metadata: Default::default(),
                public_access: PublicAccess::Private,
                encryption: Default::default(),
            },
        )
        .await
        .unwrap();
    store
}

async fn commit(store: &Store, ids: &[&str]) {
    store
        .commit_blocks(
            key(),
            options(),
            ids.iter()
                .map(|id| selection(id, BlockSource::Latest))
                .collect(),
            1024,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn legacy_committed_slices_and_virtual_recommits_keep_snapshot_and_version_content() {
    use azuifer_core::domain::{Include, ListRequest, PageRequest};

    let directory = tempfile::tempdir().unwrap();
    let store = open(directory.path()).await;
    store.enable_versioning(vec!["acct".into()]).await.unwrap();
    store
        .put_blob(key(), options(), upload(&store, b"AAAABBBB").await)
        .await
        .unwrap();
    store
        .run(|db, _, _| {
            db.execute_batch(
                "INSERT INTO committed_blocks VALUES ('acct','box','data',0,'YQ==',0,4);
                 INSERT INTO committed_blocks VALUES ('acct','box','data',1,'Yg==',4,4);",
            )
            .map_err(db_error)
        })
        .await
        .unwrap();
    staged(&store, "Yw==", b"CCCC").await;
    commit(&store, &["Yg==", "Yw==", "YQ==", "Yg=="]).await;
    let snapshot = store
        .snapshot_blob(key(), None, Guard::default(), Default::default())
        .await
        .unwrap();
    commit(&store, &["Yw==", "YQ==", "Yw=="]).await;
    assert_eq!(read(&store).await, b"CCCCAAAACCCC");
    drop(store);

    let store = Store::open(Some(directory.path()), 0, Clock::new(), Default::default()).unwrap();
    let selected = store
        .read_selected(key(), Selector::Snapshot(snapshot.time), reading())
        .await
        .unwrap();
    assert_eq!(bytes(selected.download), b"BBBBCCCCAAAABBBB");
    let listing = store
        .list_extended(
            key().container,
            ListRequest {
                page: PageRequest::parse(None, None, None).unwrap(),
                delimiter: None,
                include: vec![Include::Versions],
            },
            None,
        )
        .await
        .unwrap();
    let mut retained = BTreeSet::new();
    let mut versions = Vec::new();
    for entry in listing.entries {
        if let super::super::snapshots::Listed::Blob(blob) = entry
            && let Some(time) = blob.version
        {
            let selected = store
                .read_selected(key(), Selector::Version(time), reading())
                .await
                .unwrap();
            retained.insert(bytes(selected.download));
            versions.push(time);
        }
    }
    assert_eq!(
        retained,
        BTreeSet::from([
            b"AAAABBBB".to_vec(),
            b"BBBBCCCCAAAABBBB".to_vec(),
            b"CCCCAAAACCCC".to_vec(),
        ])
    );
    store
        .delete_blob(
            key(),
            Guard::default(),
            Removal {
                selector: None,
                snapshots: DeleteSnapshots::Include,
            },
        )
        .await
        .unwrap();
    for version in versions {
        store
            .delete_blob(
                key(),
                Guard::default(),
                Removal {
                    selector: Some(Selector::Version(version)),
                    snapshots: DeleteSnapshots::Refuse,
                },
            )
            .await
            .unwrap();
    }
    assert!(files(directory.path()).is_empty());
}

#[tokio::test]
async fn failed_manifest_retirement_does_not_publish_a_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let store = open(directory.path()).await;
    staged(&store, "YQ==", b"before").await;
    commit(&store, &["YQ=="]).await;
    staged(&store, "YQ==", b"after").await;
    store
        .run(|db, _, _| {
            db.execute_batch(
                "CREATE TEMP TRIGGER fail_retirement BEFORE DELETE ON block_contents
                 BEGIN SELECT RAISE(ABORT, 'injected retirement failure'); END;",
            )
            .map_err(db_error)
        })
        .await
        .unwrap();
    assert!(
        store
            .commit_blocks(
                key(),
                options(),
                vec![selection("YQ==", BlockSource::Latest)],
                1024
            )
            .await
            .is_err()
    );
    assert_eq!(read(&store).await, b"before");
    store
        .run(|db, _, _| {
            db.execute_batch("DROP TRIGGER fail_retirement")
                .map_err(db_error)
        })
        .await
        .unwrap();
    commit(&store, &["YQ=="]).await;
    assert_eq!(read(&store).await, b"after");
}

#[tokio::test]
async fn shutdown_checkpoints_virtual_content_metadata_before_releasing_the_store() {
    let directory = tempfile::tempdir().unwrap();
    let store = open(directory.path()).await;
    staged(&store, "YQ==", b"durable").await;
    commit(&store, &["YQ=="]).await;
    assert_eq!(read(&store).await, b"durable");
    drop(store);

    let standalone = directory.path().join("closed.sqlite3");
    std::fs::copy(directory.path().join("metadata.sqlite3"), &standalone).unwrap();
    let db = Connection::open(standalone).unwrap();
    let length: i64 = db
        .query_row(
            "SELECT b.length FROM blobs b JOIN block_contents c ON b.id=c.id",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(length, 7);
    assert!(!directory.path().join("metadata.sqlite3-wal").exists());
}

#[tokio::test]
async fn empty_and_zero_length_commits_survive_restart_without_physical_content() {
    let directory = tempfile::tempdir().unwrap();
    let store = open(directory.path()).await;
    commit(&store, &[]).await;
    assert!(read(&store).await.is_empty());
    staged(&store, "YQ==", b"").await;
    commit(&store, &["YQ=="]).await;
    assert!(read(&store).await.is_empty());
    assert!(files(directory.path()).is_empty());
    drop(store);
    let store = Store::open(Some(directory.path()), 0, Clock::new(), Default::default()).unwrap();
    assert!(read(&store).await.is_empty());
}

#[tokio::test]
async fn overwrite_waits_for_old_read_plans_then_stream_pins_before_collecting_extents() {
    use std::{sync::mpsc, time::Duration};

    let directory = tempfile::tempdir().unwrap();
    let store = open(directory.path()).await;
    staged(&store, "YQ==", b"previous").await;
    commit(&store, &["YQ=="]).await;
    let (entered, waiting) = mpsc::channel();
    let (release, finishing) = mpsc::channel();
    let reading_store = store.clone();
    let reader = tokio::spawn(async move {
        reading_store
            .read(move |db, mode, now| {
                let row = blob(db, &key(), now)?.unwrap();
                entered.send(()).unwrap();
                finishing.recv_timeout(Duration::from_secs(30)).unwrap();
                super::super::blobs::read_row(
                    db,
                    mode,
                    now,
                    row,
                    &key(),
                    &reading(),
                    ContentSource::Blob,
                )
            })
            .await
    });
    tokio::task::spawn_blocking(move || waiting.recv_timeout(Duration::from_secs(10)))
        .await
        .unwrap()
        .unwrap();
    store
        .put_blob(key(), options(), upload(&store, b"replacement").await)
        .await
        .unwrap();
    assert_eq!(files(directory.path()).len(), 2);
    release.send(()).unwrap();
    let old = reader.await.unwrap().unwrap();
    assert_eq!(read(&store).await, b"replacement");
    assert_eq!(
        std::thread::spawn(move || bytes(old)).join().unwrap(),
        b"previous"
    );
    assert_eq!(files(directory.path()).len(), 1);
}

#[tokio::test]
async fn disk_commit_reuses_staged_files_and_survives_restart() {
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(Some(directory.path()), 0, Clock::new(), Default::default()).unwrap();
    store
        .create_container(
            key().container,
            ContainerCreate {
                metadata: Default::default(),
                public_access: PublicAccess::Private,
                encryption: Default::default(),
            },
        )
        .await
        .unwrap();
    staged(&store, "YQ==", b"first").await;
    staged(&store, "Yg==", b"second").await;
    let before = files(directory.path());
    store
        .commit_blocks(
            key(),
            options(),
            vec![
                selection("Yg==", BlockSource::Latest),
                selection("YQ==", BlockSource::Latest),
                selection("Yg==", BlockSource::Latest),
            ],
            1024,
        )
        .await
        .unwrap();
    assert_eq!(
        files(directory.path()),
        before,
        "commit must retain immutable block files without assembling a new file"
    );
    assert_eq!(read(&store).await, b"secondfirstsecond");
    drop(store);
    let store = Store::open(Some(directory.path()), 0, Clock::new(), Default::default()).unwrap();
    assert_eq!(read(&store).await, b"secondfirstsecond");
}

#[tokio::test]
async fn disk_read_finishes_while_a_writer_transaction_is_uncommitted() {
    use std::{sync::mpsc, time::Duration};
    let directory = tempfile::tempdir().unwrap();
    let store = Store::open(Some(directory.path()), 0, Clock::new(), Default::default()).unwrap();
    store
        .create_container(
            key().container,
            ContainerCreate {
                metadata: Default::default(),
                public_access: PublicAccess::Private,
                encryption: Default::default(),
            },
        )
        .await
        .unwrap();
    store
        .put_blob(key(), options(), upload(&store, b"visible").await)
        .await
        .unwrap();
    let held = store.clone();
    let (entered, waiting) = mpsc::channel();
    let (release, finishing) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        let mut db = held.0.db.lock().unwrap();
        let tx = db.transaction().unwrap();
        tx.execute("UPDATE blobs SET content_type='uncommitted'", [])
            .unwrap();
        entered.send(()).unwrap();
        finishing.recv_timeout(Duration::from_secs(30)).unwrap();
        tx.commit().unwrap();
    });
    waiting.recv_timeout(Duration::from_secs(10)).unwrap();
    let reading = store.clone();
    let mut reader = tokio::spawn(async move { read(&reading).await });
    let result = tokio::time::timeout(Duration::from_secs(10), &mut reader).await;
    release.send(()).unwrap();
    writer.join().unwrap();
    match result {
        Ok(bytes) => assert_eq!(bytes.unwrap(), b"visible"),
        Err(_) => {
            reader.await.unwrap();
            panic!("a WAL reader must not wait for the writer transaction");
        }
    }
}
