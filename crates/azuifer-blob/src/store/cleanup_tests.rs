//! Failures after a commit must not lose the committed content or fail the request (ADR-0084).

use super::{
    Append, LeaseUse, PathRead, Payload, Store, Uploaded, dfs_paths::PathResult,
    snapshots::Deletion,
};
use crate::{
    blob::{
        encryption::EncryptionRequest,
        snapshot::{DeleteSnapshots, Removal},
    },
    domain::{BlobRead, BlobWrite, ContainerCreate},
};
use azuifer_core::{
    clock::Clock,
    conditions::Guard,
    domain::{
        AccountName, BlobKey, BlobPath, BlockId, BlockSelection, BlockSource, ContainerKey,
        ContainerName, ContentLength, PublicAccess,
    },
};
use std::{collections::HashSet, io::Read as _, path::Path};

/// Makes every clean-up of unused content fail. Nothing before a commit reads this table in the
/// requests below, except where a test says so.
const BREAK: &str = "ALTER TABLE block_content_ranges RENAME TO broken";
const REPAIR: &str = "ALTER TABLE broken RENAME TO block_content_ranges";
/// What a full disk does: the clean-up can read but not write.
const BREAK_WRITES: &str = "CREATE TEMP TRIGGER full BEFORE DELETE ON main.block_contents
    BEGIN SELECT RAISE(ABORT, 'injected: disk full'); END";
const REPAIR_WRITES: &str = "DROP TRIGGER full";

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

fn reopen(root: &Path) -> Store {
    let hns = HashSet::from([key().container.account]);
    Store::open(Some(root), 0, Clock::new(), hns).unwrap()
}

/// A store with an empty file.
async fn open(root: &Path) -> Store {
    let store = reopen(root);
    let create = ContainerCreate {
        metadata: Default::default(),
        public_access: PublicAccess::Private,
        encryption: Default::default(),
    };
    store
        .create_container(key().container, create)
        .await
        .unwrap();
    let empty = upload(&store, b"").await;
    store.put_blob(key(), options(), empty).await.unwrap();
    store
}

async fn upload(store: &Store, bytes: &[u8]) -> Uploaded {
    let mut upload = store
        .begin_upload(ContentLength(bytes.len() as u64))
        .await
        .unwrap();
    upload.append(bytes).await.unwrap();
    upload.finish(None).await.unwrap()
}

async fn append(store: &Store, position: u64, bytes: &[u8], flush: bool) -> PathResult<()> {
    let request = Append {
        key: key(),
        position,
        upload: upload(store, bytes).await,
        guard: Guard::default(),
        lease: LeaseUse::Hold,
        limit: 1 << 30,
        flush,
        encryption: EncryptionRequest::default(),
    };
    store.append_path(request).await.map(drop)
}

async fn read(store: &Store) -> Vec<u8> {
    let options = BlobRead {
        guard: Guard::default(),
        range: None,
        with_body: true,
        range_checksum: None,
        customer_key: None,
    };
    let PathRead::File(download) = store.read_path(key(), options).await.unwrap() else {
        panic!("a file");
    };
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

fn sql(store: &Store, statement: &str) {
    store.0.db.lock().unwrap().execute_batch(statement).unwrap();
}

fn files(root: &Path) -> usize {
    std::fs::read_dir(root.join("content")).unwrap().count()
}

#[tokio::test]
async fn an_append_survives_a_failed_clean_up_of_what_it_replaced() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let store = open(root).await;
    append(&store, 0, b"first try", false).await.unwrap();
    sql(&store, BREAK);
    append(&store, 0, b"the retry", false).await.unwrap();
    assert_eq!(files(root), 3, "the replaced bytes are still there");
    sql(&store, REPAIR);
    append(&store, 9, b"!", true).await.unwrap();
    assert_eq!(read(&store).await, b"the retry!");
    drop(store);
    assert_eq!(
        files(root),
        1,
        "what was left over is gone without a restart"
    );
    assert_eq!(read(&reopen(root)).await, b"the retry!");
}

#[tokio::test]
async fn a_flushing_append_survives_a_failed_clean_up_of_the_old_file() {
    // Large pieces, so that the file is a manifest over them.
    let piece = |byte: u8| vec![byte; 100_000];
    for (fail, repair) in [(BREAK_WRITES, REPAIR_WRITES)] {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        let store = open(root).await;
        append(&store, 0, &piece(1), true).await.unwrap();
        sql(&store, fail);
        append(&store, 100_000, &piece(2), true).await.unwrap();
        append(&store, 200_000, &piece(3), true).await.unwrap();
        let expected = [piece(1), piece(2), piece(3)].concat();
        assert!(read(&store).await == expected);
        sql(&store, repair);
        append(&store, 300_000, b"", false).await.unwrap();
        let manifests: i64 = store
            .0
            .db
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM block_contents", [], |row| row.get(0))
            .unwrap();
        assert_eq!(manifests, 1, "the old manifests are cleaned up later");
        drop(store);
        assert!(read(&reopen(root)).await == expected);
        assert_eq!(files(root), 3);
    }
}

#[tokio::test]
async fn a_failure_before_the_commit_changes_nothing_and_leaves_no_file() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let store = open(root).await;
    append(&store, 0, b"kept", true).await.unwrap();
    let before = files(root);
    for table in ["dfs_staged", "blobs"] {
        let action = if table == "blobs" { "UPDATE" } else { "INSERT" };
        sql(
            &store,
            &format!(
                "CREATE TEMP TRIGGER refuse BEFORE {action} ON main.{table}
                 BEGIN SELECT RAISE(ABORT, 'injected'); END"
            ),
        );
        assert!(append(&store, 4, b"lost", true).await.is_err());
        sql(&store, "DROP TRIGGER refuse");
        assert_eq!(read(&store).await, b"kept");
        assert_eq!(files(root), before);
    }
}

/// Each of these commits, then frees something. None may answer with an error once it has.
#[tokio::test]
async fn a_committed_write_succeeds_when_its_clean_up_fails() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let store = open(root).await;
    let stage = async |bytes: &[u8]| {
        let block = BlockId::parse("YQ==").unwrap();
        let data = upload(&store, bytes).await;
        let encryption = EncryptionRequest::default();
        store
            .put_block(key(), block, data, None, false, encryption)
            .await
    };
    stage(b"staged").await.unwrap();
    let commit = BlockSelection {
        id: BlockId::parse("YQ==").unwrap(),
        source: BlockSource::Latest,
    };
    store
        .commit_blocks(key(), options(), vec![commit], 1024)
        .await
        .unwrap();
    stage(b"first").await.unwrap();

    sql(&store, BREAK_WRITES);
    stage(b"second").await.unwrap();
    let data = upload(&store, b"put blob").await;
    store.put_blob(key(), options(), data).await.unwrap();
    assert_eq!(read(&store).await, b"put blob");
    let removal = Removal {
        selector: None,
        snapshots: DeleteSnapshots::Include,
    };
    let deleted = store.delete_blob(key(), Guard::default(), removal).await;
    assert!(deleted.unwrap() == Deletion::Permanent);
    sql(&store, REPAIR_WRITES);
    store.container(key().container, None).await.unwrap();
    let data = upload(&store, b"").await;
    store.put_blob(key(), options(), data).await.unwrap();
    drop(store);
    assert_eq!(files(root), 1);
}
