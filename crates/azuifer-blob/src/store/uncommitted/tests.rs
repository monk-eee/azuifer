use super::super::{Store, dfs_tree::Rename, schema};
use super::*;
use crate::{
    blob::encryption::EncryptionRequest,
    domain::{BlobWrite, ContainerCreate},
};
use azuifer_core::{
    clock::Clock,
    conditions::Guard,
    domain::{
        AccountName, BlobPath, BlockId, BlockListKind, BlockSelection, BlockSource, ContainerKey,
        ContainerName, ContentLength, Error, PublicAccess,
    },
};
use std::{
    collections::HashSet,
    path::Path,
    time::{Duration, SystemTime},
};

const WEEK: Duration = Duration::from_millis(LIFETIME_MS as u64);
const TICK: Duration = Duration::from_millis(1);

fn key(name: &str) -> BlobKey {
    BlobKey {
        container: ContainerKey {
            account: AccountName::parse("acct").unwrap(),
            name: ContainerName::parse("box").unwrap(),
        },
        path: BlobPath::parse(name.to_owned()).unwrap(),
    }
}

fn clock() -> Clock {
    Clock::fixed(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
}

async fn open(root: Option<&Path>, limit: u64, clock: &Clock) -> Store {
    let hns = HashSet::from([key("a").container.account]);
    let store = Store::open(root, limit, clock.clone(), hns).unwrap();
    let options = ContainerCreate {
        metadata: Default::default(),
        public_access: PublicAccess::Private,
        encryption: Default::default(),
    };
    store
        .create_container(key("a").container, options)
        .await
        .unwrap();
    store
}

async fn stage(store: &Store, name: &str, id: &str, bytes: &[u8]) -> Result<()> {
    let mut upload = store
        .begin_upload(ContentLength(bytes.len() as u64))
        .await?;
    upload.append(bytes).await?;
    let upload = upload.finish(None).await?;
    let block = BlockId::parse(id).unwrap();
    store
        .put_block(
            key(name),
            block,
            upload,
            None,
            false,
            EncryptionRequest::default(),
        )
        .await?;
    Ok(())
}

async fn commit(store: &Store, name: &str, id: &str) -> Result<()> {
    let options = BlobWrite {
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
    };
    let block = BlockSelection {
        id: BlockId::parse(id).unwrap(),
        source: BlockSource::Uncommitted,
    };
    store
        .commit_blocks(key(name), options, vec![block], 1024)
        .await?;
    Ok(())
}

/// The number of uncommitted blocks, or `None` when the name is free.
async fn uncommitted(store: &Store, name: &str) -> Option<usize> {
    match store
        .blocks(key(name), BlockListKind::Uncommitted, Guard::default())
        .await
    {
        Ok(list) => Some(list.uncommitted.unwrap().len()),
        Err(Error::BlobMissing) => None,
        Err(error) => panic!("{error:?}"),
    }
}

fn files(root: &Path) -> usize {
    std::fs::read_dir(root.join("content")).unwrap().count()
}

#[tokio::test]
async fn blocks_expire_a_week_after_the_last_put_block_on_their_blob() {
    let directory = tempfile::tempdir().unwrap();
    let clock = clock();
    let store = open(Some(directory.path()), 0, &clock).await;
    stage(&store, "slow", "YQ==", b"first").await.unwrap();
    stage(&store, "other", "YQ==", b"other").await.unwrap();

    clock.advance(WEEK - TICK);
    stage(&store, "slow", "Yg==", b"second").await.unwrap();
    clock.advance(TICK);
    assert_eq!(
        uncommitted(&store, "other").await,
        None,
        "exactly a week is over"
    );
    assert_eq!(
        uncommitted(&store, "slow").await,
        Some(2),
        "a new block keeps the old ones"
    );
    assert_eq!(files(directory.path()), 2);

    clock.advance(WEEK - TICK - TICK);
    assert_eq!(uncommitted(&store, "slow").await, Some(2));
    clock.advance(TICK);
    assert!(matches!(
        commit(&store, "slow", "YQ==").await,
        Err(Error::InvalidBlockList)
    ));
    drop(store);
    assert_eq!(files(directory.path()), 0, "the disk space is free again");
}

#[tokio::test]
async fn committed_blocks_do_not_expire_and_later_ones_get_their_own_week() {
    let directory = tempfile::tempdir().unwrap();
    let clock = clock();
    let store = open(Some(directory.path()), 0, &clock).await;
    stage(&store, "blob", "YQ==", b"kept").await.unwrap();
    commit(&store, "blob", "YQ==").await.unwrap();
    clock.advance(WEEK - TICK);
    stage(&store, "blob", "Yg==", b"dropped").await.unwrap();
    clock.advance(WEEK - TICK);
    assert_eq!(uncommitted(&store, "blob").await, Some(1));
    clock.advance(TICK);
    assert_eq!(
        uncommitted(&store, "blob").await,
        Some(0),
        "the blob itself stays"
    );
    // The content goes with the next look at the table, which is at most a second away.
    clock.advance(Duration::from_secs(1));
    assert_eq!(uncommitted(&store, "blob").await, Some(0));
    drop(store);
    assert_eq!(files(directory.path()), 1);
}

#[tokio::test]
async fn expired_blocks_free_their_memory() {
    let clock = clock();
    let store = open(None, 10, &clock).await;
    stage(&store, "old", "YQ==", b"12345678").await.unwrap();
    let full = stage(&store, "new", "YQ==", b"12345678").await;
    assert!(matches!(full, Err(Error::QuotaExceeded)), "{full:?}");
    clock.advance(WEEK);
    assert_eq!(uncommitted(&store, "old").await, None);
    stage(&store, "new", "YQ==", b"12345678").await.unwrap();
}

#[tokio::test]
async fn blocks_joined_by_a_rename_keep_the_later_deadline() {
    // The newest block has an ID of its own, or replaces the other one or is replaced by it.
    for (newest, id, left) in [
        ("from/blob", "Yg==", 2),
        ("to/blob", "Yg==", 2),
        ("from/blob", "YQ==", 1),
        ("to/blob", "YQ==", 1),
    ] {
        let clock = clock();
        let store = open(None, 1024, &clock).await;
        stage(&store, "from/file", "YQ==", b"file").await.unwrap();
        commit(&store, "from/file", "YQ==").await.unwrap();
        let oldest = if newest == "from/blob" {
            "to/blob"
        } else {
            "from/blob"
        };
        stage(&store, oldest, "YQ==", b"old").await.unwrap();
        clock.advance(WEEK - TICK);
        stage(&store, newest, id, b"new").await.unwrap();
        store
            .rename_path(Rename {
                source: key("from"),
                destination: key("to"),
                source_guard: Guard::default(),
                destination_guard: Guard::default(),
                properties: None,
                encryption: EncryptionRequest::default(),
            })
            .await
            .unwrap();
        clock.advance(WEEK - TICK);
        assert_eq!(
            uncommitted(&store, "to/blob").await,
            Some(left),
            "{newest} {id}"
        );
        clock.advance(TICK);
        assert_eq!(uncommitted(&store, "to/blob").await, None, "{newest} {id}");
    }
}

#[tokio::test]
async fn a_rename_takes_the_deadline_along() {
    let clock = clock();
    let store = open(None, 1024, &clock).await;
    // Blocks already waiting under the new name join the renamed ones.
    stage(&store, "to/blob", "Yg==", b"waiting").await.unwrap();
    clock.advance(TICK);
    stage(&store, "from/file", "YQ==", b"file").await.unwrap();
    commit(&store, "from/file", "YQ==").await.unwrap();
    stage(&store, "from/blob", "YQ==", b"staged").await.unwrap();
    store
        .rename_path(Rename {
            source: key("from"),
            destination: key("to"),
            source_guard: Guard::default(),
            destination_guard: Guard::default(),
            properties: None,
            encryption: EncryptionRequest::default(),
        })
        .await
        .unwrap();
    clock.advance(WEEK - TICK);
    assert_eq!(uncommitted(&store, "to/blob").await, Some(2));
    clock.advance(TICK);
    assert_eq!(uncommitted(&store, "to/blob").await, None);
}

#[tokio::test]
async fn a_renamed_block_replaces_one_with_the_same_id_under_the_new_name() {
    let directory = tempfile::tempdir().unwrap();
    for root in [None, Some(directory.path())] {
        let store = open(root, 1024, &clock()).await;
        // A file over a file, whose waiting blocks go with it, and over a free name; then a directory
        // over a free name. Blocks waiting under a free name join the renamed ones.
        for (source, target, waiting) in
            [("file", "other", 1), ("file", "free", 2), ("from", "to", 2)]
        {
            let below = if source == "from" { "/blob" } else { "" };
            let (old, new) = (format!("{source}{below}"), format!("{target}{below}"));
            stage(&store, &old, "YQ==", b"committed").await.unwrap();
            commit(&store, &old, "YQ==").await.unwrap();
            if target == "other" {
                stage(&store, &new, "YQ==", b"replaced").await.unwrap();
                commit(&store, &new, "YQ==").await.unwrap();
            }
            stage(&store, &new, "YQ==", b"waiting here").await.unwrap();
            stage(&store, &new, "Yg==", b"other ID").await.unwrap();
            stage(&store, &old, "YQ==", b"renamed").await.unwrap();
            store
                .rename_path(Rename {
                    source: key(source),
                    destination: key(target),
                    source_guard: Guard::default(),
                    destination_guard: Guard::default(),
                    properties: None,
                    encryption: EncryptionRequest::default(),
                })
                .await
                .unwrap();
            assert_eq!(uncommitted(&store, &new).await, Some(waiting), "{new}");
            commit(&store, &new, "YQ==").await.unwrap();
            let length: i64 = store
                .0
                .db
                .lock()
                .unwrap()
                .query_row("SELECT length FROM blobs WHERE name=?1", [&new], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(length, b"renamed".len() as i64, "{new}");
        }
        // One content for each of the three blobs: what was replaced is gone. Files are removed in the
        // background, which closing the store waits for.
        let held = match root {
            None => crate::store::cleanup_tests::held(&store),
            Some(root) => {
                drop(store);
                files(root)
            }
        };
        assert_eq!(held, 3);
    }
}

#[tokio::test]
async fn blocks_from_an_earlier_release_get_a_week_from_the_first_start() {
    let directory = tempfile::tempdir().unwrap();
    // v0.5.3.
    older_directory(directory.path(), 14, "");
    let clock = clock();
    let start = || Store::open(Some(directory.path()), 0, clock.clone(), HashSet::new()).unwrap();
    assert_eq!(uncommitted(&start(), "old").await, Some(2));
    clock.advance(WEEK - TICK);
    let store = start();
    assert_eq!(
        uncommitted(&store, "old").await,
        Some(2),
        "a restart does not extend the week"
    );
    clock.advance(TICK);
    assert_eq!(uncommitted(&store, "old").await, None);
}

#[tokio::test]
async fn blocks_from_a_build_of_main_keep_their_deadline() {
    let directory = tempfile::tempdir().unwrap();
    let clock = clock();
    let now = clock.now_millis();
    older_directory(
        directory.path(),
        16,
        &format!(
            "INSERT INTO staged_blobs VALUES ('acct', 'box', 'old', {}), ('acct', 'box', 'over', {now});",
            now + 5_000
        ),
    );
    let store = Store::open(Some(directory.path()), 0, clock.clone(), HashSet::new()).unwrap();
    assert_eq!(uncommitted(&store, "over").await, None);
    clock.advance(Duration::from_secs(5) - TICK);
    assert_eq!(uncommitted(&store, "old").await, Some(2));
    clock.advance(TICK);
    assert_eq!(uncommitted(&store, "old").await, None);
    drop(store);
    assert_eq!(files(directory.path()), 1, "the undated block has a week");
}

/// A directory left by the schema before `below`, with two blocks waiting for `old`, one for `over`
/// and one for `undated`.
fn older_directory(root: &Path, below: i64, deadlines: &str) {
    std::fs::create_dir_all(root.join("content")).unwrap();
    let mut db = Connection::open(root.join("metadata.sqlite3")).unwrap();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    schema::tests::migrate_below(&mut db, below);
    db.execute_batch(
        "INSERT INTO containers (account, name, id, modified)
             VALUES ('acct', 'box', x'00000000000000000000000000000001', 5);
         INSERT INTO staged_blocks (account, container, name, block_id, width, id, length)
             VALUES ('acct', 'box', 'old', 'YQ==', 1, x'00000000000000000000000000000002', 3),
                    ('acct', 'box', 'old', 'Yg==', 1, x'00000000000000000000000000000003', 0),
                    ('acct', 'box', 'over', 'YQ==', 1, x'00000000000000000000000000000004', 3),
                    ('acct', 'box', 'undated', 'YQ==', 1, x'00000000000000000000000000000005', 3);",
    )
    .unwrap();
    db.execute_batch(deadlines).unwrap();
    for id in [2, 4, 5] {
        std::fs::write(
            root.join("content").join(format!("extent-{id:032x}")),
            b"abc",
        )
        .unwrap();
    }
}
