//! Targeted behavioral tests for `files::store::mod` and `files::store::probe` error,
//! corruption, locking, boundary, and metrics-sampling paths (ADR-0046).

use super::{
    tests::{blank_file, path, share_ref},
    *,
};
use crate::{
    error::Error,
    model::{Conditions, Metadata, Protocol, SmbProperties},
};
use azuifer_core::clock::Clock;
use azuifer_core::runtime_metrics::{Gauges, Probe as _};
use std::time::Duration;

async fn make_share(store: &Store, name: &str, protocol: Protocol) {
    store
        .create_share(
            share_ref(name),
            None,
            None,
            Metadata::new(),
            ShareOptions {
                protocol,
                ..ShareOptions::default()
            },
        )
        .await
        .unwrap();
}

async fn make_file(store: &Store, share: &str, name: &str, length: u64) {
    store
        .create_file(
            share_ref(share),
            path(name),
            blank_file(length, SmbProperties::for_create()),
            None,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_panicking_operation_is_rolled_back_and_later_ones_work() {
    let store = Store::open(None, 1 << 20, Clock::new()).unwrap();
    make_share(&store, "share", Protocol::Smb).await;
    let interrupted: Result<()> = store
        .run(|db, _| {
            let tx = db.transaction().map_err(db_error)?;
            tx.execute("DELETE FROM shares", []).map_err(db_error)?;
            panic!("halfway through a transaction")
        })
        .await;
    assert!(interrupted.is_err());
    // Fails if the share is gone or the store refuses everything.
    make_file(&store, "share", "file", 4).await;
}

#[test]
fn second_store_on_same_directory_is_refused_by_lock() {
    let dir = tempfile::tempdir().unwrap();
    let first = Store::open(Some(dir.path()), 0, Clock::new()).unwrap();
    let err = Store::open(Some(dir.path()), 0, Clock::new())
        .err()
        .expect("second open must fail while directory lock is held");
    assert!(
        err.to_string().contains("already in use"),
        "unexpected lock error: {err:#}"
    );
    drop(first);
    // Dropping the first store releases the lock so reopening succeeds.
    assert!(Store::open(Some(dir.path()), 0, Clock::new()).is_ok());
}

#[tokio::test]
async fn fixture_quota_failure_rolls_back_the_file_as_well_as_its_extent() {
    let store = Store::open(None, 4, Clock::new()).unwrap();
    make_share(&store, "docs", Protocol::Smb).await;
    let seed = |name: &'static str, bytes: &'static [u8]| {
        let store = &store;
        async move {
            let file = blank_file(bytes.len() as u64, SmbProperties::for_create());
            let staged = tests::try_stage(store, bytes).await?;
            store
                .ensure_file(share_ref("docs"), path(name), file, staged)
                .await
        }
    };
    seed("one", b"abc").await.unwrap();
    assert_eq!(seed("two", b"de").await, Err(Error::InsufficientStorage));
    assert!(matches!(
        store
            .node(
                share_ref("docs"),
                path("two"),
                Want::Any,
                None,
                Conditions::default()
            )
            .await,
        Err(Error::ResourceNotFound)
    ));
    seed("two", b"d").await.unwrap();
}

#[test]
fn sql_integer_and_io_error_helpers_report_internal_error() {
    assert_eq!(to_sql(u64::MAX), Err(Error::Internal));
    assert_eq!(to_sql(42), Ok(42));
    assert_eq!(from_sql(-1), Err(Error::Internal));
    assert_eq!(from_sql(42), Ok(42));
    assert_eq!(
        io_error(std::io::Error::new(std::io::ErrorKind::NotFound, "gone")),
        Error::Internal
    );
    assert_eq!(internal("corrupt test state"), Error::Internal);
}

#[tokio::test]
async fn corrupt_share_and_node_rows_fail_with_internal_error() {
    let store = Store::open(None, 1 << 20, Clock::new()).unwrap();
    make_share(&store, "good", Protocol::Smb).await;
    make_file(&store, "good", "doc.txt", 16).await;

    // Resolving a path whose ancestor is a file (not a directory) returns ParentNotFound.
    assert_eq!(
        store
            .node(
                share_ref("good"),
                path("doc.txt/child.txt"),
                Want::File,
                None,
                Conditions::default(),
            )
            .await
            .err(),
        Some(Error::ParentNotFound)
    );

    // Corrupt share rows: unknown protocol, unknown root_squash, negative quota, malformed metadata.
    for (col, sql_val) in [
        ("protocol", "'BOGUS'"),
        ("root_squash", "'BadSquash'"),
        ("quota", "-5"),
        ("metadata", "'{not-json'"),
    ] {
        let store = Store::open(None, 1 << 20, Clock::new()).unwrap();
        make_share(&store, "bad", Protocol::Smb).await;
        {
            let db = store.0.db.lock().unwrap();
            db.execute(
                &format!("UPDATE shares SET {col}={sql_val} WHERE name='bad'"),
                [],
            )
            .unwrap();
        }
        assert_eq!(
            store.share(share_ref("bad")).await.err(),
            Some(Error::Internal),
            "corrupt share column {col}"
        );
    }

    // Corrupt node rows: negative length, invalid file_type on NFS node, malformed metadata, negative attributes.
    for (col, sql_val, nfs) in [
        ("length", "-1", false),
        ("attributes", "-1", false),
        ("metadata", "'{bad'", false),
        ("file_type", "'Alien'", true),
        ("mode", "-1", true),
        ("owner", "-1", true),
    ] {
        let store = Store::open(None, 1 << 20, Clock::new()).unwrap();
        let proto = if nfs { Protocol::Nfs } else { Protocol::Smb };
        make_share(&store, "bad", proto).await;
        make_file(&store, "bad", "item.bin", 4).await;
        {
            let db = store.0.db.lock().unwrap();
            db.execute(
                &format!("UPDATE nodes SET {col}={sql_val} WHERE name='item.bin'"),
                [],
            )
            .unwrap();
        }
        assert_eq!(
            store
                .node(
                    share_ref("bad"),
                    path("item.bin"),
                    Want::File,
                    None,
                    Conditions::default(),
                )
                .await
                .err(),
            Some(Error::Internal),
            "corrupt node column {col}"
        );
    }
}

#[tokio::test]
async fn lease_probe_counts_only_live_active_and_breaking_leases_excluding_snapshots() {
    let clock = Clock::new();
    let store = Store::open(None, 1 << 20, clock.clone()).unwrap();
    make_share(&store, "held", Protocol::Smb).await;
    make_share(&store, "breaking", Protocol::Smb).await;
    make_share(&store, "expired", Protocol::Smb).await;
    make_share(&store, "corrupt", Protocol::Smb).await;

    // Acquire live share leases: one infinite, one breaking (30s break period), one finite (15s).
    store
        .lease_share(
            share_ref("held"),
            LeaseRequest::Acquire {
                duration: -1,
                proposed: None,
            },
        )
        .await
        .unwrap();
    store
        .lease_share(
            share_ref("breaking"),
            LeaseRequest::Acquire {
                duration: -1,
                proposed: None,
            },
        )
        .await
        .unwrap();
    store
        .lease_share(share_ref("breaking"), LeaseRequest::Break(Some(30)))
        .await
        .unwrap();
    store
        .lease_share(
            share_ref("expired"),
            LeaseRequest::Acquire {
                duration: 15,
                proposed: None,
            },
        )
        .await
        .unwrap();

    // Acquire file leases on `held` (one active, one broken), then take a snapshot of `held`.
    // The snapshot copies the file's lease row, which the probe MUST ignore (snapshot != 0).
    make_file(&store, "held", "active.txt", 4).await;
    make_file(&store, "held", "broken.txt", 4).await;
    store
        .lease_file(
            share_ref("held"),
            path("active.txt"),
            LeaseRequest::Acquire {
                duration: -1,
                proposed: None,
            },
        )
        .await
        .unwrap();
    store
        .lease_file(
            share_ref("held"),
            path("broken.txt"),
            LeaseRequest::Acquire {
                duration: -1,
                proposed: None,
            },
        )
        .await
        .unwrap();
    store
        .lease_file(
            share_ref("held"),
            path("broken.txt"),
            LeaseRequest::Break(None),
        )
        .await
        .unwrap();
    let snap = store.snapshot_share(share_ref("held"), None).await.unwrap();
    let snap_ref = ShareRef {
        snapshot: snap.snapshot,
        ..share_ref("held")
    };
    // Acquire a lease on the share snapshot itself: live-only probe must NOT count it.
    store
        .lease_share(
            snap_ref,
            LeaseRequest::Acquire {
                duration: -1,
                proposed: None,
            },
        )
        .await
        .unwrap();

    // Corrupt lease JSON on `corrupt` share must be skipped gracefully without panicking.
    {
        let db = store.0.db.lock().unwrap();
        db.execute(
            "UPDATE shares SET lease='{bad-json' WHERE name='corrupt'",
            [],
        )
        .unwrap();
    }

    // Before clock advance: 3 live shares (held, breaking, expired) + 1 live file (active.txt).
    let mut gauges = Gauges::default();
    store.0.sample(&mut gauges);
    assert_eq!(gauges.lease_count("share"), Some(3));
    assert_eq!(gauges.lease_count("file"), Some(1));

    // Advance 20s: `expired` share lease expires, `breaking` (30s break) is still Breaking -> 2 shares.
    clock.advance(Duration::from_secs(20));
    let mut gauges = Gauges::default();
    store.0.sample(&mut gauges);
    assert_eq!(gauges.lease_count("share"), Some(2));
    assert_eq!(gauges.lease_count("file"), Some(1));

    // Advance another 20s: `breaking` becomes Broken -> only `held` remains -> 1 share, 1 file.
    clock.advance(Duration::from_secs(20));
    let mut gauges = Gauges::default();
    store.0.sample(&mut gauges);
    assert_eq!(gauges.lease_count("share"), Some(1));
    assert_eq!(gauges.lease_count("file"), Some(1));
}
