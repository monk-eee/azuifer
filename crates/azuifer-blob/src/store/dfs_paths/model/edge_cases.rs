//! Deterministic edge-case and failure-path tests for DFS paths, POSIX ACLs,
//! staged appends, directory metadata/leases, renames, and expiry traversal.

use super::run::{blob_key, blob_read, container_key, open_hns, payload_bytes};
use super::*;
use crate::{
    blob::expiry::ExpiryOption,
    blob::lifecycle::LifecycleError,
    blob::snapshot::{DeleteSnapshots, Removal},
    domain::ContainerCreate,
    store::{
        PathRead, Store,
        dfs_acl::{AclMode, RecursiveAcl},
        dfs_data::{Append, Flush, LeaseUse},
        dfs_paths::{AccessUpdate, Caller, CreatePath, PathError, PropertyUpdate},
        dfs_tree::Rename,
    },
};
use azuifer_core::{
    clock::Clock,
    conditions::{Conditions, Guard},
};
use azuifer_core::{
    domain::{BlobPath, ByteRange, ContentHeaders, ContentLength, Metadata, PublicAccess},
    lease::{LeaseDuration, LeaseId},
    posix::{Creation, Form, Mode as Permissions, PathKind, parse_entries},
};

const ALICE: &str = "11111111-1111-1111-1111-111111111111";
const BOB: &str = "22222222-2222-2222-2222-222222222222";
const GROUP_A: &str = "33333333-3333-3333-3333-333333333333";
const GROUP_B: &str = "44444444-4444-4444-4444-444444444444";

async fn new_hns_store() -> (Store, Clock) {
    let clock = Clock::new();
    let store = open_hns(None, &clock);
    store
        .create_container(
            container_key(),
            ContainerCreate {
                metadata: Metadata::new(),
                public_access: PublicAccess::Private,
                encryption: Default::default(),
            },
        )
        .await
        .unwrap();
    (store, clock)
}

async fn upload_bytes(store: &Store, bytes: &[u8]) -> crate::store::Uploaded {
    let mut up = store
        .begin_upload(ContentLength(bytes.len() as u64))
        .await
        .unwrap();
    if !bytes.is_empty() {
        up.append(bytes).await.unwrap();
    }
    up.finish(None).await.unwrap()
}

fn dir_request(path: &str) -> CreatePath {
    CreatePath {
        key: blob_key(path),
        kind: PathKind::Directory,
        guard: Guard::default(),
        headers: ContentHeaders::default(),
        properties: Metadata::new(),
        creation: Creation::default(),
        default_owner: None,
        lease: None,
        expiry: None,
        encryption: Default::default(),
    }
}

fn file_request(path: &str) -> CreatePath {
    CreatePath {
        kind: PathKind::File,
        ..dir_request(path)
    }
}

#[tokio::test]
async fn directory_leases_ranges_properties_and_group_permissions_enforce_contracts() {
    let (store, _clock) = new_hns_store().await;
    let fake_lease = LeaseId::parse("11111111-1111-1111-1111-111111111111").unwrap();

    // Acquiring a lease when creating a directory is a resource-type mismatch.
    let mut bad_create = dir_request("dir");
    bad_create.lease = Some((LeaseDuration::Infinite, Some(fake_lease)));
    assert_eq!(
        store.create_path(bad_create).await.err(),
        Some(PathError::ResourceTypeMismatch)
    );

    // Create a directory owned by ALICE in GROUP_A, then re-create with explicit group GROUP_B.
    let mut create = dir_request("dir");
    create.creation = Creation {
        owner: Some(ALICE.to_owned()),
        group: Some(GROUP_A.to_owned()),
        permissions: Some(Permissions::parse("0750").unwrap()),
        ..Creation::default()
    };
    let created = store.create_path(create).await.unwrap();

    let mut overwrite_with_lease = dir_request("dir");
    overwrite_with_lease.guard.lease = Some(fake_lease);
    assert_eq!(
        store.create_path(overwrite_with_lease).await.err(),
        Some(PathError::Shared(Error::LeaseNotPresentBlob))
    );

    let mut update_group = dir_request("dir");
    update_group.creation.group = Some(GROUP_B.to_owned());
    store.create_path(update_group).await.unwrap();
    let view = store
        .read_path_view(blob_key("dir"), blob_read(), true)
        .await
        .unwrap();
    assert_eq!(view.attributes.group, GROUP_B);

    // read_path_view on a directory rejects both lease guards and byte ranges.
    let mut leased_read = blob_read();
    leased_read.guard.lease = Some(fake_lease);
    assert_eq!(
        store
            .read_path_view(blob_key("dir"), leased_read, true)
            .await
            .err(),
        Some(PathError::Shared(Error::LeaseNotPresentBlob))
    );
    let mut ranged_read = blob_read();
    ranged_read.range = Some(ByteRange::parse("bytes=0-0").unwrap());
    assert_eq!(
        store
            .read_path_view(blob_key("dir"), ranged_read, true)
            .await
            .err(),
        Some(PathError::Shared(Error::InvalidRange(0)))
    );

    // set_path_properties on a directory enforces leases & conditions and persists metadata.
    let leased_guard = Guard {
        lease: Some(fake_lease),
        ..Guard::default()
    };
    assert_eq!(
        store
            .set_path_properties(
                blob_key("dir"),
                leased_guard,
                PropertyUpdate::default(),
                Default::default(),
            )
            .await
            .err(),
        Some(PathError::Shared(Error::LeaseNotPresentBlob))
    );
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("if-match", "\"0xdeadbeef\"".parse().unwrap());
    let wrong_etag = Guard {
        conditions: Conditions::parse(&headers, &azuifer_core::conditions::STANDARD).unwrap(),
        ..Guard::default()
    };
    assert_eq!(
        store
            .set_path_properties(
                blob_key("dir"),
                wrong_etag,
                PropertyUpdate::default(),
                Default::default(),
            )
            .await
            .err(),
        Some(PathError::Shared(Error::ConditionNotMet))
    );
    let mut meta = Metadata::new();
    meta.insert("team".into(), "storage".into());
    let (updated, _) = store
        .set_path_properties(
            blob_key("dir"),
            Guard::default(),
            PropertyUpdate {
                properties: Some(meta.clone()),
                ..PropertyUpdate::default()
            },
            Default::default(),
        )
        .await
        .unwrap();
    assert_ne!(updated.etag().as_str(), created.entity.etag().as_str());
    let after = store
        .read_path_view(blob_key("dir"), blob_read(), true)
        .await
        .unwrap();
    assert_eq!(after.directory_properties, meta);
    assert!(matches!(after.read, PathRead::Directory(..)));

    // set_access by a non-superuser owner allows keeping the same group but forbids changing it.
    let same_group = store
        .set_access(
            container_key(),
            Some(BlobPath::parse("dir".into()).unwrap()),
            AccessUpdate {
                group: Some(GROUP_B.to_owned()),
                permissions: Some(Permissions::parse("1750").unwrap()),
                ..AccessUpdate::default()
            },
            Guard::default(),
            Caller::Principal(Some(ALICE.to_owned())),
        )
        .await;
    assert!(same_group.is_ok(), "keeping current group must succeed");
    let changed_group = store
        .set_access(
            container_key(),
            Some(BlobPath::parse("dir".into()).unwrap()),
            AccessUpdate {
                group: Some(GROUP_A.to_owned()),
                ..AccessUpdate::default()
            },
            Guard::default(),
            Caller::Principal(Some(ALICE.to_owned())),
        )
        .await;
    assert_eq!(
        changed_group.err(),
        Some(PathError::Shared(Error::PermissionMismatch))
    );
}

#[tokio::test]
async fn staged_append_overlaps_empty_chunks_and_invalid_flushes_match_oracle() {
    let (store, _clock) = new_hns_store().await;
    let mut world = World::new();

    store.create_path(file_request("f")).await.unwrap();
    world.create_file("f", &Creation::default(), None).unwrap();

    // Stage [0..10), then overwrite interior [3..7) to split the existing chunk on BOTH sides,
    // plus an empty append that must be a clean no-op.
    for (pos, chunk) in [
        (0u64, &b"0123456789"[..]),
        (3u64, &b"ABCD"[..]),
        (0u64, &b""[..]),
        (12u64, &b"XY"[..]),
    ] {
        let up = upload_bytes(&store, chunk).await;
        let real = store
            .append_path(Append {
                key: blob_key("f"),
                position: pos,
                upload: up,
                guard: Guard::default(),
                lease: LeaseUse::Hold,
                limit: 1024 * 1024,
                flush: false,
                encryption: Default::default(),
            })
            .await
            .map(drop);
        let expected = world.append_path("f", pos, chunk, false);
        assert_eq!(real, expected);
    }

    // Flushing past the gap (14) fails with InvalidFlushPosition without losing staged data.
    let gap_flush = store
        .flush_path(Flush {
            key: blob_key("f"),
            position: 14,
            retain: true,
            headers: PropertyUpdate::default(),
            md5: None,
            guard: Guard::default(),
            lease: LeaseUse::Hold,
            limit: 1024 * 1024,
            encryption: Default::default(),
        })
        .await
        .map(drop);
    assert_eq!(gap_flush, Err(PathError::InvalidFlushPosition));
    assert_eq!(
        world.flush_path("f", 14, true),
        Err(PathError::InvalidFlushPosition)
    );

    // Partial flush to position 10 with retain=true preserves the later chunk at offset 12,
    // then flushing below committed (5 < 10) fails with InvalidFlushPosition.
    store
        .flush_path(Flush {
            key: blob_key("f"),
            position: 10,
            retain: true,
            headers: PropertyUpdate::default(),
            md5: None,
            guard: Guard::default(),
            lease: LeaseUse::Hold,
            limit: 1024 * 1024,
            encryption: Default::default(),
        })
        .await
        .unwrap();
    world.flush_path("f", 10, true).unwrap();

    let below_committed = store
        .flush_path(Flush {
            key: blob_key("f"),
            position: 5,
            retain: false,
            headers: PropertyUpdate::default(),
            md5: None,
            guard: Guard::default(),
            lease: LeaseUse::Hold,
            limit: 1024 * 1024,
            encryption: Default::default(),
        })
        .await
        .map(drop);
    assert_eq!(below_committed, Err(PathError::InvalidFlushPosition));
    assert_eq!(
        world.flush_path("f", 5, false),
        Err(PathError::InvalidFlushPosition)
    );

    // Fill the gap [10..12) and flush with retain=false to publish the entire 14-byte file.
    let fill = upload_bytes(&store, b"!!").await;
    store
        .append_path(Append {
            key: blob_key("f"),
            position: 10,
            upload: fill,
            guard: Guard::default(),
            lease: LeaseUse::Hold,
            limit: 1024 * 1024,
            flush: false,
            encryption: Default::default(),
        })
        .await
        .unwrap();
    world.append_path("f", 10, b"!!", false).unwrap();
    store
        .flush_path(Flush {
            key: blob_key("f"),
            position: 14,
            retain: false,
            headers: PropertyUpdate::default(),
            md5: None,
            guard: Guard::default(),
            lease: LeaseUse::Hold,
            limit: 1024 * 1024,
            encryption: Default::default(),
        })
        .await
        .unwrap();
    world.flush_path("f", 14, false).unwrap();

    let PathRead::File(dl) = store.read_path(blob_key("f"), blob_read()).await.unwrap() else {
        panic!("expected file");
    };
    assert_eq!(payload_bytes(dl.payload).await, b"012ABCD789!!XY");
}

#[tokio::test]
async fn rename_edge_cases_and_snapshot_only_delete_match_oracle() {
    let (store, _clock) = new_hns_store().await;
    let mut world = World::new();

    for d in ["a", "a/sub", "nonempty"] {
        store.create_path(dir_request(d)).await.unwrap();
        world.create_directory(d, &Creation::default()).unwrap();
    }
    for f in ["nonempty/child", "held", "snapped"] {
        store.create_path(file_request(f)).await.unwrap();
        world.create_file(f, &Creation::default(), None).unwrap();
    }
    store
        .set_legal_hold(blob_key("held"), None, true, Guard::default())
        .await
        .unwrap();
    if let Some(Node::File(file)) = world.nodes.get_mut("held") {
        file.prot.hold = true;
    }

    // Snapshot + DeleteSnapshots::Refuse -> SnapshotsPresent; DeleteSnapshots::Only -> clears snaps.
    let snap = store
        .snapshot_blob(
            blob_key("snapped"),
            None,
            Guard::default(),
            Default::default(),
        )
        .await
        .unwrap();
    world.snapshot_blob("snapped", Some(snap.time)).unwrap();
    for mode in [DeleteSnapshots::Refuse, DeleteSnapshots::Only] {
        let real = store
            .delete_path(
                blob_key("snapped"),
                Guard::default(),
                Removal {
                    selector: None,
                    snapshots: mode,
                },
            )
            .await
            .map(drop);
        assert_eq!(real, world.delete_blob("snapped", mode), "{mode:?}");
    }

    // Rename failure paths checked identically against the oracle.
    for (from, to, expected_err) in [
        ("missing", "x", PathError::SourceNotFound),
        ("a", "a", PathError::InvalidRenameSource),
        ("a", "a/sub/nested", PathError::InvalidRenameSource),
        ("a", "held", PathError::RenameTypeMismatch),
        ("snapped", "a", PathError::RenameTypeMismatch),
        ("a", "nonempty", PathError::Shared(Error::DirectoryNotEmpty)),
        (
            "snapped",
            "no_parent/x",
            PathError::DestinationParentNotFound,
        ),
        (
            "snapped",
            "held/child",
            PathError::Shared(Error::PathConflict),
        ),
        (
            "snapped",
            "held",
            PathError::Shared(Error::Ext(LifecycleError::ImmutableDueToLegalHold)),
        ),
    ] {
        let real = store
            .rename_path(Rename {
                source: blob_key(from),
                destination: blob_key(to),
                source_guard: Guard::default(),
                destination_guard: Guard::default(),
                properties: None,
                encryption: Default::default(),
            })
            .await
            .map(drop);
        let expected = world.rename_path(from, to);
        assert_eq!(real, Err(expected_err), "rename {from} -> {to}");
        assert_eq!(expected, Err(expected_err), "oracle rename {from} -> {to}");
    }

    // File self-rename is a valid no-op.
    assert!(
        store
            .rename_path(Rename {
                source: blob_key("snapped"),
                destination: blob_key("snapped"),
                source_guard: Guard::default(),
                destination_guard: Guard::default(),
                properties: None,
                encryption: Default::default(),
            })
            .await
            .is_ok()
    );
    assert_eq!(world.rename_path("snapped", "snapped"), Ok(()));
}

#[tokio::test]
async fn deep_posix_traversal_expiry_and_recursive_acl_match_oracle() {
    let (store, _clock) = new_hns_store().await;
    let mut world = World::new();

    // Grant ALICE execute on root and ownership on root + a/b/file, while revoking execute on a/locked.
    let root_acl = parse_entries(
        &format!("user::rwx,user:{ALICE}:r-x,group::r-x,mask::r-x,other::---"),
        Form::Full,
    )
    .unwrap();
    store
        .set_access(
            container_key(),
            None,
            AccessUpdate {
                owner: Some(ALICE.to_owned()),
                acl: Some(root_acl.clone()),
                ..AccessUpdate::default()
            },
            Guard::default(),
            Caller::Superuser,
        )
        .await
        .unwrap();
    world
        .set_access(None, Some(ALICE), None, Some(&root_acl), &Caller::Superuser)
        .unwrap();

    for (path, perms) in [("a", "0750"), ("a/open", "0750"), ("a/locked", "0600")] {
        let creation = Creation {
            owner: Some(ALICE.to_owned()),
            permissions: Some(Permissions::parse(perms).unwrap()),
            ..Creation::default()
        };
        let mut req = dir_request(path);
        req.creation = creation.clone();
        store.create_path(req).await.unwrap();
        world.create_directory(path, &creation).unwrap();
    }
    for (path, owner, perms) in [
        ("a/open/f", ALICE, "0640"),
        ("a/locked/hidden", ALICE, "0640"),
        ("a/open/bobs", BOB, "0640"),
    ] {
        let creation = Creation {
            owner: Some(owner.to_owned()),
            permissions: Some(Permissions::parse(perms).unwrap()),
            ..Creation::default()
        };
        let mut req = file_request(path);
        req.creation = creation.clone();
        store.create_path(req).await.unwrap();
        world.create_file(path, &creation, None).unwrap();
    }

    // Set Path Expiry traverses ancestors: succeeds for ALICE on a/open/f, denied on a/locked/hidden
    // (missing execute on a/locked) and denied on a/open/bobs (missing write on leaf), and rejects dir a/open.
    let alice = Caller::Principal(Some(ALICE.to_owned()));
    for (path, expected) in [
        ("a/open/f", Ok(())),
        ("a/locked/hidden", Err(Error::PermissionMismatch)),
        ("a/open/bobs", Err(Error::PermissionMismatch)),
        (
            "a/open",
            Err(Error::Ext(LifecycleError::ExpiryNotSupportedForDirectory)),
        ),
    ] {
        let real = store
            .set_expiry(
                blob_key(path),
                ExpiryOption::RelativeToNow(HOUR as u64),
                Guard::default(),
                alice.clone(),
            )
            .await
            .map(drop);
        let model = world.set_expiry(path, Some(HOUR), &alice);
        assert_eq!(real, expected, "set_expiry {path}");
        assert_eq!(model, expected, "oracle set_expiry {path}");
    }

    // Recursive ACL from root (None) as ALICE with force=true and force=false:
    // exercises Set, Modify, Remove, root update, owned vs unowned, and non-searchable intermediate dir!
    for (mode, spec, form, force) in [
        (
            AclMode::Modify,
            format!("user:{BOB}:r-x"),
            Form::Full,
            false,
        ),
        (AclMode::Modify, format!("user:{BOB}:r-x"), Form::Full, true),
        (AclMode::Remove, format!("user:{BOB}"), Form::Removal, true),
        (
            AclMode::Set,
            "user::rwx,group::r-x,other::---".to_owned(),
            Form::Full,
            true,
        ),
    ] {
        let entries = parse_entries(&spec, form).unwrap();
        let mut after = None;
        let mut real_failures = 0usize;
        loop {
            let out = store
                .change_access_recursive(RecursiveAcl {
                    key: container_key(),
                    path: None,
                    mode,
                    entries: entries.clone(),
                    after,
                    max_records: 2,
                    force,
                    caller: alice.clone(),
                })
                .await
                .unwrap();
            real_failures += out.failures.len();
            if !force && !out.failures.is_empty() {
                break;
            }
            match out.next {
                Some(next) => after = Some(next),
                None => break,
            }
        }
        let oracle_failures = world
            .change_access_recursive(None, mode, &entries, force, &alice)
            .unwrap();
        assert_eq!(real_failures, oracle_failures, "force={force} spec={spec}");
        assert!(real_failures > 0, "expected partial ACL failure");
    }
}
