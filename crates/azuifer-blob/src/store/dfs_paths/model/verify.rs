//! Full cross-protocol coherence and disk-extent verification against the HNS oracle,
//! plus focused failing-first regression tests for bugs uncovered by the model.

use super::run::{
    Run, blob_key, blob_read, container_key, disk_extents, open_hns, page, payload_bytes,
};
use super::*;
use crate::{
    blob::expiry::ExpiryOption,
    blob::snapshot::{DeleteSnapshots, Removal, Selector},
    blob::tags::Tags,
    domain::{BlobWrite, ContainerCreate, ListEntry},
    store::{
        PathRead, Store,
        dfs_data::{Append, LeaseUse},
        dfs_paths::CreatePath,
        dfs_tree::Rename,
    },
};
use azuifer_core::{clock::Clock, conditions::Guard};
use azuifer_core::{
    domain::{
        BlobPath, ContentHeaders, ContentLength, ListRequest, Metadata, PathEntry, PublicAccess,
    },
    posix::{Creation, PathKind},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

impl Run {
    pub(super) async fn verify(&mut self, at: &str, extra_lists: bool) {
        self.world.sweep();

        // 1. Blob flat list_blobs matches oracle files + directories, lengths, and expiry presence.
        let flat = self
            .store
            .list_blobs(
                container_key(),
                ListRequest {
                    page: page(),
                    delimiter: None,
                    include: Vec::new(),
                },
                None,
            )
            .await
            .unwrap();
        let mut blob_flat: BTreeMap<String, (bool, u64, bool)> = BTreeMap::new();
        // Which files Blob reports as held or under a running policy.
        let mut guarded: BTreeMap<String, (bool, bool)> = BTreeMap::new();
        let now = self.clock.now_millis();
        for entry in flat.entries {
            match entry {
                ListEntry::Directory(name, _) => {
                    assert!(
                        blob_flat.insert(name, (true, 0, false)).is_none(),
                        "dup dir {at}"
                    );
                }
                ListEntry::Blob(name, info) => {
                    let held = info.lifecycle.protection;
                    let running = held.mode.is_some() && held.until.is_some_and(|u| u > now);
                    guarded.insert(name.clone(), (held.legal_hold, running));
                    assert!(
                        blob_flat
                            .insert(
                                name,
                                (false, info.length.0, info.lifecycle.expires.is_some())
                            )
                            .is_none(),
                        "dup blob {at}"
                    );
                }
                ListEntry::Prefix(p) => panic!("unexpected prefix {p} in flat list {at}"),
            }
        }
        let expected_flat: BTreeMap<String, (bool, u64, bool)> = self
            .world
            .nodes
            .iter()
            .map(|(name, node)| match node {
                Node::Dir { .. } => (name.clone(), (true, 0, false)),
                Node::File(file) => (
                    name.clone(),
                    (false, file.bytes.len() as u64, file.expires.is_some()),
                ),
            })
            .collect();
        assert_eq!(blob_flat, expected_flat, "Blob flat list mismatch {at}");
        let expected_guarded: BTreeMap<String, (bool, bool)> = self
            .world
            .nodes
            .iter()
            .filter_map(|(name, node)| match node {
                Node::File(file) => Some((
                    name.clone(),
                    (file.prot.hold, file.prot.policy_active(self.world.now)),
                )),
                Node::Dir { .. } => None,
            })
            .collect();
        assert_eq!(guarded, expected_guarded, "Blob protection mismatch {at}");

        // 2. Blob delimiter="/" listing derives prefixes from blob names (docs/compatibility/dfs.md).
        if extra_lists {
            let delim = self
                .store
                .list_blobs(
                    container_key(),
                    ListRequest {
                        page: page(),
                        delimiter: Some("/".to_owned()),
                        include: Vec::new(),
                    },
                    None,
                )
                .await
                .unwrap();
            let mut got_delim = BTreeSet::new();
            for entry in delim.entries {
                match entry {
                    ListEntry::Blob(name, _) => {
                        got_delim.insert((false, name));
                    }
                    ListEntry::Prefix(prefix) => {
                        got_delim.insert((true, prefix));
                    }
                    ListEntry::Directory(d, _) => {
                        panic!("unexpected dir {d} in delimited list {at}")
                    }
                }
            }
            let mut expected_delim = BTreeSet::new();
            for (name, node) in &self.world.nodes {
                if !matches!(node, Node::File(_)) {
                    continue;
                }
                if let Some(idx) = name.find('/') {
                    expected_delim.insert((true, name[..=idx].to_owned()));
                } else {
                    expected_delim.insert((false, name.clone()));
                }
            }
            assert_eq!(
                got_delim, expected_delim,
                "Blob delimiter list mismatch {at}"
            );
        }

        // 3. DFS recursive list_paths agrees with oracle on paths, kinds, lengths, expiry, and POSIX attrs.
        let (_, dfs_rec) = self
            .store
            .list_paths(container_key(), None, true, page())
            .await
            .unwrap();
        let mut got_dfs: BTreeMap<String, (bool, u64, bool, String, String, String)> =
            BTreeMap::new();
        for (name, (entry, attrs)) in dfs_rec.items {
            let (is_dir, len, has_exp) = match entry {
                PathEntry::Directory { .. } => (true, 0, false),
                PathEntry::File {
                    length, expires, ..
                } => (false, length.0, expires.is_some()),
            };
            let acl = attrs.acl_text();
            got_dfs.insert(name, (is_dir, len, has_exp, attrs.owner, attrs.group, acl));
        }
        let expected_dfs: BTreeMap<String, (bool, u64, bool, String, String, String)> = self
            .world
            .nodes
            .iter()
            .map(|(name, node)| {
                let attrs = node.attrs();
                let (is_dir, len, has_exp) = match node {
                    Node::Dir { .. } => (true, 0, false),
                    Node::File(file) => (false, file.bytes.len() as u64, file.expires.is_some()),
                };
                (
                    name.clone(),
                    (
                        is_dir,
                        len,
                        has_exp,
                        attrs.owner.clone(),
                        attrs.group.clone(),
                        attrs.acl_text(),
                    ),
                )
            })
            .collect();
        assert_eq!(
            got_dfs, expected_dfs,
            "DFS recursive list_paths mismatch {at}"
        );

        // 4. DFS single-level list_paths agrees on top-level entries AND directory-scoped subtrees.
        if extra_lists {
            let (_, dfs_top) = self
                .store
                .list_paths(container_key(), None, false, page())
                .await
                .unwrap();
            let got_top: Vec<String> = dfs_top.items.into_iter().map(|(n, _)| n).collect();
            let expected_top: Vec<String> = self
                .world
                .nodes
                .keys()
                .filter(|n| !n.contains('/'))
                .cloned()
                .collect();
            assert_eq!(
                got_top, expected_top,
                "DFS non-recursive list_paths mismatch {at}"
            );
            for (dir_name, node) in &self.world.nodes {
                if !matches!(node, Node::Dir { .. }) {
                    continue;
                }
                let prefix = format!("{dir_name}/");
                let (_, scoped) = self
                    .store
                    .list_paths(
                        container_key(),
                        Some(BlobPath::parse(dir_name.clone()).unwrap()),
                        false,
                        page(),
                    )
                    .await
                    .unwrap();
                let got_children: Vec<String> = scoped.items.into_iter().map(|(n, _)| n).collect();
                let expected_children: Vec<String> = self
                    .world
                    .nodes
                    .keys()
                    .filter(|n| {
                        n.strip_prefix(&prefix)
                            .is_some_and(|rest| !rest.contains('/'))
                    })
                    .cloned()
                    .collect();
                assert_eq!(
                    got_children, expected_children,
                    "DFS scoped list_paths({dir_name}) mismatch {at}"
                );
            }
        }

        // 5. Cross-protocol per-path coherence: Blob read_path == DFS read_path_view + snapshots.
        for (name, node) in &self.world.nodes {
            let blob_res = self
                .store
                .read_path(blob_key(name), blob_read())
                .await
                .unwrap_or_else(|e| panic!("Blob read_path({name}) failed ({e:?}) {at}"));
            let dfs_res = self
                .store
                .read_path_view(blob_key(name), blob_read(), true)
                .await
                .unwrap_or_else(|e| panic!("DFS read_path_view({name}) failed ({e:?}) {at}"));
            match (node, blob_res, dfs_res.read) {
                (
                    Node::Dir { attrs },
                    PathRead::Directory(b_ent, _, _),
                    PathRead::Directory(d_ent, _, _),
                ) => {
                    assert_eq!(
                        b_ent.etag().as_str(),
                        d_ent.etag().as_str(),
                        "dir ETag mismatch {name} {at}"
                    );
                    assert_eq!(
                        dfs_res.attributes.acl_text(),
                        attrs.acl_text(),
                        "dir ACL {name} {at}"
                    );
                    assert_eq!(
                        dfs_res.attributes.owner, attrs.owner,
                        "dir owner {name} {at}"
                    );
                }
                (Node::File(file), PathRead::File(b_dl), PathRead::File(d_dl)) => {
                    assert_eq!(
                        b_dl.info.entity.etag().as_str(),
                        d_dl.info.entity.etag().as_str(),
                        "file ETag mismatch {name} {at}"
                    );
                    assert_eq!(
                        b_dl.info.length.0,
                        file.bytes.len() as u64,
                        "Blob length mismatch {name} {at}"
                    );
                    assert_eq!(
                        d_dl.info.length.0,
                        file.bytes.len() as u64,
                        "DFS length mismatch {name} {at}"
                    );
                    assert_eq!(
                        b_dl.info.lifecycle.expires, d_dl.info.lifecycle.expires,
                        "expiry mismatch between Blob and DFS {name} {at}"
                    );
                    assert_eq!(
                        b_dl.info.lifecycle.expires.is_some(),
                        file.expires.is_some(),
                        "expiry presence mismatch {name} {at}"
                    );
                    let b_bytes = payload_bytes(b_dl.payload).await;
                    let d_bytes = payload_bytes(d_dl.payload).await;
                    assert_eq!(b_bytes, file.bytes, "Blob bytes mismatch {name} {at}");
                    assert_eq!(d_bytes, file.bytes, "DFS bytes mismatch {name} {at}");
                    assert_eq!(
                        dfs_res.attributes.acl_text(),
                        file.attrs.acl_text(),
                        "file ACL {name} {at}"
                    );
                    assert_eq!(
                        dfs_res.attributes.owner, file.attrs.owner,
                        "file owner {name} {at}"
                    );
                    for snap in &file.snaps {
                        let ts = snap.time.expect("snapshot timestamp recorded");
                        let sel = self
                            .store
                            .read_selected(blob_key(name), Selector::Snapshot(ts), blob_read())
                            .await
                            .unwrap_or_else(|e| {
                                panic!("snapshot read {name}@{ts:?} failed ({e:?}) {at}")
                            });
                        let s_bytes = payload_bytes(sel.download.payload).await;
                        assert_eq!(s_bytes, snap.bytes, "snapshot bytes mismatch {name} {at}");
                    }
                }
                _ => panic!("kind mismatch between oracle, Blob, and DFS for {name} {at}"),
            }
        }

        // 6. Exact disk extent accounting: zero leaked extents, zero prematurely freed extents.
        if let Some(root) = &self.root {
            let (actual_extents, incoming) = disk_extents(root.path());
            assert_eq!(incoming, 0, "leftover incoming-* staging file {at}");
            let expected = self.world.expected_extents().len();
            assert_eq!(
                actual_extents, expected,
                "disk extent count mismatch (actual={actual_extents}, expected={expected}) {at}"
            );
        }
    }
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

async fn create_and_stage(store: &Store, name: &str, expiry: Option<ExpiryOption>) {
    let key = blob_key(name);
    store
        .create_path(CreatePath {
            key: key.clone(),
            kind: PathKind::File,
            guard: Guard::default(),
            headers: ContentHeaders::default(),
            properties: Metadata::new(),
            creation: Creation::default(),
            default_owner: None,
            lease: None,
            expiry,
            encryption: Default::default(),
        })
        .await
        .unwrap();
    let up = upload_bytes(store, b"staged-bytes").await;
    store
        .append_path(Append {
            key,
            position: 0,
            upload: up,
            guard: Guard::default(),
            lease: LeaseUse::Hold,
            limit: 1024 * 1024,
            flush: false,
            encryption: Default::default(),
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn dfs_staged_extents_are_reclaimed_on_blob_overwrite_delete_expiry_and_container_delete() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Clock::new();
    let store = open_hns(Some(dir.path()), &clock);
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

    // 1. Blob put_blob overwrite must drop the file's unflushed DFS staged extent.
    create_and_stage(&store, "a", None).await;
    assert_eq!(disk_extents(dir.path()), (2, 0));
    let up = upload_bytes(&store, b"blob-overwrite").await;
    store
        .put_blob(
            blob_key("a"),
            BlobWrite {
                headers: ContentHeaders::default(),
                metadata: Metadata::new(),
                guard: Guard::default(),
                tier: None,
                copy: None,
                md5: None,
                tags: Tags::new(),
                protection: Default::default(),
                create_only: false,
                encryption: Default::default(),
            },
            up,
        )
        .await
        .unwrap();
    assert_eq!(
        disk_extents(dir.path()),
        (1, 0),
        "put_blob overwrite leaked dfs_staged extent"
    );

    // 2. Blob delete_path on a file with unflushed DFS staged bytes must reclaim both extents.
    create_and_stage(&store, "b", None).await;
    assert_eq!(disk_extents(dir.path()), (3, 0));
    store
        .delete_path(
            blob_key("b"),
            Guard::default(),
            Removal {
                selector: None,
                snapshots: DeleteSnapshots::Include,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        disk_extents(dir.path()),
        (1, 0),
        "Blob delete_path leaked dfs_staged extent"
    );

    // 3. Lazy expiry sweep on a file with unflushed DFS staged bytes must reclaim both extents.
    create_and_stage(&store, "c", Some(ExpiryOption::RelativeToNow(HOUR as u64))).await;
    assert_eq!(disk_extents(dir.path()), (3, 0));
    clock.advance(Duration::from_millis((HOUR + 1000) as u64));
    let _ = store
        .list_paths(container_key(), None, true, page())
        .await
        .unwrap();
    assert_eq!(
        disk_extents(dir.path()),
        (1, 0),
        "expiry sweep leaked dfs_staged extent"
    );

    // 4. Delete Container on an HNS filesystem with unflushed DFS staged bytes must reclaim all extents.
    create_and_stage(&store, "d/x", None).await;
    assert_eq!(disk_extents(dir.path()), (3, 0));
    store
        .delete_container(container_key(), Guard::default())
        .await
        .unwrap();
    assert_eq!(
        disk_extents(dir.path()),
        (0, 0),
        "delete_container leaked dfs_staged extent"
    );
}

#[tokio::test]
async fn rename_directory_containing_snapshotted_append_blob_preserves_history_ranges() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Clock::new();
    let store = open_hns(Some(dir.path()), &clock);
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

    // Create an append blob under a/log, append bytes, and take a snapshot (populates history_ranges).
    store
        .create_paged(
            blob_key("a/log"),
            BlobWrite {
                headers: ContentHeaders::default(),
                metadata: Metadata::new(),
                guard: Guard::default(),
                tier: None,
                copy: None,
                md5: None,
                tags: Tags::new(),
                protection: Default::default(),
                create_only: false,
                encryption: Default::default(),
            },
            crate::blob::page::Creation::Append,
        )
        .await
        .unwrap();
    let up = upload_bytes(&store, b"first-line\n").await;
    store
        .append_block(
            blob_key("a/log"),
            crate::blob::page::AppendWrite {
                condition: Default::default(),
                guard: Guard::default(),
                encryption: Default::default(),
            },
            up,
        )
        .await
        .unwrap();
    let snap = store
        .snapshot_blob(
            blob_key("a/log"),
            None,
            Guard::default(),
            Default::default(),
        )
        .await
        .unwrap();
    let up2 = upload_bytes(&store, b"second-line\n").await;
    store
        .append_block(
            blob_key("a/log"),
            crate::blob::page::AppendWrite {
                condition: Default::default(),
                guard: Guard::default(),
                encryption: Default::default(),
            },
            up2,
        )
        .await
        .unwrap();

    // Atomic DFS directory rename a -> b must move blob_history AND history_ranges cleanly.
    store
        .rename_path(Rename {
            source: blob_key("a"),
            destination: blob_key("b"),
            source_guard: Guard::default(),
            destination_guard: Guard::default(),
            properties: None,
            encryption: Default::default(),
        })
        .await
        .unwrap();

    // Both the live append blob and its snapshot must read their exact bytes under b/log.
    let live = match store
        .read_path(blob_key("b/log"), blob_read())
        .await
        .unwrap()
    {
        PathRead::File(dl) => payload_bytes(dl.payload).await,
        PathRead::Directory(..) => panic!("expected file"),
    };
    assert_eq!(live, b"first-line\nsecond-line\n");
    let sel = store
        .read_selected(
            blob_key("b/log"),
            Selector::Snapshot(snap.time),
            blob_read(),
        )
        .await
        .unwrap();
    assert_eq!(payload_bytes(sel.download.payload).await, b"first-line\n");
}
