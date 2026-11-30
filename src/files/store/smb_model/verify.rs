//! Full SMB FileREST verification against the ground-truth oracle: share listings,
//! soft-delete state, quota usage, case-preserved directory listings, byte reads,
//! allocated ranges, `prevsharesnapshot` diffs, permissions, and exact disk extents.

use super::run::{Run, account, disk_counts, live_share, open_smb, snap_share};
use super::*;
use crate::{
    clock::Clock,
    files::{
        model::{Attributes, Conditions, HttpProperties, Metadata, Posix, SmbProperties, TimeSpec},
        name::EntryPath,
        store::{
            FilePatch, ListSharesRequest, NewFile, ReadOptions, RenameFlags, ShareOptions,
            ShareRef,
            tests::{path, stage},
        },
    },
};
use futures_util::TryStreamExt as _;

impl Run {
    pub(super) async fn verify(&mut self, at: &str, check_diffs: bool) {
        // 1. Listing shares with snapshots & deleted triggers lazy soft-delete sweep and verifies
        // live share, snapshots, and unexpired soft-deleted share versions.
        let (listed_shares, _) = self
            .store
            .list_shares(
                account(),
                ListSharesRequest {
                    prefix: String::new(),
                    after: None,
                    limit: 200,
                    snapshots: true,
                    deleted: true,
                },
            )
            .await
            .unwrap();
        let before_exp = self.world.retained_tokens().len();
        self.world.sweep();
        if self.world.retained_tokens().len() < before_exp {
            self.stats.expiries_with_extents += 1;
        }

        let mut got_live = false;
        let mut got_snaps = BTreeSet::new();
        let mut got_deleted = BTreeSet::new();
        for s in listed_shares {
            if let Some(del) = s.deleted {
                got_deleted.insert(del.version);
            } else if let Some(ts) = s.snapshot {
                got_snaps.insert(ts);
            } else {
                got_live = true;
            }
        }
        assert_eq!(
            got_live,
            self.world.live.is_some(),
            "live share presence {at}"
        );
        let expected_snaps: BTreeSet<i64> = self
            .world
            .live
            .as_ref()
            .map(|s| s.snapshots.keys().copied().collect())
            .unwrap_or_default();
        assert_eq!(got_snaps, expected_snaps, "share snapshots {at}");
        let expected_deleted: BTreeSet<String> = self
            .world
            .deleted
            .iter()
            .map(|d| d.version.clone())
            .collect();
        assert_eq!(got_deleted, expected_deleted, "soft-deleted shares {at}");

        // 2. Verify live share tree, quota usage, permissions, bytes, ranges, and snapshot diffs.
        if let Some(bundle) = self.world.live.clone() {
            self.verify_tree(&live_share(), &bundle.live, at).await;
            for (key, sddl) in &bundle.permissions {
                let got = self
                    .store
                    .permission(live_share(), key.clone())
                    .await
                    .unwrap_or_else(|e| panic!("permission({key}) failed ({e:?}) {at}"));
                assert_eq!(&got, sddl, "permission SDDL mismatch {key} {at}");
            }
            if check_diffs {
                for (&ts, snap_tree) in &bundle.snapshots {
                    self.verify_tree(&snap_share(ts), snap_tree, &format!("snap {ts} {at}"))
                        .await;
                }
                if !bundle.snapshots.is_empty() {
                    self.stats.diffs += 1;
                    self.verify_snapshot_diffs(&bundle, at).await;
                }
            }
        }

        // 3. Exact disk extent accounting: zero leaked extents, zero prematurely freed extents,
        // and zero leftover `incoming-*` staging files.
        if let Some(root) = &self.root {
            let (actual, incoming) = disk_counts(root.path());
            assert_eq!(incoming, 0, "leftover incoming-* staging file {at}");
            let expected = self.world.retained_tokens().len();
            assert_eq!(
                actual, expected,
                "disk extent count mismatch (actual={actual}, expected={expected}) {at}"
            );
        }
    }

    async fn verify_tree(&self, target: &ShareRef, tree: &TreeState, at: &str) {
        // Share allocated bytes usage must match oracle ground truth.
        let usage = self.store.share_usage(target.clone()).await.unwrap();
        assert_eq!(usage, tree.allocated_bytes(), "share_usage mismatch {at}");

        // Walk directories top-down, checking exact case-preserved names, attributes,
        // permissions, lengths, byte contents, and allocated ranges.
        let mut stack: Vec<(u64, String)> = vec![(0, String::new())];
        while let Some((dir_id, dir_path)) = stack.pop() {
            let entry_path = EntryPath::parse(&dir_path, false).unwrap();
            let listed = self
                .store
                .list_directory(target.clone(), entry_path, String::new(), None, 200)
                .await
                .unwrap();
            let expected = tree.children_sorted(dir_id);
            let got_summary: Vec<(String, bool, u64, u16, String)> = listed
                .entries
                .iter()
                .map(|n| {
                    (
                        n.name.clone(),
                        n.directory,
                        n.length,
                        n.attributes.bits(),
                        n.permission_key.clone(),
                    )
                })
                .collect();
            let exp_summary: Vec<(String, bool, u64, u16, String)> = expected
                .iter()
                .map(|n| {
                    (
                        n.name.clone(),
                        n.is_dir(),
                        n.length(),
                        n.attrs.bits(),
                        n.perm_key.clone(),
                    )
                })
                .collect();
            assert_eq!(
                got_summary, exp_summary,
                "list_directory({dir_path:?}) mismatch {at}"
            );
            for node in expected {
                let child_path = if dir_path.is_empty() {
                    node.name.clone()
                } else {
                    format!("{dir_path}/{}", node.name)
                };
                if node.is_dir() {
                    stack.push((node.id, child_path));
                } else if let NodeKind::File { data, .. } = &node.kind {
                    let p = EntryPath::parse(&child_path, false).unwrap();
                    let read = self
                        .store
                        .read_file(
                            target.clone(),
                            p.clone(),
                            ReadOptions {
                                lease_id: None,
                                conditions: Conditions::default(),
                                range: None,
                                want_md5: false,
                                with_body: true,
                            },
                        )
                        .await
                        .unwrap();
                    let chunks: Vec<_> = read.body.into_stream().try_collect().await.unwrap();
                    assert_eq!(chunks.concat(), *data, "read_file({child_path}) {at}");

                    let ranges = self
                        .store
                        .list_ranges(target.clone(), p, None, None, None)
                        .await
                        .unwrap();
                    assert_eq!(
                        ranges.ranges,
                        super::super::nodes::sector_aligned(node.allocated_ranges(), node.length()),
                        "list_ranges({child_path}) {at}"
                    );
                    assert!(
                        ranges.cleared.is_empty(),
                        "non-empty cleared without prev {at}"
                    );
                }
            }
        }
    }

    async fn verify_snapshot_diffs(&self, bundle: &ShareBundle, at: &str) {
        // Collect all live file paths.
        let mut files: Vec<(String, &Node)> = Vec::new();
        let mut stack: Vec<(u64, String)> = vec![(0, String::new())];
        while let Some((dir_id, dir_path)) = stack.pop() {
            for node in bundle.live.children_sorted(dir_id) {
                let child_path = if dir_path.is_empty() {
                    node.name.clone()
                } else {
                    format!("{dir_path}/{}", node.name)
                };
                if node.is_dir() {
                    stack.push((node.id, child_path));
                } else {
                    files.push((child_path, node));
                }
            }
        }
        for (file_path, live_node) in files {
            let p = EntryPath::parse(&file_path, false).unwrap();
            for (&ts, snap_tree) in &bundle.snapshots {
                let real = self
                    .store
                    .list_ranges(live_share(), p.clone(), None, None, Some(ts))
                    .await;
                let (old_id, _) = snap_tree.resolve(&p);
                let expected = match old_id {
                    Some(id) if !snap_tree.nodes[&id].is_dir() => {
                        let old = &snap_tree.nodes[&id];
                        if old.id != live_node.id {
                            Err(Error::FileGenerationMismatch)
                        } else {
                            Ok(live_node.diff_against(Some(old)))
                        }
                    }
                    _ => Ok(live_node.diff_against(None)),
                };
                assert_eq!(
                    real.map(|r| (r.ranges, r.cleared)),
                    expected,
                    "list_ranges diff({file_path}, prev={ts}) {at}"
                );
            }
        }
    }
}

#[tokio::test]
async fn set_file_properties_refuses_resizing_a_read_only_file_unless_clearing_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Clock::new();
    let store = open_smb(Some(dir.path()), &clock, 0);
    store
        .create_share(
            live_share(),
            Some(1),
            None,
            Metadata::new(),
            ShareOptions::default(),
        )
        .await
        .unwrap();

    // Create a file with data, then mark it ReadOnly.
    store
        .create_file(
            live_share(),
            path("Report.txt"),
            NewFile {
                length: 16,
                http: HttpProperties::default(),
                smb: SmbProperties::for_create(),
                metadata: Metadata::new(),
                posix: Posix::default(),
            },
            None,
        )
        .await
        .unwrap();
    let staged = stage(&store, b"0123456789abcdef").await;
    store
        .put_range(
            live_share(),
            path("report.txt"),
            None,
            0,
            staged,
            TimeSpec::Now,
        )
        .await
        .unwrap();
    store
        .set_file_properties(
            live_share(),
            path("REPORT.TXT"),
            None,
            FilePatch {
                length: None,
                http: None,
                smb: SmbProperties {
                    attributes: Some(Attributes::parse("ReadOnly|Archive").unwrap()),
                    ..SmbProperties::for_update()
                },
                posix: Posix::default(),
            },
        )
        .await
        .unwrap();

    // Resizing while ReadOnly (without clearing ReadOnly) must fail with ReadOnlyAttribute
    // and preserve both length and data.
    let err = store
        .set_file_properties(
            live_share(),
            path("report.txt"),
            None,
            FilePatch {
                length: Some(4),
                http: None,
                smb: SmbProperties::for_update(),
                posix: Posix::default(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err, Error::ReadOnlyAttribute);
    assert_eq!(disk_counts(dir.path()), (1, 0));

    // Clearing ReadOnly in the same Set File Properties call allows resizing and reclaims trimmed bytes.
    let resized = store
        .set_file_properties(
            live_share(),
            path("report.txt"),
            None,
            FilePatch {
                length: Some(0),
                http: None,
                smb: SmbProperties {
                    attributes: Some(Attributes::ARCHIVE),
                    ..SmbProperties::for_update()
                },
                posix: Posix::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(resized.length, 0);
    assert_eq!(disk_counts(dir.path()), (0, 0));
}

#[tokio::test]
async fn rename_directory_replaces_existing_file_with_replace_and_ignore_readonly_and_reclaims_extents()
 {
    let dir = tempfile::tempdir().unwrap();
    let clock = Clock::new();
    let store = open_smb(Some(dir.path()), &clock, 0);
    store
        .create_share(
            live_share(),
            Some(1),
            None,
            Metadata::new(),
            ShareOptions::default(),
        )
        .await
        .unwrap();

    store
        .create_directory(
            live_share(),
            path("SrcDir"),
            SmbProperties::for_create(),
            Metadata::new(),
            Posix::default(),
        )
        .await
        .unwrap();
    store
        .create_file(
            live_share(),
            path("SrcDir/Child.txt"),
            NewFile {
                length: 5,
                http: HttpProperties::default(),
                smb: SmbProperties::for_create(),
                metadata: Metadata::new(),
                posix: Posix::default(),
            },
            None,
        )
        .await
        .unwrap();
    let child_data = stage(&store, b"child").await;
    store
        .put_range(
            live_share(),
            path("srcdir/child.txt"),
            None,
            0,
            child_data,
            TimeSpec::Now,
        )
        .await
        .unwrap();

    // Destination is a ReadOnly file holding its own extent.
    store
        .create_file(
            live_share(),
            path("Target.dat"),
            NewFile {
                length: 6,
                http: HttpProperties::default(),
                smb: SmbProperties {
                    attributes: Some(Attributes::parse("ReadOnly|Archive").unwrap()),
                    ..SmbProperties::for_create()
                },
                metadata: Metadata::new(),
                posix: Posix::default(),
            },
            None,
        )
        .await
        .unwrap();
    // Temporarily clear ReadOnly to write data, then re-set ReadOnly.
    store
        .set_file_properties(
            live_share(),
            path("target.dat"),
            None,
            FilePatch {
                length: None,
                http: None,
                smb: SmbProperties {
                    attributes: Some(Attributes::ARCHIVE),
                    ..SmbProperties::for_update()
                },
                posix: Posix::default(),
            },
        )
        .await
        .unwrap();
    let target_data = stage(&store, b"target").await;
    store
        .put_range(
            live_share(),
            path("target.dat"),
            None,
            0,
            target_data,
            TimeSpec::Now,
        )
        .await
        .unwrap();
    store
        .set_file_properties(
            live_share(),
            path("target.dat"),
            None,
            FilePatch {
                length: None,
                http: None,
                smb: SmbProperties {
                    attributes: Some(Attributes::parse("ReadOnly|Archive").unwrap()),
                    ..SmbProperties::for_update()
                },
                posix: Posix::default(),
            },
        )
        .await
        .unwrap();
    assert_eq!(disk_counts(dir.path()), (2, 0));

    let flags = |replace: bool, ignore_readonly: bool| RenameFlags {
        replace,
        ignore_readonly,
        source_lease: None,
        dest_lease: None,
        content_type: None,
        metadata: None,
        smb: SmbProperties::for_update(),
    };

    // replace=false -> ResourceAlreadyExists.
    assert_eq!(
        store
            .rename(
                live_share(),
                path("srcdir"),
                path("TARGET.DAT"),
                flags(false, false)
            )
            .await
            .unwrap_err(),
        Error::ResourceAlreadyExists
    );
    // replace=true, ignore_readonly=false -> ReadOnlyAttribute.
    assert_eq!(
        store
            .rename(
                live_share(),
                path("srcdir"),
                path("TARGET.DAT"),
                flags(true, false)
            )
            .await
            .unwrap_err(),
        Error::ReadOnlyAttribute
    );
    // replace=true, ignore_readonly=true -> succeeds, moves directory tree, reclaims replaced file extent!
    let moved = store
        .rename(
            live_share(),
            path("srcdir"),
            path("TARGET.DAT"),
            flags(true, true),
        )
        .await
        .unwrap();
    assert!(moved.directory);
    assert_eq!(moved.name, "TARGET.DAT");
    assert_eq!(disk_counts(dir.path()), (1, 0));

    let child = store
        .read_file(
            live_share(),
            path("target.dat/child.txt"),
            ReadOptions {
                lease_id: None,
                conditions: Conditions::default(),
                range: None,
                want_md5: false,
                with_body: true,
            },
        )
        .await
        .unwrap();
    let bytes: Vec<_> = child.body.into_stream().try_collect().await.unwrap();
    assert_eq!(bytes.concat(), b"child");
}
