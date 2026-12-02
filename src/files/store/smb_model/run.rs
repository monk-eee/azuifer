//! Seeded random walk driving all SMB FileREST store operations against the oracle.

use super::*;
use crate::{
    clock::Clock,
    files::{
        model::{
            Attributes, HttpProperties, Metadata, PermissionSpec, Posix, SmbProperties, TimeSpec,
        },
        name::EntryPath,
        sd::{binary_from_sddl, sddl_from_binary},
        store::{
            CopyRequest, CopySource, FilePatch, ListSharesRequest, NewFile, NfsCopy,
            NfsShareSettings, RenameFlags, ShareOptions, ShareRef, SnapshotPolicy, Store,
            tests::{extent_files, path, share_ref, stage},
        },
    },
};
use azuifer_core::{domain::AccountName, prng::Rng};
use std::{path::Path, time::Duration};

pub(super) const SHARE: &str = "smbshare";

pub(super) fn live_share() -> ShareRef {
    share_ref(SHARE)
}

pub(super) fn snap_share(ts: i64) -> ShareRef {
    ShareRef {
        snapshot: Some(ts),
        ..live_share()
    }
}

pub(super) fn account() -> AccountName {
    AccountName::parse("testaccount").unwrap()
}

pub(super) fn open_smb(root: Option<&Path>, clock: &Clock, retention_days: u32) -> Store {
    let limit = if root.is_some() { 0 } else { 16 * 1024 * 1024 };
    let store = Store::open(root, limit, clock.clone()).unwrap();
    store.set_share_retention_days(retention_days);
    store
}

pub(super) fn disk_counts(root: &Path) -> (usize, usize) {
    let mut extents = 0usize;
    let mut incoming = 0usize;
    for name in extent_files(root) {
        if name.starts_with("extent-") {
            extents += 1;
        } else if name.starts_with("incoming-") {
            incoming += 1;
        }
    }
    (extents, incoming)
}

#[derive(Default)]
pub(super) struct Stats {
    pub(super) puts: usize,
    pub(super) case_renames: usize,
    pub(super) dir_renames: usize,
    pub(super) diffs: usize,
    pub(super) soft_deletes_with_extents: usize,
    pub(super) restores: usize,
    pub(super) expiries_with_extents: usize,
}

pub(super) struct Run {
    pub(super) store: Store,
    pub(super) clock: Clock,
    pub(super) root: Option<tempfile::TempDir>,
    pub(super) world: World,
    pub(super) rng: Rng,
    pub(super) stats: Stats,
    next_token: u32,
}

impl Run {
    pub(super) async fn start(seed: u64, disk: bool, retention_days: u32) -> Self {
        let root = disk.then(|| tempfile::tempdir().unwrap());
        let clock = Clock::new();
        let store = open_smb(
            root.as_ref().map(tempfile::TempDir::path),
            &clock,
            retention_days,
        );
        let mut run = Self {
            store,
            clock,
            root,
            world: World::new(retention_days),
            rng: Rng::seeded(seed),
            stats: Stats::default(),
            next_token: 0,
        };
        run.do_create_share("init").await;
        run
    }

    fn pick_path(&mut self) -> EntryPath {
        path(self.rng.pick(&PATHS))
    }

    /// Picks an existing file path (with a random case variant) 75% of the time so
    /// writes, clears, resizes, renames, and range diffs hit live data densely, while
    /// still exercising missing/conflict paths 25% of the time.
    fn pick_target_path(&mut self, want_file: bool) -> EntryPath {
        if self.rng.below(4) != 0
            && let Some(share) = &self.world.live
        {
            let mut paths = Vec::new();
            let mut stack = vec![(0u64, String::new())];
            while let Some((dir_id, dir_path)) = stack.pop() {
                for node in share.live.children_sorted(dir_id) {
                    let full = if dir_path.is_empty() {
                        node.name.clone()
                    } else {
                        format!("{dir_path}/{}", node.name)
                    };
                    if node.is_dir() {
                        if !want_file {
                            paths.push(full.clone());
                        }
                        stack.push((node.id, full));
                    } else if want_file {
                        paths.push(full);
                    }
                }
            }
            if !paths.is_empty() {
                let picked = &paths[self.rng.below(paths.len() as u64) as usize];
                let varied = match self.rng.below(3) {
                    0 => picked.clone(),
                    1 => picked.to_ascii_lowercase(),
                    _ => picked.to_ascii_uppercase(),
                };
                return path(&varied);
            }
        }
        self.pick_path()
    }

    fn pick_perm(&mut self, for_create: bool) -> PermissionSpec {
        let mut known_keys: Vec<String> = self
            .world
            .live
            .as_ref()
            .map(|s| s.permissions.keys().cloned().collect())
            .unwrap_or_default();
        known_keys.sort();
        match self.rng.below(10) {
            0..=4 => {
                if for_create {
                    PermissionSpec::Inherit
                } else {
                    PermissionSpec::Preserve
                }
            }
            5..=6 => PermissionSpec::Sddl((*self.rng.pick(&SDDL_POOL)).to_owned()),
            7..=8 if !known_keys.is_empty() => {
                let idx = self.rng.below(known_keys.len() as u64) as usize;
                PermissionSpec::Key(known_keys[idx].clone())
            }
            9 => PermissionSpec::Key("999999999*1".to_owned()),
            _ => PermissionSpec::Inherit,
        }
    }

    fn pick_file_attrs(&mut self) -> Option<Attributes> {
        match self.rng.below(4) {
            0 => None,
            1 => Some(Attributes::ARCHIVE),
            2 => Some(Attributes::parse("ReadOnly|Archive").unwrap()),
            _ => Some(Attributes::parse("Hidden|Archive").unwrap()),
        }
    }

    fn pick_dir_attrs(&mut self) -> Option<Attributes> {
        match self.rng.below(3) {
            0 => None,
            1 => Some(Attributes::DIRECTORY),
            _ => Some(Attributes::parse("Directory|ReadOnly").unwrap()),
        }
    }

    pub(super) async fn step(&mut self, step: usize, seed: u64) {
        let op = self.rng.below(100);
        let at = format!("seed {seed} step {step} op {op}");
        // Keep the share populated most of the time so tree, rename, snapshot, and diff
        // states stay deep; prefer creating a fresh share over restoring so soft-deleted
        // shares also age out on the clock and exercise expiry-sweep extent reclamation.
        if self.world.live.is_none() && op < 75 {
            if !self.world.deleted.is_empty() && self.rng.below(4) == 0 {
                self.do_restore_share(&at).await;
            } else {
                self.do_create_share(&at).await;
            }
            self.verify(&at, step.is_multiple_of(3)).await;
            return;
        }
        match op {
            0..=8 => self.do_create_directory(&at).await,
            9..=19 => self.do_create_file(&at).await,
            20..=38 => self.do_put_range(&at).await,
            39..=42 => self.do_clear_range(&at).await,
            43..=51 => self.do_set_file_properties(&at).await,
            52..=64 => self.do_rename(&at).await,
            65..=72 => self.do_copy_file(&at).await,
            73..=74 => self.do_delete_file(&at).await,
            75..=77 => self.do_delete_directory(&at).await,
            78..=81 => self.do_create_permission(&at).await,
            82..=87 => self.do_snapshot_share(&at).await,
            88 => self.do_delete_snapshot(&at).await,
            89 => self.do_set_quota(&at).await,
            90..=92 => self.do_delete_share(&at).await,
            93 => self.do_create_share(&at).await,
            94..=95 => self.do_restore_share(&at).await,
            96..=98 => {
                let hours = *self.rng.pick(&[24, 48, 72]);
                self.clock
                    .advance(Duration::from_millis((hours * HOUR_MS) as u64));
                self.world.now += hours * HOUR_MS;
            }
            _ => self.do_restart().await,
        }
        self.verify(&at, step.is_multiple_of(3)).await;
    }

    async fn do_create_share(&mut self, at: &str) {
        let real = self
            .store
            .create_share(
                live_share(),
                Some(1),
                None,
                Metadata::new(),
                ShareOptions::default(),
            )
            .await
            .map(drop);
        let expected = self.world.create_share(1);
        assert_eq!(real, expected, "create_share {at}");
    }

    async fn do_set_quota(&mut self, at: &str) {
        let current = self.world.live.as_ref().map_or(1, |s| s.live.quota_gib);
        let quota = if current == 0 || self.rng.below(4) != 0 {
            1
        } else {
            0
        };
        let real = self
            .store
            .set_share_properties(
                live_share(),
                None,
                Some(quota),
                None,
                NfsShareSettings::default(),
            )
            .await
            .map(drop);
        let expected = self.world.set_quota(quota);
        assert_eq!(real, expected, "set_quota({quota}) {at}");
    }

    async fn do_create_permission(&mut self, at: &str) {
        let sddl = *self.rng.pick(&SDDL_POOL);
        // Exercise binary-to-SDDL equivalence on half the calls.
        let canonical = if self.rng.below(2) == 0 {
            let bin = binary_from_sddl(sddl).unwrap();
            sddl_from_binary(&bin).unwrap()
        } else {
            sddl.to_owned()
        };
        let real = self
            .store
            .create_permission(live_share(), canonical.clone())
            .await;
        let expected = self.world.create_permission(&canonical);
        assert_eq!(real, expected, "create_permission {at}");
        if let Ok(key) = real {
            // Creating the exact same SDDL again returns the exact same dedup key.
            let again = self
                .store
                .create_permission(live_share(), canonical.clone())
                .await
                .unwrap();
            assert_eq!(again, key, "permission dedup {at}");
            let got = self.store.permission(live_share(), key).await.unwrap();
            assert_eq!(got, canonical, "get_permission {at}");
        }
    }

    async fn do_create_directory(&mut self, at: &str) {
        let p = self.pick_path();
        let attrs = self.pick_dir_attrs();
        let perm = self.pick_perm(true);
        let smb = SmbProperties {
            attributes: attrs,
            permission: perm.clone(),
            ..SmbProperties::for_create()
        };
        let real = self
            .store
            .create_directory(
                live_share(),
                p.clone(),
                smb,
                Metadata::new(),
                Posix::default(),
            )
            .await
            .map(drop);
        let expected = self.world.create_directory(&p, attrs, &perm);
        assert_eq!(real, expected, "create_directory({}) {at}", p.joined());
    }

    async fn do_create_file(&mut self, at: &str) {
        let p = self.pick_path();
        let length = if self.rng.below(10) == 0 {
            0
        } else {
            self.rng.below(MAX_LENGTH) + 1
        };
        let attrs = self.pick_file_attrs();
        let perm = self.pick_perm(true);
        let smb = SmbProperties {
            attributes: attrs,
            permission: perm.clone(),
            ..SmbProperties::for_create()
        };
        let real = self
            .store
            .create_file(
                live_share(),
                p.clone(),
                NewFile {
                    length,
                    http: HttpProperties::default(),
                    smb,
                    metadata: Metadata::new(),
                    posix: Posix::default(),
                },
                None,
            )
            .await
            .map(drop);
        let expected = self.world.create_file(&p, length, attrs, &perm);
        assert_eq!(
            real,
            expected,
            "create_file({}, len={length}) {at}",
            p.joined()
        );
    }

    async fn do_put_range(&mut self, at: &str) {
        let p = self.pick_target_path(true);
        let (offset, len) = self.pick_range(&p, false);
        self.next_token += 1;
        let token = self.next_token;
        let bytes: Vec<u8> = (0..len)
            .map(|i| b'A' + ((token as usize + i as usize) % 26) as u8)
            .collect();
        let staged = stage(&self.store, &bytes).await;
        let real = self
            .store
            .put_range(live_share(), p.clone(), None, offset, staged, TimeSpec::Now)
            .await
            .map(drop);
        let expected = self.world.put_range(&p, offset, &bytes, token);
        if expected.is_ok() {
            self.stats.puts += 1;
        }
        assert_eq!(
            real,
            expected,
            "put_range({}, {offset}..{}) {at}",
            p.joined(),
            offset + len
        );
    }

    async fn do_clear_range(&mut self, at: &str) {
        let p = self.pick_target_path(true);
        let (offset, len) = self.pick_range(&p, false);
        self.next_token += 1;
        let token = self.next_token;
        let real = self
            .store
            .clear_range(live_share(), p.clone(), None, offset, len, TimeSpec::Now)
            .await
            .map(drop);
        let expected = self.world.clear_range(&p, offset, len, token);
        assert_eq!(
            real,
            expected,
            "clear_range({}, {offset}..{}) {at}",
            p.joined(),
            offset + len
        );
    }

    fn pick_range(&mut self, p: &EntryPath, allow_empty: bool) -> (u64, u64) {
        let cur_len = self
            .world
            .live
            .as_ref()
            .and_then(|s| {
                s.live
                    .find(p, Some(false))
                    .ok()
                    .map(|id| s.live.nodes[&id].length())
            })
            .unwrap_or(16);
        if cur_len == 0 || self.rng.below(6) == 0 {
            let offset = self.rng.below(MAX_LENGTH + 4);
            let len = self.rng.below(8) + u64::from(!allow_empty);
            return (offset, len);
        }
        let offset = self.rng.below(cur_len);
        let max_len = (cur_len - offset).min(12);
        let len = (self.rng.below(max_len) + 1).min(cur_len - offset);
        (offset, len)
    }

    async fn do_set_file_properties(&mut self, at: &str) {
        let p = self.pick_target_path(true);
        let length = (self.rng.below(2) == 0).then(|| self.rng.below(MAX_LENGTH + 1));
        let attrs = self.pick_file_attrs();
        let perm = self.pick_perm(false);
        let smb = SmbProperties {
            attributes: attrs,
            permission: perm.clone(),
            ..SmbProperties::for_update()
        };
        let real = self
            .store
            .set_file_properties(
                live_share(),
                p.clone(),
                None,
                FilePatch {
                    length,
                    http: None,
                    smb,
                    posix: Posix::default(),
                },
            )
            .await
            .map(drop);
        let expected = self.world.set_file_properties(&p, length, attrs, &perm);
        assert_eq!(
            real,
            expected,
            "set_file_properties({}, len={length:?}, attrs={attrs:?}) {at}",
            p.joined()
        );
    }

    async fn do_rename(&mut self, at: &str) {
        let want_file = self.rng.below(2) == 0;
        let src = self.pick_target_path(want_file);
        // Frequently attempt case-only renames on the same entry as well as cross-tree moves.
        let dst = if self.rng.below(3) == 0 {
            let text = src.joined();
            let flipped: String = text
                .chars()
                .map(|c| {
                    if c.is_ascii_lowercase() {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    }
                })
                .collect();
            path(&flipped)
        } else {
            self.pick_path()
        };
        let replace = self.rng.below(2) == 0;
        let ignore_readonly = replace && self.rng.below(2) == 0;
        let attrs = if self.rng.below(3) == 0 {
            self.pick_file_attrs()
        } else {
            None
        };
        let real = self
            .store
            .rename(
                live_share(),
                src.clone(),
                dst.clone(),
                RenameFlags {
                    replace,
                    ignore_readonly,
                    source_lease: None,
                    dest_lease: None,
                    content_type: None,
                    metadata: None,
                    smb: SmbProperties {
                        attributes: attrs,
                        ..SmbProperties::for_update()
                    },
                },
            )
            .await
            .map(drop);
        let expected = self
            .world
            .rename(&src, &dst, replace, ignore_readonly, attrs);
        if expected.is_ok() {
            if src.joined() != dst.joined() && fold(&src.joined()) == fold(&dst.joined()) {
                self.stats.case_renames += 1;
            }
            if self
                .world
                .live
                .as_ref()
                .and_then(|s| s.live.find(&dst, Some(true)).ok())
                .is_some()
            {
                self.stats.dir_renames += 1;
            }
        }
        assert_eq!(
            real,
            expected,
            "rename({} -> {}, replace={replace}, ignore_ro={ignore_readonly}) {at}",
            src.joined(),
            dst.joined()
        );
    }

    async fn do_copy_file(&mut self, at: &str) {
        let src = self.pick_target_path(true);
        let dst = self.pick_path();
        let ignore_readonly = self.rng.below(2) == 0;
        let snap_ts = self.world.live.as_ref().and_then(|s| {
            let keys: Vec<i64> = s.snapshots.keys().copied().collect();
            if keys.is_empty() || self.rng.below(2) == 0 {
                None
            } else {
                Some(keys[self.rng.below(keys.len() as u64) as usize])
            }
        });
        let src_target = match snap_ts {
            Some(ts) => snap_share(ts),
            None => live_share(),
        };
        let real = self
            .store
            .copy_file(
                CopySource {
                    target: src_target,
                    path: src.clone(),
                    url: format!("http://localhost/{}/{}", SHARE, src.joined()),
                },
                live_share(),
                dst.clone(),
                CopyRequest {
                    dest_lease: None,
                    ignore_readonly,
                    metadata: None,
                    smb: None,
                    nfs: NfsCopy::default(),
                },
            )
            .await
            .map(drop);
        let expected = self.world.copy_file(snap_ts, &src, &dst, ignore_readonly);
        assert_eq!(
            real,
            expected,
            "copy_file(snap={snap_ts:?}, {} -> {}, ignore_ro={ignore_readonly}) {at}",
            src.joined(),
            dst.joined()
        );
    }

    async fn do_delete_file(&mut self, at: &str) {
        let p = self.pick_target_path(true);
        let real = self
            .store
            .delete_file(live_share(), p.clone(), None)
            .await
            .map(drop);
        let expected = self.world.delete_file(&p);
        assert_eq!(real, expected, "delete_file({}) {at}", p.joined());
    }

    async fn do_delete_directory(&mut self, at: &str) {
        let p = self.pick_path();
        let real = self.store.delete_directory(live_share(), p.clone()).await;
        let expected = self.world.delete_directory(&p);
        assert_eq!(real, expected, "delete_directory({}) {at}", p.joined());
    }

    async fn do_snapshot_share(&mut self, at: &str) {
        let real = self.store.snapshot_share(live_share(), None).await;
        let ts = real.as_ref().ok().and_then(|info| info.snapshot);
        let expected = self.world.snapshot_share(ts);
        assert_eq!(real.map(drop), expected, "snapshot_share {at}");
    }

    async fn do_delete_snapshot(&mut self, at: &str) {
        let Some(snaps) = self
            .world
            .live
            .as_ref()
            .map(|s| s.snapshots.keys().copied().collect::<Vec<_>>())
            .filter(|k| !k.is_empty())
        else {
            return;
        };
        let ts = snaps[self.rng.below(snaps.len() as u64) as usize];
        let real = self
            .store
            .delete_share(snap_share(ts), None, SnapshotPolicy::Refuse)
            .await;
        let expected = self.world.delete_snapshot(ts);
        assert_eq!(real, expected, "delete_snapshot({ts}) {at}");
    }

    async fn do_delete_share(&mut self, at: &str) {
        let policy = if self.rng.below(2) == 0 {
            SnapshotPolicy::Include
        } else {
            SnapshotPolicy::Refuse
        };
        self.delete_share_with(policy, at).await;
    }

    async fn delete_share_with(&mut self, policy: SnapshotPolicy, at: &str) {
        let real = self.store.delete_share(live_share(), None, policy).await;
        let version = if real.is_ok() && self.world.retention_days > 0 {
            let (listed, _) = self
                .store
                .list_shares(
                    account(),
                    ListSharesRequest {
                        prefix: String::new(),
                        after: None,
                        limit: 100,
                        snapshots: false,
                        deleted: true,
                    },
                )
                .await
                .unwrap();
            let known: BTreeSet<&str> = self
                .world
                .deleted
                .iter()
                .map(|d| d.version.as_str())
                .collect();
            listed
                .into_iter()
                .filter_map(|s| s.deleted.map(|d| d.version))
                .find(|v| !known.contains(v.as_str()))
        } else {
            None
        };
        let had_extents = self
            .world
            .live
            .as_ref()
            .is_some_and(|s| !s.tokens().is_empty());
        let expected = self.world.delete_share(policy, version);
        if expected.is_ok() && self.world.retention_days > 0 && had_extents {
            self.stats.soft_deletes_with_extents += 1;
        }
        assert_eq!(real, expected, "delete_share({policy:?}) {at}");
    }

    async fn do_restore_share(&mut self, at: &str) {
        let versions: Vec<String> = self
            .world
            .deleted
            .iter()
            .map(|d| d.version.clone())
            .collect();
        if versions.is_empty() {
            return;
        }
        let version = versions[self.rng.below(versions.len() as u64) as usize].clone();
        let real = self
            .store
            .restore_share(
                account(),
                SHARE.to_owned(),
                version.clone(),
                SHARE.to_owned(),
            )
            .await
            .map(drop);
        let expected = self.world.restore_share(&version);
        if expected.is_ok() {
            self.stats.restores += 1;
        }
        assert_eq!(real, expected, "restore_share({version}) {at}");
    }

    pub(super) async fn do_restart(&mut self) {
        let Some(root) = self.root.as_ref() else {
            return;
        };
        let path = root.path().to_path_buf();
        let placeholder = Store::open(None, 1 << 20, self.clock.clone()).unwrap();
        drop(std::mem::replace(&mut self.store, placeholder));
        self.store = open_smb(Some(&path), &self.clock, self.world.retention_days);
    }
}

#[tokio::test]
async fn smb_operations_agree_with_oracle_in_memory() {
    for (seed, retention) in [
        (1, 0),
        (2, 0),
        (3, 0),
        (5, RETENTION_DAYS),
        (6, RETENTION_DAYS),
    ] {
        let mut run = Run::start(seed, false, retention).await;
        for step in 0..90 {
            run.step(step, seed).await;
        }
        run.verify(&format!("seed {seed} final"), true).await;
    }
}

#[tokio::test]
async fn smb_operations_agree_with_oracle_on_disk_with_restarts() {
    let mut totals = Stats::default();
    for (seed, retention) in [(101, 0), (103, RETENTION_DAYS), (104, RETENTION_DAYS)] {
        let mut run = Run::start(seed, true, retention).await;
        for step in 0..70 {
            run.step(step, seed).await;
            if step % 23 == 22 {
                run.do_restart().await;
                run.verify(&format!("seed {seed} restart after step {step}"), true)
                    .await;
            }
        }
        if retention > 0 {
            if run.world.live.is_some() {
                run.delete_share_with(SnapshotPolicy::Include, &format!("seed {seed} final"))
                    .await;
            }
            let advance = i64::from(retention) * DAY_MS + HOUR_MS;
            run.clock.advance(Duration::from_millis(advance as u64));
            run.world.now += advance;
            run.verify(&format!("seed {seed} post-expiry"), true).await;
        }
        totals.puts += run.stats.puts;
        totals.case_renames += run.stats.case_renames;
        totals.dir_renames += run.stats.dir_renames;
        totals.diffs += run.stats.diffs;
        totals.soft_deletes_with_extents += run.stats.soft_deletes_with_extents;
        totals.restores += run.stats.restores;
        totals.expiries_with_extents += run.stats.expiries_with_extents;
    }
    assert!(totals.puts > 0, "no put_range succeeded");
    assert!(totals.case_renames > 0, "no case-only rename succeeded");
    assert!(totals.dir_renames > 0, "no directory rename succeeded");
    assert!(totals.diffs > 0, "no prevsharesnapshot diff checked");
    assert!(
        totals.soft_deletes_with_extents > 0,
        "no soft-deleted share carried extents"
    );
    assert!(
        totals.expiries_with_extents > 0,
        "no soft-deleted share expired with extents"
    );
}
