//! The NFS inode oracle with the store closed and reopened mid-walk, and invariants on what a
//! client reads besides the bytes: one inode shows one set of properties under each of its
//! names, a snapshot never changes, and nothing changes on a reopen.

use super::*;
use crate::files::model::Posix;

const MODES: [u32; 5] = [0o600, 0o644, 0o755, 0o2755, 0o777];
const IDS: [u32; 3] = [0, 1000, 65534];

/// Everything Get File Properties reports about a name except the name and its parent.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Props {
    file_id: i64,
    etag: String,
    modified: i64,
    change: i64,
    length: u64,
    links: u32,
    mode: u32,
    owner: u32,
    group: u32,
    kind: FileKind,
    link_text: Option<String>,
    metadata: Metadata,
}

type Seen = BTreeMap<&'static str, Props>;

async fn props(store: &Store, share: ShareRef, name: &str) -> Option<Props> {
    let info = node(store, share, name).await.ok()?;
    let nfs = info.nfs?;
    Some(Props {
        file_id: info.file_id,
        etag: info.etag,
        modified: info.modified,
        change: info.change,
        length: info.length,
        links: info.links,
        mode: nfs.mode,
        owner: nfs.owner,
        group: nfs.group,
        kind: nfs.kind,
        link_text: nfs.link_text,
        metadata: info.metadata,
    })
}

async fn seen(store: &Store, share: ShareRef) -> Seen {
    let mut found = Seen::new();
    for name in NAMES {
        if let Some(props) = props(store, share.clone(), name).await {
            found.insert(name, props);
        }
    }
    found
}

impl Run {
    /// Closes the store and opens the directory again, as a restart does.
    async fn reopen(&mut self) {
        let Some(root) = self.root.as_ref() else {
            return;
        };
        let path = root.path().to_path_buf();
        let placeholder = Store::open(None, 1 << 20, Clock::new()).unwrap();
        drop(std::mem::replace(&mut self.store, placeholder));
        self.store = Store::open(Some(&path), 1 << 30, Clock::new()).unwrap();
    }
}

struct Walk {
    run: Run,
    /// What each snapshot showed when it was taken.
    frozen: Vec<(i64, Seen)>,
}

impl Walk {
    async fn start(seed: u64, disk: bool) -> Self {
        Self {
            run: Run::start(seed, disk).await,
            frozen: Vec::new(),
        }
    }

    async fn step(&mut self, step: u32) {
        let at = format!("{} step {step}", self.run.label);
        if self.run.rng.below(6) == 0 {
            self.set_posix(&at).await;
        } else {
            let snapshots = self.run.snapshots.len();
            self.run.step(step).await;
            if self.run.snapshots.len() > snapshots {
                let id = self.run.snapshots[snapshots].0;
                let shown = seen(&self.run.store, at_snapshot(Some(id))).await;
                self.frozen.push((id, shown));
            }
        }
        self.check_props(&at).await;
    }

    /// Set File Properties with a mode, owner or group changes the inode, whichever of its
    /// names the request used, and no other inode.
    async fn set_posix(&mut self, at: &str) {
        let name = self.run.name();
        let rng = &mut self.run.rng;
        let posix = Posix {
            mode: (rng.below(3) != 0).then(|| *rng.pick(&MODES)),
            owner: (rng.below(3) != 0).then(|| *rng.pick(&IDS)),
            group: (rng.below(3) != 0).then(|| *rng.pick(&IDS)),
        };
        let before = seen(&self.run.store, share_ref("model")).await;
        let patch = FilePatch {
            length: None,
            http: None,
            smb: SmbProperties::for_create(),
            posix,
        };
        let real = self
            .run
            .store
            .set_file_properties(share_ref("model"), path(name), None, patch)
            .await;
        let at = format!("{at}: chmod {name} {posix:?}");
        let Some(target) = before.get(name) else {
            compare(real.map(drop), Err(None), &at);
            return;
        };
        compare(real.map(drop), Ok(()), &at);
        let after = seen(&self.run.store, share_ref("model")).await;
        for (other, old) in &before {
            let new = &after[other];
            if old.file_id != target.file_id {
                assert_eq!(new, old, "{at}: {other} is another inode");
                continue;
            }
            assert_eq!(
                new.mode,
                posix.mode.unwrap_or(old.mode),
                "{at}: mode of {other}"
            );
            assert_eq!(
                new.owner,
                posix.owner.unwrap_or(old.owner),
                "{at}: owner of {other}"
            );
            assert_eq!(
                new.group,
                posix.group.unwrap_or(old.group),
                "{at}: group of {other}"
            );
            assert_ne!(new.etag, old.etag, "{at}: etag of {other} must change");
            assert_eq!(
                (new.length, &new.link_text),
                (old.length, &old.link_text),
                "{at}"
            );
        }
    }

    async fn check_props(&self, at: &str) {
        let live = seen(&self.run.store, share_ref("model")).await;
        for (first, left) in &live {
            for (second, right) in &live {
                if left.file_id == right.file_id {
                    assert_eq!(left, right, "{at}: {first} and {second} are one inode");
                }
            }
        }
        for (id, shown) in &self.frozen {
            let now = seen(&self.run.store, at_snapshot(Some(*id))).await;
            assert_eq!(&now, shown, "{at}: snapshot {id} changed");
        }
    }

    /// Reopening changes nothing a client can read, live or in any snapshot.
    async fn reopen(&mut self, at: &str) {
        let before = seen(&self.run.store, share_ref("model")).await;
        self.run.reopen().await;
        let after = seen(&self.run.store, share_ref("model")).await;
        assert_eq!(after, before, "{at}: properties after reopening");
        self.run.check(&format!("{at}: after reopening")).await;
    }

    async fn finish(mut self) {
        let share = share_ref("model");
        let policy = SnapshotPolicy::Include;
        self.run
            .store
            .delete_share(share, None, policy)
            .await
            .unwrap();
        self.run.state = State::default();
        self.run.snapshots.clear();
        self.run.check_extents("after deleting the share").await;
    }
}

#[tokio::test]
async fn nfs_properties_agree_across_names_and_snapshots_in_memory() {
    for seed in 31..=36 {
        let mut walk = Walk::start(seed, false).await;
        for step in 0..60 {
            walk.step(step).await;
        }
        walk.finish().await;
    }
}

#[tokio::test]
async fn nfs_shares_survive_reopening_the_store_on_disk() {
    for seed in 41..=43 {
        let mut walk = Walk::start(seed, true).await;
        for step in 0..60 {
            walk.step(step).await;
            if step % 9 == 8 {
                walk.reopen(&format!("seed {seed} step {step}")).await;
            }
        }
        walk.finish().await;
    }
}
