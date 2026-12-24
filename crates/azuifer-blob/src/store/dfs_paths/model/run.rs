//! Randomized walk driving interleaved Blob and DFS HNS operations against the oracle.

use super::*;
use crate::{
    blob::expiry::ExpiryOption,
    blob::immutability::{PolicyMode, PolicyRequest},
    blob::snapshot::{DeleteSnapshots, Removal},
    blob::tags::Tags,
    domain::{BlobRead, BlobWrite, ContainerCreate},
    store::{
        Payload, Store,
        dfs_acl::{AclMode, RecursiveAcl},
        dfs_data::{Append, Flush, LeaseUse},
        dfs_paths::{AccessUpdate, Caller, CreatePath, PathResult, PropertyUpdate},
        dfs_tree::Rename,
    },
};
use azuifer_core::{clock::Clock, conditions::Guard};
use azuifer_core::{
    domain::{
        AccountName, BlobKey, BlobPath, ContainerKey, ContainerName, ContentHeaders, ContentLength,
        Metadata, PageRequest, PublicAccess,
    },
    posix::{Creation, Form, Mode as Permissions, PathKind, parse_entries},
    prng::Rng,
};
use std::{collections::HashSet, io::Read as _, path::Path, time::Duration};

const ACCOUNT: &str = "acct";
const CONTAINER: &str = "hns";
const ALICE: &str = "11111111-1111-1111-1111-111111111111";
const BOB: &str = "22222222-2222-2222-2222-222222222222";

pub(super) fn container_key() -> ContainerKey {
    ContainerKey {
        account: AccountName::parse(ACCOUNT).unwrap(),
        name: ContainerName::parse(CONTAINER).unwrap(),
    }
}

pub(super) fn blob_key(path: &str) -> BlobKey {
    BlobKey {
        container: container_key(),
        path: BlobPath::parse(path.to_owned()).unwrap(),
    }
}

pub(super) fn page() -> PageRequest {
    PageRequest::parse(None, None, None).unwrap()
}

pub(super) fn blob_read() -> BlobRead {
    BlobRead {
        guard: Guard::default(),
        range: None,
        with_body: true,
        range_checksum: None,
        customer_key: None,
    }
}

pub(super) async fn payload_bytes(payload: Option<Payload>) -> Vec<u8> {
    match payload {
        Some(Payload::Disk(mut file)) => {
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes).unwrap();
            bytes
        }
        Some(Payload::Memory(bytes)) => bytes.to_vec(),
        Some(Payload::Ranges(body)) => body.into_vec().unwrap(),
        None => Vec::new(),
    }
}

pub(super) fn open_hns(root: Option<&Path>, clock: &Clock) -> Store {
    let mut hns = HashSet::new();
    hns.insert(AccountName::parse(ACCOUNT).unwrap());
    let limit = if root.is_some() { 0 } else { 16 * 1024 * 1024 };
    Store::open(root, limit, clock.clone(), hns).unwrap()
}

pub(super) fn disk_extents(root: &Path) -> (usize, usize) {
    let mut extents = 0usize;
    let mut incoming = 0usize;
    for entry in std::fs::read_dir(root.join("content")).unwrap() {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        if name.starts_with("extent-") {
            extents += 1;
        } else if name.starts_with("incoming-") {
            incoming += 1;
        }
    }
    (extents, incoming)
}

pub(super) struct Run {
    pub(super) store: Store,
    pub(super) clock: Clock,
    pub(super) root: Option<tempfile::TempDir>,
    pub(super) world: World,
    rng: Rng,
    seq: u32,
    /// Whether expired files stay because removing them fails.
    pub(super) broken: bool,
}

impl Run {
    async fn start(seed: u64, disk: bool) -> Self {
        let root = disk.then(|| tempfile::tempdir().unwrap());
        let clock = Clock::new();
        let store = open_hns(root.as_ref().map(tempfile::TempDir::path), &clock);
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
        Self {
            store,
            clock,
            root,
            world: World::new(),
            rng: Rng::seeded(seed),
            seq: 0,
            broken: false,
        }
    }

    fn sample_bytes(&mut self, allow_empty: bool) -> Vec<u8> {
        self.seq += 1;
        let len = if allow_empty && self.rng.below(5) == 0 {
            0
        } else {
            (self.rng.below(12) + 1) as usize
        };
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            out.push(b'a' + ((self.seq as usize + i) % 26) as u8);
        }
        out
    }

    async fn upload(&self, bytes: &[u8]) -> crate::store::Uploaded {
        let mut up = self
            .store
            .begin_upload(ContentLength(bytes.len() as u64))
            .await
            .unwrap();
        if !bytes.is_empty() {
            up.append(bytes).await.unwrap();
        }
        up.finish(None).await.unwrap()
    }

    async fn step(&mut self, step: usize, seed: u64) {
        let path = *self.rng.pick(&PATHS);
        let op = self.rng.below(110);
        let at = format!("seed {seed} step {step} op {op} path {path}");
        match op {
            0..=11 => self.do_put_blob(path, &at).await,
            12..=19 => self.do_create_directory(path, &at).await,
            20..=29 => self.do_create_file(path, &at).await,
            30..=42 => self.do_append(path, false, &at).await,
            43..=51 => self.do_append(path, true, &at).await,
            52..=61 => self.do_flush(path, &at).await,
            62..=72 => self.do_rename(path, &at).await,
            73..=78 => self.do_delete_blob(path, &at).await,
            79..=84 => self.do_delete_tree(path, &at).await,
            85..=89 => self.do_set_expiry(path, &at).await,
            90..=92 => self.do_snapshot(path, &at).await,
            93..=95 => self.do_set_access(path, &at).await,
            96..=97 => self.do_recursive_acl(path, &at).await,
            98..=99 => {
                self.clock.advance(Duration::from_millis(HOUR as u64));
                self.world.now += HOUR;
            }
            100 => self.do_restart(&at).await,
            _ => self.do_protect(path, &at).await,
        }
        self.verify(&at, step.is_multiple_of(4)).await;
    }

    async fn do_put_blob(&mut self, path: &str, at: &str) {
        let bytes = self.sample_bytes(true);
        let upload = self.upload(&bytes).await;
        let options = BlobWrite {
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
        };
        let real = self
            .store
            .put_blob(blob_key(path), options, upload)
            .await
            .map(drop);
        let expected = self.world.put_blob(path, bytes);
        assert_eq!(real, expected, "put_blob {at}");
    }

    async fn do_create_directory(&mut self, path: &str, at: &str) {
        let creation = match self.rng.below(3) {
            0 => Creation::default(),
            1 => Creation {
                owner: Some(ALICE.to_owned()),
                permissions: Some(Permissions::parse("0750").unwrap()),
                ..Creation::default()
            },
            _ => Creation {
                acl: Some(
                    parse_entries(
                        &format!(
                            "user::rwx,group::r-x,other::---,default:user::rwx,default:user:{ALICE}:rwx,default:group::r-x,default:mask::rwx,default:other::---"
                        ),
                        Form::Full,
                    )
                    .unwrap(),
                ),
                ..Creation::default()
            },
        };
        let real = self
            .store
            .create_path(CreatePath {
                key: blob_key(path),
                kind: PathKind::Directory,
                guard: Guard::default(),
                headers: ContentHeaders::default(),
                properties: Metadata::new(),
                creation: creation.clone(),
                default_owner: None,
                lease: None,
                expiry: None,
                encryption: Default::default(),
            })
            .await
            .map(drop);
        let expected = self.world.create_directory(path, &creation);
        assert_eq!(real, expected, "create_directory {at}");
    }

    async fn do_create_file(&mut self, path: &str, at: &str) {
        let (expiry_opt, expiry_delta) = match self.rng.below(4) {
            0 => (Some(ExpiryOption::RelativeToNow(HOUR as u64)), Some(HOUR)),
            1 => (
                Some(ExpiryOption::RelativeToNow((2 * HOUR) as u64)),
                Some(2 * HOUR),
            ),
            2 => (Some(ExpiryOption::NeverExpire), None),
            _ => (None, None),
        };
        let creation = if self.rng.below(3) == 0 {
            Creation {
                owner: Some(ALICE.to_owned()),
                ..Creation::default()
            }
        } else {
            Creation::default()
        };
        let real = self
            .store
            .create_path(CreatePath {
                key: blob_key(path),
                kind: PathKind::File,
                guard: Guard::default(),
                headers: ContentHeaders::default(),
                properties: Metadata::new(),
                creation: creation.clone(),
                default_owner: None,
                lease: None,
                expiry: expiry_opt,
                encryption: Default::default(),
            })
            .await
            .map(drop);
        let expected = self.world.create_file(path, &creation, expiry_delta);
        assert_eq!(real, expected, "create_file {at}");
    }

    async fn do_append(&mut self, path: &str, flush: bool, at: &str) {
        let bytes = self.sample_bytes(false);
        let committed = match self.world.nodes.get(path) {
            Some(Node::File(file)) => file.bytes.len() as u64,
            _ => 0,
        };
        let position = match self.rng.below(5) {
            0 | 1 => committed,
            2 => match self.world.nodes.get(path) {
                Some(Node::File(file)) => file.staged_end(),
                _ => 0,
            },
            3 => self.rng.below(committed + 1),
            _ => committed + self.rng.below(8),
        };
        let upload = self.upload(&bytes).await;
        let real = self
            .store
            .append_path(Append {
                key: blob_key(path),
                position,
                upload,
                guard: Guard::default(),
                lease: LeaseUse::Hold,
                limit: 1024 * 1024,
                flush,
                encryption: Default::default(),
            })
            .await
            .map(drop);
        let expected = self.world.append_path(path, position, &bytes, flush);
        assert_eq!(real, expected, "append(flush={flush}, pos={position}) {at}");
    }

    async fn do_flush(&mut self, path: &str, at: &str) {
        let retain = self.rng.below(2) == 0;
        let position = match self.world.nodes.get(path) {
            Some(Node::File(file)) => {
                let bounds = file.flush_boundaries();
                let top = *bounds.last().unwrap();
                match self.rng.below(4) {
                    0 | 1 => top,
                    2 => *self.rng.pick(&bounds),
                    _ => top + self.rng.below(4),
                }
            }
            _ => self.rng.below(5),
        };
        let real = self
            .store
            .flush_path(Flush {
                key: blob_key(path),
                position,
                retain,
                headers: PropertyUpdate::default(),
                md5: None,
                guard: Guard::default(),
                lease: LeaseUse::Hold,
                limit: 1024 * 1024,
                encryption: Default::default(),
            })
            .await
            .map(drop);
        let expected = self.world.flush_path(path, position, retain);
        assert_eq!(
            real, expected,
            "flush(pos={position}, retain={retain}) {at}"
        );
    }

    async fn do_rename(&mut self, from: &str, at: &str) {
        let to = *self.rng.pick(&PATHS);
        let real = self
            .store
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
        let expected = self.world.rename_path(from, to);
        assert_eq!(real, expected, "rename({from} -> {to}) {at}");
    }

    async fn do_delete_blob(&mut self, path: &str, at: &str) {
        let snaps = match self.rng.below(3) {
            0 => DeleteSnapshots::Include,
            1 => DeleteSnapshots::Refuse,
            _ => DeleteSnapshots::Only,
        };
        let real = self
            .store
            .delete_path(
                blob_key(path),
                Guard::default(),
                Removal {
                    selector: None,
                    snapshots: snaps,
                },
            )
            .await
            .map(drop);
        let expected = self.world.delete_blob(path, snaps);
        assert_eq!(real, expected, "delete_blob({snaps:?}) {at}");
    }

    async fn do_delete_tree(&mut self, path: &str, at: &str) {
        let recursive = self.rng.below(2) == 0;
        let real: PathResult<()> = async {
            let mut parent_id = None;
            loop {
                let outcome = self
                    .store
                    .delete_tree(blob_key(path), Guard::default(), 2, recursive, parent_id)
                    .await?;
                if outcome.continuation.is_none() {
                    break;
                }
                parent_id = outcome.deletion_id;
            }
            Ok(())
        }
        .await;
        let expected = self.world.delete_tree(path, recursive);
        assert_eq!(real, expected, "delete_tree(recursive={recursive}) {at}");
    }

    /// A Blob-side legal hold or unlocked policy change on a file. Only files without a
    /// deadline are protected, and a protected file takes no deadline: the store keeps an
    /// expired protected file until it is unprotected, which the oracle does not model.
    async fn do_protect(&mut self, path: &str, at: &str) {
        self.world.sweep();
        let Some(Node::File(file)) = self.world.nodes.get(path) else {
            return;
        };
        if file.expires.is_some() {
            return;
        }
        let key = blob_key(path);
        let kind = self.rng.below(4);
        let hours = self.rng.below(2) as i64 + 1;
        let now = self.world.now;
        let store = &self.store;
        let real = match kind {
            0 | 1 => store
                .set_legal_hold(key, None, kind == 0, Guard::default())
                .await
                .map(drop),
            2 => {
                let request = PolicyRequest {
                    until: self.clock.now_millis() + hours * HOUR,
                    mode: PolicyMode::Unlocked,
                };
                store
                    .set_immutability_policy(key, None, request, Guard::default())
                    .await
                    .map(drop)
            }
            _ => store
                .delete_immutability_policy(key, None, Guard::default())
                .await
                .map(drop),
        };
        assert_eq!(real, Ok(()), "protect(kind={kind}) {at}");
        if let Some(Node::File(file)) = self.world.nodes.get_mut(path) {
            match kind {
                0 | 1 => file.prot.hold = kind == 0,
                2 => file.prot.until = Some(now + hours * HOUR),
                _ => file.prot.until = None,
            }
        }
    }

    async fn do_set_expiry(&mut self, path: &str, at: &str) {
        if self.world.is_protected(path) {
            return;
        }
        let (opt, delta) = match self.rng.below(3) {
            0 => (ExpiryOption::RelativeToNow(HOUR as u64), Some(HOUR)),
            1 => (
                ExpiryOption::RelativeToNow((2 * HOUR) as u64),
                Some(2 * HOUR),
            ),
            _ => (ExpiryOption::NeverExpire, None),
        };
        let caller = match self.rng.below(3) {
            0 => Caller::Superuser,
            1 => Caller::Principal(Some(ALICE.to_owned())),
            _ => Caller::Principal(Some(BOB.to_owned())),
        };
        let real = self
            .store
            .set_expiry(blob_key(path), opt, Guard::default(), caller.clone())
            .await
            .map(drop);
        let expected = self.world.set_expiry(path, delta, &caller);
        assert_eq!(real, expected, "set_expiry(caller={caller:?}) {at}");
    }

    async fn do_snapshot(&mut self, path: &str, at: &str) {
        let real = self
            .store
            .snapshot_blob(blob_key(path), None, Guard::default(), Default::default())
            .await;
        let time = real.as_ref().ok().map(|snap| snap.time);
        let expected = self.world.snapshot_blob(path, time);
        assert_eq!(real.map(drop), expected, "snapshot_blob {at}");
    }

    async fn do_set_access(&mut self, path: &str, at: &str) {
        let target = if self.rng.below(6) == 0 {
            None
        } else {
            Some(path)
        };
        let caller = if self.rng.below(2) == 0 {
            Caller::Superuser
        } else {
            Caller::Principal(Some(ALICE.to_owned()))
        };
        let (owner, perms, acl) = match self.rng.below(4) {
            0 => (Some(ALICE), Some(Permissions::parse("0750").unwrap()), None),
            1 => (None, Some(Permissions::parse("0700").unwrap()), None),
            2 => (None, Some(Permissions::parse("0755").unwrap()), None),
            _ => (
                None,
                None,
                Some(
                    parse_entries(
                        &format!(
                            "user::rwx,user:{ALICE}:r-x,user:{BOB}:r-x,group::r-x,mask::r-x,other::---"
                        ),
                        Form::Full,
                    )
                    .unwrap(),
                ),
            ),
        };
        let real = self
            .store
            .set_access(
                container_key(),
                target.map(|p| BlobPath::parse(p.to_owned()).unwrap()),
                AccessUpdate {
                    owner: owner.map(str::to_owned),
                    group: None,
                    permissions: perms,
                    acl: acl.clone(),
                },
                Guard::default(),
                caller.clone(),
            )
            .await
            .map(drop);
        let expected = self
            .world
            .set_access(target, owner, perms, acl.as_deref(), &caller);
        assert_eq!(
            real, expected,
            "set_access(target={target:?}, caller={caller:?}) {at}"
        );
    }

    async fn do_recursive_acl(&mut self, path: &str, at: &str) {
        let root = if self.rng.below(4) == 0 {
            None
        } else {
            Some(path)
        };
        let mode = match self.rng.below(3) {
            0 => AclMode::Modify,
            1 => AclMode::Remove,
            _ => AclMode::Set,
        };
        let entries = match mode {
            AclMode::Remove => parse_entries(&format!("user:{BOB}"), Form::Removal).unwrap(),
            AclMode::Modify => parse_entries(&format!("user:{BOB}:r-x"), Form::Full).unwrap(),
            AclMode::Set => parse_entries("user::rwx,group::r-x,other::---", Form::Full).unwrap(),
        };
        let force = self.rng.below(2) == 0;
        let caller = if self.rng.below(2) == 0 {
            Caller::Superuser
        } else {
            Caller::Principal(Some(ALICE.to_owned()))
        };
        let real: PathResult<usize> = async {
            let mut after = None;
            let mut failures = 0usize;
            loop {
                let out = self
                    .store
                    .change_access_recursive(RecursiveAcl {
                        key: container_key(),
                        path: root.map(|p| BlobPath::parse(p.to_owned()).unwrap()),
                        mode,
                        entries: entries.clone(),
                        after,
                        max_records: 2,
                        force,
                        caller: caller.clone(),
                    })
                    .await?;
                failures += out.failures.len();
                if !force && !out.failures.is_empty() {
                    break;
                }
                match out.next {
                    Some(next) => after = Some(next),
                    None => break,
                }
            }
            Ok(failures)
        }
        .await;
        let expected = self
            .world
            .change_access_recursive(root, mode, &entries, force, &caller);
        assert_eq!(
            real, expected,
            "recursive_acl(root={root:?}, force={force}) {at}"
        );
    }

    async fn do_restart(&mut self, _at: &str) {
        let Some(root) = self.root.as_ref() else {
            return;
        };
        let path = root.path().to_path_buf();
        let placeholder = Store::open(None, 0, self.clock.clone(), HashSet::new()).unwrap();
        let old = std::mem::replace(&mut self.store, placeholder);
        drop(old);
        self.store = open_hns(Some(&path), &self.clock);
        if self.broken {
            self.store.break_clean_up();
        }
    }
}

#[tokio::test]
async fn expired_files_that_cannot_be_removed_stay_hidden() {
    for (seed, disk) in (201..=206).zip([false, true].into_iter().cycle()) {
        let mut run = Run::start(seed, disk).await;
        run.broken = true;
        run.store.break_clean_up();
        for step in 0..100 {
            run.step(step, seed).await;
        }
    }
}

#[tokio::test]
async fn cross_protocol_hns_operations_agree_with_oracle_in_memory() {
    for seed in 1..=5 {
        let mut run = Run::start(seed, false).await;
        for step in 0..100 {
            run.step(step, seed).await;
        }
        run.verify(&format!("seed {seed} final"), true).await;
    }
}

#[tokio::test]
async fn cross_protocol_hns_operations_agree_with_oracle_on_disk_with_restarts() {
    for seed in 101..=103 {
        let mut run = Run::start(seed, true).await;
        for step in 0..60 {
            run.step(step, seed).await;
            if step % 20 == 19 {
                let at = format!("seed {seed} periodic restart after step {step}");
                run.do_restart(&at).await;
                run.verify(&at, true).await;
            }
        }
    }
}
