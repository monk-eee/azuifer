//! Deterministic SMB FileREST state-machine oracle (specification section 14).
//!
//! Models SMB-specific file share semantics from documented Azure Files rules, independent
//! of SQLite tables: case-insensitive / case-preserving directory and file trees, case-only
//! and subtree renames (`replace_if_exists`, `ignore_read_only`), ReadOnly attribute
//! enforcement, share snapshots and `prevsharesnapshot` range diffs (`Range`, `ClearRange`,
//! `FileGenerationMismatch`), share soft delete / restore / expiry sweep, SDDL and binary
//! permission deduplication, share quota accounting, restarts, and exact on-disk extents.

mod run;
mod verify;

use crate::files::{
    error::Error,
    model::{Attributes, PermissionSpec},
    name::{EntryPath, fold},
    store::SnapshotPolicy,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 24 * HOUR_MS;
const RETENTION_DAYS: u32 = 2;
const MAX_LENGTH: u64 = 36;

/// Mixed-case 3-level paths designed to collide on case folding, case-only renames,
/// non-empty directory renames, and directory-vs-file replacements.
const PATHS: [&str; 14] = [
    "Alpha",
    "alpha",
    "Beta",
    "beta",
    "Doc.txt",
    "doc.TXT",
    "Alpha/Sub",
    "alpha/sub",
    "Alpha/File.bin",
    "ALPHA/file.bin",
    "Beta/Item.dat",
    "beta/ITEM.DAT",
    "Alpha/Sub/Leaf.txt",
    "alpha/sub/leaf.txt",
];

const SDDL_POOL: [&str; 3] = [
    "O:SYG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)",
    "O:BAG:BAD:(A;;FA;;;BA)(A;;FR;;;WD)",
    "O:SYG:SYD:(A;;FA;;;SY)(A;;0x1200a9;;;BU)",
];

const ROOT_SDDL: &str = "O:SYG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;S-1-5-21-2127521184-1604012920-1887927527-72713)";

type Outcome<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug)]
enum NodeKind {
    Dir,
    File {
        data: Vec<u8>,
        /// Byte-level extent token tracking so allocated bytes, ranges, diffs, and
        /// exact on-disk extent files are derived directly from ground truth.
        extents: Vec<Option<u32>>,
    },
}

#[derive(Clone, Debug)]
struct Node {
    id: u64,
    parent: Option<u64>,
    name: String,
    attrs: Attributes,
    perm_key: String,
    kind: NodeKind,
}

impl Node {
    fn is_dir(&self) -> bool {
        matches!(self.kind, NodeKind::Dir)
    }

    fn length(&self) -> u64 {
        match &self.kind {
            NodeKind::Dir => 0,
            NodeKind::File { data, .. } => data.len() as u64,
        }
    }

    fn allocated_bytes(&self) -> u64 {
        match &self.kind {
            NodeKind::Dir => 0,
            NodeKind::File { extents, .. } => extents.iter().flatten().count() as u64,
        }
    }

    fn allocated_ranges(&self) -> Vec<Range<u64>> {
        let NodeKind::File { extents, .. } = &self.kind else {
            return Vec::new();
        };
        coalesce_indices(
            extents
                .iter()
                .enumerate()
                .filter_map(|(i, e)| e.map(|_| i as u64)),
        )
    }

    /// Exact `(changed, cleared)` range diff against an earlier snapshot's file state,
    /// clipped to the current file length (`0..self.length()`).
    fn diff_against(&self, previous: Option<&Node>) -> (Vec<Range<u64>>, Vec<Range<u64>>) {
        let NodeKind::File { extents: cur, .. } = &self.kind else {
            return (Vec::new(), Vec::new());
        };
        let prev = match previous {
            Some(Node {
                kind: NodeKind::File { extents, .. },
                ..
            }) => extents.as_slice(),
            _ => &[],
        };
        let mut changed = Vec::new();
        let mut cleared = Vec::new();
        for (i, &now_tok) in cur.iter().enumerate() {
            let old_tok = prev.get(i).copied().flatten();
            if now_tok != old_tok {
                match now_tok {
                    Some(_) => changed.push(i as u64),
                    None => cleared.push(i as u64),
                }
            }
        }
        (coalesce_indices(changed), coalesce_indices(cleared))
    }
}

fn coalesce_indices(iter: impl IntoIterator<Item = u64>) -> Vec<Range<u64>> {
    let mut out: Vec<Range<u64>> = Vec::new();
    for i in iter {
        match out.last_mut() {
            Some(last) if last.end == i => last.end = i + 1,
            _ => out.push(i..i + 1),
        }
    }
    out
}

#[derive(Clone, Debug)]
struct TreeState {
    next_id: u64,
    quota_gib: u64,
    nodes: BTreeMap<u64, Node>,
}

impl TreeState {
    fn new(root_perm_key: String, quota_gib: u64) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            0,
            Node {
                id: 0,
                parent: None,
                name: String::new(),
                attrs: Attributes::DIRECTORY,
                perm_key: root_perm_key,
                kind: NodeKind::Dir,
            },
        );
        Self {
            next_id: 1,
            quota_gib,
            nodes,
        }
    }

    fn child_id(&self, parent: u64, folded: &str) -> Option<u64> {
        self.nodes
            .values()
            .find(|n| n.parent == Some(parent) && fold(&n.name) == folded)
            .map(|n| n.id)
    }

    /// Resolves `path` case-insensitively, returning `(node_id, parent_id)`.
    fn resolve(&self, path: &EntryPath) -> (Option<u64>, Option<u64>) {
        let Some((last, ancestors)) = path.components().split_last() else {
            return (Some(0), None);
        };
        let mut current = 0u64;
        for comp in ancestors {
            let Some(next) = self.child_id(current, &fold(comp)) else {
                return (None, None);
            };
            if !self.nodes[&next].is_dir() {
                return (None, None);
            }
            current = next;
        }
        (self.child_id(current, &fold(last)), Some(current))
    }

    fn has_children(&self, dir_id: u64) -> bool {
        self.nodes.values().any(|n| n.parent == Some(dir_id))
    }

    fn allocated_bytes(&self) -> u64 {
        self.nodes.values().map(Node::allocated_bytes).sum()
    }

    fn tokens(&self) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        for node in self.nodes.values() {
            if let NodeKind::File { extents, .. } = &node.kind {
                out.extend(extents.iter().flatten().copied());
            }
        }
        out
    }

    fn check_quota(&self, added: u64, removed: u64) -> Outcome<()> {
        let used = self.allocated_bytes();
        let limit = self.quota_gib.saturating_mul(1 << 30);
        if used.saturating_sub(removed) + added > limit {
            return Err(Error::ShareSizeLimitReached);
        }
        Ok(())
    }

    fn find(&self, path: &EntryPath, want_dir: Option<bool>) -> Outcome<u64> {
        let (node, parent) = self.resolve(path);
        let Some(id) = node else {
            return Err(if parent.is_some() {
                Error::ResourceNotFound
            } else {
                Error::ParentNotFound
            });
        };
        if let Some(dir) = want_dir
            && self.nodes[&id].is_dir() != dir
        {
            return Err(Error::ResourceTypeMismatch);
        }
        Ok(id)
    }

    fn children_sorted(&self, dir_id: u64) -> Vec<&Node> {
        let mut children: Vec<&Node> = self
            .nodes
            .values()
            .filter(|n| n.parent == Some(dir_id))
            .collect();
        children.sort_by_key(|n| fold(&n.name));
        children
    }
}

#[derive(Clone, Debug)]
struct ShareBundle {
    live: TreeState,
    snapshots: BTreeMap<i64, TreeState>,
    permissions: BTreeMap<String, String>,
}

impl ShareBundle {
    fn new(root_key: String, quota_gib: u64) -> Self {
        let mut permissions = BTreeMap::new();
        permissions.insert(root_key.clone(), ROOT_SDDL.to_owned());
        Self {
            live: TreeState::new(root_key, quota_gib),
            snapshots: BTreeMap::new(),
            permissions,
        }
    }

    fn tokens(&self) -> BTreeSet<u32> {
        let mut out = self.live.tokens();
        for snap in self.snapshots.values() {
            out.extend(snap.tokens());
        }
        out
    }

    fn resolve_perm(
        &mut self,
        spec: &PermissionSpec,
        inherited: &str,
        current: &str,
    ) -> Outcome<String> {
        match spec {
            PermissionSpec::Inherit => Ok(inherited.to_owned()),
            PermissionSpec::Preserve => Ok(current.to_owned()),
            PermissionSpec::Key(k) => {
                if self.permissions.contains_key(k) {
                    Ok(k.clone())
                } else {
                    Err(Error::FileInvalidPermissionKey)
                }
            }
            PermissionSpec::Sddl(sddl) => {
                let key = crate::files::store::shares::permission_key_for(sddl);
                self.permissions
                    .entry(key.clone())
                    .or_insert_with(|| sddl.clone());
                Ok(key)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct DeletedEntry {
    version: String,
    expires: i64,
    bundle: ShareBundle,
}

#[derive(Clone)]
struct World {
    now: i64,
    retention_days: u32,
    live: Option<ShareBundle>,
    deleted: Vec<DeletedEntry>,
}

impl World {
    fn new(retention_days: u32) -> Self {
        Self {
            now: 0,
            retention_days,
            live: None,
            deleted: Vec::new(),
        }
    }

    fn sweep(&mut self) {
        let now = self.now;
        self.deleted.retain(|entry| entry.expires > now);
    }

    fn share_mut(&mut self) -> Outcome<&mut ShareBundle> {
        self.live.as_mut().ok_or(Error::ShareNotFound)
    }

    fn create_share(&mut self, quota_gib: u64) -> Outcome<()> {
        if self.live.is_some() {
            return Err(Error::ShareAlreadyExists);
        }
        let root_key = crate::files::store::shares::permission_key_for(ROOT_SDDL);
        self.live = Some(ShareBundle::new(root_key, quota_gib));
        Ok(())
    }

    fn set_quota(&mut self, quota_gib: u64) -> Outcome<()> {
        self.share_mut()?.live.quota_gib = quota_gib;
        Ok(())
    }

    fn create_permission(&mut self, sddl: &str) -> Outcome<String> {
        let share = self.share_mut()?;
        let key = crate::files::store::shares::permission_key_for(sddl);
        share
            .permissions
            .entry(key.clone())
            .or_insert_with(|| sddl.to_owned());
        Ok(key)
    }

    fn create_directory(
        &mut self,
        path: &EntryPath,
        attrs: Option<Attributes>,
        perm: &PermissionSpec,
    ) -> Outcome<()> {
        let share = self.share_mut()?;
        let (existing, parent) = share.live.resolve(path);
        let name = path.name().ok_or(Error::ResourceAlreadyExists)?;
        let parent_id = parent.ok_or(Error::ParentNotFound)?;
        if existing.is_some() {
            return Err(Error::ResourceAlreadyExists);
        }
        let inherited = share.live.nodes[&parent_id].perm_key.clone();
        let perm_key = share.resolve_perm(perm, &inherited, &inherited)?;
        let id = share.live.next_id;
        share.live.next_id += 1;
        share.live.nodes.insert(
            id,
            Node {
                id,
                parent: Some(parent_id),
                name: name.to_owned(),
                attrs: attrs.unwrap_or_default().normalized(true),
                perm_key,
                kind: NodeKind::Dir,
            },
        );
        Ok(())
    }

    fn create_file(
        &mut self,
        path: &EntryPath,
        length: u64,
        attrs: Option<Attributes>,
        perm: &PermissionSpec,
    ) -> Outcome<()> {
        let share = self.share_mut()?;
        let (existing, parent) = share.live.resolve(path);
        let name = path.name().ok_or(Error::ResourceTypeMismatch)?;
        let parent_id = parent.ok_or(Error::ParentNotFound)?;
        let inherited = share.live.nodes[&parent_id].perm_key.clone();
        match existing {
            Some(id) if share.live.nodes[&id].is_dir() => Err(Error::ResourceTypeMismatch),
            Some(id) => {
                if share.live.nodes[&id].attrs.contains(Attributes::READ_ONLY) {
                    return Err(Error::ReadOnlyAttribute);
                }
                let perm_key = share.resolve_perm(perm, &inherited, &inherited)?;
                let node = share.live.nodes.get_mut(&id).unwrap();
                node.attrs = attrs.unwrap_or_default().normalized(false);
                node.perm_key = perm_key;
                node.kind = NodeKind::File {
                    data: vec![0; length as usize],
                    extents: vec![None; length as usize],
                };
                Ok(())
            }
            None => {
                let perm_key = share.resolve_perm(perm, &inherited, &inherited)?;
                let id = share.live.next_id;
                share.live.next_id += 1;
                share.live.nodes.insert(
                    id,
                    Node {
                        id,
                        parent: Some(parent_id),
                        name: name.to_owned(),
                        attrs: attrs.unwrap_or_default().normalized(false),
                        perm_key,
                        kind: NodeKind::File {
                            data: vec![0; length as usize],
                            extents: vec![None; length as usize],
                        },
                    },
                );
                Ok(())
            }
        }
    }

    fn put_range(
        &mut self,
        path: &EntryPath,
        offset: u64,
        bytes: &[u8],
        token: u32,
    ) -> Outcome<()> {
        let share = self.share_mut()?;
        let id = share.live.find(path, Some(false))?;
        let node = &share.live.nodes[&id];
        if node.attrs.contains(Attributes::READ_ONLY) {
            return Err(Error::ReadOnlyAttribute);
        }
        let end = offset + bytes.len() as u64;
        if end > node.length() {
            return Err(Error::InvalidRange);
        }
        let old_alloc = node.allocated_bytes();
        let mut new_extents = match &node.kind {
            NodeKind::File { extents, .. } => extents.clone(),
            NodeKind::Dir => unreachable!(),
        };
        new_extents[offset as usize..end as usize].fill(Some(token));
        let new_alloc = new_extents.iter().flatten().count() as u64;
        share.live.check_quota(new_alloc, old_alloc)?;
        if let NodeKind::File { data, extents } = &mut share.live.nodes.get_mut(&id).unwrap().kind {
            data[offset as usize..end as usize].copy_from_slice(bytes);
            *extents = new_extents;
        }
        Ok(())
    }

    fn clear_range(&mut self, path: &EntryPath, offset: u64, len: u64, token: u32) -> Outcome<()> {
        const SECTOR: u64 = 512;
        let share = self.share_mut()?;
        let id = share.live.find(path, Some(false))?;
        let node = &share.live.nodes[&id];
        if node.attrs.contains(Attributes::READ_ONLY) {
            return Err(Error::ReadOnlyAttribute);
        }
        let file_len = node.length();
        let end = offset + len;
        if end > file_len {
            return Err(Error::InvalidRange);
        }
        let old_alloc = node.allocated_bytes();
        let mut new_extents = match &node.kind {
            NodeKind::File { extents, .. } => extents.clone(),
            NodeKind::Dir => unreachable!(),
        };
        if len > 0 {
            let full_start = offset.div_ceil(SECTOR).saturating_mul(SECTOR);
            let full_end = if end == file_len {
                file_len
            } else {
                (end / SECTOR) * SECTOR
            };
            if full_start < full_end {
                new_extents[full_start as usize..full_end as usize].fill(None);
                if offset < full_start {
                    new_extents[offset as usize..full_start as usize].fill(Some(token));
                }
                if full_end < end {
                    new_extents[full_end as usize..end as usize].fill(Some(token));
                }
            } else {
                new_extents[offset as usize..end as usize].fill(Some(token));
            }
        }
        let new_alloc = new_extents.iter().flatten().count() as u64;
        share.live.check_quota(new_alloc, old_alloc)?;
        if let NodeKind::File { data, extents } = &mut share.live.nodes.get_mut(&id).unwrap().kind {
            data[offset as usize..end as usize].fill(0);
            *extents = new_extents;
        }
        Ok(())
    }

    fn set_file_properties(
        &mut self,
        path: &EntryPath,
        length: Option<u64>,
        attrs: Option<Attributes>,
        perm: &PermissionSpec,
    ) -> Outcome<()> {
        let share = self.share_mut()?;
        let id = share.live.find(path, Some(false))?;
        let cur_attrs = share.live.nodes[&id].attrs;
        let cur_len = share.live.nodes[&id].length();
        let resizing = length.is_some_and(|l| l != cur_len);
        let clearing_ro = attrs.is_some_and(|a| !a.contains(Attributes::READ_ONLY));
        if resizing && cur_attrs.contains(Attributes::READ_ONLY) && !clearing_ro {
            return Err(Error::ReadOnlyAttribute);
        }
        let current_perm = share.live.nodes[&id].perm_key.clone();
        let perm_key = share.resolve_perm(perm, &current_perm, &current_perm)?;
        let node = share.live.nodes.get_mut(&id).unwrap();
        if let Some(new_len) = length.filter(|l| *l != cur_len)
            && let NodeKind::File { data, extents } = &mut node.kind
        {
            data.resize(new_len as usize, 0);
            extents.resize(new_len as usize, None);
        }
        node.attrs = attrs.unwrap_or(node.attrs).normalized(false);
        node.perm_key = perm_key;
        Ok(())
    }

    fn delete_file(&mut self, path: &EntryPath) -> Outcome<()> {
        let share = self.share_mut()?;
        let id = share.live.find(path, Some(false))?;
        if share.live.nodes[&id].attrs.contains(Attributes::READ_ONLY) {
            return Err(Error::ReadOnlyAttribute);
        }
        share.live.nodes.remove(&id);
        Ok(())
    }

    fn delete_directory(&mut self, path: &EntryPath) -> Outcome<()> {
        let share = self.share_mut()?;
        if path.is_root() {
            return Err(Error::CannotDeleteFileOrDirectory);
        }
        let id = share.live.find(path, Some(true))?;
        if share.live.has_children(id) {
            return Err(Error::DirectoryNotEmpty);
        }
        share.live.nodes.remove(&id);
        Ok(())
    }

    fn rename(
        &mut self,
        source: &EntryPath,
        dest: &EntryPath,
        replace: bool,
        ignore_readonly: bool,
        attrs: Option<Attributes>,
    ) -> Outcome<()> {
        let share = self.share_mut()?;
        if source.is_root() || dest.is_root() {
            return Err(Error::InvalidResourceName);
        }
        let src_id = share.live.find(source, None)?;
        let src_is_dir = share.live.nodes[&src_id].is_dir();
        if src_is_dir
            && dest.starts_with(source)
            && dest.components().len() > source.components().len()
        {
            return Err(Error::RenameCycle);
        }
        let (existing, dest_parent) = share.live.resolve(dest);
        let dest_parent_id = dest_parent.ok_or(Error::ParentNotFound)?;
        if let Some(dst_id) = existing.filter(|dst_id| *dst_id != src_id) {
            let dst = &share.live.nodes[&dst_id];
            if dst.is_dir() {
                return Err(if src_is_dir {
                    Error::ResourceAlreadyExists
                } else {
                    Error::RenameDirectoryOperationNotSupported
                });
            }
            if !replace {
                return Err(Error::ResourceAlreadyExists);
            }
            if dst.attrs.contains(Attributes::READ_ONLY) && !ignore_readonly {
                return Err(Error::ReadOnlyAttribute);
            }
            share.live.nodes.remove(&dst_id);
        }
        let new_name = dest.name().ok_or(Error::InvalidResourceName)?.to_owned();
        let node = share.live.nodes.get_mut(&src_id).unwrap();
        node.parent = Some(dest_parent_id);
        node.name = new_name;
        node.attrs = attrs.unwrap_or(node.attrs).normalized(src_is_dir);
        Ok(())
    }

    fn copy_file(
        &mut self,
        src_snapshot: Option<i64>,
        src_path: &EntryPath,
        dst_path: &EntryPath,
        ignore_readonly: bool,
    ) -> Outcome<()> {
        let share = self.live.as_mut().ok_or(Error::CannotVerifyCopySource)?;
        let src_tree = match src_snapshot {
            None => &share.live,
            Some(ts) => share
                .snapshots
                .get(&ts)
                .ok_or(Error::CannotVerifyCopySource)?,
        };
        let src_id = src_tree
            .find(src_path, Some(false))
            .map_err(|error| match error {
                Error::ResourceNotFound => error,
                _ => Error::CannotVerifyCopySource,
            })?;
        let src = src_tree.nodes[&src_id].clone();
        let (existing, parent) = share.live.resolve(dst_path);
        let name = dst_path.name().ok_or(Error::ResourceTypeMismatch)?;
        let parent_id = parent.ok_or(Error::ParentNotFound)?;
        let src_alloc = src.allocated_bytes();
        match existing {
            Some(id) if share.live.nodes[&id].is_dir() => return Err(Error::ResourceTypeMismatch),
            Some(id) => {
                if !ignore_readonly && share.live.nodes[&id].attrs.contains(Attributes::READ_ONLY) {
                    return Err(Error::ReadOnlyAttribute);
                }
                if src_snapshot.is_none() && id == src_id {
                    return Err(Error::InvalidInput);
                }
                let old_alloc = share.live.nodes[&id].allocated_bytes();
                share.live.check_quota(src_alloc, old_alloc)?;
                let dst = share.live.nodes.get_mut(&id).unwrap();
                dst.attrs = src.attrs;
                dst.perm_key = src.perm_key;
                dst.kind = src.kind;
            }
            None => {
                share.live.check_quota(src_alloc, 0)?;
                let id = share.live.next_id;
                share.live.next_id += 1;
                share.live.nodes.insert(
                    id,
                    Node {
                        id,
                        parent: Some(parent_id),
                        name: name.to_owned(),
                        attrs: src.attrs,
                        perm_key: src.perm_key,
                        kind: src.kind,
                    },
                );
            }
        }
        Ok(())
    }

    fn snapshot_share(&mut self, ts: Option<i64>) -> Outcome<()> {
        let share = self.share_mut()?;
        if let Some(ts) = ts {
            let frozen = share.live.clone();
            share.snapshots.insert(ts, frozen);
        }
        Ok(())
    }

    fn delete_snapshot(&mut self, ts: i64) -> Outcome<()> {
        self.sweep();
        let share = self.share_mut()?;
        if share.snapshots.remove(&ts).is_none() {
            return Err(Error::ShareSnapshotNotFound);
        }
        Ok(())
    }

    fn delete_share(
        &mut self,
        policy: SnapshotPolicy,
        deleted_version: Option<String>,
    ) -> Outcome<()> {
        self.sweep();
        let Some(share) = self.live.as_ref() else {
            return Err(Error::ShareNotFound);
        };
        if !share.snapshots.is_empty() && policy == SnapshotPolicy::Refuse {
            return Err(Error::ShareHasSnapshots);
        }
        let bundle = self.live.take().unwrap();
        if self.retention_days > 0 {
            let version = deleted_version.expect("soft-deleted share version");
            self.deleted.push(DeletedEntry {
                version,
                expires: self.now + i64::from(self.retention_days) * DAY_MS,
                bundle,
            });
        }
        Ok(())
    }

    fn restore_share(&mut self, version: &str) -> Outcome<()> {
        self.sweep();
        let Some(pos) = self.deleted.iter().position(|e| e.version == version) else {
            return Err(Error::ShareNotFound);
        };
        if self.live.is_some() {
            return Err(Error::ShareAlreadyExists);
        }
        let entry = self.deleted.remove(pos);
        self.live = Some(entry.bundle);
        Ok(())
    }

    /// Exact set of distinct extent tokens that must exist on disk (live + snapshots +
    /// unexpired soft-deleted shares and their snapshots).
    fn retained_tokens(&self) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        if let Some(share) = &self.live {
            out.extend(share.tokens());
        }
        for entry in &self.deleted {
            out.extend(entry.bundle.tokens());
        }
        out
    }
}
