//! Deterministic cross-protocol Blob <-> DFS HNS state-machine oracle (spec §5, §14).
//!
//! Models a single HNS filesystem from the documented Azure / Azuifer rules, independent
//! of SQLite tables: files, directories, implicit parents, Blob and DFS reads/writes,
//! snapshots, staged DFS appends (`flush=false` and `flush=true`), flushes (`retain`),
//! atomic file and directory subtree renames, recursive deletes, POSIX ACL inheritance
//! and recursive ACL batches, time-driven expiry, disk restarts, and exact extent
//! accounting on disk.

mod edge_cases;
mod run;
mod verify;
mod worm;

use super::{Caller, PathError, PathResult};
use crate::{blob::snapshot::DeleteSnapshots, store::dfs_acl::AclMode};
use azuifer_core::{
    domain::Error,
    posix::{Attributes, Creation, Entry, Mode as Permissions, PathKind, Perms, Subject},
    stamp::Ticks,
};
use std::collections::{BTreeMap, BTreeSet};
use worm::Prot;

const HOUR: i64 = 3_600_000;

/// Compact 3-level path space so collisions, subtree renames, and ACL inheritance fire often.
const PATHS: [&str; 11] = [
    "a", "b", "c", "a/x", "a/y", "b/x", "b/y", "c/x", "a/x/p", "a/x/q", "b/x/p",
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct ExtentId(u64);

#[derive(Clone, Debug)]
struct Snap {
    bytes: Vec<u8>,
    extent: ExtentId,
    time: Option<Ticks>,
}

#[derive(Clone, Debug)]
struct FileState {
    bytes: Vec<u8>,
    extent: ExtentId,
    /// Staged unflushed chunks `(offset -> (bytes, extent))`; overlapping appends split existing chunks.
    staged: BTreeMap<u64, (Vec<u8>, ExtentId)>,
    snaps: Vec<Snap>,
    prot: Prot,
    /// Expiry deadline in model-relative milliseconds (`<= now` means expired).
    expires: Option<i64>,
    attrs: Attributes,
}

impl FileState {
    fn stage_chunk(&mut self, start: u64, data: &[u8], extent: ExtentId) {
        if data.is_empty() {
            return;
        }
        let end = start + data.len() as u64;
        let existing: Vec<(u64, (Vec<u8>, ExtentId))> =
            std::mem::take(&mut self.staged).into_iter().collect();
        for (off, (bytes, ext)) in existing {
            let chunk_end = off + bytes.len() as u64;
            if chunk_end <= start || off >= end {
                self.staged.insert(off, (bytes, ext));
            } else {
                if off < start {
                    let left = (start - off) as usize;
                    self.staged.insert(off, (bytes[..left].to_vec(), ext));
                }
                if chunk_end > end {
                    let right = (end - off) as usize;
                    self.staged.insert(end, (bytes[right..].to_vec(), ext));
                }
            }
        }
        self.staged.insert(start, (data.to_vec(), extent));
    }

    /// Valid flush end positions reachable along contiguous staged chunks from `bytes.len()`.
    fn flush_boundaries(&self) -> Vec<u64> {
        let mut cursor = self.bytes.len() as u64;
        let mut out = vec![cursor];
        for (off, (bytes, _)) in &self.staged {
            if *off < cursor {
                continue;
            }
            if *off != cursor {
                break;
            }
            cursor += bytes.len() as u64;
            out.push(cursor);
        }
        out
    }

    fn staged_end(&self) -> u64 {
        self.staged
            .iter()
            .next_back()
            .map_or(self.bytes.len() as u64, |(off, (b, _))| {
                off + b.len() as u64
            })
    }
}

#[derive(Clone, Debug)]
enum Node {
    Dir { attrs: Attributes },
    File(FileState),
}

impl Node {
    fn kind(&self) -> PathKind {
        match self {
            Self::Dir { .. } => PathKind::Directory,
            Self::File(_) => PathKind::File,
        }
    }

    fn attrs(&self) -> &Attributes {
        match self {
            Self::Dir { attrs } => attrs,
            Self::File(file) => &file.attrs,
        }
    }

    fn attrs_mut(&mut self) -> &mut Attributes {
        match self {
            Self::Dir { attrs } => attrs,
            Self::File(file) => &mut file.attrs,
        }
    }
}

#[derive(Clone)]
struct World {
    now: i64,
    next_extent: u64,
    root: Attributes,
    nodes: BTreeMap<String, Node>,
}

impl World {
    fn new() -> Self {
        Self {
            now: 0,
            next_extent: 0,
            root: Attributes::initial(PathKind::Directory),
            nodes: BTreeMap::new(),
        }
    }

    fn alloc_extent(&mut self) -> ExtentId {
        self.next_extent += 1;
        ExtentId(self.next_extent)
    }

    /// Lazy expiry sweep before every metadata operation: removes files at or past their
    /// deadline along with their unprotected snapshots and staged bytes.
    fn sweep(&mut self) {
        let now = self.now;
        self.nodes.retain(|_, node| match node {
            Node::Dir { .. } => true,
            Node::File(file) => file.expires.is_none_or(|deadline| deadline > now),
        });
    }

    fn ancestors(path: &str) -> Vec<&str> {
        path.match_indices('/')
            .map(|(idx, _)| &path[..idx])
            .collect()
    }

    fn has_children(&self, dir: &str) -> bool {
        let prefix = format!("{dir}/");
        self.nodes.keys().any(|name| name.starts_with(&prefix))
    }

    fn ensure_blob_parents(&mut self, path: &str) -> Result<(), Error> {
        for ancestor in Self::ancestors(path) {
            match self.nodes.get(ancestor) {
                Some(Node::File(_)) => return Err(Error::PathConflict),
                Some(Node::Dir { .. }) => {}
                None => {
                    self.nodes.insert(
                        ancestor.to_owned(),
                        Node::Dir {
                            attrs: Attributes::initial(PathKind::Directory),
                        },
                    );
                }
            }
        }
        Ok(())
    }

    fn ensure_dfs_parents(&mut self, path: &str) -> PathResult<Attributes> {
        let mut parent = self.root.clone();
        let creation = Creation::default();
        for ancestor in Self::ancestors(path) {
            match self.nodes.get(ancestor) {
                Some(Node::File(_)) => return Err(Error::PathConflict.into()),
                Some(Node::Dir { attrs }) => parent = attrs.clone(),
                None => {
                    let attrs = Attributes::inherit(&parent, PathKind::Directory, &creation)?;
                    self.nodes.insert(
                        ancestor.to_owned(),
                        Node::Dir {
                            attrs: attrs.clone(),
                        },
                    );
                    parent = attrs;
                }
            }
        }
        Ok(parent)
    }

    fn put_blob(&mut self, path: &str, bytes: Vec<u8>) -> Result<(), Error> {
        self.sweep();
        let saved = self.clone();
        if matches!(self.nodes.get(path), Some(Node::Dir { .. })) {
            return Err(Error::DirectoryWriteConflict);
        }
        if let Some(refusal) = self.file_refusal(path) {
            return Err(refusal);
        }
        if let Err(err) = self.ensure_blob_parents(path) {
            *self = saved;
            return Err(err);
        }
        let extent = self.alloc_extent();
        match self.nodes.get_mut(path) {
            Some(Node::File(file)) => {
                // Overwriting replaces content, drops staged data, clears expiry, keeps snapshots & POSIX attrs.
                file.bytes = bytes;
                file.extent = extent;
                file.staged.clear();
                file.expires = None;
            }
            Some(Node::Dir { .. }) => unreachable!(),
            None => {
                self.nodes.insert(
                    path.to_owned(),
                    Node::File(FileState {
                        bytes,
                        extent,
                        staged: BTreeMap::new(),
                        snaps: Vec::new(),
                        prot: Prot::default(),
                        expires: None,
                        attrs: Attributes::initial(PathKind::File),
                    }),
                );
            }
        }
        Ok(())
    }

    fn delete_blob(&mut self, path: &str, snaps: DeleteSnapshots) -> Result<(), Error> {
        self.sweep();
        match self.nodes.get(path) {
            None => Err(Error::BlobMissing),
            Some(Node::Dir { .. }) => {
                if self.has_children(path) {
                    return Err(Error::DirectoryNotEmpty);
                }
                self.nodes.remove(path);
                Ok(())
            }
            Some(Node::File(file)) => {
                if let Some(refusal) = self.file_refusal(path) {
                    return Err(refusal);
                }
                if snaps == DeleteSnapshots::Refuse && !file.snaps.is_empty() {
                    return Err(Error::SnapshotsPresent);
                }
                if snaps == DeleteSnapshots::Only {
                    if let Some(Node::File(file)) = self.nodes.get_mut(path) {
                        file.snaps.clear();
                    }
                    return Ok(());
                }
                self.nodes.remove(path);
                Ok(())
            }
        }
    }

    fn snapshot_blob(&mut self, path: &str, time: Option<Ticks>) -> Result<(), Error> {
        self.sweep();
        match self.nodes.get_mut(path) {
            Some(Node::File(file)) => {
                let bytes = file.bytes.clone();
                let extent = file.extent;
                file.snaps.push(Snap {
                    bytes,
                    extent,
                    time,
                });
                Ok(())
            }
            _ => Err(Error::BlobMissing),
        }
    }

    fn check_access(
        &self,
        caller: &Caller,
        path: Option<&str>,
        need_leaf: Perms,
    ) -> Result<(), Error> {
        let Caller::Principal(oid) = caller else {
            return Ok(());
        };
        let subject = Subject {
            oid: oid.as_deref(),
            groups: &[],
        };
        let allow = |attrs: &Attributes, wanted: Perms| {
            if attrs.permits(&subject, wanted) {
                Ok(())
            } else {
                Err(Error::PermissionMismatch)
            }
        };
        let Some(path) = path else {
            return allow(&self.root, need_leaf);
        };
        allow(&self.root, Perms::EXECUTE)?;
        for ancestor in Self::ancestors(path) {
            if let Some(node) = self.nodes.get(ancestor) {
                allow(node.attrs(), Perms::EXECUTE)?;
            }
        }
        if let Some(node) = self.nodes.get(path) {
            allow(node.attrs(), need_leaf)?;
        }
        Ok(())
    }

    fn set_expiry(
        &mut self,
        path: &str,
        delta_ms: Option<i64>,
        caller: &Caller,
    ) -> Result<(), Error> {
        self.sweep();
        self.check_access(caller, Some(path), Perms::WRITE)?;
        match self.nodes.get_mut(path) {
            Some(Node::Dir { .. }) => Err(Error::Ext(
                crate::blob::lifecycle::LifecycleError::ExpiryNotSupportedForDirectory,
            )),
            Some(Node::File(file)) => {
                file.expires = delta_ms.map(|delta| self.now + delta);
                Ok(())
            }
            None => Err(Error::BlobMissing),
        }
    }

    fn create_directory(&mut self, path: &str, creation: &Creation) -> PathResult<()> {
        self.sweep();
        let saved = self.clone();
        if matches!(self.nodes.get(path), Some(Node::File(_))) {
            return Err(Error::PathConflict.into());
        }
        let parent = match self.ensure_dfs_parents(path) {
            Ok(parent) => parent,
            Err(err) => {
                *self = saved;
                return Err(err);
            }
        };
        let attrs = match self.nodes.get(path) {
            Some(Node::Dir { attrs }) => {
                apply_creation(attrs.clone(), creation, PathKind::Directory)
            }
            _ => Attributes::inherit(&parent, PathKind::Directory, creation)?,
        };
        self.nodes.insert(path.to_owned(), Node::Dir { attrs });
        Ok(())
    }

    fn create_file(
        &mut self,
        path: &str,
        creation: &Creation,
        expiry_delta: Option<i64>,
    ) -> PathResult<()> {
        self.sweep();
        let saved = self.clone();
        if matches!(self.nodes.get(path), Some(Node::Dir { .. })) {
            return Err(Error::PathConflict.into());
        }
        if let Some(refusal) = self.file_refusal(path) {
            return Err(refusal.into());
        }
        let parent = match self.ensure_dfs_parents(path) {
            Ok(parent) => parent,
            Err(err) => {
                *self = saved;
                return Err(err);
            }
        };
        let extent = self.alloc_extent();
        let deadline = expiry_delta.map(|delta| self.now + delta);
        match self.nodes.get_mut(path) {
            Some(Node::File(file)) => {
                file.attrs = apply_creation(file.attrs.clone(), creation, PathKind::File);
                file.bytes.clear();
                file.extent = extent;
                file.staged.clear();
                file.expires = deadline;
            }
            Some(Node::Dir { .. }) => unreachable!(),
            None => {
                let attrs = Attributes::inherit(&parent, PathKind::File, creation)?;
                self.nodes.insert(
                    path.to_owned(),
                    Node::File(FileState {
                        bytes: Vec::new(),
                        extent,
                        staged: BTreeMap::new(),
                        snaps: Vec::new(),
                        prot: Prot::default(),
                        expires: deadline,
                        attrs,
                    }),
                );
            }
        }
        Ok(())
    }

    fn append_path(
        &mut self,
        path: &str,
        position: u64,
        data: &[u8],
        flush: bool,
    ) -> PathResult<()> {
        self.sweep();
        let saved = self.clone();
        let Some(node) = self.nodes.get(path) else {
            return Err(Error::BlobMissing.into());
        };
        if node.kind() != PathKind::File {
            return Err(Error::BlobMissing.into());
        }
        if let Some(refusal) = self.file_refusal(path) {
            return Err(refusal.into());
        }
        let end = position + data.len() as u64;
        let staged_extent = (!data.is_empty()).then(|| self.alloc_extent());
        if let (Some(extent), Some(Node::File(file))) = (staged_extent, self.nodes.get_mut(path)) {
            file.stage_chunk(position, data, extent);
        }
        if flush && let Err(err) = self.publish(path, end, true) {
            *self = saved;
            return Err(err);
        }
        Ok(())
    }

    fn flush_path(&mut self, path: &str, position: u64, retain: bool) -> PathResult<()> {
        self.sweep();
        let saved = self.clone();
        let Some(node) = self.nodes.get(path) else {
            return Err(Error::BlobMissing.into());
        };
        if node.kind() != PathKind::File {
            return Err(Error::BlobMissing.into());
        }
        if let Some(refusal) = self.file_refusal(path) {
            return Err(refusal.into());
        }
        if let Err(err) = self.publish(path, position, retain) {
            *self = saved;
            return Err(err);
        }
        Ok(())
    }

    fn publish(&mut self, path: &str, position: u64, retain: bool) -> PathResult<()> {
        let committed = match self.nodes.get(path) {
            Some(Node::File(file)) => file.bytes.len() as u64,
            _ => return Err(Error::BlobMissing.into()),
        };
        if position < committed {
            return Err(PathError::InvalidFlushPosition);
        }
        let mut added = Vec::new();
        if let Some(Node::File(file)) = self.nodes.get(path) {
            let mut cursor = committed;
            for (off, (bytes, _)) in &file.staged {
                if *off + bytes.len() as u64 <= committed {
                    continue;
                }
                if cursor >= position || *off != cursor {
                    break;
                }
                cursor += bytes.len() as u64;
                added.extend_from_slice(bytes);
            }
            if cursor != position {
                return Err(PathError::InvalidFlushPosition);
            }
        }
        let new_extent = (!added.is_empty()).then(|| self.alloc_extent());
        if let Some(Node::File(file)) = self.nodes.get_mut(path) {
            if let Some(extent) = new_extent {
                file.bytes.extend_from_slice(&added);
                file.extent = extent;
            }
            if retain {
                file.staged.retain(|off, _| *off >= position);
            } else {
                file.staged.clear();
            }
        }
        Ok(())
    }

    fn rename_path(&mut self, from: &str, to: &str) -> PathResult<()> {
        self.sweep();
        let Some(src_kind) = self.nodes.get(from).map(Node::kind) else {
            return Err(PathError::SourceNotFound);
        };
        if from == to {
            return if src_kind == PathKind::File {
                Ok(())
            } else {
                Err(PathError::InvalidRenameSource)
            };
        }
        if to.starts_with(&format!("{from}/")) {
            return Err(PathError::InvalidRenameSource);
        }
        if let Some(refusal) = self.tree_refusal(from) {
            return Err(refusal.into());
        }
        if let Some((parent, _)) = to.rsplit_once('/') {
            match self.nodes.get(parent) {
                Some(Node::Dir { .. }) => {}
                Some(Node::File(_)) => return Err(Error::PathConflict.into()),
                None => return Err(PathError::DestinationParentNotFound),
            }
        }
        match self.nodes.get(to).map(Node::kind) {
            Some(dst_kind) if dst_kind != src_kind => return Err(PathError::RenameTypeMismatch),
            Some(PathKind::Directory) if self.has_children(to) => {
                return Err(Error::DirectoryNotEmpty.into());
            }
            Some(_) => {
                if let Some(refusal) = self.file_refusal(to) {
                    return Err(refusal.into());
                }
                self.nodes.remove(to);
            }
            None => {}
        }
        let prefix = format!("{from}/");
        let moved: Vec<(String, Node)> = self
            .nodes
            .keys()
            .filter(|name| *name == from || name.starts_with(&prefix))
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .filter_map(|old_name| {
                let node = self.nodes.remove(&old_name)?;
                let suffix = &old_name[from.len()..];
                Some((format!("{to}{suffix}"), node))
            })
            .collect();
        for (new_name, node) in moved {
            self.nodes.insert(new_name, node);
        }
        Ok(())
    }

    fn delete_tree(&mut self, path: &str, recursive: bool) -> PathResult<()> {
        self.sweep();
        let Some(kind) = self.nodes.get(path).map(Node::kind) else {
            return Err(Error::BlobMissing.into());
        };
        if kind == PathKind::File {
            if let Some(refusal) = self.file_refusal(path) {
                return Err(refusal.into());
            }
            self.nodes.remove(path);
            return Ok(());
        }
        if self.has_children(path) && !recursive {
            return Err(Error::DirectoryNotEmpty.into());
        }
        if let Some(refusal) = self.tree_refusal(path) {
            return Err(refusal.into());
        }
        let prefix = format!("{path}/");
        self.nodes
            .retain(|name, _| name != path && !name.starts_with(&prefix));
        Ok(())
    }

    fn set_access(
        &mut self,
        path: Option<&str>,
        owner: Option<&str>,
        mode: Option<Permissions>,
        acl: Option<&[Entry]>,
        caller: &Caller,
    ) -> PathResult<()> {
        self.sweep();
        let (kind, current) = match path {
            None => (PathKind::Directory, self.root.clone()),
            Some(name) => match self.nodes.get(name) {
                Some(node) => (node.kind(), node.attrs().clone()),
                None => return Err(Error::BlobMissing.into()),
            },
        };
        if let Caller::Principal(oid) = caller
            && (!current.owned_by(oid.as_deref()) || owner.is_some())
        {
            return Err(Error::PermissionMismatch.into());
        }
        let mut updated = current;
        if let Some(owner) = owner {
            updated.owner = owner.to_owned();
        }
        if let Some(mode) = mode {
            updated.set_mode(mode);
        }
        if let Some(acl) = acl {
            updated.replace_acl(acl, kind);
        }
        match path {
            None => self.root = updated,
            Some(name) => {
                if let Some(node) = self.nodes.get_mut(name) {
                    *node.attrs_mut() = updated;
                }
            }
        }
        Ok(())
    }

    /// Mirrors recursive ACL changes in bounded `max_records` batches (ADR-0031 as amended by D-15).
    fn change_access_recursive(
        &mut self,
        root: Option<&str>,
        mode: AclMode,
        entries: &[Entry],
        force: bool,
        caller: &Caller,
    ) -> PathResult<usize> {
        self.sweep();
        let top = root.unwrap_or("");
        let top_kind = if top.is_empty() {
            PathKind::Directory
        } else {
            self.nodes.get(top).ok_or(Error::BlobMissing)?.kind()
        };
        let mut names = vec![(top.to_owned(), top_kind)];
        if top_kind == PathKind::Directory {
            let prefix = if top.is_empty() {
                String::new()
            } else {
                format!("{top}/")
            };
            for (name, node) in &self.nodes {
                if prefix.is_empty() || name.starts_with(&prefix) {
                    names.push((name.clone(), node.kind()));
                }
            }
        }
        let subject = Subject {
            oid: caller.oid(),
            groups: &[],
        };
        let searches = |attrs: &azuifer_core::posix::Attributes| {
            matches!(caller, Caller::Superuser) || attrs.permits(&subject, Perms::EXECUTE)
        };
        // The directory a request names must be searchable or the whole request is refused,
        // and a later batch is judged again against the ACLs the earlier one left.
        let check_top = |this: &Self| -> PathResult<()> {
            let attrs = if top.is_empty() {
                this.root.clone()
            } else {
                this.nodes[top].attrs().clone()
            };
            if top_kind == PathKind::Directory && !searches(&attrs) {
                return Err(Error::PermissionMismatch.into());
            }
            Ok(())
        };
        check_top(self)?;
        let mut failures = 0usize;
        // Batches of 2 like the runner: each call judges reach from the ACLs as they stand when it
        // starts, except for directories it has handled itself, which count as before the change.
        let mut searchable: BTreeMap<String, bool> = BTreeMap::new();
        let mut handled = 0usize;
        for (name, kind) in names {
            let reach = |this: &Self, searchable: &mut BTreeMap<String, bool>| {
                if matches!(caller, Caller::Superuser) || name == top {
                    return true;
                }
                for dir in std::iter::once("").chain(Self::ancestors(&name)) {
                    let inside =
                        top.is_empty() || dir == top || dir.starts_with(&format!("{top}/"));
                    if !inside {
                        continue;
                    }
                    let allowed = *searchable.entry(dir.to_owned()).or_insert_with(|| {
                        let dir_attrs = if dir.is_empty() {
                            this.root.clone()
                        } else {
                            this.nodes[dir].attrs().clone()
                        };
                        searches(&dir_attrs)
                    });
                    if !allowed {
                        return false;
                    }
                }
                true
            };
            if !reach(self, &mut searchable) {
                continue;
            }
            if handled == 2 {
                check_top(self)?;
                searchable.clear();
                handled = 0;
                if !reach(self, &mut searchable) {
                    continue;
                }
            }
            handled += 1;
            let attrs = if name.is_empty() {
                self.root.clone()
            } else {
                self.nodes[&name].attrs().clone()
            };
            let owned = match caller {
                Caller::Superuser => true,
                Caller::Principal(oid) => attrs.owned_by(oid.as_deref()),
            };
            if kind == PathKind::Directory {
                searchable.insert(name.clone(), searches(&attrs));
            }
            if owned {
                let mut updated = attrs;
                match mode {
                    AclMode::Set => updated.replace_acl(entries, kind),
                    AclMode::Modify => updated.modify_acl(entries, kind),
                    AclMode::Remove => updated.remove_acl(entries),
                }
                if name.is_empty() {
                    self.root = updated;
                } else {
                    *self.nodes.get_mut(&name).unwrap().attrs_mut() = updated;
                }
            } else {
                failures += 1;
                if !force {
                    return Ok(failures);
                }
            }
        }
        Ok(failures)
    }
    /// Exact set of distinct extent ids that must exist on disk after the last operation.
    fn expected_extents(&self) -> BTreeSet<ExtentId> {
        let mut live = BTreeSet::new();
        for node in self.nodes.values() {
            if let Node::File(file) = node {
                live.insert(file.extent);
                for snap in &file.snaps {
                    live.insert(snap.extent);
                }
                for (_, extent) in file.staged.values() {
                    live.insert(*extent);
                }
            }
        }
        live
    }
}

fn apply_creation(mut attrs: Attributes, creation: &Creation, kind: PathKind) -> Attributes {
    if let Some(owner) = &creation.owner {
        attrs.owner.clone_from(owner);
    }
    if let Some(group) = &creation.group {
        attrs.group.clone_from(group);
    }
    if let Some(mode) = creation.permissions {
        attrs.set_mode(mode);
    }
    if let Some(acl) = &creation.acl {
        attrs.replace_acl(acl, kind);
    }
    attrs
}
