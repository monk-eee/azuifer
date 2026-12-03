//! Recursive ACL batches of the oracle, mirroring D-15 and ADR-0031.

use super::{Caller, PathResult, World};
use crate::store::dfs_acl::AclMode;
use azuifer_core::{
    domain::Error,
    posix::{Entry, PathKind, Perms, Subject},
};
use std::collections::BTreeMap;

impl World {
    /// Mirrors recursive ACL changes in bounded `max_records` batches (ADR-0031 as amended by D-15).
    pub(super) fn change_access_recursive(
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
}
