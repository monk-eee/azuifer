//! Recursive ACL changes in bounded batches with a stable continuation (ADR-0020).
//!
//! Each request edits up to `max_records` entries below a directory in name order,
//! starting with the directory itself, and returns the name of the last entry it
//! handled. Names order the tree the same way on every call, so repeating the request
//! with that name continues where it stopped even if entries were added or removed.
//!
//! A bearer caller changes an entry it owns. It needs execute on the directory the request names,
//! or the request is refused; below it, Azure skips what lies under a directory the caller cannot
//! search, without reporting it (ADR-0031 and its amendment).

use super::{
    Store, container, db_error,
    dfs_paths::{Caller, PathResult, ancestors, located, save_attributes},
    dfs_tree::tree_after,
};
use azuifer_core::{
    domain::{BlobPath, ContainerKey, Error},
    posix::{Entry, PathKind, Perms, Subject},
};
use rusqlite::Connection;
use std::collections::HashMap;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum AclMode {
    /// Replace the ACL of every path.
    Set,
    /// Add or replace the given entries and keep the others.
    Modify,
    /// Drop the named entries.
    Remove,
}

pub(crate) struct RecursiveAcl {
    pub(crate) key: ContainerKey,
    pub(crate) path: Option<BlobPath>,
    pub(crate) mode: AclMode,
    pub(crate) entries: Vec<Entry>,
    /// The last path a previous call handled.
    pub(crate) after: Option<String>,
    pub(crate) max_records: usize,
    /// Keep going after a path the caller may not change.
    pub(crate) force: bool,
    pub(crate) caller: Caller,
}

pub(crate) struct AclFailure {
    pub(crate) name: String,
    pub(crate) kind: PathKind,
}

#[derive(Default)]
pub(crate) struct RecursiveOutcome {
    pub(crate) directories: u64,
    pub(crate) files: u64,
    pub(crate) failures: Vec<AclFailure>,
    /// Set when entries remain: the last path handled by this call.
    pub(crate) next: Option<String>,
}

/// Whether the caller may search each directory of the subtree, judged from the ACLs a call
/// finds before it changes them, so a change cannot lock out its own descendants in the same call.
/// Azure neither reports nor counts what lies below a directory the caller cannot search (live,
/// D-15): the walk skips it. A later call sees the ACLs as the earlier one left them.
struct Reach<'a> {
    caller: &'a Caller,
    top: &'a str,
    searchable: HashMap<String, bool>,
    now: i64,
}

impl Reach<'_> {
    fn subject(&self) -> Subject<'_> {
        Subject {
            oid: self.caller.oid(),
            groups: &[],
        }
    }

    fn searches(&self, attributes: &azuifer_core::posix::Attributes) -> bool {
        matches!(self.caller, Caller::Superuser)
            || attributes.permits(&self.subject(), Perms::EXECUTE)
    }

    /// Records the search right of a directory about to be changed.
    fn note(&mut self, name: &str, attributes: &azuifer_core::posix::Attributes) {
        let allowed = self.searches(attributes);
        self.searchable.insert(name.to_owned(), allowed);
    }

    /// Whether every directory from the requested one down to the entry's parent can be searched.
    fn reaches(&mut self, db: &Connection, key: &ContainerKey, name: &str) -> PathResult<bool> {
        if matches!(self.caller, Caller::Superuser) || name == self.top {
            return Ok(true);
        }
        let directories: Vec<String> = ancestors(name)
            .into_iter()
            .filter(|directory| {
                self.top.is_empty()
                    || *directory == self.top
                    || directory.starts_with(&format!("{}/", self.top))
            })
            .map(str::to_owned)
            .collect();
        for directory in directories {
            let allowed = match self.searchable.get(&directory) {
                Some(allowed) => *allowed,
                None => {
                    let Some(found) = located(db, key, &directory, self.now)? else {
                        return Ok(false);
                    };
                    let allowed = self.searches(&found.attributes);
                    self.searchable.insert(directory, allowed);
                    allowed
                }
            };
            if !allowed {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
impl Store {
    pub(crate) async fn change_access_recursive(
        &self,
        request: RecursiveAcl,
    ) -> PathResult<RecursiveOutcome> {
        self.run_path(move |db, _, now| {
            let RecursiveAcl {
                key,
                path,
                mode,
                entries,
                after,
                max_records,
                force,
                caller,
            } = request;
            let tx = db.transaction().map_err(db_error)?;
            container(&tx, &key)?;
            let root = path.as_ref().map_or("", BlobPath::as_str);
            let top = located(&tx, &key, root, now)?.ok_or(Error::BlobMissing)?;
            let mut reach = Reach {
                caller: &caller,
                top: root,
                searchable: HashMap::new(),
                now,
            };
            // The directory a request names must be searchable by the caller, or Azure refuses the
            // whole request (live, D-15).
            if top.kind == PathKind::Directory && !reach.searches(&top.attributes) {
                return Err(Error::PermissionMismatch.into());
            }
            let mut outcome = RecursiveOutcome::default();
            let resuming = after.is_some();
            let mut cursor = after.clone().unwrap_or_else(|| root.to_owned());
            let mut pending: std::collections::VecDeque<(String, PathKind)> = Default::default();
            if !resuming {
                pending.push_back((root.to_owned(), top.kind));
            }
            let mut last: Option<String> = None;
            let mut handled = 0;
            let mut more = false;
            // The next entry of the walk, in name order, that no unsearchable directory hides.
            let mut next = |tx: &Connection,
                            reach: &mut Reach<'_>,
                            cursor: &mut String|
             -> PathResult<Option<(String, PathKind)>> {
                loop {
                    if let Some((name, kind)) = pending.pop_front() {
                        if !reach.reaches(tx, &key, &name)? {
                            continue;
                        }
                        return Ok(Some((name, kind)));
                    }
                    if top.kind != PathKind::Directory {
                        return Ok(None);
                    }
                    let chunk = tree_after(tx, &key, root, cursor, 64)?;
                    let Some(end) = chunk.last() else {
                        return Ok(None);
                    };
                    end.name.clone_into(cursor);
                    pending.extend(chunk.into_iter().map(|entry| (entry.name, entry.kind)));
                }
            };
            while let Some((name, kind)) = next(&tx, &mut reach, &mut cursor)? {
                if handled == max_records {
                    more = true;
                    break;
                }
                let Some(found) = located(&tx, &key, &name, now)? else {
                    continue;
                };
                handled += 1;
                let owned = match &caller {
                    Caller::Superuser => true,
                    Caller::Principal(oid) => found.attributes.owned_by(oid.as_deref()),
                };
                if kind == PathKind::Directory {
                    reach.note(&name, &found.attributes);
                }
                if owned {
                    let mut attributes = found.attributes;
                    match mode {
                        AclMode::Set => attributes.replace_acl(&entries, kind),
                        AclMode::Modify => attributes.modify_acl(&entries, kind),
                        AclMode::Remove => attributes.remove_acl(&entries),
                    }
                    save_attributes(&tx, &key, &name, kind, &attributes)?;
                    match kind {
                        PathKind::Directory => outcome.directories += 1,
                        PathKind::File => outcome.files += 1,
                    }
                    last = Some(name);
                } else {
                    outcome.failures.push(AclFailure {
                        name: name.clone(),
                        kind,
                    });
                    if !force {
                        // Azure stops at the first failure and offers no continuation (live, D-15).
                        azuifer_core::durable::commit(tx).map_err(db_error)?;
                        return Ok(outcome);
                    }
                    last = Some(name);
                }
            }
            outcome.next = if more { last } else { None };
            azuifer_core::durable::commit(tx).map_err(db_error)?;
            Ok(outcome)
        })
        .await
    }
}
