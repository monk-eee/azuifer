//! Blob immutability in the oracle (ADR-0054): a file with a legal hold, or with a retain-until
//! time still ahead, cannot be overwritten, appended to, flushed, renamed or deleted, and
//! neither can any directory above it be renamed or deleted recursively. This account keeps
//! no versions, so a write is refused exactly as a delete is.

use super::*;
use crate::blob::lifecycle::LifecycleError;

/// A file's legal hold and its policy's retain-until time (model milliseconds).
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Prot {
    pub(super) hold: bool,
    pub(super) until: Option<i64>,
}

impl Prot {
    pub(super) fn policy_active(self, now: i64) -> bool {
        self.until.is_some_and(|until| until > now)
    }

    /// The refusal that applies; a legal hold is reported before a policy.
    fn refusal(self, now: i64) -> Option<Error> {
        if self.hold {
            Some(Error::Ext(LifecycleError::ImmutableDueToLegalHold))
        } else if self.policy_active(now) {
            Some(Error::Ext(LifecycleError::ImmutableDueToPolicy))
        } else {
            None
        }
    }
}

impl World {
    /// The refusal for changing or removing the file at `path` (none for a directory).
    pub(super) fn file_refusal(&self, path: &str) -> Option<Error> {
        match self.nodes.get(path) {
            Some(Node::File(file)) => file.prot.refusal(self.now),
            _ => None,
        }
    }

    /// The refusal for moving or recursively deleting `path` and everything below it.
    pub(super) fn tree_refusal(&self, path: &str) -> Option<Error> {
        let prefix = format!("{path}/");
        let mut found = None;
        for (name, node) in &self.nodes {
            let Node::File(file) = node else { continue };
            if name != path && !name.starts_with(&prefix) {
                continue;
            }
            match file.prot.refusal(self.now) {
                Some(Error::Ext(LifecycleError::ImmutableDueToLegalHold)) => {
                    return Some(Error::Ext(LifecycleError::ImmutableDueToLegalHold));
                }
                Some(other) => found = Some(other),
                None => {}
            }
        }
        found
    }

    /// Whether the file at `path` is protected right now.
    pub(super) fn is_protected(&self, path: &str) -> bool {
        self.file_refusal(path).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::super::run::{blob_key, container_key, open_hns, page};
    use super::*;
    use crate::{
        domain::{ContainerCreate, ListEntry},
        store::dfs_paths::CreatePath,
    };
    use azuifer_core::{clock::Clock, conditions::Guard};
    use azuifer_core::{
        domain::{ContentHeaders, ListRequest, Metadata, PublicAccess},
        posix::{Creation, PathKind},
    };

    /// The model refuses a recursive delete as a whole. The store deletes in batches, so a
    /// protected file in a late batch must stop the delete before the first batch removes
    /// anything, not after.
    #[tokio::test]
    async fn a_recursive_delete_refused_for_a_protected_file_removes_nothing_in_any_batch() {
        let store = open_hns(None, &Clock::new());
        let container = ContainerCreate {
            metadata: Metadata::new(),
            public_access: PublicAccess::Private,
            encryption: Default::default(),
        };
        store
            .create_container(container_key(), container)
            .await
            .unwrap();
        for name in ["d/a-held", "d/b", "d/c", "d/e", "d/f"] {
            let created = CreatePath {
                key: blob_key(name),
                kind: PathKind::File,
                guard: Guard::default(),
                headers: ContentHeaders::default(),
                properties: Metadata::new(),
                creation: Creation::default(),
                default_owner: None,
                lease: None,
                expiry: None,
                encryption: Default::default(),
            };
            store.create_path(created).await.unwrap();
        }
        store
            .set_legal_hold(blob_key("d/a-held"), None, true, Guard::default())
            .await
            .unwrap();
        // Names go deepest and last first, so the held file is in the third batch of two.
        let refused = store
            .delete_tree(blob_key("d"), Guard::default(), 2, true, None)
            .await;
        let hold = Error::Ext(LifecycleError::ImmutableDueToLegalHold);
        assert_eq!(refused, Err(PathError::Shared(hold)));
        let request = ListRequest {
            page: page(),
            delimiter: None,
            include: Vec::new(),
        };
        let listed = store.list_blobs(container_key(), request, None).await;
        let files = listed.unwrap().entries.into_iter();
        let files = files.filter(|entry| matches!(entry, ListEntry::Blob(..)));
        assert_eq!(files.count(), 5, "no file was deleted");
    }
}
