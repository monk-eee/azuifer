use super::*;
use crate::{
    domain::{BlobRead, ContainerCreate},
    store::{
        PathRead,
        dfs_paths::{Caller, CreatePath},
    },
};
use azuifer_core::{
    clock::Clock,
    service_props::{Retention, ServiceProperties},
};
use azuifer_core::{
    domain::{AccountName, BlobPath, ContainerName, ContentHeaders, PageRequest},
    lease::LeaseId,
    posix::Creation,
};
use std::collections::HashSet;

fn key(path: &str) -> BlobKey {
    BlobKey {
        container: ContainerKey {
            account: AccountName::parse("testaccount").unwrap(),
            name: ContainerName::parse("filesystem").unwrap(),
        },
        path: BlobPath::parse(path.to_owned()).unwrap(),
    }
}

async fn store() -> Store {
    let store = Store::open(
        None,
        1 << 20,
        Clock::new(),
        HashSet::from([key("root").container.account.clone()]),
    )
    .unwrap();
    store
        .create_container(
            key("root").container,
            ContainerCreate {
                metadata: Metadata::new(),
                public_access: Default::default(),
                encryption: Default::default(),
            },
        )
        .await
        .unwrap();
    store
}

async fn create(store: &Store, path: &str, kind: PathKind) {
    store
        .create_path(CreatePath {
            key: key(path),
            kind,
            guard: Guard::default(),
            headers: ContentHeaders::default(),
            properties: Metadata::from([("original".into(), "keep".into())]),
            creation: Creation::default(),
            default_owner: None,
            lease: None,
            expiry: None,
            encryption: Default::default(),
        })
        .await
        .unwrap();
}

fn rename(from: &str, to: &str) -> Rename {
    Rename {
        source: key(from),
        destination: key(to),
        source_guard: Guard::default(),
        destination_guard: Guard::default(),
        properties: None,
        encryption: Default::default(),
    }
}

async fn state(store: &Store, path: &str) -> (Entity, Metadata) {
    let view = store
        .read_path_view(
            key(path),
            BlobRead {
                guard: Guard::default(),
                range: None,
                with_body: false,
                range_checksum: None,
                customer_key: None,
            },
            true,
        )
        .await
        .unwrap();
    match view.read {
        PathRead::Directory(entity, _, _) => (entity, view.directory_properties),
        PathRead::File(download) => (download.info.entity, download.info.metadata),
    }
}

async fn names(store: &Store) -> Vec<String> {
    store
        .list_paths(
            key("root").container,
            None,
            true,
            PageRequest::parse(None, None, None).unwrap(),
        )
        .await
        .unwrap()
        .1
        .items
        .into_iter()
        .map(|(name, _)| name)
        .collect()
}

#[tokio::test]
async fn directory_lease_guards_reject_moves_and_deletes_without_changing_either_tree() {
    let store = store().await;
    create(&store, "source/child", PathKind::File).await;
    create(&store, "target", PathKind::Directory).await;
    let source = state(&store, "source").await;
    let target = state(&store, "target").await;
    let before = names(&store).await;
    let leased = || Guard {
        lease: Some(LeaseId::parse("11111111-1111-1111-1111-111111111111").unwrap()),
        ..Default::default()
    };
    for (destination, source_lease) in [("target", true), ("target", false), ("absent", false)] {
        let mut request = rename("source", destination);
        if source_lease {
            request.source_guard = leased();
        } else {
            request.destination_guard = leased();
        }
        assert_eq!(
            store.rename_path(request).await.map(|_| ()),
            Err(PathError::Shared(Error::LeaseNotPresentBlob))
        );
        assert_eq!(names(&store).await, before);
        let unchanged = state(&store, "source").await;
        assert_eq!(unchanged.0.etag().as_str(), source.0.etag().as_str());
        assert_eq!(unchanged.1, source.1);
        let unchanged = state(&store, "target").await;
        assert_eq!(unchanged.0.etag().as_str(), target.0.etag().as_str());
        assert_eq!(unchanged.1, target.1);
    }
    assert!(matches!(
        store
            .delete_tree(key("source"), leased(), 10, true, None)
            .await,
        Err(PathError::Shared(Error::LeaseNotPresentBlob))
    ));
    assert_eq!(names(&store).await, before);
    assert_eq!(
        state(&store, "source").await.0.etag().as_str(),
        source.0.etag().as_str()
    );
}

#[tokio::test]
async fn directory_rename_replaces_properties_and_moves_children_over_an_empty_destination() {
    let store = store().await;
    create(&store, "source/child", PathKind::File).await;
    create(&store, "target", PathKind::Directory).await;
    let source = state(&store, "source").await;
    let child = state(&store, "source/child").await;
    let properties = Metadata::from([("replacement".into(), "value".into())]);
    let mut request = rename("source", "target");
    request.properties = Some(properties.clone());
    let moved = store.rename_path(request).await.unwrap().0;
    let target = state(&store, "target").await;
    assert_eq!(target.1, properties);
    assert_eq!(target.0.etag().as_str(), moved.etag().as_str());
    assert_ne!(target.0.etag().as_str(), source.0.etag().as_str());
    let moved_child = state(&store, "target/child").await;
    assert_eq!(moved_child.0.etag().as_str(), child.0.etag().as_str());
    assert_eq!(moved_child.1, child.1);
    assert_eq!(names(&store).await, ["target", "target/child"]);
}

#[tokio::test]
async fn file_and_consumed_directory_deletion_ids_cannot_delete_live_replacements() {
    let store = store().await;
    store
        .set_service_properties(
            key("root").container.account,
            ServiceProperties {
                delete_retention: Some(Retention {
                    enabled: true,
                    days: Some(7),
                    allow_permanent_delete: None,
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    create(&store, "file", PathKind::File).await;
    let file = state(&store, "file").await;
    assert!(matches!(
        store
            .delete_tree(
                key("file"),
                Guard::default(),
                10,
                false,
                Some("invalid".into())
            )
            .await,
        Err(PathError::Shared(Error::InvalidQuery))
    ));
    assert_eq!(
        state(&store, "file").await.0.etag().as_str(),
        file.0.etag().as_str()
    );
    create(&store, "root/old", PathKind::File).await;
    let deleted = store
        .delete_tree(key("root"), Guard::default(), 10, true, None)
        .await
        .unwrap()
        .deletion_id
        .unwrap();
    create(&store, "root/new", PathKind::File).await;
    let replacement = state(&store, "root").await;
    let before = names(&store).await;
    assert!(matches!(
        store
            .delete_tree(
                key("root"),
                Guard::default(),
                10,
                true,
                Some(deleted.clone())
            )
            .await,
        Err(PathError::Shared(Error::InvalidQuery))
    ));
    assert_eq!(names(&store).await, before);
    assert_eq!(
        state(&store, "root").await.0.etag().as_str(),
        replacement.0.etag().as_str()
    );
    let retained = store
        .list_deleted_paths(
            key("root").container,
            String::new(),
            None,
            100,
            Caller::Superuser,
        )
        .await
        .unwrap();
    assert_eq!(retained.items.len(), 2);
    let root = retained
        .items
        .iter()
        .find(|item| item.name == "root")
        .unwrap();
    assert_eq!(root.deletion_id, deleted);
    assert!(retained.items.iter().any(|item| item.name == "root/old"));
}
