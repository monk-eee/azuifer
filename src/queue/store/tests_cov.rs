//! Failure paths of the Queue metadata store: a poisoned lock, stored state that no longer
//! decodes, and listing pages that begin before or run past the requested prefix.

use super::*;

fn account() -> AccountName {
    AccountName::parse("devstoreaccount1").unwrap()
}

async fn store_with(names: &[&str]) -> Store {
    let store = Store::open(None, Clock::new()).unwrap();
    for name in names {
        store
            .create_queue(account(), (*name).into(), Metadata::new())
            .await
            .unwrap();
    }
    store
}

fn execute(store: &Store, sql: &str) {
    store
        .0
        .db
        .lock()
        .unwrap()
        .execute(sql, [])
        .expect("test statement");
}

#[tokio::test]
async fn a_poisoned_lock_is_an_internal_error_for_every_operation() {
    let store = store_with(&["q"]).await;
    let held = store.clone();
    let result = std::thread::spawn(move || {
        let _guard = held.0.db.lock().unwrap();
        panic!("poison the queue metadata lock");
    })
    .join();
    assert!(result.is_err());
    assert_eq!(
        store.queue_metadata(account(), "q".into()).await,
        Err(QueueError::Internal)
    );
    assert_eq!(
        store
            .create_queue(account(), "other".into(), Metadata::new())
            .await,
        Err(QueueError::Internal)
    );
}

#[tokio::test]
async fn unreadable_queue_metadata_is_an_internal_error_not_an_empty_queue() {
    let store = store_with(&["q", "r"]).await;
    execute(
        &store,
        "UPDATE queues SET metadata = '{not json' WHERE name = 'q'",
    );
    assert_eq!(
        store.queue_metadata(account(), "q".into()).await,
        Err(QueueError::Internal)
    );
    // Creating the queue again compares against what is stored, which cannot be read.
    assert_eq!(
        store
            .create_queue(account(), "q".into(), Metadata::new())
            .await,
        Err(QueueError::Internal)
    );
    let listing = |prefix: &str| QueueListing {
        prefix: prefix.into(),
        after: String::new(),
        limit: 10,
    };
    assert_eq!(
        store.list_queues(account(), listing("q")).await,
        Err(QueueError::Internal)
    );
    // A page that does not reach the damaged row still reads.
    let page = store.list_queues(account(), listing("r")).await.unwrap();
    assert_eq!(page.len(), 1);
}

#[tokio::test]
async fn unreadable_service_properties_fail_reads_and_updates() {
    let store = store_with(&[]).await;
    execute(
        &store,
        "INSERT INTO service_properties (account, properties) VALUES ('devstoreaccount1', '[]x')",
    );
    assert_eq!(
        store.service_properties(account()).await.err(),
        Some(QueueError::Internal)
    );
    assert_eq!(
        store
            .update_properties(account(), crate::queue::model::PropertiesPatch::default())
            .await,
        Err(QueueError::Internal)
    );
}

#[tokio::test]
async fn a_listing_skips_names_before_the_prefix_and_stops_after_it() {
    let store = store_with(&["a1", "b1", "c1", "c2", "c3", "d1"]).await;
    let page = |prefix: &str, after: &str, limit| QueueListing {
        prefix: prefix.into(),
        after: after.into(),
        limit,
    };
    let names = |rows: Vec<(String, Metadata)>| -> Vec<String> {
        rows.into_iter().map(|(name, _)| name).collect()
    };
    assert_eq!(
        names(
            store
                .list_queues(account(), page("c", "", 10))
                .await
                .unwrap()
        ),
        ["c1", "c2", "c3"]
    );
    // One row beyond the limit is returned so the caller can tell another page follows.
    assert_eq!(
        names(
            store
                .list_queues(account(), page("c", "", 1))
                .await
                .unwrap()
        ),
        ["c1", "c2"]
    );
    assert!(
        store
            .list_queues(account(), page("e", "", 10))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .list_queues(account(), page("c", "c3", 10))
            .await
            .unwrap()
            .is_empty()
    );
}
