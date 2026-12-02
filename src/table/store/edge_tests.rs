//! Store failures a healthy run never reaches: a poisoned lock, a corrupt row, a missing table.

use super::*;

fn account() -> AccountName {
    AccountName::parse("acct").unwrap()
}

fn name() -> TableName {
    TableName::parse("Items").unwrap()
}

async fn store_with_table() -> Store {
    let store = Store::open(None).unwrap();
    store.create_table(account(), name()).await.unwrap();
    store
}

#[tokio::test]
async fn an_acl_for_a_missing_table_is_table_not_found() {
    let store = Store::open(None).unwrap();
    let error = store
        .set_table_acl(account(), name(), Vec::new())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), Kind::TableNotFound);
    assert_eq!(
        store.table_acl(account(), name()).await.unwrap_err().kind(),
        Kind::TableNotFound
    );
}

#[tokio::test]
async fn a_stored_entity_that_cannot_be_decoded_is_an_internal_error_not_an_empty_read() {
    let store = store_with_table().await;
    let key = |row: &str| EntityKey {
        partition: KeyValue::parse("p").unwrap(),
        row: KeyValue::parse(row).unwrap(),
    };
    store
        .run(|db| {
            db.conn
                .execute(
                    "INSERT INTO entities (account, tbl, pk, rk, timestamp, props)
                     VALUES ('acct', 'items', 'p', 'bad', 1, x'ff00ff')",
                    [],
                )
                .map_err(db_error)?;
            Ok(())
        })
        .await
        .unwrap();
    let read = store
        .entity(account(), name(), key("bad"))
        .await
        .unwrap_err();
    assert_eq!(read.kind(), Kind::Internal);
    let scan = EntityScan {
        filter: None,
        top: 10,
        start: None,
        range: None,
    };
    let query = store.query_entities(account(), name(), scan).await.err();
    assert_eq!(query.map(|e| e.kind()), Some(Kind::Internal));
}

#[tokio::test]
async fn a_panicking_operation_poisons_the_lock_and_every_later_call_fails_closed() {
    let store = store_with_table().await;
    let interrupted = store
        .run::<(), _>(|_| panic!("simulated crash while holding the table lock"))
        .await;
    assert_eq!(interrupted.unwrap_err().kind(), Kind::Internal);

    let later = store.table(account(), name()).await.unwrap_err();
    assert_eq!(later.kind(), Kind::Internal);
    let write = store
        .apply(
            account(),
            name(),
            Vec::new(),
            Ticks::from_system(std::time::UNIX_EPOCH),
        )
        .await;
    assert!(matches!(write, Err(Failure { index: 0, .. })));
}
