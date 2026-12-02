use super::tests::{KEY, query, request, sign};
use super::*;

fn fixture() -> (
    Store,
    AccountName,
    Vec<Vec<u8>>,
    OAuth,
    delegation::Keys,
    HeaderMap,
) {
    (
        Store::open(None).unwrap(),
        AccountName::parse("acct").unwrap(),
        vec![KEY.to_vec()],
        OAuth::default(),
        delegation::Keys::default(),
        HeaderMap::new(),
    )
}

#[tokio::test]
async fn an_account_sas_grants_each_service_and_entity_access_by_its_own_letters() {
    let (store, account, keys, oauth, delegation, headers) = fixture();
    let grant = |permissions: &str| {
        let mut q = query(&[
            ("sv", "2023-11-03"),
            ("ss", "t"),
            ("srt", "sco"),
            ("sp", permissions),
            ("se", "2030-01-01T00:00:00Z"),
        ]);
        q.insert("sig".into(), sign(&account_sas_string_to_sign("acct", &q)));
        q
    };
    let allowed = |permissions: &'static str| {
        let (store, account, keys, oauth, delegation, headers) =
            (&store, &account, &keys, &oauth, &delegation, &headers);
        let q = grant(permissions);
        async move {
            let credential = authenticate(
                store,
                &request(account, keys, oauth, delegation, &q, headers, None),
            )
            .await
            .unwrap();
            [
                Access::ServiceWrite,
                Access::EntityAdd,
                Access::EntityUpdate,
                Access::EntityUpsert,
                Access::EntityDelete,
            ]
            .map(|access| credential.authorize(access, None, None).is_ok())
        }
    };
    assert_eq!(allowed("rwdlacu").await, [true, true, true, true, true]);
    assert_eq!(allowed("w").await, [true, false, false, false, false]);
    assert_eq!(allowed("a").await, [false, true, false, false, false]);
    assert_eq!(allowed("u").await, [false, false, true, false, false]);
    assert_eq!(allowed("d").await, [false, false, false, false, true]);
    assert_eq!(allowed("au").await, [false, true, true, true, false]);
}

#[tokio::test]
async fn a_service_sas_that_contradicts_itself_is_refused_before_it_is_trusted() {
    let (store, account, keys, oauth, delegation, headers) = fixture();
    let table = TableName::parse("Employees").unwrap();
    let refused = |pairs: &[(&str, &str)], sign_it: bool, https: bool| {
        let mut q = query(pairs);
        let signature = if sign_it {
            sign(&service_sas_string_to_sign("acct", "employees", &q))
        } else {
            "c2ln".into()
        };
        q.insert("sig".into(), signature);
        let (store, account, keys, oauth, delegation, headers, table) = (
            &store,
            &account,
            &keys,
            &oauth,
            &delegation,
            &headers,
            &table,
        );
        async move {
            let mut presented = request(account, keys, oauth, delegation, &q, headers, Some(table));
            presented.https = https;
            authenticate(store, &presented)
                .await
                .err()
                .map(|e| e.kind())
        }
    };
    let base = [
        ("sv", "2023-11-03"),
        ("tn", "Employees"),
        ("sp", "r"),
        ("se", "2030-01-01T00:00:00Z"),
    ];
    let with = |extra: &[(&'static str, &'static str)]| [&base[..], extra].concat();

    // A key range that names a row without its partition has no meaning.
    let lower = with(&[("srk", "row")]);
    assert_eq!(
        refused(&lower, true, false).await,
        Some(Kind::AuthenticationFailed)
    );
    let upper = with(&[("spk", "p"), ("erk", "row")]);
    assert_eq!(
        refused(&upper, true, false).await,
        Some(Kind::AuthenticationFailed)
    );
    for (why, pairs) in [
        (
            "no version",
            vec![
                ("tn", "Employees"),
                ("sp", "r"),
                ("se", "2030-01-01T00:00:00Z"),
            ],
        ),
        ("https only over http", with(&[("spr", "https")])),
        (
            "delegation user claims without a delegation key",
            with(&[("sduoid", "x")]),
        ),
        (
            "a delegation key request",
            with(&[("restype", "service"), ("comp", "userdelegationkey")]),
        ),
    ] {
        assert_eq!(
            refused(&pairs, true, false).await,
            Some(Kind::AuthenticationFailed),
            "{why}"
        );
    }
    assert_eq!(
        refused(&with(&[("spr", "https")]), true, true).await,
        None,
        "https is accepted over TLS"
    );
}

#[tokio::test]
async fn a_stored_access_policy_supplies_the_fields_the_token_leaves_out() {
    let (store, account, keys, oauth, delegation, headers) = fixture();
    let table = TableName::parse("Employees").unwrap();
    store
        .create_table(account.clone(), table.clone())
        .await
        .unwrap();
    let policy = |id: &str| crate::table::service::AccessPolicy {
        id: id.into(),
        start: None,
        expiry: Some("2030-01-01T00:00:00Z".into()),
        permission: Some("r".into()),
    };
    store
        .set_table_acl(account.clone(), table.clone(), vec![policy("reader")])
        .await
        .unwrap();
    let outcome = |pairs: &[(&str, &str)], table: &TableName| {
        let mut q = query(pairs);
        q.insert(
            "sig".into(),
            sign(&service_sas_string_to_sign("acct", &table.key(), &q)),
        );
        let (store, account, keys, oauth, delegation, headers) =
            (&store, &account, &keys, &oauth, &delegation, &headers);
        let table = table.clone();
        async move {
            let presented = request(account, keys, oauth, delegation, &q, headers, Some(&table));
            authenticate(store, &presented).await
        }
    };
    let credential = outcome(
        &[("sv", "2023-11-03"), ("tn", "Employees"), ("si", "reader")],
        &table,
    )
    .await
    .unwrap();
    assert!(
        credential
            .authorize(Access::EntityRead, Some(&table), None)
            .is_ok()
    );
    assert!(
        credential
            .authorize(Access::EntityAdd, Some(&table), None)
            .is_err()
    );

    // A token may not restate what its policy already sets, and the policy must exist.
    for pairs in [
        vec![
            ("sv", "2023-11-03"),
            ("tn", "Employees"),
            ("si", "reader"),
            ("sp", "rau"),
        ],
        vec![("sv", "2023-11-03"), ("tn", "Employees"), ("si", "unknown")],
    ] {
        assert!(outcome(&pairs, &table).await.is_err(), "{pairs:?}");
    }
    let absent = TableName::parse("Absent").unwrap();
    let pairs = [("sv", "2023-11-03"), ("tn", "Absent"), ("si", "reader")];
    assert!(
        outcome(&pairs, &absent).await.is_err(),
        "a table that does not exist has no policies"
    );
}

#[test]
fn a_delegated_sas_names_its_table_and_never_issues_delegation_keys() {
    let (_, account, keys, oauth, delegation, headers) = fixture();
    let mut q = query(&[
        ("sv", "2023-11-03"),
        ("sig", "c2ln"),
        ("skoid", "11111111-1111-1111-1111-111111111111"),
        ("sks", "t"),
        ("tn", "not a table!"),
    ]);
    let mut presented = request(&account, &keys, &oauth, &delegation, &q, &headers, None);
    presented.batch = true;
    let error = delegated_sas(&presented, None).unwrap_err();
    assert_ne!(error.kind(), Kind::Internal);
    presented.batch = false;
    assert!(
        delegated_sas(&presented, None).is_err(),
        "no table outside a batch"
    );

    q.insert("restype".into(), "service".into());
    q.insert("comp".into(), "userdelegationkey".into());
    let presented = request(&account, &keys, &oauth, &delegation, &q, &headers, None);
    assert_eq!(
        delegated_sas(&presented, None).unwrap_err().kind(),
        Kind::AuthenticationFailed
    );
}

#[tokio::test]
async fn a_user_bound_sas_with_a_bearer_header_needs_a_token_the_instance_accepts() {
    let (store, account, keys, oauth, delegation, mut headers) = fixture();
    let q = query(&[
        ("sv", "2025-07-05"),
        ("sig", "c2ln"),
        ("skoid", "11111111-1111-1111-1111-111111111111"),
        ("sduoid", "22222222-2222-2222-2222-222222222222"),
    ]);
    headers.insert("authorization", "Bearer not-a-jwt".parse().unwrap());
    let presented = request(&account, &keys, &oauth, &delegation, &q, &headers, None);
    assert_eq!(
        authenticate(&store, &presented).await.unwrap_err().kind(),
        Kind::AuthenticationFailed
    );
    headers.insert("authorization", "Basic abc".parse().unwrap());
    let presented = request(&account, &keys, &oauth, &delegation, &q, &headers, None);
    assert_eq!(
        authenticate(&store, &presented).await.unwrap_err().kind(),
        Kind::AuthenticationFailed
    );
}

#[tokio::test]
async fn a_service_sas_authorizes_a_batch_for_the_table_it_names_and_nothing_else() {
    let (store, account, keys, oauth, delegation, headers) = fixture();
    let table = TableName::parse("Employees").unwrap();
    let mut q = query(&[
        ("sv", "2023-11-03"),
        ("tn", "Employees"),
        ("sp", "a"),
        ("se", "2030-01-01T00:00:00Z"),
    ]);
    q.insert(
        "sig".into(),
        sign(&service_sas_string_to_sign("acct", "employees", &q)),
    );
    let mut batch = request(&account, &keys, &oauth, &delegation, &q, &headers, None);
    batch.batch = true;
    let credential = authenticate(&store, &batch).await.unwrap();
    assert!(
        credential
            .authorize(Access::EntityAdd, Some(&table), None)
            .is_ok()
    );
    assert!(
        credential
            .authorize(Access::EntityDelete, Some(&table), None)
            .is_err()
    );
    let other = TableName::parse("Other").unwrap();
    assert!(
        credential
            .authorize(Access::EntityAdd, Some(&other), None)
            .is_err()
    );

    // Outside a batch the same token names no table in its path, so it is refused.
    batch.batch = false;
    assert!(authenticate(&store, &batch).await.is_err());
    // A `tn` that is not a table name is refused rather than trusted.
    let mut bad = q.clone();
    bad.insert("tn".into(), "not a table!".into());
    let mut presented = request(&account, &keys, &oauth, &delegation, &bad, &headers, None);
    presented.batch = true;
    assert!(authenticate(&store, &presented).await.is_err());
}
