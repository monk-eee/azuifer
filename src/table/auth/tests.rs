use super::*;
use crate::delegation::{Issued, SignedService};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

const KEY: [u8; 32] = [7; 32];

fn sign(message: &str) -> String {
    sign_with(&KEY, message)
}

fn sign_with(key: &[u8], message: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(message.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn query(pairs: &[(&str, &str)]) -> Query {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn request<'a>(
    account: &'a AccountName,
    keys: &'a [Vec<u8>],
    oauth: &'a OAuth,
    delegation: &'a delegation::Keys,
    query: &'a Query,
    headers: &'a HeaderMap,
    table: Option<&'a TableName>,
) -> Presented<'a> {
    Presented {
        account,
        keys,
        oauth,
        delegation,
        method: &Method::GET,
        raw_path: "/acct/Tables",
        query,
        headers,
        table,
        batch: false,
        now: crate::sas::parse_time("2025-06-01").unwrap(),
        https: false,
        client_ip: None,
    }
}

#[test]
fn shared_key_string_to_sign_uses_date_and_only_comp() {
    assert_eq!(
        shared_key_string_to_sign(
            "PUT",
            "",
            "application/xml",
            "Fri, 26 Jun 2015 23:39:12 GMT",
            "myaccount",
            "/myaccount/mytable",
            Some("acl"),
        ),
        "PUT\n\napplication/xml\nFri, 26 Jun 2015 23:39:12 GMT\n/myaccount/myaccount/mytable?comp=acl"
    );
    assert_eq!(
        shared_key_string_to_sign("GET", "", "", "d", "a", "/a/Tables", None),
        "GET\n\n\nd\n/a/a/Tables"
    );
}

#[test]
fn shared_key_lite_matches_the_published_create_table_example() {
    // From "Authorize with Shared Key": the Table Shared Key Lite example.
    assert_eq!(
        shared_key_lite_string_to_sign(
            "Sun, 11 Oct 2009 19:52:39 GMT",
            "testaccount1",
            "/Tables",
            None
        ),
        "Sun, 11 Oct 2009 19:52:39 GMT\n/testaccount1/Tables"
    );
}

#[test]
fn account_sas_string_to_sign_adds_the_encryption_scope_from_2020_12_06() {
    let mut q = query(&[
        ("sv", "2019-02-02"),
        ("ss", "t"),
        ("srt", "sco"),
        ("sp", "rwdlacu"),
        ("st", "2024-01-01T00:00:00Z"),
        ("se", "2030-01-01T00:00:00Z"),
        ("spr", "https,http"),
    ]);
    assert_eq!(
        account_sas_string_to_sign("acct", &q),
        "acct\nrwdlacu\nt\nsco\n2024-01-01T00:00:00Z\n2030-01-01T00:00:00Z\n\nhttps,http\n2019-02-02\n"
    );
    q.insert("sv".into(), "2023-11-03".into());
    assert!(account_sas_string_to_sign("acct", &q).ends_with("2023-11-03\n\n"));
}

#[test]
fn service_sas_string_to_sign_matches_the_documented_table_format() {
    let q = query(&[
        ("sv", "2019-02-02"),
        ("tn", "Employees"),
        ("sp", "raud"),
        ("se", "2030-01-01T00:00:00Z"),
        ("spk", "a"),
        ("srk", "b"),
    ]);
    assert_eq!(
        service_sas_string_to_sign("myaccount", "employees", &q),
        "raud\n\n2030-01-01T00:00:00Z\n/table/myaccount/employees\n\n\n\n2019-02-02\na\nb\n\n"
    );
    let old = query(&[("sv", "2014-02-14"), ("sp", "r"), ("se", "x")]);
    assert_eq!(
        service_sas_string_to_sign("a", "t", &old),
        "r\n\nx\n/a/t\n\n2014-02-14\n\n\n\n"
    );
}

#[tokio::test]
async fn account_sas_verifies_signature_window_and_permissions() {
    let store = Store::open(None).unwrap();
    let account = AccountName::parse("acct").unwrap();
    let keys = vec![KEY.to_vec()];
    let oauth = OAuth::default();
    let delegation = delegation::Keys::default();
    let mut q = query(&[
        ("sv", "2023-11-03"),
        ("ss", "t"),
        ("srt", "co"),
        ("sp", "rac"),
        ("se", "2030-01-01T00:00:00Z"),
    ]);
    q.insert("sig".into(), sign(&account_sas_string_to_sign("acct", &q)));
    let headers = HeaderMap::new();
    let credential = authenticate(
        &store,
        &request(&account, &keys, &oauth, &delegation, &q, &headers, None),
    )
    .await
    .unwrap();
    assert!(credential.authorize(Access::EntityRead, None, None).is_ok());
    assert!(
        credential
            .authorize(Access::CreateTable, None, None)
            .is_ok()
    );
    assert!(
        credential
            .authorize(Access::EntityUpsert, None, None)
            .is_err()
    );
    assert!(
        credential
            .authorize(Access::DeleteTable, None, None)
            .is_err()
    );
    assert!(
        credential
            .authorize(Access::ListTables, None, None)
            .is_err()
    );
    assert!(
        credential
            .authorize(Access::ServiceRead, None, None)
            .is_err()
    );
    assert!(credential.authorize(Access::TableAcl, None, None).is_err());
    assert_eq!(
        credential
            .authorize(Access::UserDelegationKey, None, None)
            .unwrap_err()
            .kind(),
        Kind::AuthenticationFailed
    );

    let mut tampered = q.clone();
    tampered.insert("sp".into(), "rwdlacu".into());
    assert!(
        authenticate(
            &store,
            &request(
                &account,
                &keys,
                &oauth,
                &delegation,
                &tampered,
                &headers,
                None
            )
        )
        .await
        .is_err()
    );
    let mut expired = q.clone();
    expired.insert("se".into(), "2025-01-01T00:00:00Z".into());
    expired.insert(
        "sig".into(),
        sign(&account_sas_string_to_sign("acct", &expired)),
    );
    assert!(
        authenticate(
            &store,
            &request(
                &account,
                &keys,
                &oauth,
                &delegation,
                &expired,
                &headers,
                None
            )
        )
        .await
        .is_err()
    );
    let rotated = vec![vec![9; 32], KEY.to_vec()];
    assert!(
        authenticate(
            &store,
            &request(&account, &rotated, &oauth, &delegation, &q, &headers, None)
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn service_sas_is_scoped_to_one_table_and_key_range() {
    let store = Store::open(None).unwrap();
    let account = AccountName::parse("acct").unwrap();
    let keys = vec![KEY.to_vec()];
    let oauth = OAuth::default();
    let delegation = delegation::Keys::default();
    let table = TableName::parse("Employees").unwrap();
    let mut q = query(&[
        ("sv", "2023-11-03"),
        ("tn", "Employees"),
        ("sp", "ru"),
        ("se", "2030-01-01T00:00:00Z"),
        ("spk", "b"),
        ("epk", "d"),
    ]);
    q.insert(
        "sig".into(),
        sign(&service_sas_string_to_sign("acct", "employees", &q)),
    );
    let headers = HeaderMap::new();
    let credential = authenticate(
        &store,
        &request(
            &account,
            &keys,
            &oauth,
            &delegation,
            &q,
            &headers,
            Some(&table),
        ),
    )
    .await
    .unwrap();
    let key = |p: &str| EntityKey {
        partition: super::super::model::KeyValue::parse(p).unwrap(),
        row: super::super::model::KeyValue::parse("r").unwrap(),
    };
    assert!(
        credential
            .authorize(Access::EntityRead, Some(&table), Some(&key("c")))
            .is_ok()
    );
    assert!(
        credential
            .authorize(Access::EntityRead, Some(&table), Some(&key("a")))
            .is_err()
    );
    assert!(
        credential
            .authorize(Access::EntityRead, Some(&table), Some(&key("e")))
            .is_err()
    );
    assert!(
        credential
            .authorize(Access::EntityAdd, Some(&table), Some(&key("c")))
            .is_err()
    );
    assert!(
        credential
            .authorize(Access::ListTables, None, None)
            .is_err()
    );
    let other = TableName::parse("Other").unwrap();
    assert!(
        credential
            .authorize(Access::EntityRead, Some(&other), Some(&key("c")))
            .is_err()
    );
    assert!(
        authenticate(
            &store,
            &request(
                &account,
                &keys,
                &oauth,
                &delegation,
                &q,
                &headers,
                Some(&other),
            )
        )
        .await
        .is_err()
    );
    assert!(
        authenticate(
            &store,
            &request(&account, &keys, &oauth, &delegation, &q, &headers, None)
        )
        .await
        .is_err()
    );
}

#[tokio::test]
async fn user_delegation_sas_verifies_key_range_batch_and_rejects_cross_service() {
    let store = Store::open(None).unwrap();
    let account = AccountName::parse("acct").unwrap();
    let keys = vec![KEY.to_vec()];
    let oauth = OAuth::default();
    let delegation = delegation::Keys::default();
    let now = crate::sas::parse_time("2025-06-01").unwrap();
    let start_iso = "2025-05-31T23:59:00Z";
    let expiry_iso = "2025-06-01T01:00:00Z";
    let mut principal = Principal::default();
    principal.oid = Some("oid-1".into());
    principal.tid = Some("tid-1".into());
    let issued: Issued = delegation
        .issue_for(
            &account,
            SignedService::Table,
            &principal,
            (
                crate::sas::parse_time(start_iso).unwrap(),
                crate::sas::parse_time(expiry_iso).unwrap(),
            ),
            None,
            now,
        )
        .unwrap();
    let table = TableName::parse("Employees").unwrap();
    let mut q = query(&[
        ("sv", "2025-07-05"),
        ("tn", "Employees"),
        ("sp", "ra"),
        ("st", start_iso),
        ("se", expiry_iso),
        ("skoid", &issued.oid),
        ("sktid", &issued.tid),
        ("skt", start_iso),
        ("ske", expiry_iso),
        ("sks", "t"),
        ("skv", "2025-07-05"),
        ("spk", "b"),
        ("epk", "d"),
        ("sig", "placeholder"),
    ]);
    let sas = Sas::from_query(&q).unwrap().unwrap();
    let msg = delegation::table_string_to_sign(&sas, "/table/acct/employees");
    q.insert("sig".into(), sign_with(&issued.value, &msg));

    let headers = HeaderMap::new();
    let credential = authenticate(
        &store,
        &request(
            &account,
            &keys,
            &oauth,
            &delegation,
            &q,
            &headers,
            Some(&table),
        ),
    )
    .await
    .unwrap();
    let key = |p: &str| EntityKey {
        partition: super::super::model::KeyValue::parse(p).unwrap(),
        row: super::super::model::KeyValue::parse("r").unwrap(),
    };
    assert!(
        credential
            .authorize(Access::EntityRead, Some(&table), Some(&key("c")))
            .is_ok()
    );
    assert!(
        credential
            .authorize(Access::EntityAdd, Some(&table), Some(&key("c")))
            .is_ok()
    );
    assert!(
        credential
            .authorize(Access::EntityDelete, Some(&table), Some(&key("c")))
            .is_err()
    );
    assert!(
        credential
            .authorize(Access::EntityRead, Some(&table), Some(&key("a")))
            .is_err()
    );

    let mut batch_req = request(&account, &keys, &oauth, &delegation, &q, &headers, None);
    batch_req.batch = true;
    let batch_cred = authenticate(&store, &batch_req).await.unwrap();
    assert!(
        batch_cred
            .authorize(Access::EntityAdd, Some(&table), Some(&key("c")))
            .is_ok()
    );

    let mut wrong_service = q.clone();
    wrong_service.insert("sks".into(), "q".into());
    assert_eq!(
        authenticate(
            &store,
            &request(
                &account,
                &keys,
                &oauth,
                &delegation,
                &wrong_service,
                &headers,
                Some(&table),
            )
        )
        .await
        .unwrap_err()
        .kind(),
        Kind::AuthenticationFailed
    );
}

#[tokio::test]
async fn shared_key_requires_a_matching_signature_and_fresh_date() {
    let store = Store::open(None).unwrap();
    let account = AccountName::parse("acct").unwrap();
    let keys = vec![KEY.to_vec()];
    let oauth = OAuth::default();
    let delegation = delegation::Keys::default();
    let date = "Sun, 01 Jun 2025 00:00:05 GMT";
    let good = sign(&shared_key_string_to_sign(
        "GET",
        "",
        "",
        date,
        "acct",
        "/acct/Tables",
        None,
    ));
    let q = Query::new();
    let mut headers = HeaderMap::new();
    headers.insert("x-ms-date", date.parse().unwrap());
    headers.insert(
        "authorization",
        format!("SharedKey acct:{good}").parse().unwrap(),
    );
    let req = request(&account, &keys, &oauth, &delegation, &q, &headers, None);
    let cred = authenticate(&store, &req).await.unwrap();
    assert!(matches!(cred, Credential::SharedKey));
    assert_eq!(
        cred.authorize(Access::UserDelegationKey, None, None)
            .unwrap_err()
            .kind(),
        Kind::AuthenticationFailed
    );

    let lite = sign(&shared_key_lite_string_to_sign(
        date,
        "acct",
        "/acct/Tables",
        None,
    ));
    headers.insert(
        "authorization",
        format!("SharedKeyLite acct:{lite}").parse().unwrap(),
    );
    assert!(matches!(
        authenticate(
            &store,
            &request(&account, &keys, &oauth, &delegation, &q, &headers, None)
        )
        .await,
        Ok(Credential::SharedKey)
    ));
    headers.insert(
        "authorization",
        format!("SharedKey acct:{lite}").parse().unwrap(),
    );
    assert!(
        authenticate(
            &store,
            &request(&account, &keys, &oauth, &delegation, &q, &headers, None)
        )
        .await
        .is_err()
    );
    headers.insert(
        "authorization",
        format!("SharedKey acct:{good}").parse().unwrap(),
    );
    headers.insert(
        "x-ms-date",
        "Sun, 01 Jun 2025 01:00:00 GMT".parse().unwrap(),
    );
    assert!(
        authenticate(
            &store,
            &request(&account, &keys, &oauth, &delegation, &q, &headers, None)
        )
        .await
        .is_err()
    );
    headers.remove("authorization");
    assert!(
        authenticate(
            &store,
            &request(&account, &keys, &oauth, &delegation, &q, &headers, None)
        )
        .await
        .is_err()
    );
}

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
