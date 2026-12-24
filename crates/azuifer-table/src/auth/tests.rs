use super::*;
use azuifer_core::delegation::{Issued, SignedService};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

pub(super) const KEY: [u8; 32] = [7; 32];

pub(super) fn sign(message: &str) -> String {
    sign_with(&KEY, message)
}

fn sign_with(key: &[u8], message: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(message.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

pub(super) fn query(pairs: &[(&str, &str)]) -> Query {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

pub(super) fn request<'a>(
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
        now: azuifer_core::sas::parse_time("2025-06-01").unwrap(),
        signing_time: azuifer_core::sas::parse_time("2025-06-01").unwrap(),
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
    let now = azuifer_core::sas::parse_time("2025-06-01").unwrap();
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
                azuifer_core::sas::parse_time(start_iso).unwrap(),
                azuifer_core::sas::parse_time(expiry_iso).unwrap(),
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
