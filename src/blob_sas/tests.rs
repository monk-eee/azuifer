//! Unit tests for Blob SAS string-to-sign, snapshot/version scopes, and user-delegation bindings.

use super::*;
use crate::oauth::Principal;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

const KEY: [u8; 32] = [7; 32];

fn hmac(key: &[u8], text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(text.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn sign(text: &str) -> String {
    hmac(&KEY, text)
}

fn query(pairs: &[(&str, &str)], signed: &str) -> Query {
    let mut query: Query = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    query.insert("sig".into(), sign(signed));
    query
}

fn account() -> AccountName {
    AccountName::parse("testaccount").unwrap()
}

fn plain(query: &Query) -> VerifyRequest<'_> {
    static EMPTY: std::sync::LazyLock<HeaderMap> = std::sync::LazyLock::new(HeaderMap::new);
    VerifyRequest {
        query,
        raw_query: None,
        headers: &EMPTY,
        principal: None,
    }
}

#[test]
fn service_sas_string_follows_the_documented_field_order() {
    let pairs = [
        ("sv", "2023-11-03"),
        ("sr", "b"),
        ("sp", "r"),
        ("se", "2030-01-01T00:00:00Z"),
        ("rsct", "text/plain"),
    ];
    let expected = "r\n\n2030-01-01T00:00:00Z\n/blob/testaccount/box/dir/a.txt\n\n\n\n2023-11-03\nb\n\n\n\n\n\n\ntext/plain";
    let query = query(&pairs, expected);
    let resource = Resource {
        account: &account(),
        container: Some("box"),
        blob: Some("dir/a.txt"),
    };
    let token = Token::verify(&plain(&query), &resource, &[KEY.to_vec()], &Keys::default())
        .unwrap()
        .unwrap();
    assert_eq!(token.overrides.content_type.as_deref(), Some("text/plain"));
    let tampered = Resource {
        blob: Some("dir/other.txt"),
        ..resource
    };
    assert!(Token::verify(&plain(&query), &tampered, &[KEY.to_vec()], &Keys::default()).is_err());
}

#[test]
fn earlier_signed_versions_omit_newer_fields() {
    let sas = |version: &'static str| {
        Sas::from_query(&Query::from([
            ("sv".into(), version.into()),
            ("sig".into(), "x".into()),
            ("sp".into(), "r".into()),
            ("sr".into(), "c".into()),
        ]))
        .unwrap()
        .unwrap()
    };
    let lines = |version| {
        service_string(&sas(version), "/blob/a/c", "")
            .split('\n')
            .count()
    };
    assert_eq!(lines("2023-11-03"), 16);
    assert_eq!(lines("2019-12-12"), 15);
    assert_eq!(lines("2016-05-31"), 13);
    let account_lines = |version| {
        account_string(&sas(version), &account())
            .split('\n')
            .count()
    };
    assert_eq!(account_lines("2023-11-03"), 11);
    assert_eq!(account_lines("2019-12-12"), 10);
}

#[test]
fn account_sas_requires_service_resource_type_and_permission() {
    let signed = "testaccount\nrw\nb\nco\n\n2030-01-01T00:00:00Z\n\n\n2023-11-03\n\n";
    let pairs = [
        ("sv", "2023-11-03"),
        ("ss", "b"),
        ("srt", "co"),
        ("sp", "rw"),
        ("se", "2030-01-01T00:00:00Z"),
    ];
    let query = query(&pairs, signed);
    let resource = Resource {
        account: &account(),
        container: None,
        blob: None,
    };
    let token = Token::verify(&plain(&query), &resource, &[KEY.to_vec()], &Keys::default())
        .unwrap()
        .unwrap();
    let now = sas::parse_time("2029-01-01").unwrap();
    let connection = Connection {
        now,
        client_ip: None,
        https: false,
    };
    let need = |resource, any| Need {
        service: None,
        account: Some((resource, any)),
        public: Public::Never,
        scope: ScopePolicy::Standard,
    };
    assert_eq!(token.authorize(&need('o', "w"), None, &connection), Ok(()));
    assert_eq!(
        token.authorize(&need('o', "d"), None, &connection),
        Err(Error::PermissionMismatch)
    );
    assert_eq!(
        token.authorize(&need('s', "w"), None, &connection),
        Err(Error::ResourceTypeMismatch)
    );
    let late = Connection {
        now: sas::parse_time("2031-01-01").unwrap(),
        ..connection
    };
    assert_eq!(
        token.authorize(&need('o', "w"), None, &late),
        Err(Error::AuthenticationFailed)
    );
}

#[test]
fn a_directory_sas_signs_the_first_sdd_components_of_the_requested_path() {
    assert_eq!(signed_directory("a/b/c.txt", "2").as_deref(), Ok("a/b"));
    assert_eq!(signed_directory("a/b", "2").as_deref(), Ok("a/b"));
    assert_eq!(signed_directory("a", "2"), Err(Error::AuthenticationFailed));
    assert_eq!(signed_directory("a", "x"), Err(Error::AuthenticationFailed));
    let pairs = [
        ("sv", "2023-11-03"),
        ("sr", "d"),
        ("sdd", "1"),
        ("sp", "rl"),
        ("se", "2030-01-01T00:00:00Z"),
    ];
    let signed =
        "rl\n\n2030-01-01T00:00:00Z\n/blob/testaccount/box/dir\n\n\n\n2023-11-03\nd\n\n\n\n\n\n\n";
    let query = query(&pairs, signed);
    let account = account();
    let resource = |blob| Resource {
        account: &account,
        container: Some("box"),
        blob: Some(blob),
    };
    for blob in ["dir", "dir/nested/file.txt"] {
        assert!(
            Token::verify(
                &plain(&query),
                &resource(blob),
                &[KEY.to_vec()],
                &Keys::default()
            )
            .unwrap()
            .is_some(),
            "{blob}"
        );
    }
    assert!(
        Token::verify(
            &plain(&query),
            &resource("other/file"),
            &[KEY.to_vec()],
            &Keys::default()
        )
        .is_err()
    );
}

#[test]
fn source_address_and_protocol_are_enforced() {
    let range = |text, ip: &str| sas::check_ip(text, Some(ip.parse().unwrap())).is_ok();
    assert!(range("10.0.0.1", "10.0.0.1"));
    assert!(!range("10.0.0.1", "10.0.0.2"));
    assert!(range("10.0.0.1-10.0.0.9", "10.0.0.5"));
    assert!(!range("10.0.0.1-10.0.0.9", "10.0.0.10"));
    assert!(!range("10.0.0.1-::1", "10.0.0.5"));
}

#[test]
fn user_delegation_sas_needs_an_issued_key_inside_its_lifetime() {
    let keys = Keys::default();
    let (start, expiry) = (
        sas::parse_time("2029-01-01T00:00:00Z").unwrap(),
        sas::parse_time("2029-01-02T00:00:00Z").unwrap(),
    );
    let issued = keys
        .issue(
            &account(),
            &Principal::default(),
            (start, expiry),
            None,
            start,
        )
        .unwrap();
    let (oid, tid) = (issued.oid.as_str(), issued.tid.as_str());
    let signed = format!(
        "r\n\n2029-01-01T12:00:00Z\n/blob/testaccount/box/a.txt\n{oid}\n{tid}\n2029-01-01T00:00:00Z\n2029-01-02T00:00:00Z\nb\n2023-11-03\n\n\n\n\n\n2023-11-03\nb\n\n\n\n\n\n\n"
    );
    let mut query: Query = [
        ("sv", "2023-11-03"),
        ("sr", "b"),
        ("sp", "r"),
        ("se", "2029-01-01T12:00:00Z"),
        ("skoid", oid),
        ("sktid", tid),
        ("skt", "2029-01-01T00:00:00Z"),
        ("ske", "2029-01-02T00:00:00Z"),
        ("sks", "b"),
        ("skv", "2023-11-03"),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    query.insert("sig".into(), hmac(&issued.value, &signed));
    let resource = Resource {
        account: &account(),
        container: Some("box"),
        blob: Some("a.txt"),
    };
    let token = Token::verify(&plain(&query), &resource, &[KEY.to_vec()], &keys)
        .unwrap()
        .unwrap();
    let need = Need {
        service: Some("r"),
        account: None,
        public: Public::Never,
        scope: ScopePolicy::Standard,
    };
    let connection = |now| Connection {
        now: sas::parse_time(now).unwrap(),
        client_ip: None,
        https: true,
    };
    assert_eq!(
        token.authorize(&need, None, &connection("2029-01-01T06:00:00Z")),
        Ok(())
    );
    assert!(
        token
            .authorize(&need, None, &connection("2029-01-01T13:00:00Z"))
            .is_err()
    );
    let write = Need {
        service: Some("w"),
        ..need
    };
    assert_eq!(
        token.authorize(&write, None, &connection("2029-01-01T06:00:00Z")),
        Err(Error::PermissionMismatch)
    );

    let verify = |query: &Query, keys: &Keys| {
        Token::verify(&plain(query), &resource, &[KEY.to_vec()], keys).err()
    };
    assert_eq!(
        verify(&query, &Keys::default()),
        Some(Error::AuthenticationFailed)
    );
    let mut other_oid = query.clone();
    other_oid.insert("skoid".into(), "someone-else".into());
    assert_eq!(verify(&other_oid, &keys), Some(Error::AuthenticationFailed));
    let mut forged = query.clone();
    forged.insert("sp".into(), "rw".into());
    assert_eq!(verify(&forged, &keys), Some(Error::AuthenticationFailed));
    let mut policy = query.clone();
    policy.insert("si".into(), "policy".into());
    assert_eq!(verify(&policy, &keys), Some(Error::AuthenticationFailed));
    let mut not_blob_service = query.clone();
    not_blob_service.insert("sks".into(), "q".into());
    assert_eq!(
        verify(&not_blob_service, &keys),
        Some(Error::AuthenticationFailed)
    );
    let mut account_key_signature = query.clone();
    account_key_signature.insert("sig".into(), hmac(&KEY, &signed));
    assert_eq!(
        verify(&account_key_signature, &keys),
        Some(Error::AuthenticationFailed)
    );

    let late = Token::verify(&plain(&query), &resource, &[], &keys)
        .unwrap()
        .unwrap();
    assert!(
        late.authorize(&need, None, &connection("2029-01-02T00:00:00Z"))
            .is_err()
    );
}

#[test]
fn snapshot_and_version_sas_enforce_exact_selector_and_operation_scope_policy() {
    let stamp = "2029-01-01T00:00:00.0000000Z";
    let resource = Resource {
        account: &account(),
        container: Some("box"),
        blob: Some("a.txt"),
    };
    let conn = Connection {
        now: sas::parse_time("2029-01-01T00:00:00Z").unwrap(),
        client_ip: None,
        https: true,
    };

    // Snapshot SAS (`sr=bs`).
    let bs_signed = format!(
        "r\n\n2030-01-01T00:00:00Z\n/blob/testaccount/box/a.txt\n\n\n\n2023-11-03\nbs\n{stamp}\n\n\n\n\n\n"
    );
    let bs_q = query(
        &[
            ("sv", "2023-11-03"),
            ("sr", "bs"),
            ("sp", "r"),
            ("se", "2030-01-01T00:00:00Z"),
            ("snapshot", stamp),
        ],
        &bs_signed,
    );
    let bs_token = Token::verify(&plain(&bs_q), &resource, &[KEY.to_vec()], &Keys::default())
        .unwrap()
        .unwrap();
    let std_need = Need {
        service: Some("r"),
        account: None,
        public: Public::Never,
        scope: ScopePolicy::Standard,
    };
    let snap_need = Need {
        scope: ScopePolicy::BlobSnapshot,
        ..std_need
    };
    let ver_need = Need {
        scope: ScopePolicy::BlobVersion,
        ..std_need
    };
    assert_eq!(bs_token.authorize(&snap_need, None, &conn), Ok(()));
    assert_eq!(
        bs_token.authorize(&std_need, None, &conn),
        Err(Error::ResourceTypeMismatch)
    );
    assert_eq!(
        bs_token.authorize(&ver_need, None, &conn),
        Err(Error::ResourceTypeMismatch)
    );

    // Reject missing snapshot, different snapshot, or simultaneous versionid.
    let mut no_snap = bs_q.clone();
    no_snap.remove("snapshot");
    assert_eq!(
        Token::verify(
            &plain(&no_snap),
            &resource,
            &[KEY.to_vec()],
            &Keys::default()
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );
    let mut both = bs_q.clone();
    both.insert("versionid".into(), stamp.into());
    assert_eq!(
        Token::verify(&plain(&both), &resource, &[KEY.to_vec()], &Keys::default()).err(),
        Some(Error::AuthenticationFailed)
    );
    let mut other = bs_q;
    other.insert("snapshot".into(), "2029-01-02T00:00:00.0000000Z".into());
    assert!(Token::verify(&plain(&other), &resource, &[KEY.to_vec()], &Keys::default()).is_err());

    // Version SAS (`sr=bv`).
    let bv_signed = format!(
        "rx\n\n2030-01-01T00:00:00Z\n/blob/testaccount/box/a.txt\n\n\n\n2023-11-03\nbv\n{stamp}\n\n\n\n\n\n"
    );
    let bv_q = query(
        &[
            ("sv", "2023-11-03"),
            ("sr", "bv"),
            ("sp", "rx"),
            ("se", "2030-01-01T00:00:00Z"),
            ("versionid", stamp),
        ],
        &bv_signed,
    );
    let bv_token = Token::verify(&plain(&bv_q), &resource, &[KEY.to_vec()], &Keys::default())
        .unwrap()
        .unwrap();
    assert_eq!(bv_token.authorize(&ver_need, None, &conn), Ok(()));
    assert_eq!(
        bv_token.authorize(&std_need, None, &conn),
        Err(Error::ResourceTypeMismatch)
    );
    assert_eq!(
        bv_token.authorize(&snap_need, None, &conn),
        Err(Error::ResourceTypeMismatch)
    );
}

#[test]
fn user_bound_and_dynamic_request_delegation_sas_enforce_claims_and_bindings() {
    let keys = Keys::default();
    let (start, expiry) = (
        sas::parse_time("2029-01-01T00:00:00Z").unwrap(),
        sas::parse_time("2029-01-02T00:00:00Z").unwrap(),
    );
    let issued = keys
        .issue(
            &account(),
            &Principal::default(),
            (start, expiry),
            Some("user-tid".into()),
            start,
        )
        .unwrap();
    let resource = Resource {
        account: &account(),
        container: Some("box"),
        blob: Some("a.txt"),
    };
    let signed = format!(
        "r\n\n2029-01-01T12:00:00Z\n/blob/testaccount/box/a.txt\n{}\n{}\n2029-01-01T00:00:00Z\n2029-01-02T00:00:00Z\nb\n2023-11-03\n\n\n\nuser-tid\nuser-oid\n\n\n2026-04-06\nb\n\n\nfoo:123\n\n\nop:go\n\n\n\n\n",
        issued.oid, issued.tid
    );
    let mut q: Query = [
        ("sv", "2026-04-06"),
        ("sr", "b"),
        ("sp", "r"),
        ("se", "2029-01-01T12:00:00Z"),
        ("skoid", issued.oid.as_str()),
        ("sktid", issued.tid.as_str()),
        ("skt", "2029-01-01T00:00:00Z"),
        ("ske", "2029-01-02T00:00:00Z"),
        ("sks", "b"),
        ("skv", "2023-11-03"),
        ("skdutid", "user-tid"),
        ("sduoid", "user-oid"),
        ("srh", "foo"),
        ("srq", "op"),
        ("op", "go"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    q.insert("sig".into(), hmac(&issued.value, &signed));

    let mut headers = HeaderMap::new();
    headers.insert("foo", "123".parse().unwrap());
    let mut good_principal = Principal::default();
    good_principal.oid = Some("USER-OID".into());
    good_principal.tid = Some("USER-TID".into());
    let token = Token::verify(
        &VerifyRequest {
            query: &q,
            raw_query: None,
            headers: &headers,
            principal: Some(&good_principal),
        },
        &resource,
        &[],
        &keys,
    )
    .unwrap()
    .unwrap();
    assert_eq!(token.delegated_oid(), Some("user-oid"));
    assert!(token.is_custom_signed_query("op"));
    assert!(!token.is_custom_signed_query("comp"));

    // Missing principal, wrong oid, wrong tid, or tampered header -> AuthenticationFailed.
    assert_eq!(
        Token::verify(
            &VerifyRequest {
                query: &q,
                raw_query: None,
                headers: &headers,
                principal: None,
            },
            &resource,
            &[],
            &keys,
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );
    let mut wrong_oid = good_principal.clone();
    wrong_oid.oid = Some("other".into());
    assert_eq!(
        Token::verify(
            &VerifyRequest {
                query: &q,
                raw_query: None,
                headers: &headers,
                principal: Some(&wrong_oid),
            },
            &resource,
            &[],
            &keys,
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );
    let mut bad_headers = HeaderMap::new();
    bad_headers.insert("foo", "999".parse().unwrap());
    assert_eq!(
        Token::verify(
            &VerifyRequest {
                query: &q,
                raw_query: None,
                headers: &bad_headers,
                principal: Some(&good_principal),
            },
            &resource,
            &[],
            &keys,
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );

    // srh/srq rejected on sv < 2026-04-06.
    let mut old_sv = q;
    old_sv.insert("sv".into(), "2025-07-05".into());
    assert_eq!(
        Token::verify(
            &VerifyRequest {
                query: &old_sv,
                raw_query: None,
                headers: &headers,
                principal: Some(&good_principal),
            },
            &resource,
            &[],
            &keys,
        )
        .err(),
        Some(Error::AuthenticationFailed)
    );
}
