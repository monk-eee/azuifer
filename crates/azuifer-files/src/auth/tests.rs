use super::*;
use axum::http::HeaderValue;
use azuifer_core::delegation::{Issued, SignedService};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

const KEY: [u8; 32] = [7; 32];

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.insert(
            axum::http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

fn sign(message: &str) -> String {
    sign_with(&KEY, message)
}

fn sign_with(key: &[u8], message: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(message.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn request<'a>(
    account: &'a AccountName,
    keys: &'a [Vec<u8>],
    delegation: &'a delegation::Keys,
    method: &'a Method,
    path: &'a str,
    query: &'a Query,
    headers: &'a HeaderMap,
) -> Signed<'a> {
    Signed {
        account,
        keys,
        delegation,
        method,
        raw_path: path,
        query,
        headers,
        now: azuifer_core::sas::parse_time("2015-06-26T23:40:00Z").unwrap(),
        signing_time: azuifer_core::sas::parse_time("2015-06-26T23:40:00Z").unwrap(),
        https: false,
        principal: None,
        share: Some("music"),
        path: "intro.mp3",
        client_ip: None,
    }
}

fn request_with_query<'a>(request: Signed<'a>, query: &'a Query) -> Signed<'a> {
    Signed { query, ..request }
}

#[test]
fn shared_key_uses_the_documented_string_to_sign() {
    let account = AccountName::parse("myaccount").unwrap();
    let delegation = delegation::Keys::default();
    let headers = headers(&[
        ("x-ms-date", "Fri, 26 Jun 2015 23:39:12 GMT"),
        ("x-ms-version", "2015-02-21"),
    ]);
    let query = Query::parse(Some("restype=container&comp=metadata&timeout=20")).unwrap();
    let expected = "GET\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:Fri, 26 Jun 2015 23:39:12 GMT\n\
            x-ms-version:2015-02-21\n/myaccount/mycontainer\ncomp:metadata\nrestype:container\ntimeout:20";
    let actual = canonical(
        &account,
        &Method::GET,
        "/mycontainer",
        &query.joined(),
        &headers,
    )
    .unwrap();
    assert_eq!(actual, expected);
    let keys = vec![KEY.to_vec()];
    let mut signed = headers.clone();
    signed.insert(
        "authorization",
        HeaderValue::from_str(&format!("SharedKey myaccount:{}", sign(expected))).unwrap(),
    );
    let credentials = credentials(&signed, &query).unwrap();
    let method = Method::GET;
    let request = request(
        &account,
        &keys,
        &delegation,
        &method,
        "/mycontainer",
        &query,
        &signed,
    );
    assert!(verify_header(&credentials, &request).is_ok());
    let tampered = Query::parse(Some("restype=container&comp=acl&timeout=20")).unwrap();
    let request = request_with_query(request, &tampered);
    assert_eq!(
        verify_header(&credentials, &request),
        Err(Error::AuthenticationFailed)
    );
}

#[test]
fn multi_valued_query_parameters_are_sorted_and_comma_joined() {
    let query = Query::parse(Some("comp=list&include=snapshots&include=metadata")).unwrap();
    let account = AccountName::parse("myaccount").unwrap();
    let text = canonical(
        &account,
        &Method::GET,
        "/",
        &query.joined(),
        &HeaderMap::new(),
    )
    .unwrap();
    assert!(text.ends_with("/myaccount/\ncomp:list\ninclude:metadata,snapshots"));
}

#[test]
fn shared_key_lite_signs_only_comp_from_the_query() {
    let account = AccountName::parse("testaccount1").unwrap();
    let delegation = delegation::Keys::default();
    let headers = headers(&[
        ("content-type", "text/plain; charset=UTF-8"),
        ("x-ms-date", "Sun, 20 Sep 2009 20:36:40 GMT"),
        ("x-ms-meta-m1", "v1"),
        ("x-ms-meta-m2", "v2"),
    ]);
    let query = Query::parse(Some("comp=metadata&timeout=30")).unwrap();
    let keys = vec![KEY.to_vec()];
    let method = Method::PUT;
    let request = Signed {
        signing_time: azuifer_core::sas::parse_time("2009-09-20T20:40:00Z").unwrap(),
        ..request(
            &account,
            &keys,
            &delegation,
            &method,
            "/mycontainer/hello.txt",
            &query,
            &headers,
        )
    };
    let expected = "PUT\n\ntext/plain; charset=UTF-8\n\nx-ms-date:Sun, 20 Sep 2009 20:36:40 GMT\n\
            x-ms-meta-m1:v1\nx-ms-meta-m2:v2\n/testaccount1/mycontainer/hello.txt?comp=metadata";
    assert_eq!(lite_string(&request).unwrap(), expected);
    let mut signed = headers.clone();
    signed.insert(
        "authorization",
        HeaderValue::from_str(&format!("SharedKeyLite testaccount1:{}", sign(expected))).unwrap(),
    );
    let credentials = credentials(&signed, &query).unwrap();
    let request = Signed {
        headers: &signed,
        ..request
    };
    assert!(verify_header(&credentials, &request).is_ok());
}

#[test]
fn clock_skew_beyond_fifteen_minutes_is_rejected() {
    let account = AccountName::parse("myaccount").unwrap();
    let delegation = delegation::Keys::default();
    let headers = headers(&[("x-ms-date", "Fri, 26 Jun 2015 23:00:00 GMT")]);
    let query = Query::parse(None).unwrap();
    let keys = vec![KEY.to_vec()];
    let method = Method::GET;
    let request = request(&account, &keys, &delegation, &method, "/", &query, &headers);
    let credentials = Credentials::SharedKey {
        account: "myaccount".into(),
        signature: String::new(),
    };
    assert_eq!(
        verify_header(&credentials, &request),
        Err(Error::AuthenticationFailed)
    );
}

#[test]
fn missing_and_unknown_authorization_are_distinguished() {
    let query = Query::parse(None).unwrap();
    assert_eq!(
        credentials(&HeaderMap::new(), &query).err(),
        Some(Error::NoAuthenticationInformation)
    );
    let bearer = headers(&[("authorization", "Bearer token")]);
    assert!(matches!(
        credentials(&bearer, &query),
        Ok(Credentials::Bearer(token)) if token == "token"
    ));
    let empty = headers(&[("authorization", "Bearer ")]);
    assert_eq!(
        credentials(&empty, &query).err(),
        Some(Error::InvalidAuthenticationInfo)
    );
    let unknown = headers(&[("authorization", "Digest x")]);
    assert_eq!(
        credentials(&unknown, &query).err(),
        Some(Error::AuthenticationFailed)
    );
}

fn service_sas_query(signature: &str) -> String {
    format!(
        "sv=2023-11-03&sr=f&sp=r&se=2030-01-01T00:00:00Z&sig={}",
        percent_encoding::utf8_percent_encode(signature, percent_encoding::NON_ALPHANUMERIC)
    )
}

#[test]
fn service_sas_for_a_file_signs_the_documented_string() {
    let account = AccountName::parse("myaccount").unwrap();
    let delegation = delegation::Keys::default();
    let expected =
        "r\n\n2030-01-01T00:00:00Z\n/file/myaccount/music/intro.mp3\n\n\n\n2023-11-03\n\n\n\n\n";
    let query = Query::parse(Some(&service_sas_query(&sign(expected)))).unwrap();
    let keys = vec![KEY.to_vec()];
    let headers = HeaderMap::new();
    let method = Method::GET;
    let request = request(
        &account,
        &keys,
        &delegation,
        &method,
        "/music/intro.mp3",
        &query,
        &headers,
    );
    let grant = verify_sas(&request, None).unwrap();
    let read_file = Needs {
        level: Level::File,
        resource_types: "o",
        account_permissions: "r",
        service_permissions: "r",
    };
    assert!(grant.authorize(&read_file).is_ok());
    let write_file = Needs {
        account_permissions: "w",
        service_permissions: "w",
        ..read_file
    };
    assert_eq!(
        grant.authorize(&write_file),
        Err(Error::AuthorizationPermissionMismatch)
    );
    let directory = Needs {
        level: Level::Directory,
        ..read_file
    };
    assert_eq!(
        grant.authorize(&directory),
        Err(Error::AuthorizationPermissionMismatch)
    );
}

#[test]
fn sas_for_another_resource_or_after_expiry_fails() {
    let account = AccountName::parse("myaccount").unwrap();
    let delegation = delegation::Keys::default();
    let expected =
        "r\n\n2030-01-01T00:00:00Z\n/file/myaccount/music/other.mp3\n\n\n\n2023-11-03\n\n\n\n\n";
    let query = Query::parse(Some(&service_sas_query(&sign(expected)))).unwrap();
    let keys = vec![KEY.to_vec()];
    let headers = HeaderMap::new();
    let method = Method::GET;
    let request = request(
        &account,
        &keys,
        &delegation,
        &method,
        "/music/intro.mp3",
        &query,
        &headers,
    );
    assert_eq!(
        verify_sas(&request, None).err(),
        Some(Error::AuthenticationFailed)
    );

    let expected =
        "r\n\n2015-01-01T00:00:00Z\n/file/myaccount/music/intro.mp3\n\n\n\n2023-11-03\n\n\n\n\n";
    let query = Query::parse(Some(&format!(
        "sv=2023-11-03&sr=f&sp=r&se=2015-01-01T00:00:00Z&sig={}",
        percent_encoding::utf8_percent_encode(&sign(expected), percent_encoding::NON_ALPHANUMERIC)
    )))
    .unwrap();
    let request = request_with_query(request, &query);
    assert_eq!(
        verify_sas(&request, None).err(),
        Some(Error::AuthenticationFailed)
    );
}

#[test]
fn account_sas_includes_the_encryption_scope_line_from_2020_12_06() {
    let account = AccountName::parse("myaccount").unwrap();
    let delegation = delegation::Keys::default();
    let expected = "myaccount\nrwdlc\nf\nsco\n\n2030-01-01T00:00:00Z\n\n\n2023-11-03\n\n";
    let query = Query::parse(Some(&format!(
        "sv=2023-11-03&ss=f&srt=sco&sp=rwdlc&se=2030-01-01T00:00:00Z&sig={}",
        percent_encoding::utf8_percent_encode(&sign(expected), percent_encoding::NON_ALPHANUMERIC)
    )))
    .unwrap();
    let keys = vec![KEY.to_vec()];
    let headers = HeaderMap::new();
    let method = Method::GET;
    let request = request(&account, &keys, &delegation, &method, "/", &query, &headers);
    let grant = verify_sas(&request, None).unwrap();
    let list_shares = Needs {
        level: Level::Account,
        resource_types: "s",
        account_permissions: "l",
        service_permissions: "",
    };
    assert!(grant.authorize(&list_shares).is_ok());
}

#[test]
fn account_sas_needs_the_file_service_and_resource_type() {
    let grant = SasGrant {
        kind: Kind::Account {
            services: "b".into(),
            types: "o".into(),
        },
        permissions: "rwdlc".into(),
        overrides: Overrides::default(),
    };
    let needs = Needs {
        level: Level::File,
        resource_types: "o",
        account_permissions: "r",
        service_permissions: "r",
    };
    assert_eq!(
        grant.authorize(&needs),
        Err(Error::AuthorizationPermissionMismatch)
    );
    let files = SasGrant {
        kind: Kind::Account {
            services: "f".into(),
            types: "s".into(),
        },
        ..grant
    };
    assert_eq!(
        files.authorize(&needs),
        Err(Error::AuthorizationPermissionMismatch)
    );
}

#[test]
fn an_account_sas_never_covers_a_share_access_policy() {
    use crate::request::Operation;
    let grant = SasGrant {
        kind: Kind::Account {
            services: "f".into(),
            types: "sco".into(),
        },
        permissions: "rwdlc".into(),
        overrides: Overrides::default(),
    };
    for operation in [Operation::GetShareAcl, Operation::SetShareAcl] {
        assert_eq!(
            grant.authorize(&operation.needs()),
            Err(Error::AuthorizationFailure),
            "{operation:?}"
        );
    }
    assert!(
        grant
            .authorize(&Operation::GetShareProperties.needs())
            .is_ok()
    );
}

#[test]
fn stored_access_policy_supplies_missing_fields() {
    let account = AccountName::parse("myaccount").unwrap();
    let delegation = delegation::Keys::default();
    let expected = "\n\n\n/file/myaccount/music\npolicy1\n\n\n2023-11-03\n\n\n\n\n";
    let query = Query::parse(Some(&format!(
        "sv=2023-11-03&sr=s&si=policy1&sig={}",
        percent_encoding::utf8_percent_encode(&sign(expected), percent_encoding::NON_ALPHANUMERIC)
    )))
    .unwrap();
    let keys = vec![KEY.to_vec()];
    let headers = HeaderMap::new();
    let method = Method::GET;
    let request = request(
        &account,
        &keys,
        &delegation,
        &method,
        "/music",
        &query,
        &headers,
    );
    assert_eq!(
        verify_sas(&request, None).err(),
        Some(Error::SasIdentifierNotFound)
    );
    let policy = AccessPolicy {
        id: "policy1".into(),
        start: None,
        expiry: Some("2030-01-01T00:00:00Z".into()),
        permission: Some("r".into()),
    };
    let grant = verify_sas(&request, Some(&policy)).unwrap();
    let list = Needs {
        level: Level::Directory,
        resource_types: "o",
        account_permissions: "l",
        service_permissions: "l",
    };
    assert_eq!(
        grant.authorize(&list),
        Err(Error::AuthorizationPermissionMismatch)
    );
}

#[test]
fn response_overrides_are_collected() {
    let account = AccountName::parse("myaccount").unwrap();
    let delegation = delegation::Keys::default();
    let expected = "r\n\n2030-01-01T00:00:00Z\n/file/myaccount/music/intro.mp3\n\n\n\n2023-11-03\n\ninline\n\n\ntext/plain";
    let query = Query::parse(Some(&format!(
        "sv=2023-11-03&sr=f&sp=r&se=2030-01-01T00:00:00Z&rscd=inline&rsct=text%2Fplain&sig={}",
        percent_encoding::utf8_percent_encode(&sign(expected), percent_encoding::NON_ALPHANUMERIC)
    )))
    .unwrap();
    let keys = vec![KEY.to_vec()];
    let headers = HeaderMap::new();
    let method = Method::GET;
    let request = request(
        &account,
        &keys,
        &delegation,
        &method,
        "/music/intro.mp3",
        &query,
        &headers,
    );
    let grant = verify_sas(&request, None).unwrap();
    assert_eq!(
        grant.overrides.0,
        [
            ("content-disposition", "inline".to_owned()),
            ("content-type", "text/plain".to_owned())
        ]
    );
}

#[test]
fn user_delegation_sas_verifies_file_share_overrides_and_rejects_cross_service() {
    let account = AccountName::parse("myaccount").unwrap();
    let delegation = delegation::Keys::default();
    let now = azuifer_core::sas::parse_time("2025-06-01T00:00:00Z").unwrap();
    let start_iso = "2025-05-31T23:59:00Z";
    let expiry_iso = "2025-06-01T01:00:00Z";
    let mut principal = Principal::default();
    principal.oid = Some("oid-file".into());
    principal.tid = Some("tid-file".into());
    let issued: Issued = delegation
        .issue_for(
            &account,
            SignedService::File,
            &principal,
            (
                azuifer_core::sas::parse_time(start_iso).unwrap(),
                azuifer_core::sas::parse_time(expiry_iso).unwrap(),
            ),
            None,
            now,
        )
        .unwrap();
    let raw_query = format!(
        "sv=2025-07-05&sr=f&sp=r&st={start_iso}&se={expiry_iso}&skoid={}&sktid={}&skt={start_iso}&ske={expiry_iso}&sks=f&skv=2025-07-05&rsct=text%2Fplain",
        issued.oid, issued.tid
    );
    let parsed = Query::parse(Some(&format!("{raw_query}&sig=placeholder"))).unwrap();
    let sas = Sas::from_query(&parsed.joined()).unwrap().unwrap();
    let to_sign = delegation::file_string_to_sign(&sas, "/file/myaccount/music/intro.mp3");
    let sig = sign_with(&issued.value, &to_sign);
    let signed_query = Query::parse(Some(&format!(
        "{raw_query}&sig={}",
        percent_encoding::utf8_percent_encode(&sig, percent_encoding::NON_ALPHANUMERIC)
    )))
    .unwrap();
    let keys = vec![KEY.to_vec()];
    let headers = HeaderMap::new();
    let method = Method::GET;
    let req = Signed {
        now,
        ..request(
            &account,
            &keys,
            &delegation,
            &method,
            "/music/intro.mp3",
            &signed_query,
            &headers,
        )
    };
    let grant = verify_sas(&req, None).unwrap();
    assert_eq!(
        grant.overrides.0,
        [("content-type", "text/plain".to_owned())]
    );
    let read_file = Needs {
        level: Level::File,
        resource_types: "o",
        account_permissions: "r",
        service_permissions: "r",
    };
    assert!(grant.authorize(&read_file).is_ok());

    let wrong_service_query = Query::parse(Some(&format!(
        "{}&sig={}",
        raw_query.replace("sks=f", "sks=b"),
        percent_encoding::utf8_percent_encode(&sig, percent_encoding::NON_ALPHANUMERIC)
    )))
    .unwrap();
    assert_eq!(
        verify_sas(&request_with_query(req, &wrong_service_query), None).err(),
        Some(Error::SasKeyTargetService)
    );
}
