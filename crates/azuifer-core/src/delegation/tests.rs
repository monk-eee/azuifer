use super::*;
use crate::auth::Query;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::Sha256;

fn at(text: &str) -> SystemTime {
    sas::parse_time(text).unwrap()
}

fn sign(key: &[u8], message: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(message.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn sas_with(version: &str) -> Sas {
    let mut query: Query = [
        ("sp", "racwd"),
        ("st", "2023-05-24T01:13:55Z"),
        ("se", "2023-05-24T09:13:55Z"),
        ("skoid", "oid"),
        ("sktid", "tid"),
        ("skt", "2023-05-24T01:13:55Z"),
        ("ske", "2023-05-25T01:13:55Z"),
        ("sks", "b"),
        ("skv", "2022-11-02"),
        ("saoid", "ao"),
        ("suoid", "uo"),
        ("scid", "cid"),
        ("sip", "198.51.100.10-198.51.100.20"),
        ("spr", "https"),
        ("sr", "b"),
        ("ses", "scope"),
        ("rscc", "cc"),
        ("rscd", "cd"),
        ("rsce", "ce"),
        ("rscl", "cl"),
        ("rsct", "ct"),
        ("sig", "x"),
    ]
    .iter()
    .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
    .collect();
    query.insert("sv".into(), version.into());
    Sas::from_query(&query).unwrap().unwrap()
}

#[test]
fn the_string_to_sign_follows_the_documented_layout_for_each_signed_version() {
    let head = "racwd\n2023-05-24T01:13:55Z\n2023-05-24T09:13:55Z\n/blob/acct/c/b\noid\ntid\n2023-05-24T01:13:55Z\n2023-05-25T01:13:55Z\nb\n2022-11-02\nao\nuo\ncid";
    let tail = "198.51.100.10-198.51.100.20\nhttps";
    let sign = |version| string_to_sign(&sas_with(version), "/blob/acct/c/b", "SNAP", "", "");
    assert_eq!(
        sign("2023-11-03"),
        format!("{head}\n{tail}\n2023-11-03\nb\nSNAP\nscope\ncc\ncd\nce\ncl\nct")
    );
    assert_eq!(
        sign("2020-12-06"),
        format!("{head}\n{tail}\n2020-12-06\nb\nSNAP\nscope\ncc\ncd\nce\ncl\nct")
    );
    assert_eq!(
        sign("2020-02-10"),
        format!("{head}\n{tail}\n2020-02-10\nb\nSNAP\ncc\ncd\nce\ncl\nct")
    );
    assert_eq!(
        sign("2018-11-09"),
        format!("{head}\n{tail}\n2018-11-09\nb\ncc\ncd\nce\ncl\nct")
    );
    assert_eq!(
        sign("2025-07-05"),
        format!("{head}\n\n\n{tail}\n2025-07-05\nb\nSNAP\nscope\ncc\ncd\nce\ncl\nct")
    );
    assert_eq!(
        sign("2026-10-06"),
        format!("{head}\n\n\n{tail}\n2026-10-06\nb\nSNAP\nscope\n\n\ncc\ncd\nce\ncl\nct")
    );
}

#[test]
fn queue_table_and_file_strings_to_sign_match_learn_2025_07_05_layouts() {
    let query: Query = [
        ("sp", "raup"),
        ("st", "2025-07-05T00:00:00Z"),
        ("se", "2025-07-06T00:00:00Z"),
        ("skoid", "oid-1"),
        ("sktid", "tid-1"),
        ("skt", "2025-07-05T00:00:00Z"),
        ("ske", "2025-07-07T00:00:00Z"),
        ("sks", "q"),
        ("skv", "2025-07-05"),
        ("skdutid", "dtid"),
        ("sduoid", "doid"),
        ("sip", "127.0.0.1"),
        ("spr", "https"),
        ("sv", "2025-07-05"),
        ("spk", "p1"),
        ("srk", "r1"),
        ("epk", "p9"),
        ("erk", "r9"),
        ("sr", "f"),
        ("rscc", "no-cache"),
        ("rscd", "inline"),
        ("rsce", "gzip"),
        ("rscl", "en"),
        ("rsct", "text/plain"),
        ("sig", "x"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    let sas = Sas::from_query(&query).unwrap().unwrap();

    assert_eq!(
        queue_string_to_sign(&sas, "/queue/acct/jobs"),
        "raup\n2025-07-05T00:00:00Z\n2025-07-06T00:00:00Z\n/queue/acct/jobs\noid-1\ntid-1\n2025-07-05T00:00:00Z\n2025-07-07T00:00:00Z\nq\n2025-07-05\ndtid\ndoid\n127.0.0.1\nhttps\n2025-07-05"
    );
    assert_eq!(
        table_string_to_sign(&sas, "/table/acct/items"),
        "raup\n2025-07-05T00:00:00Z\n2025-07-06T00:00:00Z\n/table/acct/items\noid-1\ntid-1\n2025-07-05T00:00:00Z\n2025-07-07T00:00:00Z\nq\n2025-07-05\ndtid\ndoid\n127.0.0.1\nhttps\n2025-07-05\np1\nr1\np9\nr9"
    );
    // FileREST excludes `sr` from the string-to-sign (verified in Learn and Python SDK).
    assert_eq!(
        file_string_to_sign(&sas, "/file/acct/share/doc.txt"),
        "raup\n2025-07-05T00:00:00Z\n2025-07-06T00:00:00Z\n/file/acct/share/doc.txt\noid-1\ntid-1\n2025-07-05T00:00:00Z\n2025-07-07T00:00:00Z\nq\n2025-07-05\ndtid\ndoid\n127.0.0.1\nhttps\n2025-07-05\nno-cache\ninline\ngzip\nen\ntext/plain"
    );
}

#[test]
fn verify_delegated_sas_enforces_service_isolation_expiry_ip_protocol_and_forged_sks() {
    let keys = Keys::default();
    let account = AccountName::parse("acct").unwrap();
    let start = at("2029-01-01T00:00:00Z");
    let expiry = at("2029-01-02T00:00:00Z");
    let now = at("2029-01-01T12:00:00Z");
    let q_key = keys
        .issue_for(
            &account,
            SignedService::Queue,
            &Principal::default(),
            (start, expiry),
            None,
            start,
        )
        .unwrap();

    let mut q: Query = [
        ("sp", "r"),
        ("st", "2029-01-01T00:00:00Z"),
        ("se", "2029-01-03T00:00:00Z"),
        ("skoid", ZERO_GUID),
        ("sktid", ZERO_GUID),
        ("skt", "2029-01-01T00:00:00Z"),
        ("ske", "2029-01-02T00:00:00Z"),
        ("sks", "q"),
        ("skv", "2025-07-05"),
        ("sip", "127.0.0.1"),
        ("spr", "https"),
        ("sv", "2025-07-05"),
        ("sig", "placeholder"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    let probe = Sas::from_query(&q).unwrap().unwrap();
    q.insert(
        "sig".into(),
        sign(
            &q_key.value,
            &queue_string_to_sign(&probe, "/queue/acct/q1"),
        ),
    );
    let sas = Sas::from_query(&q).unwrap().unwrap();

    let check = |service, now_time, https, ip: Option<&str>| {
        verify_delegated_sas(
            &keys,
            &sas,
            &DelegatedCheck {
                account: &account,
                service,
                canonical: "/queue/acct/q1",
                principal: None,
                now: now_time,
                https,
                client_ip: ip.map(|text| text.parse().unwrap()),
            },
        )
    };
    assert_eq!(
        check(SignedService::Queue, now, true, Some("127.0.0.1")),
        Ok(())
    );
    // Replaying sks=q against Table or File returns AuthorizationServiceMismatch.
    assert_eq!(
        check(SignedService::Table, now, true, Some("127.0.0.1")),
        Err(Error::ServiceMismatch)
    );
    assert_eq!(
        check(SignedService::File, now, true, Some("127.0.0.1")),
        Err(Error::ServiceMismatch)
    );
    // Key expired (2029-01-02T00:00:00Z) even while SAS se (2029-01-03) is still ahead.
    assert_eq!(
        check(
            SignedService::Queue,
            at("2029-01-02T01:00:00Z"),
            true,
            Some("127.0.0.1")
        ),
        Err(Error::AuthenticationFailed)
    );
    // Protocol and IP enforcement.
    assert_eq!(
        check(SignedService::Queue, now, false, Some("127.0.0.1")),
        Err(Error::ProtocolMismatch)
    );
    assert_eq!(
        check(SignedService::Queue, now, true, Some("203.0.113.5")),
        Err(Error::SourceIpMismatch)
    );

    // Forging sks=f with a Queue-issued key fails key lookup (AuthenticationFailed).
    let mut forged = q.clone();
    forged.insert("sks".into(), "f".into());
    let forged_probe = Sas::from_query(&forged).unwrap().unwrap();
    forged.insert(
        "sig".into(),
        sign(
            &q_key.value,
            &file_string_to_sign(&forged_probe, "/file/acct/share"),
        ),
    );
    let forged_sas = Sas::from_query(&forged).unwrap().unwrap();
    assert_eq!(
        verify_delegated_sas(
            &keys,
            &forged_sas,
            &DelegatedCheck {
                account: &account,
                service: SignedService::File,
                canonical: "/file/acct/share",
                principal: None,
                now,
                https: true,
                client_ip: Some("127.0.0.1".parse().unwrap()),
            },
        ),
        Err(Error::AuthenticationFailed)
    );

    // Stored access policy `si` is refused on a user-delegation SAS.
    let mut with_si = q;
    with_si.insert("si".into(), "pol1".into());
    let si_sas = Sas::from_query(&with_si).unwrap().unwrap();
    assert_eq!(
        verify_delegated_sas(
            &keys,
            &si_sas,
            &DelegatedCheck {
                account: &account,
                service: SignedService::Queue,
                canonical: "/queue/acct/q1",
                principal: None,
                now,
                https: true,
                client_ip: Some("127.0.0.1".parse().unwrap()),
            },
        ),
        Err(Error::AuthenticationFailed)
    );
}

#[test]
fn key_info_defaults_the_start_and_bounds_the_lifetime() {
    let now = at("2029-01-01T10:00:00.750Z");
    let parse = |text: &str| parse_key_info(text.as_bytes()).unwrap();
    let default = parse("<KeyInfo><Expiry>2029-01-02T00:00:00Z</Expiry></KeyInfo>");
    let (start, expiry) = parse_window(&default, now).unwrap();
    assert_eq!(sas::format_time(start), "2029-01-01T10:00:00Z");
    assert_eq!(sas::format_time(expiry), "2029-01-02T00:00:00Z");
    let explicit = parse(
        "<KeyInfo><Start>2029-01-01T09:00:00Z</Start><Expiry>2029-01-08T09:00:00Z</Expiry></KeyInfo>",
    );
    assert!(
        parse_window(&explicit, now).is_ok(),
        "exactly seven days is allowed"
    );
    let long = parse(
        "<KeyInfo><Start>2029-01-01T09:00:00Z</Start><Expiry>2029-01-08T09:00:01Z</Expiry></KeyInfo>",
    );
    assert_eq!(parse_window(&long, now).err(), Some(WindowError::TooLong));
    let backwards = parse(
        "<KeyInfo><Start>2029-01-01T11:00:00Z</Start><Expiry>2029-01-01T10:30:00Z</Expiry></KeyInfo>",
    );
    assert_eq!(
        parse_window(&backwards, now).err(),
        Some(WindowError::NodeValue(
            WindowField::Start,
            "2029-01-01T11:00:00Z"
        ))
    );
    let expired = parse(
        "<KeyInfo><Start>2028-01-01T00:00:00Z</Start><Expiry>2028-01-02T00:00:00Z</Expiry></KeyInfo>",
    );
    assert_eq!(
        parse_window(&expired, now).err(),
        Some(WindowError::NodeValue(
            WindowField::Expiry,
            "2028-01-02T00:00:00Z"
        ))
    );
    let missing_expiry = parse("<KeyInfo><Start>2029-01-01T10:00:00Z</Start></KeyInfo>");
    assert_eq!(
        parse_window(&missing_expiry, now).err(),
        Some(WindowError::NodeValue(WindowField::Expiry, ""))
    );
    let invalid_expiry = parse("<KeyInfo><Expiry>tomorrow</Expiry></KeyInfo>");
    assert_eq!(
        parse_window(&invalid_expiry, now).err(),
        Some(WindowError::NodeValue(WindowField::Expiry, "tomorrow"))
    );
    assert_eq!(
        parse_key_info(b"<Other><Expiry>2029-01-02T00:00:00Z</Expiry></Other>").err(),
        Some(Error::InvalidXml)
    );
}

#[test]
fn an_issued_key_is_found_only_by_its_exact_identity_and_expired_keys_are_dropped() {
    let keys = Keys::default();
    let account = AccountName::parse("acct").unwrap();
    let principal = Principal::default();
    let (start, expiry) = (at("2029-01-01T00:00:00Z"), at("2029-01-02T00:00:00Z"));
    let issued = keys
        .issue(&account, &principal, (start, expiry), None, start)
        .unwrap();
    assert_eq!(
        (issued.oid.as_str(), issued.tid.as_str()),
        (ZERO_GUID, ZERO_GUID)
    );
    let named = |skoid: &str, skt: &str| {
        let query: Query = [
            ("skoid", skoid),
            ("sktid", ZERO_GUID),
            ("skt", skt),
            ("ske", "2029-01-02T00:00:00Z"),
            ("sig", "x"),
        ]
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
        Sas::from_query(&query).unwrap().unwrap()
    };
    let found = keys
        .find(&account, &named(ZERO_GUID, "2029-01-01T00:00:00Z"))
        .unwrap();
    assert_eq!(found.value, issued.value);
    assert_eq!((found.start, found.expiry), (start, expiry));
    assert!(
        keys.find_for(
            &account,
            SignedService::Queue,
            &named(ZERO_GUID, "2029-01-01T00:00:00Z")
        )
        .is_err(),
        "Blob key must never match Queue lookup"
    );
    assert!(
        keys.find(&account, &named("other", "2029-01-01T00:00:00Z"))
            .is_err()
    );
    assert!(
        keys.find(&account, &named(ZERO_GUID, "2029-01-01T00:00:01Z"))
            .is_err()
    );
    let other = AccountName::parse("other").unwrap();
    assert!(
        keys.find(&other, &named(ZERO_GUID, "2029-01-01T00:00:00Z"))
            .is_err()
    );
    // A SAS names its key only by account, service, principal, window and delegated tenant,
    // so a second request for the same identity must hand back the key the first one got:
    // otherwise a SAS signed with the second key never verifies.
    let second = keys
        .issue(&account, &principal, (start, expiry), None, start)
        .unwrap();
    assert_eq!(issued.value, second.value, "one identity, one key");
    let queue = keys
        .issue_for(
            &account,
            SignedService::Queue,
            &principal,
            (start, expiry),
            None,
            start,
        )
        .unwrap();
    assert_ne!(issued.value, queue.value, "each service has its own key");
    let found = keys.find_for(
        &account,
        SignedService::Queue,
        &named(ZERO_GUID, "2029-01-01T00:00:00Z"),
    );
    assert_eq!(found, Ok((queue.value.to_vec(), (start, expiry))));
    let later = keys
        .issue(
            &account,
            &principal,
            (start, expiry + Duration::from_secs(1)),
            None,
            start,
        )
        .unwrap();
    assert_ne!(issued.value, later.value, "another window is another key");
    keys.issue(&account, &principal, (expiry, expiry), None, expiry)
        .unwrap();
    assert!(
        keys.find(&account, &named(ZERO_GUID, "2029-01-01T00:00:00Z"))
            .is_err()
    );
}

#[test]
fn delegated_user_tid_and_srh_srq_canonicalization_follow_sdk_rules() {
    let now = at("2029-01-01T10:00:00Z");
    let root = parse_key_info(
        b"<KeyInfo><Expiry>2029-01-02T00:00:00Z</Expiry><DelegatedUserTid>tenant-2</DelegatedUserTid></KeyInfo>",
    )
    .unwrap();
    let (_, tid) = parse_key_request(&root, now).unwrap();
    assert_eq!(tid.as_deref(), Some("tenant-2"));

    let empty_tid = parse_key_info(
        b"<KeyInfo><Expiry>2029-01-02T00:00:00Z</Expiry><DelegatedUserTid>  </DelegatedUserTid></KeyInfo>",
    )
    .unwrap();
    assert_eq!(
        parse_key_request(&empty_tid, now).err(),
        Some(WindowError::NodeValue(WindowField::DelegatedUserTid, ""))
    );

    let keys = Keys::default();
    let account = AccountName::parse("acct").unwrap();
    let (start, expiry) = (at("2029-01-01T00:00:00Z"), at("2029-01-02T00:00:00Z"));
    let issued = keys
        .issue(
            &account,
            &Principal::default(),
            (start, expiry),
            Some("TENANT-2".into()),
            start,
        )
        .unwrap();
    let make_sas = |skdutid: Option<&str>| {
        let mut query: Query = [
            ("skoid", ZERO_GUID),
            ("sktid", ZERO_GUID),
            ("skt", "2029-01-01T00:00:00Z"),
            ("ske", "2029-01-02T00:00:00Z"),
            ("sig", "x"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        if let Some(tid) = skdutid {
            query.insert("skdutid".into(), tid.into());
        }
        Sas::from_query(&query).unwrap().unwrap()
    };
    let found = keys.find(&account, &make_sas(Some("tenant-2"))).unwrap();
    assert_eq!(found.value, issued.value);
    assert_eq!((found.start, found.expiry), (start, expiry));
    assert!(keys.find(&account, &make_sas(None)).is_err());
    assert!(keys.find(&account, &make_sas(Some("other"))).is_err());

    let raw = "sv=2026-04-06&srh=foo,bar&srq=day%2Cid,op&day%2Cid=mon123&op=read&sig=x";
    let query: Query = [
        ("sv", "2026-04-06"),
        ("srh", "foo,bar"),
        ("srq", "day,id,op"),
        ("day,id", "mon123"),
        ("op", "read"),
        ("sig", "x"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect();
    let sas = Sas::from_query(&query).unwrap().unwrap();
    let mut headers = HeaderMap::new();
    headers.append("foo", "123".parse().unwrap());
    headers.append("bar", "456".parse().unwrap());
    headers.append("foo", "789".parse().unwrap());
    let bound = canonicalize_request_bindings(&sas, &query, Some(raw), &headers).unwrap();
    assert_eq!(bound.headers, "foo:123,789\nbar:456\n");
    assert_eq!(bound.query, "\nday,id:mon123\nop:read");
    assert_eq!(bound.signed_query_names, ["day,id", "op"]);

    assert!(parse_key_list("").is_err());
    assert!(parse_key_list("foo,").is_err());
    assert!(parse_key_list("foo,FOO").is_err());
    assert!(parse_key_list("bad%0Akey").is_err());
}
