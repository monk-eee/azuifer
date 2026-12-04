use super::*;
use crate::hostile_sweep as hostile;

fn secs(value: &str) -> u64 {
    parse_time(value)
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[test]
fn parses_every_sas_time_form() {
    assert_eq!(secs("1970-01-01"), 0);
    assert_eq!(secs("2023-11-03T12:30Z"), 1_699_014_600);
    assert_eq!(secs("2023-11-03T12:30:15Z"), 1_699_014_615);
    assert_eq!(secs("2024-02-29T00:00:00.123Z"), 1_709_164_800);
    assert!(parse_time("2023-11-03T12:30:15").is_err());
    assert!(parse_time("2023-13-01").is_err());
    assert!(parse_time("garbage").is_err());
}

#[test]
fn sas_dates_only_admit_century_leap_days_in_years_divisible_by_400() {
    assert_eq!(secs("2000-02-29") + 86_400, secs("2000-03-01"));
    assert_eq!(parse_time("2100-02-29"), Err(Error::AuthenticationFailed));
}

#[test]
fn formats_whole_seconds_and_round_trips() {
    let time = |seconds| UNIX_EPOCH + Duration::from_secs(seconds);
    assert_eq!(format_time(time(0)), "1970-01-01T00:00:00Z");
    assert_eq!(format_time(time(1_699_014_615)), "2023-11-03T12:30:15Z");
    assert_eq!(format_time(time(1_709_164_800)), "2024-02-29T00:00:00Z");
    for seconds in [0, 86_399, 1_699_014_615, 4_102_444_800] {
        assert_eq!(
            parse_time(&format_time(time(seconds))).unwrap(),
            time(seconds)
        );
    }
}

#[test]
fn window_is_enforced_and_unsigned_queries_are_not_sas() {
    let query = Query::from([
        ("se".into(), "2030-01-01T00:00:00Z".into()),
        ("st".into(), "2029-01-01T00:00:00Z".into()),
        ("sp".into(), "rw".into()),
        ("sig".into(), "x".into()),
    ]);
    let sas = Sas::from_query(&query).unwrap().unwrap();
    let window = |now| check_window(sas.start(), sas.expiry(), parse_time(now).unwrap());
    assert!(window("2028-06-01").is_err());
    assert!(window("2029-06-01").is_ok());
    assert!(window("2030-06-01").is_err());
    assert!(check_window(None, None, parse_time("2029-06-01").unwrap()).is_err());
    assert!(Sas::from_query(&Query::new()).unwrap().is_none());
}

#[test]
fn window_enforces_exact_millisecond_start_and_expiry_boundaries() {
    let start = parse_time("2029-01-01T00:00:00.000Z").unwrap();
    let expiry = parse_time("2029-01-01T00:00:05.000Z").unwrap();
    let clock = crate::clock::Clock::fixed(start - Duration::from_millis(1));
    assert!(
        check_window(Some(start), Some(expiry), clock.now()).is_err(),
        "1 ms before start must be rejected"
    );
    clock.advance(Duration::from_millis(1));
    assert!(
        check_window(Some(start), Some(expiry), clock.now()).is_ok(),
        "exact start must be accepted"
    );
    clock.advance(Duration::from_millis(4_999));
    assert!(
        check_window(Some(start), Some(expiry), clock.now()).is_ok(),
        "1 ms before expiry must be accepted"
    );
    clock.advance(Duration::from_millis(1));
    assert!(
        check_window(Some(start), Some(expiry), clock.now()).is_err(),
        "exact expiry must be rejected"
    );
}

#[test]
fn hostile_times_are_refused_and_hostile_text_never_panics() {
    for bad in [
        "2023-11-03T-9223372036854775808:00Z",
        "2023-11-03T-1:00Z",
        "2023-11-03T+1:00Z",
        "2023-11-03T12:-5Z",
        "2023-11-03T12:30:+5Z",
        "2023-11-03T1:30Z",
        "2023-11-03T12:3Z",
        "2023-11-03T12:30:5Z",
        "2023-11-03T12:30:15.Z",
        "2023-11-03T24:00Z",
        "2023-02-31",
        "2023-02-29",
        "2023-04-31",
        "2023-00-10",
        "0000-01-01",
        "2023-11-03T12:30:15.1234567890123456789012345678901234567890Z",
        "+023-11-03",
        "2023-11-03TZ",
        "T12:30Z",
    ] {
        assert!(parse_time(bad).is_err(), "{bad}");
    }
    assert!(parse_time("2024-02-29").is_ok(), "a leap day is a day");
    for text in hostile::variants("2023-11-03T12:30:15.123Z") {
        if let Ok(time) = parse_time(&text) {
            let seconds = time.duration_since(UNIX_EPOCH).unwrap().as_secs();
            assert_eq!(secs(&format_time(time)), seconds, "{text:?}");
        }
    }
}

#[test]
fn check_ip_enforces_single_ranges_ipv6_canonicalization_and_malformed_inputs() {
    let ip = |text: &str| Some(text.parse::<IpAddr>().unwrap());

    assert_eq!(check_ip("", ip("127.0.0.1")), Ok(()));
    assert_eq!(check_ip("127.0.0.1", ip("127.0.0.1")), Ok(()));
    assert_eq!(
        check_ip("127.0.0.1", ip("203.0.113.10")),
        Err(Error::SourceIpMismatch)
    );
    // Inclusive range boundaries.
    assert_eq!(check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.1")), Ok(()));
    assert_eq!(check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.5")), Ok(()));
    assert_eq!(check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.9")), Ok(()));
    assert_eq!(
        check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.0")),
        Err(Error::SourceIpMismatch)
    );
    assert_eq!(
        check_ip("10.0.0.1-10.0.0.9", ip("10.0.0.10")),
        Err(Error::SourceIpMismatch)
    );
    // IPv6 and IPv4-mapped IPv6 canonicalization.
    assert_eq!(check_ip("::1", ip("::1")), Ok(()));
    assert_eq!(check_ip("::1-::5", ip("::3")), Ok(()));
    assert_eq!(check_ip("::1-::5", ip("::9")), Err(Error::SourceIpMismatch));
    assert_eq!(check_ip("127.0.0.1", ip("::ffff:127.0.0.1")), Ok(()));
    assert_eq!(check_ip("::ffff:127.0.0.1", ip("127.0.0.1")), Ok(()));
    assert_eq!(
        check_ip("127.0.0.0-127.0.0.255", ip("::ffff:127.0.0.42")),
        Ok(())
    );
    // Family mismatch between valid sip and peer is SourceIpMismatch.
    assert_eq!(
        check_ip("127.0.0.1", ip("::1")),
        Err(Error::SourceIpMismatch)
    );
    // Malformed, reversed, extra-dash, or mixed-family ranges are AuthenticationFailed even without client_ip.
    for bad in [
        "not-an-ip",
        "10.0.0.9-10.0.0.1",
        "::5-::1",
        "10.0.0.1-::1",
        "10.0.0.1-10.0.0.2-10.0.0.3",
        "10.0.0.1-",
        "-10.0.0.1",
    ] {
        assert_eq!(
            check_ip(bad, ip("10.0.0.5")),
            Err(Error::AuthenticationFailed),
            "{bad}"
        );
        assert_eq!(
            check_ip(bad, None),
            Err(Error::AuthenticationFailed),
            "{bad} without client_ip"
        );
    }
    assert_eq!(check_ip("10.0.0.1-10.0.0.9", None), Ok(()));
}

fn sas(pairs: &[(&str, &str)]) -> Sas {
    let query = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect();
    Sas::from_query(&query).unwrap().unwrap()
}

#[test]
fn peer_ip_prefers_listener_peer_then_falls_back_to_socket_address() {
    let parts = || axum::http::Request::new(()).into_parts().0;
    let peer: IpAddr = "203.0.113.7".parse().unwrap();
    let socket: SocketAddr = "198.51.100.9:443".parse().unwrap();

    assert_eq!(peer_ip(&parts()), None);

    let mut only_socket = parts();
    only_socket.extensions.insert(ConnectInfo(socket));
    assert_eq!(peer_ip(&only_socket), Some(socket.ip()));

    let mut both = parts();
    both.extensions.insert(ConnectInfo(socket));
    both.extensions.insert(ConnectInfo(Peer(peer)));
    assert_eq!(peer_ip(&both), Some(peer));
}

#[test]
fn sas_check_window_uses_the_token_start_and_expiry() {
    let token = sas(&[("st", "2029-01-01"), ("se", "2030-01-01"), ("sig", "x")]);
    let at = |now| token.check_window(parse_time(now).unwrap());
    assert_eq!(at("2028-12-31"), Err(Error::AuthenticationFailed));
    assert_eq!(at("2029-06-01"), Ok(()));
    assert_eq!(at("2030-01-01"), Err(Error::AuthenticationFailed));
    let no_expiry = sas(&[("sig", "x")]);
    assert_eq!(
        no_expiry.check_window(parse_time("2029-06-01").unwrap()),
        Err(Error::AuthenticationFailed)
    );
}

#[test]
fn allows_requires_every_requested_permission_letter() {
    let token = sas(&[("sp", "rw"), ("sig", "x")]);
    assert!(token.allows("r"));
    assert!(token.allows("wr"));
    assert!(!token.allows("d"));
    assert!(!token.allows("rd"));
    assert!(!sas(&[("sig", "x")]).allows("r"));
}

#[test]
fn account_string_signs_fields_in_order_and_adds_encryption_scope_from_2020_12_06() {
    let fields = [
        ("sp", "rl"),
        ("ss", "bf"),
        ("srt", "sco"),
        ("st", "2029-01-01"),
        ("se", "2030-01-01"),
        ("sip", "10.0.0.1"),
        ("spr", "https"),
        ("ses", "scope1"),
        ("sig", "x"),
    ];
    let account = AccountName::parse("devstoreaccount1").unwrap();
    let base = "devstoreaccount1\nrl\nbf\nsco\n2029-01-01\n2030-01-01\n10.0.0.1\nhttps\n";
    let with_version = |version| {
        let mut pairs = fields.to_vec();
        pairs.push(("sv", version));
        sas(&pairs)
    };

    let older = with_version("2020-10-02");
    assert_eq!(
        older.account_string(&account),
        format!("{base}2020-10-02\n")
    );
    for version in ["2020-12-06", "2021-08-06"] {
        let token = with_version(version);
        let expected = format!("{base}{version}\nscope1\n");
        assert_eq!(token.account_string(&account), expected);
        assert_eq!(account_string("devstoreaccount1", &token.fields), expected);
    }
    // The signature itself is never part of the string-to-sign.
    assert!(
        !with_version("2021-08-06")
            .account_string(&account)
            .contains('x')
    );
}

#[test]
fn verify_accepts_only_a_signature_made_with_a_configured_key() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use hmac::{Hmac, KeyInit as _, Mac as _};
    let sign = |key: &[u8], message: &str| {
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
        mac.update(message.as_bytes());
        STANDARD.encode(mac.finalize().into_bytes())
    };
    let message = "devstoreaccount1\nr\n";
    let token = sas(&[("sig", &sign(b"right", message))]);
    let keys = [b"wrong".to_vec(), b"right".to_vec()];
    assert_eq!(token.verify(&keys, message), Ok(()));
    assert_eq!(
        token.verify(&keys, "devstoreaccount1\nrw\n"),
        Err(Error::AuthenticationFailed)
    );
    assert_eq!(
        token.verify(&keys[..1], message),
        Err(Error::AuthenticationFailed)
    );
}

#[test]
fn parse_time_rejects_out_of_range_minutes_and_seconds() {
    for bad in [
        "2023-11-03T12:60Z",
        "2023-11-03T12:30:60Z",
        "2023-11-03T12:59:60Z",
    ] {
        assert_eq!(parse_time(bad), Err(Error::AuthenticationFailed), "{bad}");
    }
    assert!(parse_time("2023-11-03T23:59:59Z").is_ok());
}

#[test]
fn format_time_is_exact_at_year_century_and_400_year_era_boundaries() {
    for text in [
        "1970-02-28T23:59:59Z",
        "1970-03-01T00:00:00Z",
        "1999-02-28T23:59:59Z",
        "1999-03-01T00:00:00Z",
        "1999-12-31T23:59:59Z",
        "2000-02-29T00:00:00Z",
        "2000-02-29T23:59:59Z",
        "2000-03-01T00:00:00Z",
        "2100-02-28T23:59:59Z",
        "2100-03-01T00:00:00Z",
        "2399-03-01T00:00:00Z",
        "2400-02-29T12:00:00Z",
        "2400-03-01T00:00:00Z",
    ] {
        assert_eq!(format_time(parse_time(text).unwrap()), text);
    }
}
