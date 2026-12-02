//! In-crate Bolero fuzzing and structured property targets (ADR-0069).
//!
//! Under ordinary `cargo test`, each target replays any saved corpus/crash files and runs a
//! bounded random pass (`PR_ITERATIONS`) so pull-request checks stay fast across Linux, macOS,
//! and Windows. Under `cargo bolero test <target>`, Bolero ignores `with_iterations` and runs
//! coverage-guided `libFuzzer` directly against Azuifer's internal parsers without needing a
//! `src/lib.rs` facade.

use crate::{
    address, auth, blob_batch, blob_encryption, blob_query, checkpoints,
    conditions::{Conditions, Guard, STANDARD},
    delegation::{self, IssueRequest, Keys, SignedService},
    dfs,
    domain::{AccountName, ByteRange, ContentLength},
    files,
    lease::{LeaseDuration, LeaseId},
    oauth::Principal,
    posix, protocol,
    ranges::RangeMap,
    redact::Redactor,
    request_log, sas, seed, service_props, table, xml_tree,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, UNIX_EPOCH},
};

/// Fast bounded iteration cap for ordinary `cargo test`; ignored under `cargo bolero test`.
const PR_ITERATIONS: usize = 256;
const MAX_INPUT_LEN: usize = 4096;

#[test]
fn fuzz_files_security_descriptor_binary_and_sddl() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            files::fuzz_security_descriptor(input);
        });
}

#[test]
fn fuzz_blob_batch_multipart() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            if let Ok(text) = std::str::from_utf8(input) {
                let _ = blob_batch::boundary(text);
            }
            let _ = blob_batch::parse_body(input, "batch_fuzz");
        });
}

#[test]
fn fuzz_table_batch_multipart() {
    bolero::check!(name = "table_batch_multipart")
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            super::corpus::table_batch(input);
            table::fuzz_table_batch("multipart/mixed; boundary=batch_fuzz", input);
            if let Ok(text) = std::str::from_utf8(input) {
                table::fuzz_table_batch(text, b"--batch_fuzz--");
            }
        });
}

#[test]
fn fuzz_seed_toml() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("payload.bin"), b"fixture").unwrap();
    bolero::check!(name = "seed_toml")
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            seed::fuzz_seeds(input, root.path());
        });
}

#[test]
fn fuzz_seed_entity_json() {
    bolero::check!(name = "seed_entity_json")
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            let _ = table::SeedEntity::parse(input);
        });
}

#[test]
fn fuzz_checkpoint_manifest() {
    let root = tempfile::tempdir().unwrap();
    bolero::check!(name = "checkpoint_manifest")
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            checkpoints::fuzz_manifest(input, root.path());
        });
}

#[test]
fn fuzz_checkpoint_name() {
    bolero::check!(name = "checkpoint_name")
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            super::corpus::checkpoint_name(input);
            if let Ok(text) = std::str::from_utf8(input) {
                checkpoints::fuzz_name(text);
            }
        });
}

#[test]
fn fuzz_cors_rules_and_headers() {
    bolero::check!(name = "cors_preflight")
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            let _ = service_props::ServiceProperties::parse(input);
            super::corpus::cors_preflight(input);
        });
}

#[test]
fn fuzz_lease_headers() {
    bolero::check!(name = "lease_headers")
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            if let Some(headers) = super::corpus::headers(input) {
                let _ = protocol::lease_action(&headers);
                let _ = Guard::parse(&headers);
            }
            if let Ok(text) = std::str::from_utf8(input) {
                if let Ok(id) = LeaseId::parse(text) {
                    assert_eq!(LeaseId::parse(&id.text()).unwrap(), id);
                }
                if let Ok(LeaseDuration::Seconds(seconds)) = LeaseDuration::parse(text) {
                    assert!((15..=60).contains(&seconds));
                }
            }
        });
}

#[test]
fn fuzz_table_odata_filter_and_entity() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            table::fuzz_table_entity(input);
            if let Ok(text) = std::str::from_utf8(input) {
                table::fuzz_odata_filter(text);
            }
        });
}

#[test]
fn fuzz_blob_query_sql() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            if let Ok(text) = std::str::from_utf8(input) {
                blob_query::fuzz_sql(text);
            }
        });
}

#[test]
fn fuzz_xml_tree_and_blob_xml() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            let _ = xml_tree::parse(input);
            let _ = protocol::parse_block_list(input);
            let _ = service_props::ServiceProperties::parse(input);
        });
}

#[test]
fn fuzz_posix_mode_and_acl() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            if let Ok(text) = std::str::from_utf8(input) {
                if let Ok(mode) = posix::Mode::parse(text) {
                    let round_trip = posix::Mode::parse(&mode.octal())
                        .expect("formatted octal POSIX mode must parse back");
                    assert_eq!(round_trip, mode);
                }
                let _ = posix::parse_entries(text, posix::Form::Full);
                let _ = posix::parse_entries(text, posix::Form::Removal);
            }
        });
}

#[test]
fn fuzz_sas_time_and_ip() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            if let Ok(text) = std::str::from_utf8(input) {
                if let Ok(parsed) = sas::parse_time(text) {
                    let whole_secs = parsed.duration_since(UNIX_EPOCH).unwrap().as_secs();
                    let formatted = sas::format_time(parsed);
                    let reparsed = sas::parse_time(&formatted)
                        .expect("formatted SAS timestamp must parse back");
                    assert_eq!(
                        reparsed.duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        whole_secs
                    );
                }
                let _ = sas::check_ip(text, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
                let _ = sas::check_ip(text, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
                let _ = sas::check_ip(text, None);
            }
        });
}

#[test]
fn prop_sas_window_boundaries() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_type::<(Option<u32>, Option<u32>, u32)>()
        .cloned()
        .for_each(|(start, expiry, now)| {
            let at = |ms: u32| UNIX_EPOCH + Duration::from_millis(u64::from(ms));
            let result = sas::check_window(start.map(at), expiry.map(at), at(now));
            let expected_ok =
                expiry.is_some_and(|exp| now < exp && start.is_none_or(|st| now >= st));
            assert_eq!(result.is_ok(), expected_ok);
        });
}

#[test]
fn fuzz_shared_key_canonicalization() {
    let account = AccountName::parse("testaccount").expect("valid synthetic account name");
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            let Ok(text) = std::str::from_utf8(input) else {
                return;
            };
            let mut lines = text.lines();
            let Some(uri) = lines.next() else { return };
            let mut builder = Request::builder().method(Method::GET).uri(uri);
            let mut pairs = Vec::new();
            for line in lines.take(32) {
                if let Some((name, value)) = line.split_once(':')
                    && let Ok(hname) = HeaderName::from_bytes(name.trim().as_bytes())
                    && let Ok(hval) = HeaderValue::from_str(value.trim())
                {
                    pairs.push((hname.clone(), hval.clone()));
                    builder = builder.header(hname, hval);
                }
            }
            let Ok(request) = builder.body(()) else {
                return;
            };
            let (parts, ()) = request.into_parts();
            let (path, _) = address::resolve("blob", &parts);
            let _ = protocol::parse_target(&path);
            let _ = Guard::parse(&parts.headers);
            let _ = Conditions::parse(&parts.headers, &STANDARD);
            if let Ok(query) = protocol::parse_query(parts.uri.query())
                && let Ok(forward) = auth::canonical(
                    &account,
                    &parts.method,
                    parts.uri.path(),
                    &query,
                    &parts.headers,
                )
            {
                let mut reversed = HeaderMap::new();
                for (name, value) in pairs.into_iter().rev() {
                    reversed.append(name, value);
                }
                let backward =
                    auth::canonical(&account, &parts.method, parts.uri.path(), &query, &reversed)
                        .expect("canonicalization must not fail when only header order changes");
                assert_eq!(forward, backward);
            }
        });
}

#[test]
fn fuzz_byte_range_and_conditions() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            if let Ok(text) = std::str::from_utf8(input)
                && let Ok(range) = ByteRange::parse(text)
            {
                let reparsed = ByteRange::parse(&range.header_value())
                    .expect("formatted ByteRange header must parse back");
                for len in [0u64, 1, 512, 4096, u64::MAX] {
                    assert_eq!(
                        range.resolve(ContentLength(len)),
                        reparsed.resolve(ContentLength(len))
                    );
                    if let Ok(resolved) = range.resolve(ContentLength(len)) {
                        assert!(resolved.start < resolved.end);
                        assert!(resolved.end <= len);
                    }
                }
            }
        });
}

#[test]
fn prop_byte_range_inclusive_resolution() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_type::<(u64, Option<u64>, u64)>()
        .cloned()
        .for_each(|(start, end, len)| {
            let header = match end {
                Some(e) => format!("bytes={start}-{e}"),
                None => format!("bytes={start}-"),
            };
            let parsed = ByteRange::parse(&header);
            if let Some(e) = end
                && e < start
            {
                assert!(parsed.is_err());
                return;
            }
            let range = parsed.expect("valid inclusive range header must parse");
            match range.resolve(ContentLength(len)) {
                Ok(resolved) => {
                    assert!(start < len);
                    let expected_end = end.map_or(len, |e| e.min(len - 1) + 1);
                    assert_eq!(resolved, start..expected_end);
                }
                Err(_) => assert!(start >= len),
            }
        });
}

#[test]
fn prop_range_map_matches_dense_byte_oracle() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_type::<(u8, Vec<(bool, u8, u8, u8)>)>()
        .cloned()
        .for_each(|(size, ops)| {
            let len = u64::from(size);
            let mut map: RangeMap<u8> = RangeMap::new(len);
            let mut oracle: Vec<Option<(u8, u64)>> = vec![None; usize::from(size)];
            for (is_write, raw_off, raw_len, extent_id) in ops.into_iter().take(32) {
                if size == 0 {
                    continue;
                }
                let off = u64::from(raw_off % size);
                let max_len = len - off;
                let span = u64::from(raw_len) % (max_len + 1);
                if is_write {
                    let result = map.write(off, span, extent_id, 0);
                    assert!(result.is_ok());
                    for i in 0..span {
                        oracle[(off + i) as usize] = Some((extent_id, i));
                    }
                } else {
                    let result = map.clear(off, span);
                    assert!(result.is_ok());
                    for i in 0..span {
                        oracle[(off + i) as usize] = None;
                    }
                }
            }
            let segments = map.resolve(0, len).expect("resolve within logical length");
            let mut observed: Vec<Option<(u8, u64)>> = Vec::with_capacity(usize::from(size));
            for seg in segments {
                match seg {
                    crate::ranges::Segment::Data {
                        extent,
                        extent_offset,
                        length,
                        ..
                    } => {
                        for i in 0..length {
                            observed.push(Some((extent, extent_offset + i)));
                        }
                    }
                    crate::ranges::Segment::Hole { length, .. } => {
                        observed.extend(std::iter::repeat_n(None, length as usize));
                    }
                }
            }
            assert_eq!(observed, oracle);
        });
}

#[test]
fn fuzz_dfs_params_continuation_and_encryption() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            dfs::fuzz_params_and_continuation(input);
            let Ok(text) = std::str::from_utf8(input) else {
                return;
            };
            let mut headers = HeaderMap::new();
            for line in text.lines().take(16) {
                if let Some((name, value)) = line.split_once(':')
                    && let Ok(hname) = HeaderName::from_bytes(name.trim().as_bytes())
                    && let Ok(hval) = HeaderValue::from_str(value.trim())
                {
                    headers.append(hname, hval);
                }
            }
            let _ = blob_encryption::ContainerEncryption::parse(&headers);
            let _ = blob_encryption::EncryptionRequest::parse(&headers);
            let _ = blob_encryption::CustomerKey::parse(&headers);
        });
}

#[test]
fn fuzz_delegation_key_and_bindings() {
    let account = AccountName::parse("testaccount").expect("valid synthetic account name");
    let principal = Principal::default();
    let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    bolero::check!(name = "delegation_key")
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            let keys = Keys::default();
            let _ = delegation::respond_for_service(
                &keys,
                &IssueRequest {
                    service: SignedService::Blob,
                    account: &account,
                    principal: &principal,
                    body: input,
                    now,
                    version: "2025-07-05",
                    request_id: "00000000-0000-0000-0000-000000000000",
                },
            );
            let Ok(text) = std::str::from_utf8(input) else {
                return;
            };
            let mut lines = text.lines();
            let Some(raw_query) = lines.next() else {
                return;
            };
            let mut headers = HeaderMap::new();
            for line in lines.take(16) {
                if let Some((name, value)) = line.split_once(':')
                    && let Ok(hname) = HeaderName::from_bytes(name.trim().as_bytes())
                    && let Ok(hval) = HeaderValue::from_str(value.trim())
                {
                    headers.append(hname, hval);
                }
            }
            if let Ok(query) = protocol::parse_query(Some(raw_query))
                && let Ok(Some(parsed_sas)) = sas::Sas::from_query(&query)
            {
                let _ = delegation::canonicalize_request_bindings(
                    &parsed_sas,
                    &query,
                    Some(raw_query),
                    &headers,
                );
            }
        });
}

#[test]
fn fuzz_request_log_filter_parser() {
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            if let Ok(text) = std::str::from_utf8(input) {
                request_log::fuzz_filter(text, 1);
                request_log::fuzz_filter(text, 10_000);
            }
        });
}

/// Whatever surrounds it, the value of a credential parameter never survives the redaction
/// the request inspector applies to every recorded query (ADR-0070).
#[test]
fn prop_request_log_query_redaction_never_keeps_a_signature() {
    let redactor = Redactor::new([]);
    bolero::check!()
        .with_iterations(PR_ITERATIONS)
        .with_max_len(MAX_INPUT_LEN)
        .for_each(|input: &[u8]| {
            let Ok(text) = std::str::from_utf8(input) else {
                return;
            };
            for name in ["sig", "SIG", "%73ig", "Signature", "token", "access_token"] {
                let query = format!("{text}&{name}=TOPSECRET9");
                assert!(
                    !redactor.query(&query).contains("TOPSECRET9"),
                    "{query:?} kept the secret"
                );
            }
        });
}
