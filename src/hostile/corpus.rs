use crate::{blob, checkpoints, delegation, protocol, seed, table};
use axum::http::{HeaderMap, Request, request::Parts};
use azuifer_core::{address, domain};
use azuifer_core::{auth, conditions::Guard, cors, oauth::Principal, sas, service_props};
use std::{
    fs,
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

/// Replays a directory of fixed protocol cases in file-name order on a small stack.
pub(crate) fn replay(category: &str, check: impl Fn(&[u8]) -> bool + Send + 'static) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("fuzz")
        .join("corpus")
        .join(category);
    let mut cases: Vec<_> = fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
        .map(|entry| entry.expect("read corpus directory entry"))
        .collect();
    assert!(!cases.is_empty(), "{}: empty corpus", dir.display());
    cases.sort_unstable_by_key(fs::DirEntry::file_name);
    super::on_small_stack(move || {
        for entry in cases {
            let path = entry.path();
            let expected = match path.extension().and_then(|ext| ext.to_str()) {
                Some("ok") => true,
                Some("err") => false,
                _ => panic!("{}: expected a .ok or .err case", path.display()),
            };
            assert!(
                entry.file_type().unwrap().is_file() && entry.metadata().unwrap().len() <= 65536,
                "{}: expected a regular file no larger than 64 KiB",
                path.display(),
            );
            let input =
                fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert_eq!(check(&input), expected, "{}", path.display());
        }
    });
}

pub(super) fn request_parts(input: &[u8]) -> Option<Parts> {
    let mut lines = std::str::from_utf8(input).ok()?.lines();
    let (method, uri) = lines.next()?.split_once(' ')?;
    let mut request = Request::builder().method(method).uri(uri);
    for line in lines {
        let (name, value) = line.split_once(':')?;
        request = request.header(name, value.trim_start());
    }
    Some(request.body(()).ok()?.into_parts().0)
}

pub(super) fn headers(input: &[u8]) -> Option<HeaderMap> {
    let mut headers = HeaderMap::new();
    for line in std::str::from_utf8(input).ok()?.lines() {
        let (name, value) = line.split_once(':')?;
        headers.append(
            axum::http::HeaderName::from_bytes(name.as_bytes()).ok()?,
            axum::http::HeaderValue::from_str(value.trim_start()).ok()?,
        );
    }
    Some(headers)
}

pub(super) fn table_batch(input: &[u8]) -> bool {
    let Some(at) = input.iter().position(|&b| b == b'\n') else {
        return false;
    };
    let Ok(content_type) = std::str::from_utf8(&input[..at]) else {
        return false;
    };
    table::fuzz_table_batch(content_type.trim_end_matches('\r'), &input[at + 1..])
}

pub(super) fn cors_preflight(input: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(input) else {
        return false;
    };
    let Some((xml, request)) = text.split_once("\n\n") else {
        return false;
    };
    let Ok(properties) = service_props::ServiceProperties::parse(xml.as_bytes()) else {
        return false;
    };
    let Some(headers) = headers(request.as_bytes()) else {
        return false;
    };
    let rules = properties.cors.unwrap_or_default();
    let mut actual = HeaderMap::new();
    cors::decorate(&rules, &headers, "GET", &mut actual);
    cors::respond(&headers, &rules).is_ok()
}

pub(super) fn delegation_key(input: &[u8]) -> bool {
    delegation::respond_for_service(
        &delegation::Keys::default(),
        &delegation::IssueRequest {
            service: delegation::SignedService::Blob,
            account: &domain::AccountName::parse("testaccount").unwrap(),
            principal: &Principal::default(),
            body: input,
            now: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            version: "2025-07-05",
            request_id: "00000000-0000-0000-0000-000000000000",
        },
    )
    .is_ok_and(|response| response.status().is_success())
}

pub(super) fn checkpoint_name(input: &[u8]) -> bool {
    serde_json::from_slice::<String>(input).is_ok_and(|name| checkpoints::fuzz_name(&name))
}

#[test]
fn replay_seed_and_checkpoint_corpus() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("payload.bin"), b"fixture").unwrap();
    replay("seed_toml", move |input| {
        seed::fuzz_seeds(input, root.path())
    });
    replay("seed_entity_json", |input| {
        table::SeedEntity::parse(input).is_ok()
    });
    let root = tempfile::tempdir().unwrap();
    replay("checkpoint_manifest", move |input| {
        checkpoints::fuzz_manifest(input, root.path())
    });
    replay("checkpoint_name", checkpoint_name);
}

#[test]
fn replay_table_batch_and_shared_headers_corpus() {
    replay("table_batch_multipart", table_batch);
    replay("cors_preflight", cors_preflight);
    replay("lease_headers", |input| {
        headers(input).is_some_and(|headers| protocol::lease_action(&headers).is_ok())
    });
    replay("delegation_key", delegation_key);
}

#[test]
fn redaction_property_distinguishes_public_text_from_its_appended_secret() {
    for prefix in [".fTOPSECRET9\u{b}", "public=TOPSECRET99", ""] {
        super::bolero::assert_query_signature_redacted(prefix);
    }
}

#[test]
fn nested_seed_and_checkpoint_documents_are_rejected_on_a_small_stack() {
    super::on_small_stack(|| {
        let root = tempfile::tempdir().unwrap();
        let nested = format!("{}0{}", "[".repeat(1024), "]".repeat(1024));
        assert!(!seed::fuzz_seeds(
            format!("containers = {nested}").as_bytes(),
            root.path()
        ));
        assert!(!checkpoints::fuzz_manifest(nested.as_bytes(), root.path()));
        assert!(table::SeedEntity::parse(nested.as_bytes()).is_err());
    });
}

#[test]
fn replay_uri_and_address_corpus() {
    replay("uri_and_address", |input| {
        let Some(parts) = request_parts(input) else {
            return false;
        };
        let (path, _) = address::resolve("blob", &parts);
        protocol::parse_target(&path).is_ok_and(|target| target.account().as_str() == "testaccount")
            && protocol::parse_query(parts.uri.query()).is_ok()
            && Guard::parse(&parts.headers).is_ok()
            && auth::header(&parts.headers, "range").is_ok_and(|value| {
                value.is_none_or(|value| domain::ByteRange::parse(value).is_ok())
            })
    });
}

#[test]
fn replay_blob_xml_and_batch_corpus() {
    replay("xml_bodies/block_list", |input| {
        protocol::parse_block_list(input).is_ok()
    });
    replay("xml_bodies/service_properties", |input| {
        service_props::ServiceProperties::parse(input).is_ok()
    });
    replay("xml_bodies/blob_batch", |input| {
        blob::batch::parse_body(input, "fixture").is_ok()
    });
}

#[test]
fn replay_sas_time_window_corpus() {
    replay("sas_token", |input| {
        let Ok(input) = std::str::from_utf8(input) else {
            return false;
        };
        let dates: Vec<_> = input.lines().map(sas::parse_time).collect();
        let [Ok(start), Ok(expiry), Ok(now)] = dates.as_slice() else {
            return false;
        };
        sas::check_window(Some(*start), Some(*expiry), *now).is_ok()
    });
}

#[test]
fn replay_shared_key_canonicalization_corpus() {
    replay("shared_key", |input| {
        let Some(parts) = request_parts(input) else {
            return false;
        };
        let Ok(query) = protocol::parse_query(parts.uri.query()) else {
            return false;
        };
        let account = domain::AccountName::parse("testaccount").unwrap();
        let canonical =
            |headers| auth::canonical(&account, &parts.method, parts.uri.path(), &query, headers);
        let Ok(message) = canonical(&parts.headers) else {
            return false;
        };
        let fields: Vec<_> = parts.headers.iter().collect();
        let mut reordered = HeaderMap::new();
        for (name, value) in fields.into_iter().rev() {
            reordered.append(name, value.clone());
        }
        assert_eq!(canonical(&reordered).unwrap(), message);
        assert!(
            message
                .lines()
                .any(|line| line == format!("/testaccount{}", parts.uri.path()))
        );
        true
    });
}
