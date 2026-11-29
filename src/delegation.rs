//! User delegation keys and user-delegation SAS signing (ADR-0011).
//!
//! `Get User Delegation Key` hands a bearer-authenticated caller a random 32-byte
//! key. A SAS signed with that key carries `skoid`, `sktid`, `skt`, `ske`, `sks`,
//! and `skv`, and the key is found again from those fields. Keys live in memory,
//! so a restart invalidates every user-delegation SAS (a key is valid for at most
//! seven days anyway).

use crate::{
    auth::Query,
    domain::{AccountName, Error, Result, xml_safe},
    oauth::Principal,
    sas::{self, Sas},
    wire::{Xml, correlated_error_message, xml_error_with_details},
    xml_tree,
};
use axum::{
    http::{HeaderMap, HeaderName, StatusCode},
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use ring::rand::{SecureRandom as _, SystemRandom};
use std::{
    collections::HashSet,
    sync::{Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_VALIDITY: Duration = Duration::from_secs(7 * 24 * 3600);
const MAX_KEYS: usize = 1024;
const ZERO_GUID: &str = "00000000-0000-0000-0000-000000000000";

#[derive(Clone)]
pub(crate) struct Issued {
    account: String,
    pub(crate) oid: String,
    pub(crate) tid: String,
    pub(crate) delegated_user_tid: Option<String>,
    pub(crate) start: SystemTime,
    pub(crate) expiry: SystemTime,
    pub(crate) value: [u8; 32],
}

#[derive(Default)]
pub(crate) struct Keys(Mutex<Vec<Issued>>);

impl Keys {
    pub(crate) fn issue(
        &self,
        account: &AccountName,
        principal: &Principal,
        window: (SystemTime, SystemTime),
        delegated_user_tid: Option<String>,
        now: SystemTime,
    ) -> Result<Issued> {
        let mut value = [0; 32];
        SystemRandom::new()
            .fill(&mut value)
            .map_err(|_| Error::Internal)?;
        let issued = Issued {
            account: account.as_str().to_owned(),
            oid: principal.oid.clone().unwrap_or_else(|| ZERO_GUID.into()),
            tid: principal.tid.clone().unwrap_or_else(|| ZERO_GUID.into()),
            delegated_user_tid,
            start: window.0,
            expiry: window.1,
            value,
        };
        let mut keys = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        keys.retain(|key| key.expiry > now);
        if keys.len() >= MAX_KEYS {
            keys.remove(0);
        }
        keys.push(issued.clone());
        Ok(issued)
    }

    /// The signing key a SAS names with `skoid`, `sktid`, `skt`, `ske`, and optional
    /// `skdutid`, together with its lifetime.
    pub(crate) fn find(
        &self,
        account: &AccountName,
        sas: &Sas,
    ) -> Result<(Vec<u8>, (SystemTime, SystemTime))> {
        let time = |name| sas::parse_time(sas.field(name));
        let window = (time("skt")?, time("ske")?);
        let skdutid = sas.field("skdutid");
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|key| {
                key.account == account.as_str()
                    && key.oid == sas.field("skoid")
                    && key.tid == sas.field("sktid")
                    && key
                        .delegated_user_tid
                        .as_deref()
                        .unwrap_or("")
                        .eq_ignore_ascii_case(skdutid)
                    && (key.start, key.expiry) == window
            })
            .map(|key| (key.value.to_vec(), window))
            .ok_or(Error::AuthenticationFailed)
    }
}

/// Parses the `KeyInfo` body, issues a key for the bearer caller, and writes the
/// `UserDelegationKey` document.
pub(crate) fn respond(
    keys: &Keys,
    account: &AccountName,
    principal: &Principal,
    body: &[u8],
    now: SystemTime,
    version: &str,
    request_id: &str,
) -> Result<Response> {
    let root = parse_key_info(body)?;
    let (window, delegated_user_tid) = match parse_key_request(&root, now) {
        Ok(parsed) => parsed,
        Err(WindowError::NodeValue(field, value)) if xml_safe(value) => {
            let message = correlated_error_message(
                "The value for one of the XML nodes is not in the correct format.",
                request_id,
                now,
            );
            return Ok(xml_error_with_details(
                StatusCode::BAD_REQUEST,
                "InvalidXmlNodeValue",
                &message,
                &[("XmlNodeName", field.name()), ("XmlNodeValue", value)],
            ));
        }
        Err(WindowError::NodeValue(..)) => return Err(Error::InvalidXml),
        Err(WindowError::TooLong) => return Err(Error::InvalidInput),
    };
    let key = keys.issue(account, principal, window, delegated_user_tid, now)?;
    let mut xml = Xml::root("UserDelegationKey", &[]);
    xml.element("SignedOid", &key.oid);
    xml.element("SignedTid", &key.tid);
    xml.element("SignedStart", &sas::format_time(key.start));
    xml.element("SignedExpiry", &sas::format_time(key.expiry));
    xml.element("SignedService", "b");
    xml.element("SignedVersion", version);
    if let Some(tid) = &key.delegated_user_tid {
        xml.element("SignedDelegatedUserTid", tid);
    }
    xml.element("Value", &STANDARD.encode(key.value));
    Ok(xml.finish("UserDelegationKey", StatusCode::OK))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WindowField {
    Start,
    Expiry,
    DelegatedUserTid,
}

impl WindowField {
    fn name(self) -> &'static str {
        match self {
            Self::Start => "Start",
            Self::Expiry => "Expiry",
            Self::DelegatedUserTid => "DelegatedUserTid",
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum WindowError<'a> {
    NodeValue(WindowField, &'a str),
    TooLong,
}

fn parse_key_info(body: &[u8]) -> Result<xml_tree::Node> {
    let root = xml_tree::parse(body)?;
    if root.name == "KeyInfo" {
        Ok(root)
    } else {
        Err(Error::InvalidXml)
    }
}

/// `<KeyInfo><Start/><Expiry/><DelegatedUserTid?/></KeyInfo>`: start defaults to
/// now, expiry is required and at most seven days after the start, and optional
/// `DelegatedUserTid` binds the key to a delegated end-user tenant (ADR-0058).
fn parse_key_request(
    root: &xml_tree::Node,
    now: SystemTime,
) -> std::result::Result<((SystemTime, SystemTime), Option<String>), WindowError<'_>> {
    let window = parse_window(root, now)?;
    let delegated_user_tid = match root.child("DelegatedUserTid") {
        None => None,
        Some(node) => {
            let trimmed = node.text.trim();
            if trimmed.is_empty() || trimmed.len() > 128 || !xml_safe(trimmed) {
                return Err(WindowError::NodeValue(
                    WindowField::DelegatedUserTid,
                    &node.text,
                ));
            }
            Some(trimmed.to_owned())
        }
    };
    Ok((window, delegated_user_tid))
}

/// `<KeyInfo><Start/><Expiry/></KeyInfo>`: start defaults to now, expiry is
/// required and at most seven days after the start. Times have whole seconds.
fn parse_window(
    root: &xml_tree::Node,
    now: SystemTime,
) -> std::result::Result<(SystemTime, SystemTime), WindowError<'_>> {
    let whole = |time: SystemTime| {
        let seconds = time.duration_since(UNIX_EPOCH).ok()?.as_secs();
        UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
    };
    let read = |field: WindowField, default| {
        let text = root.text_of(field.name());
        let time = match text {
            Some(value) => sas::parse_time(value).ok(),
            None => default,
        };
        let value = text.unwrap_or_default();
        time.and_then(whole)
            .map(|time| (time, value))
            .ok_or(WindowError::NodeValue(field, value))
    };
    let (start, start_value) = read(WindowField::Start, Some(now))?;
    let (expiry, expiry_value) = read(WindowField::Expiry, None)?;
    if expiry <= now {
        return Err(WindowError::NodeValue(WindowField::Expiry, expiry_value));
    }
    if expiry <= start {
        return Err(WindowError::NodeValue(WindowField::Start, start_value));
    }
    if expiry
        .duration_since(start)
        .is_ok_and(|span| span > MAX_VALIDITY)
    {
        return Err(WindowError::TooLong);
    }
    Ok((start, expiry))
}

/// Canonicalized `srh` (Signed Request Headers) and `srq` (Signed Request Query Parameters)
/// extracted from an incoming HTTP request for `sv >= 2026-04-06` (ADR-0058).
pub(crate) struct RequestBindings {
    pub(crate) headers: String,
    pub(crate) query: String,
    /// Lowercased decoded parameter names explicitly signed via `srq`.
    pub(crate) signed_query_names: Vec<String>,
}

/// Validates and canonicalizes `srh` and `srq` against the live request headers and query.
///
/// Header pairs are formatted in `srh` order as `{name}:{value}\n` (joining repeated header
/// values with `,`). Query pairs follow the unanimous Python/Go/.NET/Rust Azure SDK wire format:
/// `\n{name}:{value}` in `srq` order. Raw `srh`/`srq` values are split on literal `,` before
/// percent-decoding each key so encoded commas (`%2C`) stay inside a single key name.
pub(crate) fn canonicalize_request_bindings(
    sas: &Sas,
    query: &Query,
    raw_query: Option<&str>,
    headers: &HeaderMap,
) -> Result<RequestBindings> {
    let srh_keys = if sas.has("srh") {
        parse_key_list(raw_param(raw_query, "srh").unwrap_or_else(|| sas.field("srh")))?
    } else {
        Vec::new()
    };
    let srq_keys = if sas.has("srq") {
        parse_key_list(raw_param(raw_query, "srq").unwrap_or_else(|| sas.field("srq")))?
    } else {
        Vec::new()
    };

    let mut canonical_headers = String::new();
    for key in &srh_keys {
        let name =
            HeaderName::from_bytes(key.as_bytes()).map_err(|_| Error::AuthenticationFailed)?;
        let mut values = Vec::new();
        for value in headers.get_all(&name) {
            let text = value.to_str().map_err(|_| Error::AuthenticationFailed)?;
            if text.contains('\n') || text.contains('\r') {
                return Err(Error::AuthenticationFailed);
            }
            values.push(text);
        }
        if values.is_empty() {
            return Err(Error::AuthenticationFailed);
        }
        canonical_headers.push_str(key);
        canonical_headers.push(':');
        canonical_headers.push_str(&values.join(","));
        canonical_headers.push('\n');
    }

    let raw_pairs = raw_query.map(decode_raw_pairs).transpose()?;
    let mut canonical_query = String::new();
    let mut signed_query_names = Vec::with_capacity(srq_keys.len());
    for key in &srq_keys {
        let lower = key.to_ascii_lowercase();
        let values: Vec<String> = match &raw_pairs {
            Some(pairs) => pairs
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case(key))
                .map(|(_, value)| value.clone())
                .collect(),
            None => query.get(&lower).cloned().into_iter().collect(),
        };
        if values.is_empty()
            || values
                .iter()
                .any(|value| value.contains('\n') || value.contains('\r'))
        {
            return Err(Error::AuthenticationFailed);
        }
        canonical_query.push('\n');
        canonical_query.push_str(key);
        canonical_query.push(':');
        canonical_query.push_str(&values.join(","));
        signed_query_names.push(lower);
    }

    Ok(RequestBindings {
        headers: canonical_headers,
        query: canonical_query,
        signed_query_names,
    })
}

fn raw_param<'a>(raw_query: Option<&'a str>, target: &str) -> Option<&'a str> {
    raw_query?.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        name.eq_ignore_ascii_case(target).then_some(value)
    })
}

fn decode_component(raw: &str) -> Result<String> {
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%'
            && !(bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                && bytes.next().is_some_and(|b| b.is_ascii_hexdigit()))
        {
            return Err(Error::AuthenticationFailed);
        }
    }
    let prepared = if raw.contains('+') {
        std::borrow::Cow::Owned(raw.replace('+', " "))
    } else {
        std::borrow::Cow::Borrowed(raw)
    };
    percent_decode_str(&prepared)
        .decode_utf8()
        .map(|text| text.into_owned())
        .map_err(|_| Error::AuthenticationFailed)
}

fn parse_key_list(raw: &str) -> Result<Vec<String>> {
    if raw.is_empty() {
        return Err(Error::AuthenticationFailed);
    }
    let mut seen = HashSet::new();
    let mut keys = Vec::new();
    for segment in raw.split(',') {
        let key = decode_component(segment)?;
        if key.is_empty() || key.contains('\n') || key.contains('\r') {
            return Err(Error::AuthenticationFailed);
        }
        if !seen.insert(key.to_ascii_lowercase()) {
            return Err(Error::AuthenticationFailed);
        }
        keys.push(key);
    }
    Ok(keys)
}

fn decode_raw_pairs(raw: &str) -> Result<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    for segment in raw.split('&') {
        if segment.is_empty() {
            continue;
        }
        let Some((name, value)) = segment.split_once('=') else {
            return Err(Error::AuthenticationFailed);
        };
        pairs.push((decode_component(name)?, decode_component(value)?));
    }
    Ok(pairs)
}

/// String-to-sign of a user-delegation SAS (signed versions 2018-11-09 and later).
/// 2020-02-10 added the snapshot or version time; 2020-12-06 the encryption scope;
/// 2025-07-05 the delegated user's tenant and object id; 2026-04-06 the canonicalized
/// signed request headers (`srh`) and query parameters (`srq`).
pub(crate) fn string_to_sign(
    sas: &Sas,
    canonical: &str,
    snapshot: &str,
    srh: &str,
    srq: &str,
) -> String {
    let version = sas.field("sv");
    let mut fields = vec![
        sas.field("sp"),
        sas.field("st"),
        sas.field("se"),
        canonical,
        sas.field("skoid"),
        sas.field("sktid"),
        sas.field("skt"),
        sas.field("ske"),
        sas.field("sks"),
        sas.field("skv"),
        sas.field("saoid"),
        sas.field("suoid"),
        sas.field("scid"),
    ];
    if version >= "2025-07-05" {
        fields.extend([sas.field("skdutid"), sas.field("sduoid")]);
    }
    fields.extend([sas.field("sip"), sas.field("spr"), version, sas.field("sr")]);
    if version >= "2020-02-10" {
        fields.push(snapshot);
    }
    if version >= "2020-12-06" {
        fields.push(sas.field("ses"));
    }
    if version >= "2026-04-06" {
        fields.extend([srh, srq]);
    }
    fields.extend(["rscc", "rscd", "rsce", "rscl", "rsct"].map(|name| sas.field(name)));
    fields.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Query;

    fn at(text: &str) -> SystemTime {
        sas::parse_time(text).unwrap()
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
        // 2025-07-05 adds the delegated user tenant and object id before the IP range.
        assert_eq!(
            sign("2025-07-05"),
            format!("{head}\n\n\n{tail}\n2025-07-05\nb\nSNAP\nscope\ncc\ncd\nce\ncl\nct")
        );
        // 2026-04-06 adds the (empty) canonicalized request headers and query parameters.
        assert_eq!(
            sign("2026-10-06"),
            format!("{head}\n\n\n{tail}\n2026-10-06\nb\nSNAP\nscope\n\n\ncc\ncd\nce\ncl\nct")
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
        let found = keys.find(&account, &named(ZERO_GUID, "2029-01-01T00:00:00Z"));
        assert_eq!(found, Ok((issued.value.to_vec(), (start, expiry))));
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
        let second = keys
            .issue(&account, &principal, (start, expiry), None, start)
            .unwrap();
        assert_ne!(issued.value, second.value, "every key is random");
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
        assert_eq!(
            keys.find(&account, &make_sas(Some("tenant-2"))),
            Ok((issued.value.to_vec(), (start, expiry)))
        );
        assert!(keys.find(&account, &make_sas(None)).is_err());
        assert!(keys.find(&account, &make_sas(Some("other"))).is_err());

        // srh/srq canonicalization: exact order, repeated header joined with ',', %2C key preserved.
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

        // Duplicate or empty keys in srh/srq are refused.
        assert!(parse_key_list("").is_err());
        assert!(parse_key_list("foo,").is_err());
        assert!(parse_key_list("foo,FOO").is_err());
        assert!(parse_key_list("bad%0Akey").is_err());
    }
}
