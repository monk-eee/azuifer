//! User delegation keys and user-delegation SAS signing (ADR-0011).
//!
//! `Get User Delegation Key` hands a bearer-authenticated caller a random 32-byte
//! key. A SAS signed with that key carries `skoid`, `sktid`, `skt`, `ske`, `sks`,
//! and `skv`, and the key is found again from those fields. Keys live in memory,
//! so a restart invalidates every user-delegation SAS (a key is valid for at most
//! seven days anyway).

use axum::{
    http::{HeaderMap, HeaderName, StatusCode},
    response::Response,
};
use azuifer_core::{
    auth::Query,
    oauth::Principal,
    sas::{self, Sas},
    wire::{Xml, correlated_error_message, xml_error_with_details},
};
use azuifer_core::{
    domain::{AccountName, Error, Result, xml_safe},
    xml_tree,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use ring::rand::{SecureRandom as _, SystemRandom};
use std::{
    collections::HashSet,
    net::IpAddr,
    sync::{Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const MAX_VALIDITY: Duration = Duration::from_secs(7 * 24 * 3600);
const MAX_KEYS: usize = 1024;
const ZERO_GUID: &str = "00000000-0000-0000-0000-000000000000";

/// Which storage service issued a user delegation key (`<SignedService>` / `sks`, ADR-0066).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SignedService {
    Blob,
    Queue,
    Table,
    File,
}

impl SignedService {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Blob => "b",
            Self::Queue => "q",
            Self::Table => "t",
            Self::File => "f",
        }
    }
}

#[derive(Clone)]
pub(crate) struct Issued {
    account: String,
    service: SignedService,
    pub(crate) oid: String,
    pub(crate) tid: String,
    pub(crate) delegated_user_tid: Option<String>,
    pub(crate) start: SystemTime,
    pub(crate) expiry: SystemTime,
    pub(crate) value: [u8; 32],
}

impl Issued {
    /// True when `other` carries the same SAS-visible identity (account, service, principal,
    /// delegated tenant and window), which is all `skoid`, `sktid`, `skdutid`, `skt` and `ske`
    /// give a verifier to find the key by.
    fn names(&self, other: &Self) -> bool {
        self.account == other.account
            && self.service == other.service
            && self.oid == other.oid
            && self.tid == other.tid
            && self
                .delegated_user_tid
                .as_deref()
                .unwrap_or("")
                .eq_ignore_ascii_case(other.delegated_user_tid.as_deref().unwrap_or(""))
            && (self.start, self.expiry) == (other.start, other.expiry)
    }
}
#[derive(Default)]
pub(crate) struct Keys(Mutex<Vec<Issued>>);

impl Keys {
    #[cfg(test)]
    pub(crate) fn issue(
        &self,
        account: &AccountName,
        principal: &Principal,
        window: (SystemTime, SystemTime),
        delegated_user_tid: Option<String>,
        now: SystemTime,
    ) -> Result<Issued> {
        self.issue_for(
            account,
            SignedService::Blob,
            principal,
            window,
            delegated_user_tid,
            now,
        )
    }

    pub(crate) fn issue_for(
        &self,
        account: &AccountName,
        service: SignedService,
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
            service,
            oid: principal.oid.clone().unwrap_or_else(|| ZERO_GUID.into()),
            tid: principal.tid.clone().unwrap_or_else(|| ZERO_GUID.into()),
            delegated_user_tid,
            start: window.0,
            expiry: window.1,
            value,
        };
        let mut keys = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        keys.retain(|key| key.expiry > now);
        if let Some(existing) = keys.iter().find(|key| key.names(&issued)) {
            return Ok(existing.clone());
        }
        if keys.len() >= MAX_KEYS {
            keys.remove(0);
        }
        keys.push(issued.clone());
        Ok(issued)
    }

    /// The Blob/DFS signing key a SAS names with `skoid`, `sktid`, `skt`, `ske`, and
    /// optional `skdutid`, together with its lifetime.
    pub(crate) fn find(
        &self,
        account: &AccountName,
        sas: &Sas,
    ) -> Result<(Vec<u8>, (SystemTime, SystemTime))> {
        self.find_for(account, SignedService::Blob, sas)
    }

    /// Finds an issued user delegation key scoped strictly to `(account, service)`.
    pub(crate) fn find_for(
        &self,
        account: &AccountName,
        service: SignedService,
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
                    && key.service == service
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

/// Inputs for issuing a user delegation key via `Get User Delegation Key` (ADR-0066).
pub(crate) struct IssueRequest<'a> {
    pub(crate) service: SignedService,
    pub(crate) account: &'a AccountName,
    pub(crate) principal: &'a Principal,
    pub(crate) body: &'a [u8],
    pub(crate) now: SystemTime,
    pub(crate) version: &'a str,
    pub(crate) request_id: &'a str,
}

/// Parses the `KeyInfo` body, issues a Blob/DFS key for the bearer caller, and writes the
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
    respond_for_service(
        keys,
        &IssueRequest {
            service: SignedService::Blob,
            account,
            principal,
            body,
            now,
            version,
            request_id,
        },
    )
}

/// Parses `<KeyInfo>`, issues a key scoped to `req.service` (`b`, `q`, `t`, or `f`), and
/// renders the Azure `<UserDelegationKey>` XML response (ADR-0066).
pub(crate) fn respond_for_service(keys: &Keys, req: &IssueRequest<'_>) -> Result<Response> {
    let root = parse_key_info(req.body)?;
    let (window, delegated_user_tid) = match parse_key_request(&root, req.now) {
        Ok(parsed) => parsed,
        Err(WindowError::NodeValue(field, value)) if xml_safe(value) => {
            let message = correlated_error_message(
                "The value for one of the XML nodes is not in the correct format.",
                req.request_id,
                req.now,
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
    let key = keys.issue_for(
        req.account,
        req.service,
        req.principal,
        window,
        delegated_user_tid,
        req.now,
    )?;
    let mut xml = Xml::root("UserDelegationKey", &[]);
    xml.element("SignedOid", &key.oid);
    xml.element("SignedTid", &key.tid);
    xml.element("SignedStart", &sas::format_time(key.start));
    xml.element("SignedExpiry", &sas::format_time(key.expiry));
    xml.element("SignedService", req.service.code());
    xml.element("SignedVersion", req.version);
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

/// True when a SAS query carries user-delegation key parameters (`skoid`, `sktid`, or `sks`).
pub(crate) fn is_delegated(query: &Query) -> bool {
    query.contains_key("skoid") || query.contains_key("sktid") || query.contains_key("sks")
}

/// Validates user-bound user-delegation SAS claims (`sduoid`, `skdutid`, `sv >= 2025-07-05`).
pub(crate) fn verify_delegated_user(
    sas: &Sas,
    version: &str,
    principal: Option<&Principal>,
) -> Result<()> {
    let has_sduoid = sas.has("sduoid");
    let has_skdutid = sas.has("skdutid");
    if !has_sduoid && !has_skdutid {
        return if principal.is_some() {
            Err(Error::AuthenticationFailed)
        } else {
            Ok(())
        };
    }
    if version < "2025-07-05" || !has_sduoid {
        return Err(Error::AuthenticationFailed);
    }
    let principal = principal.ok_or(Error::AuthenticationFailed)?;
    let expected_oid = sas.field("sduoid");
    if !principal
        .oid
        .as_deref()
        .is_some_and(|oid| oid.eq_ignore_ascii_case(expected_oid))
    {
        return Err(Error::AuthenticationFailed);
    }
    let expected_tid = if has_skdutid {
        sas.field("skdutid")
    } else {
        sas.field("sktid")
    };
    if !principal
        .tid
        .as_deref()
        .is_some_and(|tid| tid.eq_ignore_ascii_case(expected_tid))
    {
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

/// User-delegation SAS string-to-sign for Queue Storage (Learn `2025-07-05`, 15 fields).
pub(crate) fn queue_string_to_sign(sas: &Sas, canonical: &str) -> String {
    [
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
        sas.field("skdutid"),
        sas.field("sduoid"),
        sas.field("sip"),
        sas.field("spr"),
        sas.field("sv"),
    ]
    .join("\n")
}

/// User-delegation SAS string-to-sign for Table Storage (Learn `2025-07-05`, 19 fields).
pub(crate) fn table_string_to_sign(sas: &Sas, canonical: &str) -> String {
    [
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
        sas.field("skdutid"),
        sas.field("sduoid"),
        sas.field("sip"),
        sas.field("spr"),
        sas.field("sv"),
        sas.field("spk"),
        sas.field("srk"),
        sas.field("epk"),
        sas.field("erk"),
    ]
    .join("\n")
}

/// User-delegation SAS string-to-sign for Azure Files (Learn `2025-07-05`, 20 fields).
/// Note: `sr` (`s` or `f`) is required in the query string and omitted from the string-to-sign.
pub(crate) fn file_string_to_sign(sas: &Sas, canonical: &str) -> String {
    [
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
        sas.field("skdutid"),
        sas.field("sduoid"),
        sas.field("sip"),
        sas.field("spr"),
        sas.field("sv"),
        sas.field("rscc"),
        sas.field("rscd"),
        sas.field("rsce"),
        sas.field("rscl"),
        sas.field("rsct"),
    ]
    .join("\n")
}

/// Verification inputs shared by Queue, Table, and FileREST user-delegation SAS checks.
pub(crate) struct DelegatedCheck<'a> {
    pub(crate) account: &'a AccountName,
    pub(crate) service: SignedService,
    pub(crate) canonical: &'a str,
    pub(crate) principal: Option<&'a Principal>,
    pub(crate) now: SystemTime,
    pub(crate) https: bool,
    pub(crate) client_ip: Option<IpAddr>,
}

/// Verifies a Queue, Table, or FileREST user-delegation SAS against an issued key:
/// rejects stored policies (`si`) and account-SAS fields (`ss`/`srt`), enforces `sks`
/// service match (`ServiceMismatch`), key lookup scoped to `(account, service)`,
/// optional user-bound `sduoid`/`skdutid` claims, HMAC-SHA256 signature, SAS and key
/// validity windows, `spr`, and `sip` (ADR-0066).
pub(crate) fn verify_delegated_sas(
    keys: &Keys,
    sas: &Sas,
    check: &DelegatedCheck<'_>,
) -> Result<()> {
    if sas.has("si") || sas.has("ss") || sas.has("srt") {
        return Err(Error::AuthenticationFailed);
    }
    let version = sas.field("sv");
    if version.is_empty() {
        return Err(Error::AuthenticationFailed);
    }
    let sks = sas.field("sks");
    if sks.is_empty() {
        return Err(Error::AuthenticationFailed);
    }
    if sks != check.service.code() {
        return Err(Error::ServiceMismatch);
    }
    if sas.field("skv") < "2018-11-09" {
        return Err(Error::AuthenticationFailed);
    }
    verify_delegated_user(sas, version, check.principal)?;
    let (key, (key_start, key_expiry)) = keys.find_for(check.account, check.service, sas)?;
    let message = match check.service {
        SignedService::Queue => queue_string_to_sign(sas, check.canonical),
        SignedService::Table => table_string_to_sign(sas, check.canonical),
        SignedService::File => file_string_to_sign(sas, check.canonical),
        SignedService::Blob => return Err(Error::Internal),
    };
    sas.verify(&[key], &message)?;
    sas.check_window(check.now)?;
    sas::check_window(Some(key_start), Some(key_expiry), check.now)?;
    match sas.field("spr") {
        "https" if !check.https => return Err(Error::ProtocolMismatch),
        "" | "https" | "https,http" | "http,https" => (),
        _ => return Err(Error::AuthenticationFailed),
    }
    sas.check_ip(check.client_ip)?;
    Ok(())
}

#[cfg(test)]
mod tests;
