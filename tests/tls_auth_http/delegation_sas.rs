//! End-to-end HTTP tests for ADR-0066: Get User Delegation Key and User Delegation SAS
//! across Queue, Table, and FileREST.

#[path = "delegation_sas/concurrent.rs"]
mod concurrent;
#[path = "delegation_sas/file_rbac.rs"]
mod file_rbac;
#[path = "delegation_sas/queue_table.rs"]
mod queue_table;

use super::{ACCOUNT, ISSUER_V1, STORAGE, Server, client, now, unsigned};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{StatusCode, blocking::Client, header::HeaderMap};
use serde_json::{Value, json};
use sha2::Sha256;
use std::time::{Duration, UNIX_EPOCH};

const DELEGATION_VERSION: &str = "2025-07-05";
const DEV_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
const TEST_OID: &str = "11111111-2222-3333-4444-555555555555";
const TEST_TID: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";

struct Window {
    now_secs: i64,
    http_date: String,
    key_start: String,
    key_expiry: String,
    sas_expiry: String,
    far_expiry: String,
    too_long_expiry: String,
}

impl Window {
    fn current() -> Self {
        let now_secs = now();
        let http_date =
            httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(now_secs.unsigned_abs()));
        Self {
            now_secs,
            http_date,
            key_start: format_iso(now_secs - 300),
            key_expiry: format_iso(now_secs + 3600),
            sas_expiry: format_iso(now_secs + 1800),
            far_expiry: format_iso(now_secs + 86_400),
            too_long_expiry: format_iso(now_secs + 9 * 86_400),
        }
    }
}

/// Formats UTC Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (civil-from-days algorithm).
fn format_iso(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(mo <= 2);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

#[derive(Clone)]
struct DelegationKey {
    oid: String,
    tid: String,
    start: String,
    expiry: String,
    service: String,
    version: String,
    delegated_user_tid: Option<String>,
    secret: Vec<u8>,
}

#[derive(Default)]
struct SasOpts<'a> {
    se: &'a str,
    sks: Option<&'a str>,
    spr: &'a str,
    sduoid: &'a str,
    spk: &'a str,
    srk: &'a str,
    epk: &'a str,
    erk: &'a str,
    rscd: &'a str,
    rsct: &'a str,
    si: &'a str,
}

impl<'a> SasOpts<'a> {
    fn expiry<'b>(&self, default: &'b str) -> &'b str
    where
        'a: 'b,
    {
        if self.se.is_empty() { default } else { self.se }
    }
}

fn tag<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(&xml[start..end])
}

fn hmac_sign(secret: &[u8], text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).expect("HMAC key");
    mac.update(text.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn encode(value: &str) -> String {
    utf8_percent_encode(value, NON_ALPHANUMERIC).to_string()
}

fn build_query(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", encode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn fixed_claims(now_secs: i64, oid: &str, tid: &str) -> Value {
    json!({
        "iss": ISSUER_V1,
        "aud": STORAGE,
        "iat": now_secs - 60,
        "nbf": now_secs - 60,
        "exp": now_secs + 86_400,
        "oid": oid,
        "tid": tid,
    })
}

fn key_info_body(start: &str, expiry: &str, dutid: Option<&str>) -> String {
    let extra = dutid
        .map(|t| format!("<DelegatedUserTid>{t}</DelegatedUserTid>"))
        .unwrap_or_default();
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><KeyInfo><Start>{start}</Start><Expiry>{expiry}</Expiry>{extra}</KeyInfo>"
    )
}

fn request_key(
    http: &Client,
    service_url: &str,
    version: &str,
    token: &str,
    start: &str,
    expiry: &str,
    dutid: Option<&str>,
) -> (StatusCode, HeaderMap, String) {
    let resp = http
        .post(format!(
            "{service_url}/{ACCOUNT}?restype=service&comp=userdelegationkey"
        ))
        .header("x-ms-version", version)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/xml")
        .body(key_info_body(start, expiry, dutid))
        .send()
        .expect("delegation key response");
    let status = resp.status();
    let headers = resp.headers().clone();
    (status, headers, resp.text().unwrap())
}

fn issue_key(
    http: &Client,
    service_url: &str,
    version: &str,
    token: &str,
    window: &Window,
    dutid: Option<&str>,
) -> (HeaderMap, DelegationKey) {
    let (status, headers, xml) = request_key(
        http,
        service_url,
        version,
        token,
        &window.key_start,
        &window.key_expiry,
        dutid,
    );
    assert_eq!(status, 200, "body: {xml}");
    let key = DelegationKey {
        oid: tag(&xml, "SignedOid").expect("SignedOid").to_owned(),
        tid: tag(&xml, "SignedTid").expect("SignedTid").to_owned(),
        start: tag(&xml, "SignedStart").expect("SignedStart").to_owned(),
        expiry: tag(&xml, "SignedExpiry").expect("SignedExpiry").to_owned(),
        service: tag(&xml, "SignedService")
            .expect("SignedService")
            .to_owned(),
        version: tag(&xml, "SignedVersion")
            .expect("SignedVersion")
            .to_owned(),
        delegated_user_tid: tag(&xml, "SignedDelegatedUserTid").map(str::to_owned),
        secret: STANDARD
            .decode(tag(&xml, "Value").expect("Value"))
            .expect("base64 key"),
    };
    (headers, key)
}

fn advance_clock(http: &Client, server: &Server, seconds: u64) {
    let resp = http
        .post(format!(
            "{}/_azuifer/clock/advance?seconds={seconds}",
            server.url("admin")
        ))
        .send()
        .expect("advance clock");
    assert_eq!(resp.status(), 200);
}

fn shared_key_header(path: &str, date: &str) -> String {
    let secret = STANDARD.decode(DEV_KEY).unwrap();
    let canonical = format!(
        "POST\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:{date}\nx-ms-version:{DELEGATION_VERSION}\n/{ACCOUNT}{path}\ncomp:userdelegationkey\nrestype:service"
    );
    format!("SharedKey {ACCOUNT}:{}", hmac_sign(&secret, &canonical))
}

fn sign_queue(
    key: &DelegationKey,
    queue: &str,
    sp: &str,
    window: &Window,
    opts: &SasOpts<'_>,
) -> String {
    let sks = opts.sks.unwrap_or(&key.service);
    let skdutid = key.delegated_user_tid.as_deref().unwrap_or("");
    let se = opts.expiry(&window.sas_expiry);
    let canonical = format!("/queue/{ACCOUNT}/{queue}");
    let msg = [
        sp,
        "",
        se,
        &canonical,
        &key.oid,
        &key.tid,
        &key.start,
        &key.expiry,
        sks,
        &key.version,
        skdutid,
        opts.sduoid,
        "",
        opts.spr,
        DELEGATION_VERSION,
    ]
    .join("\n");
    let sig = hmac_sign(&key.secret, &msg);
    build_query(&[
        ("sv", DELEGATION_VERSION),
        ("sp", sp),
        ("se", se),
        ("skoid", &key.oid),
        ("sktid", &key.tid),
        ("skt", &key.start),
        ("ske", &key.expiry),
        ("sks", sks),
        ("skv", &key.version),
        ("skdutid", skdutid),
        ("sduoid", opts.sduoid),
        ("spr", opts.spr),
        ("si", opts.si),
        ("sig", &sig),
    ])
}

fn sign_table(
    key: &DelegationKey,
    table: &str,
    sp: &str,
    window: &Window,
    opts: &SasOpts<'_>,
) -> String {
    let sks = opts.sks.unwrap_or(&key.service);
    let skdutid = key.delegated_user_tid.as_deref().unwrap_or("");
    let se = opts.expiry(&window.sas_expiry);
    let canonical = format!("/table/{ACCOUNT}/{}", table.to_ascii_lowercase());
    let msg = [
        sp,
        "",
        se,
        &canonical,
        &key.oid,
        &key.tid,
        &key.start,
        &key.expiry,
        sks,
        &key.version,
        skdutid,
        opts.sduoid,
        "",
        opts.spr,
        DELEGATION_VERSION,
        opts.spk,
        opts.srk,
        opts.epk,
        opts.erk,
    ]
    .join("\n");
    let sig = hmac_sign(&key.secret, &msg);
    build_query(&[
        ("sv", DELEGATION_VERSION),
        ("tn", table),
        ("sp", sp),
        ("se", se),
        ("skoid", &key.oid),
        ("sktid", &key.tid),
        ("skt", &key.start),
        ("ske", &key.expiry),
        ("sks", sks),
        ("skv", &key.version),
        ("skdutid", skdutid),
        ("sduoid", opts.sduoid),
        ("spr", opts.spr),
        ("spk", opts.spk),
        ("srk", opts.srk),
        ("epk", opts.epk),
        ("erk", opts.erk),
        ("sig", &sig),
    ])
}

fn sign_file(
    key: &DelegationKey,
    sr: &str,
    share: &str,
    path: Option<&str>,
    sp: &str,
    window: &Window,
    opts: &SasOpts<'_>,
) -> String {
    let sks = opts.sks.unwrap_or(&key.service);
    let skdutid = key.delegated_user_tid.as_deref().unwrap_or("");
    let se = opts.expiry(&window.sas_expiry);
    let canonical = match path {
        Some(p) => format!("/file/{ACCOUNT}/{share}/{p}"),
        None => format!("/file/{ACCOUNT}/{share}"),
    };
    let msg = [
        sp,
        "",
        se,
        &canonical,
        &key.oid,
        &key.tid,
        &key.start,
        &key.expiry,
        sks,
        &key.version,
        skdutid,
        opts.sduoid,
        "",
        opts.spr,
        DELEGATION_VERSION,
        "",
        opts.rscd,
        "",
        "",
        opts.rsct,
    ]
    .join("\n");
    let sig = hmac_sign(&key.secret, &msg);
    build_query(&[
        ("sv", DELEGATION_VERSION),
        ("sr", sr),
        ("sp", sp),
        ("se", se),
        ("skoid", &key.oid),
        ("sktid", &key.tid),
        ("skt", &key.start),
        ("ske", &key.expiry),
        ("sks", sks),
        ("skv", &key.version),
        ("skdutid", skdutid),
        ("sduoid", opts.sduoid),
        ("spr", opts.spr),
        ("rscd", opts.rscd),
        ("rsct", opts.rsct),
        ("sig", &sig),
    ])
}

fn start_basic_clock_server() -> (Server, Client, Window, String) {
    let server = Server::start(
        &[
            "--in-memory",
            "--oauth",
            "basic",
            "--test-clock",
            "--skip-api-version-check",
        ],
        &[],
    );
    let http = client(None);
    let window = Window::current();
    let token = unsigned(&fixed_claims(window.now_secs, TEST_OID, TEST_TID));
    (server, http, window, token)
}
