//! Integration tests for ADR-0064: Blob container encryption scopes, blob encryption scopes,
//! and customer-provided encryption keys (CPK).

mod common;

use crate::common::{
    server,
    signing::{self, KeyScheme, SharedKey},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{
    Method, Url,
    blocking::{Client, Response},
};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    process::Stdio,
    time::{SystemTime, UNIX_EPOCH},
};

#[path = "blob_encryption_http/cpk.rs"]
mod cpk;
#[path = "blob_encryption_http/cpk_races.rs"]
mod cpk_races;

const ACCOUNT: &str = "testaccount";
const VERSION: &str = "2023-11-03";
const KEY: [u8; 32] = [64; 32];

struct Emulator {
    _child: server::Process,
    blob: String,
    client: Client,
}

impl Emulator {
    fn start(location: Option<&Path>) -> Self {
        let mut command = server::serve(server::account(ACCOUNT, &KEY), Some("blob"), location);
        command.stderr(Stdio::null());
        let (child, listeners) = server::spawn(&mut command);
        Self {
            _child: child,
            blob: listeners.url("blob").into(),
            client: Client::builder().no_proxy().build().expect("client"),
        }
    }

    fn send(
        &self,
        method: Method,
        path_and_query: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Response {
        let url = format!("{}/{ACCOUNT}{path_and_query}", self.blob);
        let parsed = Url::parse(&url).expect("parse url");
        let date = httpdate::fmt_http_date(
            UNIX_EPOCH
                + SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .expect("system clock"),
        );
        let mut all_headers: Vec<(String, String)> = vec![
            ("x-ms-date".into(), date),
            ("x-ms-version".into(), VERSION.into()),
        ];
        for (name, value) in headers {
            all_headers.push((name.to_ascii_lowercase(), (*value).to_owned()));
        }
        let content_length = if body.is_empty() {
            String::new()
        } else {
            body.len().to_string()
        };
        let auth = shared_key(method.as_str(), &parsed, &all_headers, &content_length);
        let mut req = self.client.request(method, &url);
        for (name, value) in &all_headers {
            req = req.header(name, value);
        }
        req = req.header("authorization", auth);
        if !body.is_empty() {
            req = req.body(body.to_vec());
        } else {
            req = req.header("content-length", "0");
        }
        req.send().expect("send request")
    }
}

fn shared_key(
    method: &str,
    parsed: &Url,
    headers: &[(String, String)],
    content_length: &str,
) -> String {
    let mut canonical = signing::Headers::new();
    for (name, value) in headers {
        if name.starts_with("x-ms-") {
            canonical
                .entry(name.clone())
                .and_modify(|v| {
                    v.push(',');
                    v.push_str(value.trim());
                })
                .or_insert_with(|| value.trim().to_owned());
        } else {
            canonical
                .entry(name.clone())
                .or_insert_with(|| value.clone());
        }
    }
    SharedKey(ACCOUNT, &KEY).authorization(
        KeyScheme::Full,
        method,
        parsed,
        &canonical,
        content_length,
    )
}

fn cpk_pair(seed: u8) -> (String, String) {
    let mut bytes = [0u8; 32];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = seed.wrapping_add((i as u8).wrapping_mul(7));
    }
    let key_b64 = STANDARD.encode(bytes);
    let sha_b64 = STANDARD.encode(Sha256::digest(bytes));
    (key_b64, sha_b64)
}

fn header_str<'a>(resp: &'a Response, name: &str) -> Option<&'a str> {
    resp.headers().get(name).and_then(|v| v.to_str().ok())
}

#[test]
fn container_encryption_scope_create_properties_list_and_validation() {
    let emu = Emulator::start(None);

    // Default container surfaces $account-encryption-key and deny=false.
    let resp = emu.send(Method::PUT, "/default-box?restype=container", &[], b"");
    assert_eq!(resp.status(), 201);
    let props = emu.send(Method::GET, "/default-box?restype=container", &[], b"");
    assert_eq!(props.status(), 200);
    assert_eq!(
        header_str(&props, "x-ms-default-encryption-scope"),
        Some("$account-encryption-key")
    );
    assert_eq!(
        header_str(&props, "x-ms-deny-encryption-scope-override"),
        Some("false")
    );

    // Scoped container with deny override = true.
    let resp = emu.send(
        Method::PUT,
        "/scoped-box?restype=container",
        &[
            ("x-ms-default-encryption-scope", "tenant-a"),
            ("x-ms-deny-encryption-scope-override", "true"),
        ],
        b"",
    );
    assert_eq!(resp.status(), 201);
    let props = emu.send(Method::HEAD, "/scoped-box?restype=container", &[], b"");
    assert_eq!(props.status(), 200);
    assert_eq!(
        header_str(&props, "x-ms-default-encryption-scope"),
        Some("tenant-a")
    );
    assert_eq!(
        header_str(&props, "x-ms-deny-encryption-scope-override"),
        Some("true")
    );

    // List Containers emits stored scope & override flag for each container.
    let list = emu.send(Method::GET, "/?comp=list", &[], b"");
    assert_eq!(list.status(), 200);
    let xml = list.text().expect("list xml");
    assert!(
        xml.contains("<DefaultEncryptionScope>$account-encryption-key</DefaultEncryptionScope>")
    );
    assert!(xml.contains("<DenyEncryptionScopeOverride>false</DenyEncryptionScopeOverride>"));
    assert!(xml.contains("<DefaultEncryptionScope>tenant-a</DefaultEncryptionScope>"));
    assert!(xml.contains("<DenyEncryptionScopeOverride>true</DenyEncryptionScopeOverride>"));

    // Invalid container encryption headers return 400 InvalidHeaderValue.
    for (name, hdrs) in [
        (
            "deny-without-scope",
            vec![("x-ms-deny-encryption-scope-override", "true")],
        ),
        (
            "bad-bool",
            vec![
                ("x-ms-default-encryption-scope", "tenant-b"),
                ("x-ms-deny-encryption-scope-override", "yes"),
            ],
        ),
        ("bad-scope", vec![("x-ms-default-encryption-scope", "-bad")]),
    ] {
        let resp = emu.send(
            Method::PUT,
            &format!("/{name}?restype=container"),
            &hdrs,
            b"",
        );
        assert_eq!(resp.status(), 400, "{name}");
        assert_eq!(
            header_str(&resp, "x-ms-error-code"),
            Some("InvalidHeaderValue"),
            "{name}"
        );
    }
}

#[test]
fn blob_encryption_scope_inheritance_override_and_deny_policy() {
    let emu = Emulator::start(None);

    // Container allowing overrides with default scope tenant-a.
    assert_eq!(
        emu.send(
            Method::PUT,
            "/allow-box?restype=container",
            &[
                ("x-ms-default-encryption-scope", "tenant-a"),
                ("x-ms-deny-encryption-scope-override", "false"),
            ],
            b"",
        )
        .status(),
        201
    );

    // Blob without explicit scope inherits tenant-a.
    let put = emu.send(
        Method::PUT,
        "/allow-box/inherited.txt",
        &[("x-ms-blob-type", "BlockBlob")],
        b"hello",
    );
    assert_eq!(put.status(), 201);
    assert_eq!(
        header_str(&put, "x-ms-request-server-encrypted"),
        Some("true")
    );
    assert_eq!(header_str(&put, "x-ms-encryption-scope"), Some("tenant-a"));

    let get = emu.send(Method::GET, "/allow-box/inherited.txt", &[], b"");
    assert_eq!(get.status(), 200);
    assert_eq!(header_str(&get, "x-ms-server-encrypted"), Some("true"));
    assert_eq!(header_str(&get, "x-ms-encryption-scope"), Some("tenant-a"));

    // Explicit override to tenant-b succeeds when deny_override is false.
    let put_override = emu.send(
        Method::PUT,
        "/allow-box/overridden.txt",
        &[
            ("x-ms-blob-type", "BlockBlob"),
            ("x-ms-encryption-scope", "tenant-b"),
        ],
        b"world",
    );
    assert_eq!(put_override.status(), 201);
    assert_eq!(
        header_str(&put_override, "x-ms-encryption-scope"),
        Some("tenant-b")
    );

    let list = emu.send(
        Method::GET,
        "/allow-box?restype=container&comp=list",
        &[],
        b"",
    );
    assert_eq!(list.status(), 200);
    let xml = list.text().expect("list xml");
    assert!(xml.contains("<EncryptionScope>tenant-a</EncryptionScope>"));
    assert!(xml.contains("<EncryptionScope>tenant-b</EncryptionScope>"));

    // Container denying overrides with default scope locked-scope.
    assert_eq!(
        emu.send(
            Method::PUT,
            "/deny-box?restype=container",
            &[
                ("x-ms-default-encryption-scope", "locked-scope"),
                ("x-ms-deny-encryption-scope-override", "true"),
            ],
            b"",
        )
        .status(),
        201
    );

    // Inherited write and explicit matching scope succeed.
    assert_eq!(
        emu.send(
            Method::PUT,
            "/deny-box/a.txt",
            &[("x-ms-blob-type", "BlockBlob")],
            b"ok",
        )
        .status(),
        201
    );
    assert_eq!(
        emu.send(
            Method::PUT,
            "/deny-box/b.txt",
            &[
                ("x-ms-blob-type", "BlockBlob"),
                ("x-ms-encryption-scope", "locked-scope"),
            ],
            b"ok",
        )
        .status(),
        201
    );

    // Mismatched scope or CPK is rejected with 403 RequestForbiddenByContainerEncryptionPolicy.
    let wrong_scope = emu.send(
        Method::PUT,
        "/deny-box/c.txt",
        &[
            ("x-ms-blob-type", "BlockBlob"),
            ("x-ms-encryption-scope", "other-scope"),
        ],
        b"no",
    );
    assert_eq!(wrong_scope.status(), 403);
    assert_eq!(
        header_str(&wrong_scope, "x-ms-error-code"),
        Some("RequestForbiddenByContainerEncryptionPolicy")
    );

    let (key_a, sha_a) = cpk_pair(0x11);
    let cpk_denied = emu.send(
        Method::PUT,
        "/deny-box/d.txt",
        &[
            ("x-ms-blob-type", "BlockBlob"),
            ("x-ms-encryption-key", &key_a),
            ("x-ms-encryption-key-sha256", &sha_a),
            ("x-ms-encryption-algorithm", "AES256"),
        ],
        b"no",
    );
    assert_eq!(cpk_denied.status(), 403);
    assert_eq!(
        header_str(&cpk_denied, "x-ms-error-code"),
        Some("RequestForbiddenByContainerEncryptionPolicy")
    );

    let block_denied = emu.send(
        Method::PUT,
        "/deny-box/e.txt?comp=block&blockid=YmxrMQ%3D%3D",
        &[("x-ms-encryption-scope", "other-scope")],
        b"no",
    );
    assert_eq!(block_denied.status(), 403);
    assert_eq!(
        header_str(&block_denied, "x-ms-error-code"),
        Some("RequestForbiddenByContainerEncryptionPolicy")
    );
}
