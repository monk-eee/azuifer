//! Integration tests for ADR-0064: Blob container encryption scopes, blob encryption scopes,
//! and customer-provided encryption keys (CPK).

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{
    Method, Url,
    blocking::{Client, Response},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{BufRead as _, BufReader},
    path::Path,
    process::{Child, Command, Stdio},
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
    child: Child,
    blob: String,
    client: Client,
}

impl Emulator {
    fn start(location: Option<&Path>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_azuifer"));
        for (name, _) in std::env::vars_os() {
            if name
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("AZUIFER_")
            {
                command.env_remove(name);
            }
        }
        command
            .env("AZUIFER_ACCOUNT_NAME", ACCOUNT)
            .env("AZUIFER_ACCOUNT_KEY", STANDARD.encode(KEY))
            .args([
                "serve",
                "--port",
                "0",
                "--admin-port",
                "0",
                "--services",
                "blob",
                "--shutdown-on-stdin-eof",
            ]);
        match location {
            Some(path) => {
                command.arg("--location").arg(path);
            }
            None => {
                command.arg("--in-memory");
            }
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("start azuifer");
        let mut lines = BufReader::new(child.stdout.take().expect("stdout")).lines();
        let mut blob = None;
        for line in lines.by_ref() {
            let line = line.expect("startup line");
            if let Some(url) = line.strip_prefix("blob_url=") {
                blob = Some(url.to_owned());
            } else if line.starts_with("admin_url=") {
                break;
            }
        }
        std::thread::spawn(move || lines.for_each(drop));
        Self {
            child,
            blob: blob.expect("blob_url"),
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

impl Drop for Emulator {
    fn drop(&mut self) {
        let _ = self.child.stdin.take();
        let _ = self.child.wait();
    }
}

fn shared_key(
    method: &str,
    parsed: &Url,
    headers: &[(String, String)],
    content_length: &str,
) -> String {
    let find = |target: &str| {
        headers
            .iter()
            .find(|(k, _)| k == target)
            .map(|(_, v)| v.as_str())
            .unwrap_or("")
    };
    let mut xms: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in headers {
        if k.starts_with("x-ms-") {
            xms.entry(k.clone()).or_default().push(v.trim().to_owned());
        }
    }
    let mut canon_headers = String::new();
    for (k, vs) in xms {
        canon_headers.push_str(&k);
        canon_headers.push(':');
        canon_headers.push_str(&vs.join(","));
        canon_headers.push('\n');
    }
    let mut canon_resource = format!("/{ACCOUNT}{}", parsed.path());
    let mut params: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (k, v) in parsed.query_pairs() {
        params
            .entry(k.to_ascii_lowercase())
            .or_default()
            .push(v.into_owned());
    }
    for (k, mut vs) in params {
        vs.sort();
        canon_resource.push('\n');
        canon_resource.push_str(&k);
        canon_resource.push(':');
        canon_resource.push_str(&vs.join(","));
    }
    let string_to_sign = format!(
        "{method}\n{}\n{}\n{content_length}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{canon_headers}{canon_resource}",
        find("content-encoding"),
        find("content-language"),
        find("content-md5"),
        find("content-type"),
        "",
        find("if-modified-since"),
        find("if-match"),
        find("if-none-match"),
        find("if-unmodified-since"),
        find("range"),
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(&KEY).expect("hmac key");
    mac.update(string_to_sign.as_bytes());
    let sig = STANDARD.encode(mac.finalize().into_bytes());
    format!("SharedKey {ACCOUNT}:{sig}")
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
