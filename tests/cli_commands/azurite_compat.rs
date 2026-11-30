//! Real-binary CLI and HTTP integration tests for Azurite drop-in compatibility (ADR-0061):
//! `azuifer azurite ...`, `AZURITE_ACCOUNTS`, `--allow-dev-key-on-bind`,
//! `--disableProductStyleUrl`, `--debug`, `--silent`, and security defaults.

use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{Method, blocking::Client};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::SystemTime,
};

const DEV_ACCOUNT: &str = "devstoreaccount1";
const PUBLIC_DEV_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";

fn key(byte: u8) -> String {
    STANDARD.encode([byte; 32])
}

struct AzuriteServer {
    child: Child,
    blob: String,
    queue: String,
    table: String,
    admin: String,
    services: Vec<String>,
    stderr: Arc<Mutex<String>>,
}

impl AzuriteServer {
    fn start(args: &[&str], env: &[(&str, &str)]) -> Self {
        Self::start_subcommand("azurite", args, env)
    }

    fn start_subcommand(subcommand: &str, args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut command = azuifer();
        for (k, v) in env {
            command.env(k, v);
        }
        let mut child = command
            .arg(subcommand)
            .args(args)
            .arg("--shutdown-on-stdin-eof")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start azuifer azurite");

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        let stderr_clone = Arc::clone(&stderr_buf);
        let err_pipe = child.stderr.take().expect("piped stderr");
        std::thread::spawn(move || {
            let mut reader = BufReader::new(err_pipe);
            let mut text = String::new();
            let _ = reader.read_to_string(&mut text);
            if let Ok(mut guard) = stderr_clone.lock() {
                *guard = text;
            }
        });

        let mut lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
        let (mut blob, mut queue, mut table, mut admin) =
            (String::new(), String::new(), String::new(), String::new());
        let mut services = Vec::new();
        for line in lines.by_ref() {
            let line = line.expect("startup line");
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "blob_url" => {
                        blob = v.to_owned();
                        services.push("blob".to_owned());
                    }
                    "queue_url" => {
                        queue = v.to_owned();
                        services.push("queue".to_owned());
                    }
                    "table_url" => {
                        table = v.to_owned();
                        services.push("table".to_owned());
                    }
                    "dfs_url" => services.push("dfs".to_owned()),
                    "file_url" => services.push("file".to_owned()),
                    "admin_url" => {
                        admin = v.to_owned();
                        break;
                    }
                    _ => {}
                }
            }
        }
        std::thread::spawn(move || lines.for_each(drop));
        assert!(
            !admin.is_empty(),
            "azuifer azurite exited before reporting admin_url; stderr: {}",
            stderr_buf.lock().map(|g| g.clone()).unwrap_or_default()
        );
        Self {
            child,
            blob,
            queue,
            table,
            admin,
            services,
            stderr: stderr_buf,
        }
    }

    fn stop_and_stderr(mut self) -> String {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
        // Give stderr reader thread a brief moment to finish draining EOF.
        std::thread::sleep(std::time::Duration::from_millis(50));
        self.stderr.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl Drop for AzuriteServer {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn sign_blob_or_queue(
    method: &str,
    account: &str,
    key_b64: &str,
    path_and_query: &str,
    extra: &[(&str, &str)],
    content_type: &str,
    body_len: usize,
) -> (String, String, Vec<(String, String)>) {
    let date = httpdate::fmt_http_date(SystemTime::now());
    let mut xms: BTreeMap<String, String> = BTreeMap::new();
    xms.insert("x-ms-date".into(), date.clone());
    xms.insert("x-ms-version".into(), "2023-11-03".into());
    for &(k, v) in extra {
        let lower = k.to_ascii_lowercase();
        if lower.starts_with("x-ms-") {
            xms.insert(lower, v.to_owned());
        }
    }
    let (path, query) = path_and_query
        .split_once('?')
        .map_or((path_and_query, ""), |(p, q)| (p, q));
    let mut params: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pair in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params
            .entry(k.to_ascii_lowercase())
            .or_default()
            .push(v.to_owned());
    }
    let mut canonical_headers = String::new();
    for (k, v) in &xms {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
    }
    let mut canonical_resource = format!("/{account}{path}");
    for (k, mut vals) in params {
        vals.sort();
        canonical_resource.push('\n');
        canonical_resource.push_str(&k);
        canonical_resource.push(':');
        canonical_resource.push_str(&vals.join(","));
    }
    let len_str = if body_len > 0 {
        body_len.to_string()
    } else {
        String::new()
    };
    let string_to_sign = format!(
        "{method}\n\n\n{len_str}\n\n{content_type}\n\n\n\n\n\n\n{canonical_headers}{canonical_resource}"
    );
    let key_bytes = STANDARD.decode(key_b64).unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(&key_bytes).unwrap();
    mac.update(string_to_sign.as_bytes());
    let sig = STANDARD.encode(mac.finalize().into_bytes());
    let auth = format!("SharedKey {account}:{sig}");
    let headers: Vec<(String, String)> = xms.into_iter().collect();
    (date, auth, headers)
}

fn sign_table(account: &str, key_b64: &str, path: &str, content_type: &str) -> (String, String) {
    let date = httpdate::fmt_http_date(SystemTime::now());
    let string_to_sign = format!("POST\n\n{content_type}\n{date}\n/{account}{path}");
    let key_bytes = STANDARD.decode(key_b64).unwrap();
    let mut mac = Hmac::<Sha256>::new_from_slice(&key_bytes).unwrap();
    mac.update(string_to_sign.as_bytes());
    let sig = STANDARD.encode(mac.finalize().into_bytes());
    (date, format!("SharedKey {account}:{sig}"))
}

fn send_signed(
    client: &Client,
    base: &str,
    method: Method,
    creds: (&str, &str),
    path_and_query: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> reqwest::blocking::Response {
    let (account, key_b64) = creds;
    let (_date, auth, xms) = sign_blob_or_queue(
        method.as_str(),
        account,
        key_b64,
        path_and_query,
        extra,
        "",
        body.len(),
    );
    let mut req = client
        .request(method, format!("{base}{path_and_query}"))
        .header("authorization", auth);
    for (k, v) in xms {
        req = req.header(k, v);
    }
    for &(k, v) in extra {
        if !k.to_ascii_lowercase().starts_with("x-ms-") {
            req = req.header(k, v);
        }
    }
    if !body.is_empty() {
        req = req.body(body.to_vec());
    }
    req.send().unwrap()
}

#[test]
fn azurite_subcommand_serves_blob_queue_and_table_with_dev_key() {
    let server = AzuriteServer::start(
        &[
            "--blobHost",
            "127.0.0.1",
            "--blobPort",
            "0",
            "--queueHost",
            "127.0.0.1",
            "--queuePort",
            "0",
            "--tableHost",
            "127.0.0.1",
            "--tablePort",
            "0",
            "--inMemoryPersistence",
            "--extentMemoryLimit",
            "64",
            "--skipApiVersionCheck",
            "--loose",
            "--disableTelemetry",
        ],
        &[],
    );
    assert_eq!(server.services, vec!["blob", "queue", "table"]);
    let client = Client::builder().no_proxy().build().unwrap();

    // Admin readiness & status report lenient + in-memory + 3 Azurite services.
    let status = run(&["status", "--admin-url", &server.admin, "--json"]);
    assert!(status.status.success(), "{}", stderr(&status));
    let info: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(info["compatibility"]["mode"], "lenient");
    assert!(info["location"].is_null());

    // Blob: newer API version (--skipApiVersionCheck) + x-ms-useragent (--loose).
    let dev = (DEV_ACCOUNT, PUBLIC_DEV_KEY);
    let put_c = send_signed(
        &client,
        &server.blob,
        Method::PUT,
        dev,
        "/devstoreaccount1/box?restype=container",
        &[
            ("x-ms-version", "2099-01-01"),
            ("x-ms-useragent", "aspire-test"),
        ],
        b"",
    );
    assert_eq!(put_c.status(), 201);
    let put_b = send_signed(
        &client,
        &server.blob,
        Method::PUT,
        dev,
        "/devstoreaccount1/box/hello.txt",
        &[("x-ms-blob-type", "BlockBlob")],
        b"hello azurite",
    );
    assert_eq!(put_b.status(), 201);
    let get_b = send_signed(
        &client,
        &server.blob,
        Method::GET,
        dev,
        "/devstoreaccount1/box/hello.txt",
        &[],
        b"",
    );
    assert_eq!(get_b.status(), 200);
    assert_eq!(get_b.bytes().unwrap().as_ref(), b"hello azurite");

    // Queue: create queue with devstoreaccount1 key.
    let put_q = send_signed(
        &client,
        &server.queue,
        Method::PUT,
        dev,
        "/devstoreaccount1/jobs",
        &[],
        b"",
    );
    assert_eq!(put_q.status(), 201);

    // Table: create table with devstoreaccount1 key.
    let ct = "application/json";
    let (date, auth) = sign_table(DEV_ACCOUNT, PUBLIC_DEV_KEY, "/devstoreaccount1/Tables", ct);
    let post_t = client
        .post(format!("{}/devstoreaccount1/Tables", server.table))
        .header("x-ms-date", &date)
        .header("x-ms-version", "2023-11-03")
        .header("accept", "application/json;odata=minimalmetadata")
        .header("content-type", ct)
        .header("authorization", auth)
        .body(r#"{"TableName":"items"}"#)
        .send()
        .unwrap();
    assert_eq!(post_t.status(), 201);
}

#[test]
fn azurite_accounts_env_configures_multiple_accounts_and_secondary_keys() {
    let (k1, k2, k3) = (key(11), key(22), key(33));
    let accounts_env = format!("alpha:{k1}:{k2};beta:{k3}");
    let server = AzuriteServer::start(
        &[
            "--blobPort",
            "0",
            "--queuePort",
            "0",
            "--tablePort",
            "0",
            "--inMemoryPersistence",
        ],
        &[("AZURITE_ACCOUNTS", &accounts_env)],
    );
    let client = Client::builder().no_proxy().build().unwrap();

    // Primary key on alpha succeeds.
    assert_eq!(
        send_signed(
            &client,
            &server.blob,
            Method::PUT,
            ("alpha", &k1),
            "/alpha/box1?restype=container",
            &[],
            b"",
        )
        .status(),
        201
    );
    // Secondary key on alpha also succeeds.
    assert_eq!(
        send_signed(
            &client,
            &server.blob,
            Method::HEAD,
            ("alpha", &k2),
            "/alpha/box1?restype=container",
            &[],
            b"",
        )
        .status(),
        200
    );
    // Second account beta succeeds.
    assert_eq!(
        send_signed(
            &client,
            &server.blob,
            Method::PUT,
            ("beta", &k3),
            "/beta/box2?restype=container",
            &[],
            b"",
        )
        .status(),
        201
    );
    // Default devstoreaccount1 is disabled when AZURITE_ACCOUNTS is set (matches Azurite).
    assert_eq!(
        send_signed(
            &client,
            &server.blob,
            Method::PUT,
            (DEV_ACCOUNT, PUBLIC_DEV_KEY),
            "/devstoreaccount1/box3?restype=container",
            &[],
            b"",
        )
        .status(),
        403
    );

    // Invalid AZURITE_ACCOUNTS fails validation without printing any secret key.
    let secret = "not-valid-base64-secret-value!!!";
    let bad = azuifer()
        .env("AZURITE_ACCOUNTS", format!("alpha:{secret}"))
        .args(["config", "validate"])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let err = stderr(&bad);
    assert!(err.contains("Base64"), "{err}");
    assert!(!err.contains(secret), "stderr leaked secret key: {err}");
}

#[test]
fn non_loopback_dev_key_requires_explicit_opt_in_and_warns_under_azurite() {
    // 1. Bare `azuifer serve --bind 0.0.0.0` STILL refuses PUBLIC_DEV_KEY (ADR-0006).
    let refused = run(&["config", "validate", "--bind", "0.0.0.0"]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("the public development Shared Key requires loopback"),
        "{}",
        stderr(&refused)
    );

    // 2. Explicit `--allow-dev-key-on-bind` flag and env var opt in cleanly.
    let allowed_flag = run(&[
        "config",
        "validate",
        "--bind",
        "0.0.0.0",
        "--allow-dev-key-on-bind",
    ]);
    assert!(allowed_flag.status.success(), "{}", stderr(&allowed_flag));

    let allowed_env = azuifer()
        .env("AZUIFER_ALLOW_DEV_KEY_ON_BIND", "true")
        .args(["config", "validate", "--bind", "0.0.0.0"])
        .output()
        .unwrap();
    assert!(allowed_env.status.success(), "{}", stderr(&allowed_env));

    // 3. `azuifer azurite --blobHost 0.0.0.0 ... --silent` succeeds, keeps admin on loopback,
    //    serves devstoreaccount1, and emits a WARN log visible even under --silent.
    let server = AzuriteServer::start(
        &[
            "--blobHost",
            "0.0.0.0",
            "--blobPort",
            "0",
            "--queueHost",
            "0.0.0.0",
            "--queuePort",
            "0",
            "--tableHost",
            "0.0.0.0",
            "--tablePort",
            "0",
            "--inMemoryPersistence",
            "--silent",
        ],
        &[],
    );
    assert!(
        server.admin.starts_with("http://127.0.0.1:"),
        "admin stays on loopback: {}",
        server.admin
    );
    let port = server.blob.rsplit(':').next().unwrap();
    let client = Client::builder().no_proxy().build().unwrap();
    let resp = send_signed(
        &client,
        &format!("http://127.0.0.1:{port}"),
        Method::PUT,
        (DEV_ACCOUNT, PUBLIC_DEV_KEY),
        "/devstoreaccount1/container-optin?restype=container",
        &[],
        b"",
    );
    assert_eq!(resp.status(), 201);
    let err_logs = server.stop_and_stderr();
    assert!(
        err_logs.contains("public development Shared Key on a non-loopback interface"),
        "expected startup warning in stderr: {err_logs}"
    );
    assert!(
        !err_logs.contains("\"message\":\"blob request\""),
        "--silent must suppress INFO request access logs: {err_logs}"
    );

    // 4. `--oauth basic` STILL refuses non-loopback even under `azuifer azurite`.
    let dir = tempfile::tempdir().unwrap();
    let cert = dir.path().join("dummy.pem");
    let key_file = dir.path().join("dummy.key");
    std::fs::write(&cert, "placeholder").unwrap();
    std::fs::write(&key_file, "placeholder").unwrap();
    let oauth_refused = azuifer()
        .args([
            "azurite",
            "--blobHost",
            "0.0.0.0",
            "--cert",
            path(&cert),
            "--key",
            path(&key_file),
            "--oauth",
            "basic",
        ])
        .output()
        .unwrap();
    assert!(!oauth_refused.status.success());
    assert!(
        stderr(&oauth_refused).contains("requires loopback"),
        "{}",
        stderr(&oauth_refused)
    );
}

#[test]
fn azurite_disable_product_style_url_debug_log_help_and_version_work() {
    let dir = tempfile::tempdir().unwrap();
    let debug_log = dir.path().join("azurite-debug.log");
    let server = AzuriteServer::start(
        &[
            "--blobPort",
            "0",
            "--queuePort",
            "0",
            "--tablePort",
            "0",
            "--inMemoryPersistence",
            "--disableProductStyleUrl",
            "--debug",
            path(&debug_log),
        ],
        &[],
    );
    let port = server.blob.rsplit(':').next().unwrap();
    let client = Client::builder().no_proxy().build().unwrap();
    // With `--disableProductStyleUrl`, a Host shaped like `{name}.blob.{domain}` does NOT
    // override the path-style `/devstoreaccount1/...` account segment.
    let resp = send_signed(
        &client,
        &server.blob,
        Method::PUT,
        (DEV_ACCOUNT, PUBLIC_DEV_KEY),
        "/devstoreaccount1/path-style?restype=container",
        &[("host", &format!("svc.blob.internal:{port}"))],
        b"",
    );
    assert_eq!(resp.status(), 201);
    let _ = server.stop_and_stderr();

    let logged = std::fs::read_to_string(&debug_log).expect("debug log written");
    assert!(
        logged.contains("blob request"),
        "expected debug log content: {logged}"
    );

    // Help and version flags work cleanly.
    let help = run(&["--help"]);
    assert!(help.status.success());
    assert!(stdout(&help).contains("azurite"), "{}", stdout(&help));

    let az_help = run(&["azurite", "--help"]);
    assert!(az_help.status.success());
    assert!(
        stdout(&az_help).contains("--blobHost"),
        "{}",
        stdout(&az_help)
    );

    let az_ver = run(&["azurite", "-v"]);
    assert!(az_ver.status.success());
    assert!(stdout(&az_ver).contains("azuifer"), "{}", stdout(&az_ver));
}

#[test]
fn single_service_azurite_aliases_run_one_service_and_reject_mismatched_flags() {
    let client = Client::builder().no_proxy().build().unwrap();
    let dev = (DEV_ACCOUNT, PUBLIC_DEV_KEY);

    // azurite-blob starts only Blob and answers requests.
    let blob_srv = AzuriteServer::start_subcommand(
        "azurite-blob",
        &[
            "--blobHost",
            "127.0.0.1",
            "--blobPort",
            "0",
            "--inMemoryPersistence",
        ],
        &[],
    );
    assert_eq!(blob_srv.services, vec!["blob"]);
    assert_eq!(
        send_signed(
            &client,
            &blob_srv.blob,
            Method::PUT,
            dev,
            "/devstoreaccount1/blobonly?restype=container",
            &[],
            b"",
        )
        .status(),
        201
    );
    drop(blob_srv);

    // azurite-queue starts only Queue and answers requests.
    let queue_srv = AzuriteServer::start_subcommand(
        "azurite-queue",
        &[
            "--queueHost",
            "127.0.0.1",
            "--queuePort",
            "0",
            "--inMemoryPersistence",
        ],
        &[],
    );
    assert_eq!(queue_srv.services, vec!["queue"]);
    assert_eq!(
        send_signed(
            &client,
            &queue_srv.queue,
            Method::PUT,
            dev,
            "/devstoreaccount1/qonly",
            &[],
            b"",
        )
        .status(),
        201
    );
    drop(queue_srv);

    // azurite-table starts only Table and answers requests.
    let table_srv = AzuriteServer::start_subcommand(
        "azurite-table",
        &[
            "--tableHost",
            "127.0.0.1",
            "--tablePort",
            "0",
            "--inMemoryPersistence",
        ],
        &[],
    );
    assert_eq!(table_srv.services, vec!["table"]);
    let ct = "application/json";
    let (date, auth) = sign_table(DEV_ACCOUNT, PUBLIC_DEV_KEY, "/devstoreaccount1/Tables", ct);
    let post_t = client
        .post(format!("{}/devstoreaccount1/Tables", table_srv.table))
        .header("x-ms-date", &date)
        .header("x-ms-version", "2023-11-03")
        .header("accept", "application/json;odata=minimalmetadata")
        .header("content-type", ct)
        .header("authorization", auth)
        .body(r#"{"TableName":"tonly"}"#)
        .send()
        .unwrap();
    assert_eq!(post_t.status(), 201);
    drop(table_srv);

    // Mismatched flags fail cleanly for each alias.
    for (subcmd, bad_flag, val) in [
        ("azurite-blob", "--queuePort", "10001"),
        ("azurite-queue", "--blobHost", "127.0.0.1"),
        ("azurite-table", "--queueHost", "127.0.0.1"),
    ] {
        let out = run(&[subcmd, bad_flag, val]);
        assert!(!out.status.success(), "{subcmd} {bad_flag} should fail");
        assert!(
            stderr(&out).contains(bad_flag),
            "{subcmd} stderr: {}",
            stderr(&out)
        );
    }
}
