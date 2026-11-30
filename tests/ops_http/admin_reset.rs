//! Opt-in live state reset on the admin listener (`POST /_admin/reset`, ADR-0063):
//! disabled-by-default safety, in-memory and persistent SQLite + extent resets across all
//! five services, selective `?service=`, optional `?faults=true` / `?clock=true`, startup
//! configuration preservation (versioning), and persistence across restarts.

use super::*;
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

const ACCOUNT: &str = "devstoreaccount1";
const DEV_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
const VERSION: &str = "2023-11-03";

fn parse_json(response: reqwest::blocking::Response) -> Value {
    let text = response.text().unwrap();
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("invalid JSON `{text}`: {error}"))
}

/// Signs and sends an arbitrary request with an optional body (and content-type) against any service.
fn send_signed(
    server: &Server,
    service: &str,
    method: &str,
    target: &str,
    extra: &[(&str, &str)],
    content_type: Option<&str>,
    body: Vec<u8>,
) -> reqwest::blocking::Response {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let date = httpdate::fmt_http_date(std::time::SystemTime::now());
    let mut headers: BTreeMap<String, String> = BTreeMap::from([
        ("x-ms-date".into(), date.clone()),
        ("x-ms-version".into(), VERSION.into()),
    ]);
    for (name, value) in extra {
        headers.insert((*name).into(), (*value).into());
    }
    let (scheme, message) = if service == "table" {
        let comp = query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(k, _)| *k == "comp")
            .map(|(_, v)| format!("?comp={v}"))
            .unwrap_or_default();
        ("SharedKeyLite", format!("{date}\n/{ACCOUNT}{path}{comp}"))
    } else {
        let canonical_headers: String = headers
            .iter()
            .filter(|(name, _)| name.starts_with("x-ms-"))
            .map(|(name, value)| format!("{name}:{value}\n"))
            .collect();
        let canonical_query: BTreeMap<&str, &str> = query
            .split('&')
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.split_once('='))
            .collect();
        let canonical_query: String = canonical_query
            .iter()
            .map(|(k, v)| format!("\n{k}:{v}"))
            .collect();
        let len = if body.is_empty() {
            String::new()
        } else {
            body.len().to_string()
        };
        let ct = content_type.unwrap_or("");
        (
            "SharedKey",
            format!(
                "{method}\n\n\n{len}\n\n{ct}\n\n\n\n\n\n\n{canonical_headers}/{ACCOUNT}{path}{canonical_query}"
            ),
        )
    };
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&STANDARD.decode(DEV_KEY).unwrap()).unwrap();
    mac.update(message.as_bytes());
    headers.insert(
        "authorization".into(),
        format!(
            "{scheme} {ACCOUNT}:{}",
            STANDARD.encode(mac.finalize().into_bytes())
        ),
    );
    if let Some(ct) = content_type {
        headers.insert("content-type".into(), ct.into());
    }
    let mut req = client().request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{}{target}", server.url(service)),
    );
    for (name, value) in headers {
        req = req.header(name, value);
    }
    if !body.is_empty() || method == "PUT" || method == "POST" {
        req = req.body(body);
    }
    req.send().unwrap()
}

fn populate_all_five_services(server: &Server) {
    // 1. Blob: container + block blob + snapshot + container immutability policy.
    assert_eq!(
        send_signed(
            server,
            "blob",
            "PUT",
            "/devstoreaccount1/box1?restype=container",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );
    assert_eq!(
        send_signed(
            server,
            "blob",
            "PUT",
            "/devstoreaccount1/box1/hello.txt",
            &[("x-ms-blob-type", "BlockBlob")],
            Some("text/plain"),
            b"hello-blob".to_vec()
        )
        .status(),
        201
    );
    assert_eq!(
        send_signed(
            server,
            "blob",
            "PUT",
            "/devstoreaccount1/box1/hello.txt?comp=snapshot",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );
    assert_eq!(
        client()
            .put(format!(
                "{}/_admin/containers/{ACCOUNT}/box1/immutability-policy",
                server.url("admin")
            ))
            .header("content-type", "application/json")
            .body(r#"{"retention_days":7,"locked":false}"#)
            .send()
            .unwrap()
            .status(),
        200
    );

    // 2. DFS: HNS directory and file inside box1.
    assert_eq!(
        send_signed(
            server,
            "dfs",
            "PUT",
            "/devstoreaccount1/box1/dir?resource=directory",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );
    assert_eq!(
        send_signed(
            server,
            "dfs",
            "PUT",
            "/devstoreaccount1/box1/dir/nested.txt?resource=file",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );

    // 3. Queue: queue + message.
    assert_eq!(
        send_signed(
            server,
            "queue",
            "PUT",
            "/devstoreaccount1/queue1",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );
    assert_eq!(
        send_signed(
            server,
            "queue",
            "POST",
            "/devstoreaccount1/queue1/messages",
            &[],
            Some("application/xml"),
            b"<QueueMessage><MessageText>hello-queue</MessageText></QueueMessage>".to_vec()
        )
        .status(),
        201
    );

    // 4. Table: table + entity.
    assert_eq!(
        send_signed(
            server,
            "table",
            "POST",
            "/devstoreaccount1/Tables",
            &[("accept", "application/json;odata=minimalmetadata")],
            Some("application/json"),
            br#"{"TableName":"Items"}"#.to_vec()
        )
        .status(),
        201
    );
    assert_eq!(
        send_signed(
            server,
            "table",
            "POST",
            "/devstoreaccount1/Items",
            &[("accept", "application/json;odata=minimalmetadata")],
            Some("application/json"),
            br#"{"PartitionKey":"p1","RowKey":"r1","Value":"v1"}"#.to_vec()
        )
        .status(),
        201
    );

    // 5. FileREST: share + directory + file + 5-byte range.
    assert_eq!(
        send_signed(
            server,
            "file",
            "PUT",
            "/devstoreaccount1/share1?restype=share",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );
    assert_eq!(
        send_signed(
            server,
            "file",
            "PUT",
            "/devstoreaccount1/share1/sub?restype=directory",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );
    assert_eq!(
        send_signed(
            server,
            "file",
            "PUT",
            "/devstoreaccount1/share1/sub/doc.txt",
            &[("x-ms-type", "file"), ("x-ms-content-length", "5")],
            None,
            vec![]
        )
        .status(),
        201
    );
    assert_eq!(
        send_signed(
            server,
            "file",
            "PUT",
            "/devstoreaccount1/share1/sub/doc.txt?comp=range",
            &[("x-ms-write", "update"), ("x-ms-range", "bytes=0-4")],
            Some("application/octet-stream"),
            b"hello".to_vec()
        )
        .status(),
        201
    );
}

fn assert_all_five_empty(server: &Server) {
    let blob_list = send_signed(
        server,
        "blob",
        "GET",
        "/devstoreaccount1?comp=list",
        &[],
        None,
        vec![],
    );
    assert_eq!(blob_list.status(), 200);
    assert!(!blob_list.text().unwrap().contains("<Name>box1</Name>"));

    let dfs_list = send_signed(
        server,
        "dfs",
        "GET",
        "/devstoreaccount1?resource=account",
        &[],
        None,
        vec![],
    );
    assert_eq!(dfs_list.status(), 200);
    assert_eq!(
        parse_json(dfs_list)["filesystems"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    let queue_list = send_signed(
        server,
        "queue",
        "GET",
        "/devstoreaccount1?comp=list",
        &[],
        None,
        vec![],
    );
    assert_eq!(queue_list.status(), 200);
    assert!(!queue_list.text().unwrap().contains("<Name>queue1</Name>"));

    let table_list = send_signed(
        server,
        "table",
        "GET",
        "/devstoreaccount1/Tables",
        &[("accept", "application/json;odata=minimalmetadata")],
        None,
        vec![],
    );
    assert_eq!(table_list.status(), 200);
    assert_eq!(parse_json(table_list)["value"].as_array().unwrap().len(), 0);

    let file_list = send_signed(
        server,
        "file",
        "GET",
        "/devstoreaccount1?comp=list",
        &[],
        None,
        vec![],
    );
    assert_eq!(file_list.status(), 200);
    assert!(!file_list.text().unwrap().contains("<Name>share1</Name>"));
}

fn extent_count(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("extent-"))
        .count()
}

#[test]
fn admin_reset_is_disabled_by_default_and_preserves_data() {
    let server = Server::start(&[], &[]);
    let http = client();
    let admin = server.url("admin");

    assert_eq!(status_json(&http, &server)["admin_reset"], false);
    assert_eq!(
        send_signed(
            &server,
            "blob",
            "PUT",
            "/devstoreaccount1/keep?restype=container",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );

    assert_eq!(
        http.post(format!("{admin}/_admin/reset"))
            .send()
            .unwrap()
            .status(),
        404
    );

    let head = send_signed(
        &server,
        "blob",
        "HEAD",
        "/devstoreaccount1/keep?restype=container",
        &[],
        None,
        vec![],
    );
    assert_eq!(head.status(), 200, "disabled reset must never drop data");
}

#[test]
fn admin_reset_clears_all_five_services_selectively_and_with_faults_and_clock() {
    let server = Server::start(
        &[
            "--admin-reset",
            "--fault-injection",
            "--test-clock",
            "--services",
            "blob,dfs,file,queue,table",
            "--queue-port",
            "0",
            "--table-port",
            "0",
            "--dfs-port",
            "0",
            "--file-port",
            "0",
            "--hns-accounts",
            ACCOUNT,
            "--versioning-accounts",
            ACCOUNT,
        ],
        &[],
    );
    let http = client();
    let admin = server.url("admin");
    assert_eq!(status_json(&http, &server)["admin_reset"], true);

    populate_all_five_services(&server);

    // Storage listeners never expose /_admin/reset.
    for service in ["blob", "dfs", "queue", "table", "file"] {
        let resp = http
            .post(format!("{}/_admin/reset", server.url(service)))
            .send()
            .unwrap();
        assert_ne!(
            resp.status(),
            200,
            "{service} listener must not serve /_admin/reset"
        );
    }

    // Add a fault rule and advance the test clock by 1 hour.
    assert_eq!(
        http.post(format!("{admin}/_admin/faults"))
            .header("content-type", "application/json")
            .body(r#"{"service":"queue","status":503}"#)
            .send()
            .unwrap()
            .status(),
        201
    );
    let clock_before =
        parse_json(http.get(format!("{admin}/_azuifer/clock")).send().unwrap())["unix_ms"]
            .as_i64()
            .unwrap();
    let clock_advanced = parse_json(
        http.post(format!("{admin}/_azuifer/clock/advance?seconds=300"))
            .send()
            .unwrap(),
    )["unix_ms"]
        .as_i64()
        .unwrap();
    assert!(clock_advanced >= clock_before + 290_000);

    // Invalid query parameters return 400 JSON and touch nothing.
    for bad in ["?service=bogus", "?faults=maybe", "?unknown=1"] {
        let resp = http
            .post(format!("{admin}/_admin/reset{bad}"))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400, "{bad}");
        assert!(parse_json(resp)["error"].is_string());
    }

    // Selective reset of Queue preserves Blob/DFS, Table, FileREST, faults, and clock.
    let partial = http
        .post(format!("{admin}/_admin/reset?service=queue"))
        .send()
        .unwrap();
    assert_eq!(partial.status(), 200);
    assert_eq!(partial.headers()["content-type"], "application/json");
    let body = parse_json(partial);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["services"], serde_json::json!(["queue"]));
    assert_eq!(body["cleared"]["queue"]["queues"], 1);
    assert_eq!(body["cleared"]["queue"]["messages"], 1);
    assert_eq!(body["faults_cleared"], false);
    assert_eq!(body["clock_reset"], false);

    // Blob, Table, and FileREST data survived the queue-only reset; fault rule still active.
    assert_eq!(
        send_signed(
            &server,
            "blob",
            "GET",
            "/devstoreaccount1/box1/hello.txt",
            &[],
            None,
            vec![]
        )
        .status(),
        200
    );
    assert_eq!(
        send_signed(
            &server,
            "file",
            "GET",
            "/devstoreaccount1/share1/sub/doc.txt",
            &[],
            None,
            vec![]
        )
        .status(),
        200
    );
    assert_eq!(
        parse_json(http.get(format!("{admin}/_admin/faults")).send().unwrap())["rules"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Full reset with ?faults=true&clock=true clears everything cleanly.
    let full = http
        .post(format!("{admin}/_admin/reset?faults=true&clock=true"))
        .send()
        .unwrap();
    assert_eq!(full.status(), 200);
    let full_json = parse_json(full);
    assert_eq!(full_json["status"], "ok");
    assert_eq!(
        full_json["services"],
        serde_json::json!(["blob", "queue", "table", "dfs", "file"])
    );
    assert_eq!(full_json["cleared"]["blob_dfs"]["containers"], 1);
    assert_eq!(full_json["cleared"]["blob_dfs"]["blobs"], 2);
    assert_eq!(full_json["cleared"]["blob_dfs"]["directories"], 1);
    assert_eq!(full_json["cleared"]["table"]["tables"], 1);
    assert_eq!(full_json["cleared"]["table"]["entities"], 1);
    assert_eq!(full_json["cleared"]["file"]["shares"], 1);
    assert_eq!(full_json["faults_cleared"], true);
    assert_eq!(full_json["clock_reset"], true);

    assert_all_five_empty(&server);
    assert_eq!(
        parse_json(http.get(format!("{admin}/_admin/faults")).send().unwrap())["rules"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    let clock_after =
        parse_json(http.get(format!("{admin}/_azuifer/clock")).send().unwrap())["unix_ms"]
            .as_i64()
            .unwrap();
    assert!(
        clock_after < clock_advanced - 200_000,
        "test clock offset must be reset"
    );

    // Fresh writes succeed immediately after reset AND startup versioning stays active.
    assert_eq!(
        send_signed(
            &server,
            "blob",
            "PUT",
            "/devstoreaccount1/fresh?restype=container",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );
    let fresh_blob = send_signed(
        &server,
        "blob",
        "PUT",
        "/devstoreaccount1/fresh/item.txt",
        &[("x-ms-blob-type", "BlockBlob")],
        Some("text/plain"),
        b"after-reset".to_vec(),
    );
    assert_eq!(fresh_blob.status(), 201);
    assert!(
        fresh_blob.headers().contains_key("x-ms-version-id"),
        "versioning startup config must survive reset"
    );
    assert_eq!(
        send_signed(
            &server,
            "queue",
            "PUT",
            "/devstoreaccount1/queue2",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );
}

#[test]
fn admin_reset_clears_persistent_sqlite_and_disk_extents_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let loc = dir.path().to_str().unwrap();
    let args = [
        "--location",
        loc,
        "--admin-reset",
        "--services",
        "blob,dfs,file,queue,table",
        "--queue-port",
        "0",
        "--table-port",
        "0",
        "--dfs-port",
        "0",
        "--file-port",
        "0",
        "--hns-accounts",
        ACCOUNT,
    ];

    {
        let server = Server::start(&args, &[]);
        populate_all_five_services(&server);
        assert!(
            extent_count(&dir.path().join("content")) > 0,
            "blob/dfs disk extents expected before reset"
        );
        assert!(
            extent_count(&dir.path().join("file").join("content")) > 0,
            "file disk extents expected before reset"
        );

        let reset = client()
            .post(format!("{}/_admin/reset", server.url("admin")))
            .send()
            .unwrap();
        assert_eq!(reset.status(), 200);
        assert_all_five_empty(&server);
        assert_eq!(
            extent_count(&dir.path().join("content")),
            0,
            "blob/dfs disk extents must be reclaimed on reset"
        );
        assert_eq!(
            extent_count(&dir.path().join("file").join("content")),
            0,
            "file disk extents must be reclaimed on reset"
        );
    }

    // Restarting against the same persistent data directory must observe clean empty state.
    let restarted = Server::start(&args, &[]);
    assert_all_five_empty(&restarted);
    assert_eq!(
        send_signed(
            &restarted,
            "blob",
            "PUT",
            "/devstoreaccount1/postrestart?restype=container",
            &[],
            None,
            vec![]
        )
        .status(),
        201
    );
}

#[test]
fn admin_reset_env_and_toml_config_and_disabled_subsystem_refusals() {
    let server = Server::start(&["--services", "blob"], &[("AZUIFER_ADMIN_RESET", "true")]);
    let http = client();
    let admin = server.url("admin");
    assert_eq!(status_json(&http, &server)["admin_reset"], true);

    for (query, expected) in [
        ("?service=queue", "not running"),
        ("?faults=true", "fault injection is not enabled"),
        ("?clock=true", "test clock is not enabled"),
    ] {
        let resp = http
            .post(format!("{admin}/_admin/reset{query}"))
            .send()
            .unwrap();
        assert_eq!(resp.status(), 400, "{query}");
        let msg = parse_json(resp)["error"].as_str().unwrap().to_owned();
        assert!(msg.contains(expected), "{query}: {msg}");
    }

    let ok = http.post(format!("{admin}/_admin/reset")).send().unwrap();
    assert_eq!(ok.status(), 200);
    assert_eq!(parse_json(ok)["services"], serde_json::json!(["blob"]));
    drop(server);

    // TOML admin_reset = true also enables the endpoint.
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("reset.toml");
    std::fs::write(&cfg, "admin_reset = true\n").unwrap();
    let toml_server = Server::start(
        &["--config", cfg.to_str().unwrap(), "--services", "blob"],
        &[],
    );
    assert_eq!(status_json(&http, &toml_server)["admin_reset"], true);
    assert_eq!(
        http.post(format!("{}/_admin/reset", toml_server.url("admin")))
            .send()
            .unwrap()
            .status(),
        200
    );
}
