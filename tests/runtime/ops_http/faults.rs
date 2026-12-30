//! Opt-in deterministic admin fault injection (ADR-0042): disabled-by-default safety,
//! loopback enforcement, all five services' native XML/JSON error shapes, hit-count
//! auto-expiry, artificial latency, `HEAD` body suppression, unread-body drain on
//! keep-alive retries, and rule CRUD.

use super::*;
use crate::common::server::AdminRequest as _;
use crate::common::signing::{KeyScheme, SharedKey};
use serde_json::Value;

const ACCOUNT: &str = "devstoreaccount1";
const DEV_KEY: &str =
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
const VERSION: &str = "2023-11-03";

pub(super) fn sign_blob_put(
    path: &str,
    body_len: usize,
    extra: &[(&str, &str)],
) -> Vec<(String, String)> {
    let date = httpdate::fmt_http_date(std::time::SystemTime::now());
    let mut headers: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::from([
            ("x-ms-blob-type".into(), "BlockBlob".into()),
            ("x-ms-date".into(), date),
            ("x-ms-version".into(), VERSION.into()),
        ]);
    for (name, value) in extra {
        headers.insert((*name).into(), (*value).into());
    }
    let length = if body_len == 0 {
        String::new()
    } else {
        body_len.to_string()
    };
    headers.insert("content-type".into(), "application/octet-stream".into());
    let bytes = STANDARD.decode(DEV_KEY).unwrap();
    let auth = SharedKey(ACCOUNT, &bytes).storage(
        KeyScheme::Full,
        "PUT",
        path,
        std::iter::empty::<(&str, &str)>(),
        &headers,
        &length,
    );
    headers.insert("authorization".into(), auth);
    headers.into_iter().collect()
}

fn post_fault(client: &Client, admin: &str, body: Value) -> reqwest::blocking::Response {
    client
        .post(format!("{admin}/_admin/faults"))
        .with_admin_token()
        .header("content-type", "application/json")
        .body(body.to_string())
        .send()
        .unwrap()
}

fn parse_json(response: reqwest::blocking::Response) -> Value {
    let text = response.text().unwrap();
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("invalid JSON `{text}`: {error}"))
}

#[test]
fn fault_injection_is_disabled_by_default_and_requires_loopback() {
    let server = Server::start(&[], &[]);
    let http = client();
    let admin = server.url("admin");

    let status = parse_json(
        http.get(format!("{admin}/status"))
            .with_admin_token()
            .send()
            .unwrap(),
    );
    assert_eq!(status["fault_injection"], false);

    assert_eq!(
        http.get(format!("{admin}/_admin/faults"))
            .with_admin_token()
            .send()
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        post_fault(&http, admin, serde_json::json!({ "status": 503 })).status(),
        404
    );
    assert_eq!(
        http.delete(format!("{admin}/_admin/faults"))
            .with_admin_token()
            .send()
            .unwrap()
            .status(),
        404
    );

    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("non-loopback.toml");
    let custom_key = STANDARD.encode([7u8; 64]);
    std::fs::write(
        &cfg,
        format!("[[accounts]]\nname = \"acct\"\nkeys = [\"{custom_key}\"]\n"),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_azuifer"))
        .args([
            "config",
            "validate",
            "--config",
            cfg.to_str().unwrap(),
            "--bind",
            "0.0.0.0",
            "--fault-injection",
            "--in-memory",
        ])
        .output()
        .expect("run config validate");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("--fault-injection requires loopback binding"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn transient_503_faults_work_across_all_five_services_and_auto_expire() {
    let server = Server::start(
        &[
            "--fault-injection",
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
        ],
        &[],
    );
    let http = client();
    let admin = server.url("admin");

    let status = parse_json(
        http.get(format!("{admin}/status"))
            .with_admin_token()
            .send()
            .unwrap(),
    );
    assert_eq!(status["fault_injection"], true);
    let initial = parse_json(
        http.get(format!("{admin}/_admin/faults"))
            .with_admin_token()
            .send()
            .unwrap(),
    );
    assert_eq!(initial["rules"].as_array().unwrap().len(), 0);

    struct ServiceCase {
        service: &'static str,
        target: &'static str,
        format: &'static str,
        extra: &'static [(&'static str, &'static str)],
    }
    let cases = [
        ServiceCase {
            service: "blob",
            target: "/devstoreaccount1?comp=list",
            format: "xml",
            extra: &[],
        },
        ServiceCase {
            service: "dfs",
            target: "/devstoreaccount1?resource=account",
            format: "dfs_json",
            extra: &[],
        },
        ServiceCase {
            service: "file",
            target: "/devstoreaccount1?comp=list",
            format: "xml",
            extra: &[],
        },
        ServiceCase {
            service: "queue",
            target: "/devstoreaccount1?comp=list",
            format: "xml",
            extra: &[],
        },
        ServiceCase {
            service: "table",
            target: "/devstoreaccount1/Tables",
            format: "table_json",
            extra: &[("accept", "application/json;odata=minimalmetadata")],
        },
    ];

    for ServiceCase {
        service,
        target,
        format,
        extra,
    } in cases
    {
        let created = post_fault(
            &http,
            admin,
            serde_json::json!({
                "service": service,
                "method": "GET",
                "path_prefix": "/devstoreaccount1",
                "remaining": 2,
                "status": 503,
                "retry_after_secs": 1
            }),
        );
        assert_eq!(created.status(), 201, "{service}: create fault");
        let rule = parse_json(created);
        assert_eq!(rule["service"], service);
        assert_eq!(rule["error_code"], "ServerBusy");
        assert_eq!(rule["remaining"], 2);

        let trace_id = format!("fault-probe-{service}");
        let mut headers = extra.to_vec();
        headers.push(("x-ms-client-request-id", &trace_id));

        for attempt in 1..=2 {
            let response = compat::send(&server, DEV_KEY, service, "GET", target, &headers);
            assert_eq!(
                response.status(),
                503,
                "{service} attempt {attempt} should inject 503"
            );
            assert_eq!(response.headers()["x-ms-error-code"], "ServerBusy");
            assert_eq!(response.headers()["retry-after"], "1");
            assert_eq!(response.headers()["x-ms-client-request-id"], trace_id);
            assert!(!response.headers()["x-ms-request-id"].is_empty());
            assert_eq!(response.headers()["x-ms-version"], VERSION);
            let content_type = response.headers()["content-type"]
                .to_str()
                .unwrap()
                .to_owned();
            let body = response.text().unwrap();
            match format {
                "xml" => {
                    assert_eq!(content_type, "application/xml; charset=utf-8");
                    assert!(
                        body.contains("<Code>ServerBusy</Code>"),
                        "{service}: {body}"
                    );
                    assert!(body.contains("RequestId:"), "{service}: {body}");
                }
                "dfs_json" => {
                    assert_eq!(content_type, "application/json;charset=utf-8");
                    let json: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(json["error"]["code"], "ServerBusy");
                    assert!(
                        json["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains("RequestId:")
                    );
                }
                "table_json" => {
                    assert_eq!(
                        content_type,
                        "application/json;odata=minimalmetadata;streaming=true;charset=utf-8"
                    );
                    let json: Value = serde_json::from_str(&body).unwrap();
                    assert_eq!(json["odata.error"]["code"], "ServerBusy");
                    assert_eq!(json["odata.error"]["message"]["lang"], "en-US");
                }
                _ => unreachable!(),
            }
        }

        // Rule auto-expired after the 2nd hit.
        let active = parse_json(
            http.get(format!("{admin}/_admin/faults"))
                .with_admin_token()
                .send()
                .unwrap(),
        );
        assert_eq!(
            active["rules"].as_array().unwrap().len(),
            0,
            "{service}: rule should auto-expire"
        );

        // 3rd attempt succeeds normally.
        let ok = compat::send(&server, DEV_KEY, service, "GET", target, &headers);
        assert_eq!(ok.status(), 200, "{service}: 3rd attempt should succeed");
    }
}

#[test]
fn supports_429_500_delays_head_keepalive_put_drain_delete_and_validation() {
    let server = Server::start(&["--fault-injection", "--test-clock"], &[]);
    let http = client();
    let admin = server.url("admin");

    // Create a container first so PUT blob + HEAD container work cleanly.
    let created_container = compat::send(
        &server,
        DEV_KEY,
        "blob",
        "PUT",
        "/devstoreaccount1/faults?restype=container",
        &[],
    );
    assert_eq!(created_container.status(), 201);

    // 429 with custom error code + Retry-After.
    assert_eq!(
        post_fault(
            &http,
            admin,
            serde_json::json!({
                "service": "blob",
                "method": "GET",
                "remaining": 1,
                "status": 429,
                "error_code": "TooManyRequests",
                "retry_after_secs": 3
            }),
        )
        .status(),
        201
    );
    let throttled = compat::send(
        &server,
        DEV_KEY,
        "blob",
        "GET",
        "/devstoreaccount1?comp=list",
        &[],
    );
    assert_eq!(throttled.status(), 429);
    assert_eq!(throttled.headers()["x-ms-error-code"], "TooManyRequests");
    assert_eq!(throttled.headers()["retry-after"], "3");
    let recovered = compat::send(
        &server,
        DEV_KEY,
        "blob",
        "GET",
        "/devstoreaccount1?comp=list",
        &[],
    );
    assert_eq!(recovered.status(), 200);

    // Persistent 500 rule stays active until deleted by ID, while /_azuifer/clock is untouched.
    let rule_500 = parse_json(post_fault(
        &http,
        admin,
        serde_json::json!({ "service": "blob", "status": 500 }),
    ));
    let rule_id = rule_500["id"].as_str().unwrap();
    for _ in 0..2 {
        let failed = compat::send(
            &server,
            DEV_KEY,
            "blob",
            "GET",
            "/devstoreaccount1?comp=list",
            &[],
        );
        assert_eq!(failed.status(), 500);
        assert_eq!(failed.headers()["x-ms-error-code"], "InternalError");
    }
    // HEAD suppresses response body while retaining Azure error headers.
    let head_failed = compat::send(
        &server,
        DEV_KEY,
        "blob",
        "HEAD",
        "/devstoreaccount1/faults?restype=container",
        &[],
    );
    assert_eq!(head_failed.status(), 500);
    assert_eq!(head_failed.headers()["x-ms-error-code"], "InternalError");
    assert!(head_failed.bytes().unwrap().is_empty());
    // --test-clock endpoint on Blob listener is never faulted.
    let clock = http
        .get(format!("{}/_azuifer/clock", server.url("blob")))
        .with_admin_token()
        .send()
        .unwrap();
    assert_eq!(clock.status(), 200);

    // Delete single rule -> 204, second delete -> 404.
    assert_eq!(
        http.delete(format!("{admin}/_admin/faults/{rule_id}"))
            .with_admin_token()
            .send()
            .unwrap()
            .status(),
        204
    );
    assert_eq!(
        http.delete(format!("{admin}/_admin/faults/{rule_id}"))
            .with_admin_token()
            .send()
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        compat::send(
            &server,
            DEV_KEY,
            "blob",
            "GET",
            "/devstoreaccount1?comp=list",
            &[]
        )
        .status(),
        200
    );

    // Delay-only rule forwards cleanly after artificial latency, and delay+status delays before erroring.
    assert_eq!(
        post_fault(
            &http,
            admin,
            serde_json::json!({ "service": "blob", "remaining": 1, "delay_ms": 120 }),
        )
        .status(),
        201
    );
    let started = Instant::now();
    let delayed = compat::send(
        &server,
        DEV_KEY,
        "blob",
        "GET",
        "/devstoreaccount1?comp=list",
        &[],
    );
    let elapsed = started.elapsed();
    assert_eq!(delayed.status(), 200);
    assert!(
        elapsed >= Duration::from_millis(100),
        "expected >= 100ms delay, got {elapsed:?}"
    );
    assert_eq!(
        post_fault(
            &http,
            admin,
            serde_json::json!({ "service": "blob", "remaining": 1, "delay_ms": 80, "status": 503 }),
        )
        .status(),
        201
    );
    let started = Instant::now();
    let delayed_err = compat::send(
        &server,
        DEV_KEY,
        "blob",
        "GET",
        "/devstoreaccount1?comp=list",
        &[],
    );
    assert_eq!(delayed_err.status(), 503);
    assert!(started.elapsed() >= Duration::from_millis(60));

    // Keep-alive PUT with 128 KiB payload: early 503 drains unread body cleanly so no TCP RST
    // occurs and the immediate retry over the same pooled HTTP/1.1 client succeeds.
    assert_eq!(
        post_fault(
            &http,
            admin,
            serde_json::json!({
                "service": "blob",
                "method": "PUT",
                "path_prefix": "/devstoreaccount1/faults/",
                "remaining": 1,
                "status": 503,
                "retry_after_secs": 1
            }),
        )
        .status(),
        201
    );
    let payload = vec![b'x'; 128 * 1024];
    let put_path = "/devstoreaccount1/faults/retry.bin";
    let put_url = format!("{}{put_path}", server.url("blob"));
    let mut attempt1 = http.put(&put_url);
    for (name, value) in sign_blob_put(put_path, payload.len(), &[]) {
        attempt1 = attempt1.header(name, value);
    }
    let first = attempt1.body(payload.clone()).send().unwrap();
    assert_eq!(first.status(), 503);
    assert_eq!(first.headers()["x-ms-error-code"], "ServerBusy");
    assert_eq!(first.headers()["retry-after"], "1");
    let _ = first.text().unwrap();

    let mut attempt2 = http.put(&put_url);
    for (name, value) in sign_blob_put(put_path, payload.len(), &[]) {
        attempt2 = attempt2.header(name, value);
    }
    let second = attempt2.body(payload).send().unwrap();
    assert_eq!(second.status(), 201);

    // Bulk clear via DELETE /_admin/faults and 64-rule capacity cap -> 409 Conflict.
    for _ in 0..64 {
        assert_eq!(
            post_fault(&http, admin, serde_json::json!({ "status": 503 })).status(),
            201
        );
    }
    let overflow = post_fault(&http, admin, serde_json::json!({ "status": 503 }));
    assert_eq!(overflow.status(), 409);
    assert!(parse_json(overflow)["error"].is_string());

    assert_eq!(
        http.delete(format!("{admin}/_admin/faults"))
            .with_admin_token()
            .send()
            .unwrap()
            .status(),
        204
    );
    let cleared = parse_json(
        http.get(format!("{admin}/_admin/faults"))
            .with_admin_token()
            .send()
            .unwrap(),
    );
    assert_eq!(cleared["rules"].as_array().unwrap().len(), 0);

    // Malformed / out-of-bounds payloads return 400 Bad Request JSON.
    for invalid in [
        serde_json::json!({}),
        serde_json::json!({ "delay_ms": 30_001 }),
        serde_json::json!({ "status": 200 }),
        serde_json::json!({ "status": 503, "remaining": 0 }),
        serde_json::json!({ "status": 503, "unknownField": true }),
    ] {
        let response = post_fault(&http, admin, invalid);
        assert_eq!(response.status(), 400);
        let body = parse_json(response);
        assert!(body["error"].is_string());
    }
    let bad_json = http
        .post(format!("{admin}/_admin/faults"))
        .with_admin_token()
        .header("content-type", "application/json")
        .body("{not-json")
        .send()
        .unwrap();
    assert_eq!(bad_json.status(), 400);
}

#[test]
fn env_and_toml_enable_fault_injection() {
    let env_server = Server::start(&[], &[("AZUIFER_FAULT_INJECTION", "true")]);
    let http = client();
    let status = parse_json(
        http.get(format!("{}/status", env_server.url("admin")))
            .with_admin_token()
            .send()
            .unwrap(),
    );
    assert_eq!(status["fault_injection"], true);
    assert_eq!(
        http.get(format!("{}/_admin/faults", env_server.url("admin")))
            .with_admin_token()
            .send()
            .unwrap()
            .status(),
        200
    );

    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("azuifer.toml");
    std::fs::write(&config_path, "fault_injection = true\n").unwrap();
    let config_str = config_path.to_str().unwrap();
    let toml_server = Server::start(&["--config", config_str], &[]);
    let toml_status = parse_json(
        http.get(format!("{}/status", toml_server.url("admin")))
            .with_admin_token()
            .send()
            .unwrap(),
    );
    assert_eq!(toml_status["fault_injection"], true);
    // CLI flag overrides TOML setting.
    let overridden = Server::start(&["--config", config_str, "--fault-injection=false"], &[]);
    let overridden_status = parse_json(
        http.get(format!("{}/status", overridden.url("admin")))
            .with_admin_token()
            .send()
            .unwrap(),
    );
    assert_eq!(overridden_status["fault_injection"], false);
}
