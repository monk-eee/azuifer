//! The request inspector at `GET /_admin/requests` (ADR-0070): the response shape, order,
//! filters, the bounded buffer, credential redaction and the opt-in gate.

use super::admin_reset::{ACCOUNT, DEV_KEY, VERSION, parse_json, send_signed};
use super::*;
use hmac::{Hmac, KeyInit as _, Mac as _};
use serde_json::{Value, json};
use std::process::Command;

fn start(size: &str) -> Server {
    Server::start(
        &[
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
            "--request-log-size",
            size,
        ],
        &[],
    )
}

fn requests(server: &Server, query: &str) -> (u16, Value) {
    let url = format!("{}/_admin/requests{query}", server.url("admin"));
    let response = client().get(url).send().unwrap();
    (response.status().as_u16(), parse_json(response))
}

fn call(server: &Server, service: &str, method: &str, target: &str) -> u16 {
    send_signed(server, service, method, target, &[], None, vec![])
        .status()
        .as_u16()
}

/// An account SAS for every service with read, write, create and list.
fn account_sas() -> String {
    let (sp, ss, srt, se, sv) = ("rwlac", "bqtf", "sco", "2100-01-01T00:00:00Z", VERSION);
    let signed = format!("{ACCOUNT}\n{sp}\n{ss}\n{srt}\n\n{se}\n\n\n{sv}\n\n");
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&STANDARD.decode(DEV_KEY).unwrap()).unwrap();
    mac.update(signed.as_bytes());
    let sig = STANDARD.encode(mac.finalize().into_bytes());
    let encoded = sig
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    format!("sv={sv}&ss={ss}&srt={srt}&sp={sp}&se={se}&sig={encoded}")
}

#[test]
fn the_inspector_is_off_by_default_and_the_status_says_so() {
    let server = Server::start(&[], &[]);
    assert_eq!(status_json(&client(), &server)["request_log_size"], 0);
    let response = client()
        .get(format!("{}/_admin/requests", server.url("admin")))
        .send()
        .unwrap();
    assert_eq!(response.status(), 404);
}

#[test]
fn the_size_comes_from_the_flag_the_environment_or_the_file_and_is_capped() {
    let server = Server::start(
        &["--services", "blob"],
        &[("AZUIFER_REQUEST_LOG_SIZE", "7")],
    );
    assert_eq!(status_json(&client(), &server)["request_log_size"], 7);
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("log.toml");
    std::fs::write(&cfg, "request_log_size = 9\n").unwrap();
    let from_file = Server::start(
        &["--config", cfg.to_str().unwrap(), "--services", "blob"],
        &[],
    );
    assert_eq!(status_json(&client(), &from_file)["request_log_size"], 9);
    let overridden = Server::start(
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--request-log-size",
            "3",
            "--services",
            "blob",
        ],
        &[],
    );
    assert_eq!(status_json(&client(), &overridden)["request_log_size"], 3);

    let validate = |size: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_azuifer"))
            .env_remove("AZUIFER_REQUEST_LOG_SIZE")
            .args(["config", "validate", "--request-log-size", size])
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    assert!(validate("10000").0);
    let (ok, stderr) = validate("10001");
    assert!(!ok && stderr.contains("at most 10000"), "{stderr}");
    assert!(!validate("-1").0);
}

#[test]
fn entries_have_the_documented_shape_newest_first_and_every_filter_works() {
    let server = start("100");
    assert_eq!(
        call(
            &server,
            "blob",
            "PUT",
            "/devstoreaccount1/box?restype=container"
        ),
        201
    );
    assert_eq!(
        call(&server, "blob", "GET", "/devstoreaccount1/box/missing"),
        404
    );
    assert_eq!(call(&server, "queue", "PUT", "/devstoreaccount1/jobs"), 201);
    assert_eq!(
        call(&server, "queue", "GET", "/devstoreaccount1/ghost/messages"),
        404
    );
    let named = send_signed(
        &server,
        "blob",
        "GET",
        "/devstoreaccount1/box?restype=container&comp=list",
        &[("x-ms-client-request-id", "trace-42")],
        None,
        vec![],
    );
    assert_eq!(named.status(), 200);

    let (status, body) = requests(&server, "");
    assert_eq!(status, 200);
    assert_eq!(
        (body["capacity"].as_u64(), body["recorded"].as_u64()),
        (Some(100), Some(5))
    );
    assert_eq!(
        (body["evicted"].as_u64(), body["returned"].as_u64()),
        (Some(0), Some(5))
    );
    let list = body["requests"].as_array().unwrap();
    let sequences: Vec<u64> = list
        .iter()
        .map(|e| e["sequence"].as_u64().unwrap())
        .collect();
    assert_eq!(sequences, [5, 4, 3, 2, 1]);

    let latest = &list[0];
    assert_eq!(latest["service"], "blob");
    assert_eq!(latest["operation"], "GET restype=container comp=list");
    assert_eq!(latest["method"], "GET");
    assert_eq!(latest["path"], "/devstoreaccount1/box");
    assert_eq!(latest["query"], "restype=container&comp=list");
    assert_eq!(latest["status"], 200);
    assert_eq!(latest["client_request_id"], "trace-42");
    assert_eq!(latest["error_code"], Value::Null);
    assert!(latest["duration_ms"].as_f64().unwrap() >= 0.0);
    let id = latest["request_id"].as_str().unwrap();
    assert_eq!(id.len(), 32, "{id}");
    let stamp = latest["timestamp"].as_str().unwrap();
    assert!(
        stamp.len() == 24 && stamp.ends_with('Z') && &stamp[19..20] == ".",
        "{stamp}"
    );
    let keys: Vec<&str> = latest
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for expected in [
        "sequence",
        "timestamp",
        "request_id",
        "client_request_id",
        "service",
        "operation",
        "method",
        "path",
        "query",
        "status",
        "error_code",
        "duration_ms",
    ] {
        assert!(keys.contains(&expected), "{expected} in {keys:?}");
    }
    assert_eq!(keys.len(), 12, "{keys:?}");

    let missing = &list[3];
    assert_eq!(
        (missing["status"].as_u64(), missing["error_code"].as_str()),
        (Some(404), Some("BlobNotFound"))
    );
    assert!(missing.get("query").is_none() && missing.get("client_request_id").is_none());
    assert_eq!(list[1]["error_code"], "QueueNotFound");

    let pick = |query: &str| -> Vec<u64> {
        let (status, body) = requests(&server, query);
        assert_eq!(status, 200, "{query}: {body}");
        assert_eq!(
            body["returned"].as_u64(),
            Some(body["requests"].as_array().unwrap().len() as u64)
        );
        body["requests"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["sequence"].as_u64().unwrap())
            .collect()
    };
    assert_eq!(pick("?service=queue"), [4, 3]);
    assert_eq!(pick("?service=QUEUE,blob&status=404"), [4, 2]);
    assert_eq!(pick("?status=4xx"), [4, 2]);
    assert_eq!(pick("?status=201,200"), [5, 3, 1]);
    assert_eq!(pick("?status=2xx&limit=2"), [5, 3]);
    assert_eq!(pick("?service=table"), Vec::<u64>::new());
    assert_eq!(pick("?limit=1"), [5]);
    let (_, filtered) = requests(&server, "?status=404");
    assert_eq!(
        filtered["recorded"], 5,
        "recorded counts every request, not the matches"
    );
}

#[test]
fn bad_parameters_and_other_methods_are_refused() {
    let server = start("10");
    for query in [
        "?service=bogus",
        "?service=",
        "?status=7xx",
        "?status=20",
        "?limit=0",
        "?limit=11",
        "?limit=many",
        "?limit=1&limit=2",
        "?since=1",
        "?limit=%FF",
    ] {
        let (status, body) = requests(&server, query);
        assert_eq!(status, 400, "{query}");
        assert!(
            body["error"].as_str().is_some_and(|text| !text.is_empty()),
            "{query}: {body}"
        );
    }
    let url = format!("{}/_admin/requests", server.url("admin"));
    for method in [
        reqwest::Method::POST,
        reqwest::Method::PUT,
        reqwest::Method::DELETE,
    ] {
        let response = client().request(method.clone(), &url).send().unwrap();
        assert_eq!(response.status(), 405, "{method}");
    }
}

#[test]
fn the_buffer_keeps_only_the_newest_entries_and_admin_requests_are_not_recorded() {
    let server = start("5");
    for n in 0..12 {
        assert_eq!(
            call(
                &server,
                "blob",
                "GET",
                &format!("/devstoreaccount1/box/n{n}")
            ),
            404
        );
        requests(&server, "");
        client()
            .get(format!("{}/status", server.url("admin")))
            .send()
            .unwrap();
    }
    let (_, body) = requests(&server, "");
    assert_eq!(
        (
            body["recorded"].as_u64(),
            body["evicted"].as_u64(),
            body["returned"].as_u64()
        ),
        (Some(12), Some(7), Some(5))
    );
    let seen: Vec<(u64, &str)> = body["requests"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["sequence"].as_u64().unwrap(), e["path"].as_str().unwrap()))
        .collect();
    assert_eq!(
        seen,
        [
            (12, "/devstoreaccount1/box/n11"),
            (11, "/devstoreaccount1/box/n10"),
            (10, "/devstoreaccount1/box/n9"),
            (9, "/devstoreaccount1/box/n8"),
            (8, "/devstoreaccount1/box/n7"),
        ]
    );
    let (status, limited) = requests(&server, "?limit=5");
    assert_eq!((status, limited["returned"].as_u64()), (200, Some(5)));
    assert_eq!(
        requests(&server, "?limit=6").0,
        400,
        "the limit cannot exceed the capacity"
    );
}

#[test]
fn credentials_never_reach_the_inspector() {
    let server = start("100");
    let sas = account_sas();
    let signature = sas.split("sig=").nth(1).unwrap().to_owned();
    let raw_signature = signature
        .replace("%2B", "+")
        .replace("%2F", "/")
        .replace("%3D", "=");
    let http = client();

    // A SAS on every service, in the forms a client can send it.
    assert_eq!(
        http.put(format!(
            "{}/{ACCOUNT}/box?restype=container&{sas}",
            server.url("blob")
        ))
        .header("x-ms-version", VERSION)
        .header("content-length", "0")
        .send()
        .unwrap()
        .status(),
        201
    );
    assert_eq!(
        http.get(format!("{}/{ACCOUNT}/box/x?{sas}", server.url("blob")))
            .header("x-ms-version", VERSION)
            .send()
            .unwrap()
            .status(),
        404
    );
    http.get(format!(
        "{}/{ACCOUNT}/jobs/messages?peekonly=true&{sas}",
        server.url("queue")
    ))
    .header("x-ms-version", VERSION)
    .send()
    .unwrap();
    http.get(format!("{}/{ACCOUNT}/Tables?{sas}", server.url("table")))
        .header("x-ms-version", VERSION)
        .send()
        .unwrap();
    // Other spellings and places a secret might ride.
    let key_param = DEV_KEY
        .replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D");
    for extra in [
        "SIG=uppercase-secret",
        "%73ig=encoded-name-secret",
        "sas=whole-token-secret",
        "token=bearer-secret",
        &format!("note={key_param}"),
        &format!("plain={DEV_KEY}"),
    ] {
        http.get(format!("{}/{ACCOUNT}/box/y?{extra}", server.url("blob")))
            .header("x-ms-version", VERSION)
            .header(
                "authorization",
                format!("SharedKey {ACCOUNT}:header-secret"),
            )
            .header(
                "x-ms-copy-source",
                "http://other/c/b?sig=copy-source-secret",
            )
            .send()
            .unwrap();
    }

    let (status, body) = requests(&server, "");
    assert_eq!(status, 200);
    let text = serde_json::to_string(&body).unwrap();
    for secret in [
        signature.as_str(),
        raw_signature.as_str(),
        "uppercase-secret",
        "encoded-name-secret",
        "whole-token-secret",
        "bearer-secret",
        "header-secret",
        "copy-source-secret",
        DEV_KEY,
        key_param.as_str(),
        "SharedKey",
        "Bearer",
        "authorization",
        "x-ms-copy-source",
    ] {
        assert!(
            !text.contains(secret),
            "`{secret}` reached the inspector: {text}"
        );
    }
    let list = body["requests"].as_array().unwrap();
    assert!(list.len() >= 10, "{}", list.len());
    let masked: Vec<&Value> = list
        .iter()
        .filter(|e| e["query"].as_str().is_some_and(|q| q.contains("REDACTED")))
        .collect();
    assert!(
        masked.len() >= 10,
        "every credential-bearing request shows the mask: {masked:?}"
    );
    let first = &list[list.len() - 1];
    assert_eq!(
        first["query"].as_str().unwrap(),
        format!(
            "restype=container&sv={VERSION}&ss=bqtf&srt=sco&sp=rwlac&se=2100-01-01T00:00:00Z&sig=REDACTED"
        )
    );
    assert_eq!(first["status"], json!(201));
}
