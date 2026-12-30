//! Failure paths of the operational surface: the container immutability-policy admin
//! endpoints (ADR-0060), the `POST /_admin/reset` query parser (ADR-0063), and the account
//! guard (ADR-0043).

use super::accounts::{key, write_config};
use super::*;
use crate::common::server::AdminRequest as _;
use reqwest::{
    Method,
    header::{HeaderName, HeaderValue},
};

fn admin_call(
    server: &Server,
    method: Method,
    path: &str,
    headers: &[(&str, &[u8])],
    body: &str,
) -> reqwest::blocking::Response {
    let mut request = client()
        .request(method, format!("{}{path}", server.url("admin")))
        .with_admin_token();
    for (name, value) in headers {
        request = request.header(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(value).unwrap(),
        );
    }
    request.body(body.to_owned()).send().unwrap()
}

fn error_text(response: reqwest::blocking::Response) -> (u16, String) {
    let status = response.status().as_u16();
    let body = response.text().unwrap();
    let message = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|json| json["error"].as_str().map(str::to_owned))
        .unwrap_or(body);
    (status, message)
}

const POLICY: &str = "/_admin/containers/devstoreaccount1/box/immutability-policy";

#[test]
fn the_policy_endpoints_refuse_bad_names_and_headers_with_a_json_error() {
    let server = Server::start(&[], &[]);
    for method in [Method::GET, Method::PUT, Method::DELETE] {
        let body = if method == Method::PUT {
            r#"{"retention_days":3}"#
        } else {
            ""
        };
        let headers: &[(&str, &[u8])] = &[("content-type", b"application/json")];
        let bad_account = admin_call(
            &server,
            method.clone(),
            "/_admin/containers/X/box/immutability-policy",
            headers,
            body,
        );
        assert_eq!(
            error_text(bad_account),
            (400, "invalid account name".to_owned()),
            "{method}"
        );
        let bad_container = admin_call(
            &server,
            method.clone(),
            "/_admin/containers/devstoreaccount1/Bad_Name/immutability-policy",
            headers,
            body,
        );
        assert_eq!(
            error_text(bad_container),
            (400, "invalid container name".to_owned()),
            "{method}"
        );
    }
    for method in [Method::PUT, Method::DELETE] {
        let response = admin_call(
            &server,
            method.clone(),
            POLICY,
            &[
                ("if-match", b"\xff\xfe"),
                ("content-type", b"application/json"),
            ],
            r#"{"retention_days":3}"#,
        );
        assert_eq!(
            error_text(response),
            (400, "invalid If-Match header".to_owned()),
            "{method}"
        );
    }
}

#[test]
fn the_policy_endpoints_answer_every_failure_with_a_json_error() {
    let server = Server::start(&[], &[]);
    let json: &[(&str, &[u8])] = &[("content-type", b"application/json")];
    let as_json = |response: reqwest::blocking::Response| {
        let status = response.status().as_u16();
        let body: serde_json::Value = serde_json::from_str(&response.text().unwrap())
            .unwrap_or_else(|error| panic!("a {status} answer was not JSON: {error}"));
        (status, body["error"].as_str().map(str::to_owned))
    };
    for (name, response) in [
        (
            "GET of a missing container",
            admin_call(&server, Method::GET, POLICY, &[], ""),
        ),
        (
            "DELETE of a missing container",
            admin_call(&server, Method::DELETE, POLICY, &[], ""),
        ),
        (
            "PUT to a missing container",
            admin_call(
                &server,
                Method::PUT,
                POLICY,
                json,
                r#"{"retention_days":3}"#,
            ),
        ),
        (
            "PUT of malformed JSON",
            admin_call(&server, Method::PUT, POLICY, json, "{"),
        ),
        (
            "PUT without a content type",
            admin_call(&server, Method::PUT, POLICY, &[], r#"{"retention_days":3}"#),
        ),
        (
            "PUT with a text retention",
            admin_call(
                &server,
                Method::PUT,
                POLICY,
                json,
                r#"{"retention_days":"3"}"#,
            ),
        ),
        (
            "PUT with no retention",
            admin_call(&server, Method::PUT, POLICY, json, "{}"),
        ),
    ] {
        let (status, error) = as_json(response);
        assert!(
            (400..500).contains(&status) && error.is_some(),
            "{name}: {status} {error:?}"
        );
    }
}

#[test]
fn the_reset_query_parser_refuses_bad_encodings_and_accepts_empty_pairs() {
    let server = Server::start(&["--admin-reset"], &[]);
    let bad_name = admin_call(&server, Method::POST, "/_admin/reset?%FF=1", &[], "");
    assert_eq!(
        error_text(bad_name),
        (400, "query parameter name must be valid UTF-8".to_owned())
    );
    let bad_value = admin_call(&server, Method::POST, "/_admin/reset?service=%FF", &[], "");
    assert_eq!(
        error_text(bad_value),
        (
            400,
            "query parameter `service` must be valid UTF-8".to_owned()
        )
    );
    let empty_pairs = admin_call(
        &server,
        Method::POST,
        "/_admin/reset?&service=queue&&faults=false",
        &[],
        "",
    );
    assert_eq!(empty_pairs.status(), 200);
    let body: serde_json::Value = serde_json::from_str(&empty_pairs.text().unwrap()).unwrap();
    assert_eq!(body["services"], serde_json::json!(["queue"]));
    assert_eq!(body["faults_cleared"], false);
}

fn limited_account_config(dir: &std::path::Path) -> String {
    write_config(
        dir,
        "limited.toml",
        &format!(
            "[[accounts]]\nname = \"queuesonly\"\nkeys = [\"{}\"]\nservices = [\"queue\"]\n",
            key(5)
        ),
    )
}

#[test]
fn the_account_guard_echoes_a_short_client_request_id_and_drops_a_long_one() {
    let dir = tempfile::tempdir().unwrap();
    let config = limited_account_config(dir.path());
    let server = Server::start(&["--config", &config, "--services", "blob,queue"], &[]);
    let denied = |id: &str| {
        client()
            .get(format!("{}/queuesonly?comp=list", server.url("blob")))
            .header("x-ms-client-request-id", id)
            .send()
            .unwrap()
    };
    let short = denied("trace-me");
    assert_eq!(short.status(), 403);
    assert_eq!(short.headers()["x-ms-error-code"], "AuthenticationFailed");
    assert_eq!(short.headers()["x-ms-client-request-id"], "trace-me");
    let long = denied(&"a".repeat(1025));
    assert_eq!(long.status(), 403);
    assert!(long.headers().get("x-ms-client-request-id").is_none());
}

#[test]
fn the_account_guard_leaves_the_test_clock_and_static_website_hosts_alone() {
    let dir = tempfile::tempdir().unwrap();
    let config = limited_account_config(dir.path());
    let server = Server::start(
        &[
            "--config",
            &config,
            "--services",
            "blob,queue",
            "--test-clock",
        ],
        &[],
    );
    let clock = client()
        .get(format!("{}/_azuifer/clock", server.url("blob")))
        .with_admin_token()
        .send()
        .unwrap();
    assert_eq!(clock.status(), 200);
    let website = client()
        .get(format!("{}/", server.url("blob")))
        .header("host", "queuesonly.web.localhost")
        .send()
        .unwrap();
    assert_eq!(website.status(), 404);
    assert_eq!(
        website.headers()["x-ms-error-code"],
        "WebContentNotFound",
        "the website host reaches the Blob service, not the guard's 403"
    );
}
