//! Which `Host` and `Origin` the listeners answer (ADR-0087).

use super::{
    Server,
    admin_reset::{ACCOUNT, parse_json, send_signed},
    checkpoints::{add_fault, admin, expect, get, list, offset, op, put, start},
    client,
};
use crate::common::server::AdminRequest as _;
use reqwest::{Method, blocking::Response};
use serde_json::json;

const CONTAINER: &str = "/devstoreaccount1/box1?restype=container";
const BLOB: &str = "/devstoreaccount1/box1/hello.txt";
const POLICY: &str = "/_admin/containers/devstoreaccount1/box1/immutability-policy";

fn send(
    server: &Server,
    listener: &str,
    (method, path): (Method, &str),
    headers: &[(&str, &str)],
    body: &str,
) -> Response {
    let mut request = client()
        .request(method, format!("{}{path}", server.url(listener)))
        .body(body.to_owned());
    if !headers.iter().any(|(name, _)| *name == "content-type") {
        // What a page can send without asking first.
        request = request.header("content-type", "text/plain");
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    if listener == "admin" || path.starts_with("/_azuifer/") {
        request = request.with_admin_token();
    }
    request.send().unwrap()
}

#[test]
fn the_admin_api_refuses_other_sites_and_names_and_changes_nothing() {
    let server = start(None);
    expect(
        send_signed(&server, "blob", "PUT", CONTAINER, &[], None, vec![]),
        201,
    );
    put(&server, BLOB, b"kept");
    op(&server, Method::POST, "/saved", 201);
    put(&server, BLOB, b"newer");
    let rule = add_fault(
        &server,
        json!({"method":"GET","path_prefix":"/devstoreaccount1/elsewhere","remaining":1,"status":503}),
    );
    let fault = format!("/_admin/faults/{}", rule["id"].as_str().unwrap());
    let policy = r#"{"retention_days":7,"locked":false}"#;
    expect(
        send(
            &server,
            "admin",
            (Method::PUT, POLICY),
            &[("content-type", "application/json")],
            policy,
        ),
        200,
    );
    let port = server.url("admin").rsplit(':').next().unwrap();
    let foreign = format!("other.example:{port}");
    let new_fault = r#"{"path_prefix":"/","remaining":9,"status":503}"#;
    let calls = [
        ("admin", Method::GET, "/status", ""),
        ("admin", Method::GET, "/_admin/checkpoints", ""),
        ("admin", Method::GET, "/missing", ""),
        ("admin", Method::POST, "/_admin/reset", ""),
        ("admin", Method::POST, "/_admin/checkpoints/more", ""),
        (
            "admin",
            Method::POST,
            "/_admin/checkpoints/saved/restore",
            "",
        ),
        ("admin", Method::DELETE, "/_admin/checkpoints/saved", ""),
        ("admin", Method::POST, "/_admin/faults", new_fault),
        ("admin", Method::DELETE, fault.as_str(), ""),
        ("admin", Method::DELETE, "/_admin/faults", ""),
        ("admin", Method::PUT, POLICY, policy),
        ("admin", Method::DELETE, POLICY, ""),
        (
            "admin",
            Method::POST,
            "/_azuifer/clock/advance?seconds=60",
            "",
        ),
        (
            "blob",
            Method::POST,
            "/_azuifer/clock/advance?seconds=60",
            "",
        ),
        ("blob", Method::GET, "/_azuifer/clock", ""),
        ("admin", Method::POST, "/clock/advance?by=PT1H", ""),
        ("admin", Method::POST, "/clock/freeze", ""),
    ];
    for (listener, method, path, body) in calls {
        for headers in [
            [("origin", "https://other.example")].as_slice(),
            &[("origin", "null")],
            &[("host", &foreign)],
            &[("host", &foreign), ("origin", &format!("http://{foreign}"))],
        ] {
            let answer = send(&server, listener, (method.clone(), path), headers, body);
            assert_eq!(answer.status(), 403, "{method} {path} {headers:?}");
            assert!(answer.text().unwrap().contains("This admin API "));
        }
    }
    assert_eq!(
        expect(get(&server, "blob", BLOB), 200).text().unwrap(),
        "newer"
    );
    assert_eq!(list(&server).len(), 1);
    assert!(offset(&server).abs() < 5_000);
    let faults = parse_json(expect(admin(&server, Method::GET, "/_admin/faults"), 200));
    assert_eq!(faults["rules"].as_array().unwrap().len(), 1);
    expect(admin(&server, Method::GET, POLICY), 200);

    // A page served by the admin listener itself, and a container probe.
    let own = server.url("admin").to_owned();
    expect(
        send(
            &server,
            "admin",
            (Method::GET, "/status"),
            &[("origin", &own)],
            "",
        ),
        200,
    );
    expect(
        send(
            &server,
            "admin",
            (Method::GET, "/readyz"),
            &[("host", &foreign)],
            "",
        ),
        200,
    );
}

#[test]
fn the_storage_listeners_refuse_public_names_that_nobody_added() {
    let server = start(None);
    let container = "/devstoreaccount1/made?restype=container";
    let creations = [
        (
            "blob",
            container,
            "/devstoreaccount1/made?restype=container",
        ),
        (
            "dfs",
            "/devstoreaccount1/made-fs?resource=filesystem",
            "/devstoreaccount1/made-fs?restype=container",
        ),
        (
            "queue",
            "/devstoreaccount1/made",
            "/devstoreaccount1/made?comp=metadata",
        ),
        (
            "file",
            "/devstoreaccount1/made?restype=share",
            "/devstoreaccount1/made?restype=share",
        ),
    ];
    let create = |service: &str, target: &str, host: &str| {
        send_signed(
            &server,
            service,
            "PUT",
            target,
            &[("host", host)],
            None,
            vec![],
        )
    };
    for host in ["devstoreaccount1.example.com", "localhost.example.com:80"] {
        for (service, target, read) in creations {
            let refused = create(service, target, host);
            assert_eq!(refused.status(), 403, "{service} {host}");
            assert_eq!(refused.headers()["x-ms-error-code"], "AuthorizationFailure");
            assert!(refused.text().unwrap().contains("--allow-host"));
            let from = if service == "dfs" { "blob" } else { service };
            expect(get(&server, from, read), 404);
        }
        let tables = format!("/{ACCOUNT}/Tables");
        let refused = send_signed(
            &server,
            "table",
            "GET",
            &tables,
            &[("host", host)],
            None,
            vec![],
        );
        assert_eq!(refused.status(), 403, "table {host}");
        assert!(refused.text().unwrap().contains("--allow-host"));
    }
    for (service, target, _) in creations {
        expect(create(service, target, "azuifer:10000"), 201);
    }
    let blob = "/devstoreaccount1/made/file";
    put(&server, blob, b"read me");
    for host in [
        "host.docker.internal:10000",
        "192.168.1.20:10000",
        "devstoreaccount1.blob.localhost:10000",
        "devstoreaccount1.blob.core.windows.net",
    ] {
        // A host-style address names the account, so the path starts with the container.
        let path = if host.starts_with(ACCOUNT) {
            "/made/file"
        } else {
            blob
        };
        let answer = send(&server, "blob", (Method::GET, path), &[("host", host)], "");
        let text = answer.text().unwrap();
        assert!(!text.contains("--allow-host"), "{host}: {text}");
    }
    // A foreign `Origin` is the business of the storage CORS rules, as in Azure.
    let page = [("origin", "https://other.example")];
    expect(
        send_signed(&server, "blob", "GET", blob, &page, None, vec![]),
        200,
    );
}

#[test]
fn names_are_added_by_flag_environment_and_configuration_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("azuifer.toml");
    std::fs::write(
        &file,
        "allow_host = \"storage.example.com, *.example.org\"\nallow_admin_host = \"azuifer\"\n",
    )
    .unwrap();
    let blob = ["--services", "blob"];
    let by_flag = [
        "--allow-host",
        "storage.example.com",
        "--allow-host",
        "*.example.org",
        "--allow-admin-host",
        "azuifer",
    ];
    let by_env = [
        ("AZUIFER_ALLOW_HOST", "storage.example.com,*.example.org"),
        ("AZUIFER_ALLOW_ADMIN_HOST", "azuifer"),
    ];
    for server in [
        Server::start(&[blob.as_slice(), &by_flag].concat(), &[]),
        Server::start(&blob, &by_env),
        Server::start(
            &[blob.as_slice(), &["--config", file.to_str().unwrap()]].concat(),
            &[],
        ),
    ] {
        let list = "/devstoreaccount1?comp=list";
        for (host, status) in [
            ("storage.example.com", 200),
            ("a.example.org:10000", 200),
            ("other.example.com", 403),
        ] {
            let headers = [("host", host)];
            let answer = send_signed(&server, "blob", "GET", list, &headers, None, vec![]);
            assert_eq!(answer.status(), status, "{host}");
        }
        for (host, status) in [("azuifer:10005", 200), ("storage.example.com:10005", 403)] {
            let answer = send(
                &server,
                "admin",
                (Method::GET, "/status"),
                &[("host", host)],
                "",
            );
            assert_eq!(answer.status(), status, "{host}");
        }
    }
}

#[test]
fn an_admin_listener_for_other_containers_answers_to_private_names() {
    let server = Server::start(
        &[
            "--bind",
            "0.0.0.0",
            "--allow-dev-key-on-bind",
            "--admin-bind",
            "same",
            "--services",
            "blob",
        ],
        &[],
    );
    let url = server.url("admin").replace("0.0.0.0", "127.0.0.1");
    for (host, status) in [("azuifer:10005", 200), ("other.example:10005", 403)] {
        let request = client()
            .get(format!("{url}/status"))
            .with_admin_token()
            .header("host", host);
        assert_eq!(request.send().unwrap().status(), status, "{host}");
    }
}

#[test]
fn a_non_loopback_data_bind_leaves_admin_on_loopback_by_default() {
    let server = Server::start(
        &[
            "--bind",
            "0.0.0.0",
            "--allow-dev-key-on-bind",
            "--services",
            "blob",
        ],
        &[],
    );
    assert!(server.url("blob").starts_with("http://0.0.0.0:"));
    assert!(server.url("admin").starts_with("http://127.0.0.1:"));
    let probe = client()
        .get(format!("{}/readyz", server.url("admin")))
        .send()
        .unwrap();
    assert_eq!(probe.status(), 200);
}

#[test]
fn a_cors_rule_for_every_website_warns_once_when_the_public_key_is_in_use() {
    let dir = tempfile::tempdir().unwrap();
    let own_key = super::account_key();
    let own = [("AZUIFER_ACCOUNT_KEY", own_key.as_str())];
    for (name, origins, env, warnings) in [
        ("public", "*", &own[..0], 1),
        ("own", "*", &own[..], 0),
        ("pattern", "https://*", &own[..0], 1),
        ("named", "https://*.example", &own[..0], 0),
    ] {
        let log = dir.path().join(name);
        let location = dir.path().join(format!("{name}-data"));
        let args = [
            "--services",
            "blob",
            "--location",
            location.to_str().unwrap(),
            "--log-file",
            log.to_str().unwrap(),
        ];
        // The rule is stored with the public key; the second start only finds it there.
        let mut server = Server::start(&args, &[]);
        let rule = format!(
            "<StorageServiceProperties><Cors><CorsRule><AllowedOrigins>{origins}</AllowedOrigins>\
            <AllowedMethods>GET</AllowedMethods><MaxAgeInSeconds>5</MaxAgeInSeconds>\
            <ExposedHeaders></ExposedHeaders><AllowedHeaders></AllowedHeaders></CorsRule></Cors>\
            </StorageServiceProperties>"
        );
        let target = "/devstoreaccount1?restype=service&comp=properties";
        let kind = Some("application/xml");
        let body = rule.as_bytes().to_vec();
        expect(
            send_signed(&server, "blob", "PUT", target, &[], kind, body),
            202,
        );
        server._child.shutdown().unwrap();
        let mut server = Server::start(&args, env);
        for _ in 0..2 {
            let asked = [
                ("origin", "https://app.example"),
                ("access-control-request-method", "GET"),
            ];
            expect(
                send(&server, "blob", (Method::OPTIONS, BLOB), &asked, ""),
                200,
            );
        }
        server._child.shutdown().unwrap();
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(
            text.matches("allows every website").count(),
            warnings,
            "{name}: {text}"
        );
    }
}
