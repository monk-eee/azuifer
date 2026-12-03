//! Named compatibility mode (ADR-0038, ADR-0040): what `strict` rejects, what `lenient`
//! ignores, what it never relaxes, and what it logs across all five storage services.

use super::*;
use crate::common::signing::{KeyScheme, SharedKey};
use std::collections::BTreeMap;

const ACCOUNT: &str = "devstoreaccount1";
const VERSION: &str = "2023-11-03";

struct Probe {
    label: &'static str,
    method: &'static str,
    service: &'static str,
    target: &'static str,
    headers: &'static [(&'static str, &'static str)],
}

/// A request signed with the account's Shared Key: headers named in `extra` are signed too.
fn signed(
    key: &str,
    service: &str,
    method: &str,
    path: &str,
    query: &[(&str, &str)],
    extra: &[(&str, &str)],
) -> BTreeMap<String, String> {
    let date = httpdate::fmt_http_date(std::time::SystemTime::now());
    let mut headers: BTreeMap<String, String> = BTreeMap::from([
        ("x-ms-date".into(), date.clone()),
        ("x-ms-version".into(), VERSION.into()),
    ]);
    for (name, value) in extra {
        headers.insert((*name).into(), (*value).into());
    }
    let bytes = STANDARD.decode(key).unwrap();
    let key = SharedKey(ACCOUNT, &bytes);
    let auth = if service == "table" {
        let comp = query
            .iter()
            .find(|(k, _)| *k == "comp")
            .map_or_else(String::new, |(_, v)| format!("?comp={v}"));
        key.table(
            KeyScheme::Lite,
            method,
            "",
            &date,
            &format!("/{ACCOUNT}{path}{comp}"),
        )
    } else {
        key.storage(
            KeyScheme::Full,
            method,
            path,
            query.iter().copied(),
            &headers,
            "",
        )
    };
    headers.insert("authorization".into(), auth);
    headers
}

pub(super) fn send(
    server: &Server,
    key: &str,
    service: &str,
    method: &str,
    target: &str,
    extra: &[(&str, &str)],
) -> reqwest::blocking::Response {
    send_body(server, key, service, method, target, extra, None)
}

fn send_body(
    server: &Server,
    key: &str,
    service: &str,
    method: &str,
    target: &str,
    extra: &[(&str, &str)],
    body: Option<Vec<u8>>,
) -> reqwest::blocking::Response {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let pairs: Vec<(&str, &str)> = query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| pair.split_once('='))
        .collect();
    let headers = signed(key, service, method, path, &pairs, extra);
    let mut request = client().request(
        reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{}{target}", server.url(service)),
    );
    for (name, value) in headers {
        request = request.header(name, value);
    }
    if let Some(bytes) = body {
        request = request.body(bytes);
    } else if method == "PUT" {
        request = request.body(Vec::new());
    }
    request.send().unwrap()
}

fn request_id(response: &reqwest::blocking::Response) -> String {
    response.headers()["x-ms-request-id"]
        .to_str()
        .unwrap()
        .to_owned()
}

/// Requests whose unknown name the mode must never excuse, because it is not a name `lenient`
/// can list, or because something else about the request is wrong.
const NEVER_RELAXED: &[Probe] = &[
    Probe {
        label: "encryption scope",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-encryption-scope", "scope")],
    },
    Probe {
        label: "customer-provided key",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-encryption-key", "AAAA")],
    },
    Probe {
        label: "blob tags",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-tags", "a=b")],
    },
    Probe {
        label: "checksum",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("content-md5", "AAAAAAAAAAAAAAAAAAAAAA==")],
    },
    Probe {
        label: "CRC64",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-content-crc64", "AAAAAAAAAAA=")],
    },
    Probe {
        label: "conditional header",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("if-match", "*")],
    },
    Probe {
        label: "lease",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-lease-id", "id")],
    },
    Probe {
        label: "immutability",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-immutability-policy-mode", "Unlocked")],
    },
    Probe {
        label: "copy source",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-copy-source", "http://example.test/a")],
    },
    Probe {
        label: "header nobody listed",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-unlisted-hint", "1")],
    },
    Probe {
        label: "a query parameter of the protocol",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list&snapshot=2020-01-01T00:00:00.0000000Z",
        headers: &[],
    },
    Probe {
        label: "query parameter nobody listed",
        method: "GET",
        service: "blob",
        target: "/devstoreaccount1?comp=list&unlisted=1",
        headers: &[],
    },
    Probe {
        label: "a recognized unsupported operation",
        method: "PUT",
        service: "blob",
        target: "/devstoreaccount1/container?restype=container&comp=rename",
        headers: &[("x-ms-useragent", "azsdk-js")],
    },
    Probe {
        label: "DFS encryption scope",
        method: "GET",
        service: "dfs",
        target: "/devstoreaccount1?resource=account",
        headers: &[("x-ms-encryption-scope", "scope")],
    },
    Probe {
        label: "DFS header nobody listed",
        method: "GET",
        service: "dfs",
        target: "/devstoreaccount1?resource=account",
        headers: &[("x-ms-unlisted-hint", "1")],
    },
    Probe {
        label: "Queue encryption scope",
        method: "GET",
        service: "queue",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-encryption-scope", "scope")],
    },
    Probe {
        label: "Queue unlisted header paired with listed header",
        method: "GET",
        service: "queue",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-useragent", "azsdk-js"), ("x-ms-unlisted-hint", "1")],
    },
    Probe {
        label: "Queue protocol query parameter on wrong op",
        method: "GET",
        service: "queue",
        target: "/devstoreaccount1?comp=list&peekonly=true",
        headers: &[],
    },
    Probe {
        label: "Table encryption scope",
        method: "GET",
        service: "table",
        target: "/devstoreaccount1/Tables",
        headers: &[
            ("accept", "application/json;odata=nometadata"),
            ("x-ms-encryption-scope", "scope"),
        ],
    },
    Probe {
        label: "Table unlisted header",
        method: "GET",
        service: "table",
        target: "/devstoreaccount1/Tables",
        headers: &[
            ("accept", "application/json;odata=nometadata"),
            ("x-ms-unlisted-hint", "1"),
        ],
    },
    Probe {
        label: "Table unsupported OData option",
        method: "GET",
        service: "table",
        target: "/devstoreaccount1/Tables?$orderby=TableName",
        headers: &[("accept", "application/json;odata=nometadata")],
    },
    Probe {
        label: "Files encryption scope",
        method: "GET",
        service: "file",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-encryption-scope", "scope")],
    },
    Probe {
        label: "Files unlisted header paired with listed header",
        method: "GET",
        service: "file",
        target: "/devstoreaccount1?comp=list",
        headers: &[("x-ms-useragent", "azsdk-js"), ("x-ms-unlisted-hint", "1")],
    },
    Probe {
        label: "Files protocol query parameter on service list",
        method: "GET",
        service: "file",
        target: "/devstoreaccount1?comp=list&sharesnapshot=2020-01-01T00:00:00.0000000Z",
        headers: &[],
    },
];

fn statuses(server: &Server, key: &str) -> Vec<(&'static str, u16)> {
    NEVER_RELAXED
        .iter()
        .map(|probe| {
            let response = send(
                server,
                key,
                probe.service,
                probe.method,
                probe.target,
                probe.headers,
            );
            (probe.label, response.status().as_u16())
        })
        .collect()
}

fn log_records(path: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn relaxations(records: &[serde_json::Value]) -> Vec<&serde_json::Value> {
    records
        .iter()
        .filter(|record| {
            record["fields"]["message"]
                .as_str()
                .is_some_and(|text| text.contains("compatibility mode ignored"))
        })
        .collect()
}

#[test]
fn strict_mode_refuses_unknown_names_across_all_services_and_reports_itself() {
    let key = account_key();
    let server = Server::start(
        &["--hns-accounts", ACCOUNT],
        &[("AZUIFER_ACCOUNT_KEY", &key)],
    );
    let surfaces = [
        (
            "blob",
            "/devstoreaccount1?comp=list",
            "&cachebust=7",
            &[][..],
        ),
        (
            "dfs",
            "/devstoreaccount1?resource=account",
            "&cachebust=7",
            &[][..],
        ),
        (
            "queue",
            "/devstoreaccount1?comp=list",
            "&cachebust=7",
            &[][..],
        ),
        (
            "table",
            "/devstoreaccount1/Tables",
            "?cachebust=7",
            &[("accept", "application/json;odata=nometadata")][..],
        ),
        (
            "file",
            "/devstoreaccount1?comp=list",
            "&cachebust=7",
            &[][..],
        ),
    ];
    for (service, target, extra_query, base_headers) in surfaces {
        let mut with_agent = base_headers.to_vec();
        with_agent.push(("x-ms-useragent", "azsdk-js"));
        let browser = send(&server, &key, service, "GET", target, &with_agent);
        assert_eq!(
            browser.status(),
            200,
            "{service} accepts the browser SDK's user-agent header: {}",
            browser.text().unwrap()
        );
        with_agent.push(("x-ms-unknown-custom", "1"));
        let paired = send(&server, &key, service, "GET", target, &with_agent);
        assert_eq!(
            paired.status(),
            501,
            "{service} still refuses an unknown name beside it: {}",
            paired.text().unwrap()
        );

        let mut with_unknown = base_headers.to_vec();
        with_unknown.push(("x-ms-unknown-name", "1"));
        let unknown_header = send(&server, &key, service, "GET", target, &with_unknown);
        assert_eq!(
            unknown_header.status(),
            501,
            "{service}: {}",
            unknown_header.text().unwrap()
        );

        let unknown_query = send(
            &server,
            &key,
            service,
            "GET",
            &format!("{target}{extra_query}"),
            base_headers,
        );
        assert_eq!(
            unknown_query.status(),
            501,
            "{service}: {}",
            unknown_query.text().unwrap()
        );

        let plain = send(&server, &key, service, "GET", target, base_headers);
        assert_eq!(plain.status(), 200, "{service}: {}", plain.text().unwrap());
    }

    let status = status_json(&client(), &server);
    assert_eq!(status["compatibility"]["mode"], "strict");
    assert_eq!(
        status["compatibility"]["ignored_headers"],
        serde_json::json!([])
    );
    assert_eq!(
        status["compatibility"]["ignored_query_parameters"],
        serde_json::json!([])
    );
}

#[test]
fn lenient_mode_ignores_listed_names_logs_them_by_name_and_relaxes_nothing_else() {
    let key = account_key();
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("compat.log");
    let strict = Server::start(
        &["--hns-accounts", ACCOUNT],
        &[("AZUIFER_ACCOUNT_KEY", &key)],
    );
    let strict_statuses = statuses(&strict, &key);
    drop(strict);

    let server = Server::start(
        &[
            "--hns-accounts",
            ACCOUNT,
            "--compatibility-mode",
            "lenient",
            "--compatibility-allow",
            "x-ms-trace-hint, cachebust",
            "--log-format",
            "json",
            "--log-file",
            log.to_str().unwrap(),
        ],
        &[("AZUIFER_ACCOUNT_KEY", &key)],
    );
    let ignored_headers = [
        ("x-ms-useragent", "SECRET-AGENT-VALUE"),
        ("x-ms-trace-hint", "SECRET-HINT-VALUE"),
    ];
    let blob = send(
        &server,
        &key,
        "blob",
        "GET",
        "/devstoreaccount1?comp=list&cachebust=SECRET-QUERY-VALUE",
        &ignored_headers,
    );
    assert_eq!(blob.status(), 200, "{}", blob.text().unwrap());
    let blob_id = request_id(&blob);
    let dfs = send(
        &server,
        &key,
        "dfs",
        "GET",
        "/devstoreaccount1?resource=account&cachebust=SECRET-QUERY-VALUE",
        &ignored_headers,
    );
    assert_eq!(dfs.status(), 200, "{}", dfs.text().unwrap());
    let dfs_id = request_id(&dfs);
    let queue = send(
        &server,
        &key,
        "queue",
        "GET",
        "/devstoreaccount1?comp=list&cachebust=SECRET-QUERY-VALUE",
        &ignored_headers,
    );
    assert_eq!(queue.status(), 200, "{}", queue.text().unwrap());
    let queue_id = request_id(&queue);
    let table = send(
        &server,
        &key,
        "table",
        "GET",
        "/devstoreaccount1/Tables?cachebust=SECRET-QUERY-VALUE",
        &[
            ("accept", "application/json;odata=nometadata"),
            ("x-ms-useragent", "SECRET-AGENT-VALUE"),
            ("x-ms-trace-hint", "SECRET-HINT-VALUE"),
        ],
    );
    assert_eq!(table.status(), 200, "{}", table.text().unwrap());
    let table_id = request_id(&table);
    let file = send(
        &server,
        &key,
        "file",
        "GET",
        "/devstoreaccount1?comp=list&cachebust=SECRET-QUERY-VALUE",
        &ignored_headers,
    );
    assert_eq!(file.status(), 200, "{}", file.text().unwrap());
    let file_id = request_id(&file);

    let lenient_statuses = statuses(&server, &key);
    assert_eq!(
        lenient_statuses, strict_statuses,
        "lenient answers every protected probe exactly as strict does"
    );
    assert!(
        lenient_statuses.iter().all(|(_, status)| *status >= 400),
        "{lenient_statuses:?}"
    );
    for (service, path, sas_svc) in [
        ("blob", "/devstoreaccount1?comp=list", "b"),
        ("queue", "/devstoreaccount1?comp=list", "q"),
        ("table", "/devstoreaccount1/Tables", "t"),
        ("file", "/devstoreaccount1?comp=list", "f"),
    ] {
        let sep = if path.contains('?') { '&' } else { '?' };
        let bad_sas = client()
            .get(format!(
                "{}{path}{sep}sv=2023-11-03&ss={sas_svc}&srt=sco&sp=rl&se=2099-01-01T00%3A00%3A00Z&sig=AAAA",
                server.url(service)
            ))
            .header("x-ms-version", VERSION)
            .header("x-ms-useragent", "azsdk-js")
            .send()
            .unwrap();
        assert_eq!(bad_sas.status(), 403, "{service} invalid SAS");

        let wrong_key = client()
            .get(format!("{}{path}", server.url(service)))
            .header("x-ms-version", VERSION)
            .header(
                "x-ms-date",
                httpdate::fmt_http_date(std::time::SystemTime::now()),
            )
            .header("x-ms-useragent", "azsdk-js")
            .header("authorization", "SharedKey devstoreaccount1:AAAA")
            .send()
            .unwrap();
        assert_eq!(wrong_key.status(), 403, "{service} wrong Shared Key");
    }
    let status = status_json(&client(), &server);
    assert_eq!(status["compatibility"]["mode"], "lenient");
    assert_eq!(
        status["compatibility"]["ignored_headers"],
        serde_json::json!(["x-ms-trace-hint"]),
        "x-ms-useragent is accepted, not ignored, so it is not listed"
    );
    assert_eq!(
        status["compatibility"]["ignored_query_parameters"],
        serde_json::json!(["cachebust"])
    );
    drop(server);

    let text = std::fs::read_to_string(&log).unwrap();
    for secret in [
        "SECRET-QUERY-VALUE",
        "SECRET-AGENT-VALUE",
        "SECRET-HINT-VALUE",
    ] {
        assert!(!text.contains(secret), "a value reached the log: {secret}");
    }
    let records = log_records(&log);
    let mut seen: Vec<(String, String, String, String)> = relaxations(&records)
        .iter()
        .map(|record| {
            let field = |name: &str| record["fields"][name].as_str().unwrap().to_owned();
            assert_eq!(record["level"], "WARN");
            assert_eq!(record["fields"]["compatibility_mode"], "lenient");
            (
                field("service"),
                field("kind"),
                field("name"),
                field("request_id"),
            )
        })
        .collect();
    seen.sort();
    let mut expected = Vec::new();
    for (service, id) in [
        ("blob", blob_id.as_str()),
        ("dfs", dfs_id.as_str()),
        ("queue", queue_id.as_str()),
        ("table", table_id.as_str()),
        ("file", file_id.as_str()),
    ] {
        for (kind, name) in [("header", "x-ms-trace-hint"), ("query", "cachebust")] {
            expected.push((
                service.to_owned(),
                kind.to_owned(),
                name.to_owned(),
                id.to_owned(),
            ));
        }
    }
    expected.sort();
    assert_eq!(
        seen, expected,
        "each ignored name is logged once with its service and request ID, and rejected requests log nothing"
    );
}

#[test]
fn table_batch_enforces_compatibility_mode_on_outer_and_inner_requests() {
    let key = account_key();
    let make_batch = |inner_header: &str| {
        format!(
            "--batch_1\r\nContent-Type: multipart/mixed; boundary=changeset_1\r\n\r\n\
             --changeset_1\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\n\
             POST /devstoreaccount1/CompatBatch HTTP/1.1\r\nContent-Type: application/json\r\nAccept: application/json;odata=nometadata\r\n{inner_header}\r\n\
             {{\"PartitionKey\":\"p\",\"RowKey\":\"1\"}}\r\n\
             --changeset_1--\r\n--batch_1--\r\n"
        )
        .into_bytes()
    };

    // Strict mode rejects unknown names on both the outer $batch request and an inner part.
    let strict = Server::start(&[], &[("AZUIFER_ACCOUNT_KEY", &key)]);
    let created = send_body(
        &strict,
        &key,
        "table",
        "POST",
        "/devstoreaccount1/Tables",
        &[
            ("content-type", "application/json"),
            ("accept", "application/json;odata=nometadata"),
        ],
        Some(br#"{"TableName":"CompatBatch"}"#.to_vec()),
    );
    assert_eq!(created.status(), 201, "{}", created.text().unwrap());

    let outer_bad = send_body(
        &strict,
        &key,
        "table",
        "POST",
        "/devstoreaccount1/$batch?cachebust=1",
        &[("content-type", "multipart/mixed; boundary=batch_1")],
        Some(make_batch("")),
    );
    assert_eq!(outer_bad.status(), 501, "{}", outer_bad.text().unwrap());

    let inner_bad = send_body(
        &strict,
        &key,
        "table",
        "POST",
        "/devstoreaccount1/$batch",
        &[("content-type", "multipart/mixed; boundary=batch_1")],
        Some(make_batch("x-ms-unknown-custom: 1\r\n")),
    );
    assert_eq!(inner_bad.status(), 202);
    let inner_body = inner_bad.text().unwrap();
    assert!(
        inner_body.contains("HTTP/1.1 501 Not Implemented")
            && inner_body.contains("NotImplemented"),
        "{inner_body}"
    );

    let inner_agent = send_body(
        &strict,
        &key,
        "table",
        "POST",
        "/devstoreaccount1/$batch",
        &[
            ("content-type", "multipart/mixed; boundary=batch_1"),
            ("x-ms-useragent", "azsdk-js"),
        ],
        Some(make_batch("x-ms-useragent: azsdk-js\r\n")),
    );
    assert_eq!(inner_agent.status(), 202);
    let agent_body = inner_agent.text().unwrap();
    assert!(
        agent_body.contains("HTTP/1.1 201 Created"),
        "strict mode accepts the user-agent header on both levels: {agent_body}"
    );
    drop(strict);

    // Lenient mode accepts listed names on both the outer request and an inner sub-request.
    let lenient = Server::start(
        &[
            "--compatibility-mode",
            "lenient",
            "--compatibility-allow",
            "cachebust",
        ],
        &[("AZUIFER_ACCOUNT_KEY", &key)],
    );
    let created = send_body(
        &lenient,
        &key,
        "table",
        "POST",
        "/devstoreaccount1/Tables",
        &[
            ("content-type", "application/json"),
            ("accept", "application/json;odata=nometadata"),
        ],
        Some(br#"{"TableName":"CompatBatch"}"#.to_vec()),
    );
    assert_eq!(created.status(), 201);
    let ok = send_body(
        &lenient,
        &key,
        "table",
        "POST",
        "/devstoreaccount1/$batch?cachebust=1",
        &[
            ("content-type", "multipart/mixed; boundary=batch_1"),
            ("x-ms-useragent", "azsdk-js"),
        ],
        Some(make_batch("x-ms-useragent: azsdk-js\r\n")),
    );
    assert_eq!(ok.status(), 202);
    let body = ok.text().unwrap();
    assert!(body.contains("HTTP/1.1 201 Created"), "{body}");
}
