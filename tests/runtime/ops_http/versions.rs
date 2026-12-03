//! The API version policy (ADR-0045) as a client sees it, on all five services: which
//! `x-ms-version` values are served in strict mode and with `--skip-api-version-check`,
//! and which version each response reports.
//!
//! The positive probes are signed. Refusal probes use a wrong signature so a `400`
//! from version admission is distinguishable from a subsequent `403` from authentication.

use super::*;
use reqwest::blocking::Response;

const BASELINE: &str = "2023-11-03";
const ACCOUNT: &str = "devstoreaccount1";

const SERVICES: [(&str, &str); 5] = [
    ("blob", "?comp=list"),
    ("dfs", "?resource=account"),
    ("queue", "?comp=list"),
    ("table", "/Tables"),
    ("file", "?comp=list"),
];

fn probe(http: &Client, server: &Server, service: &str, path: &str, version: &str) -> Response {
    let scheme = if service == "table" {
        "SharedKeyLite"
    } else {
        "SharedKey"
    };
    http.get(format!("{}/{ACCOUNT}{path}", server.url(service)))
        .header("x-ms-version", version)
        .header(
            "x-ms-date",
            httpdate::fmt_http_date(std::time::SystemTime::now()),
        )
        .header("authorization", format!("{scheme} {ACCOUNT}:AAAA"))
        .send()
        .unwrap()
}

/// Whether the version was served, and the version the response reports.
fn judge(response: Response, service: &str, version: &str) -> (bool, String) {
    let reported = response.headers()["x-ms-version"]
        .to_str()
        .unwrap()
        .to_owned();
    let status = response.status().as_u16();
    let headers = format!("{:?}", response.headers());
    let text = headers + &response.text().unwrap();
    // Data Lake answers its own `UnsupportedRestVersion`; the other services `InvalidHeaderValue`.
    let refused = status == 400
        && (text.contains("InvalidHeaderValue") || text.contains("UnsupportedRestVersion"));
    assert!(
        refused || status == 403,
        "{service} {version}: expected a version refusal or a signature failure, got {status}"
    );
    (!refused, reported)
}

fn check(server: &Server, version: &str) -> Vec<(&'static str, bool, String)> {
    let http = client();
    SERVICES
        .iter()
        .map(|(service, path)| {
            let (served, reported) = judge(
                probe(&http, server, service, path, version),
                service,
                version,
            );
            (*service, served, reported)
        })
        .collect()
}

#[test]
fn strict_defaults_serve_current_sdk_requests() {
    let server = Server::start(&["--hns-accounts", ACCOUNT], &[]);
    for (service, path, version, reported) in [
        ("blob", "?comp=list", "2026-04-06", BASELINE), // Azure CLI
        ("blob", "?comp=list", "2026-10-06", BASELINE),
        ("blob", "?comp=list", "2026-12-06", BASELINE), // stable Go Blob client
        ("dfs", "?resource=account", "2026-10-06", BASELINE),
        ("dfs", "?resource=account", "2026-12-06", BASELINE), // Go DFS file reads
        ("file", "?comp=list", "2026-10-06", BASELINE),
        ("queue", "?comp=list", "2026-10-06", BASELINE),
        ("table", "/Tables", "2019-02-02", "2019-02-02"),
        ("table", "/Tables", "2020-12-06", "2020-12-06"),
    ] {
        let response = admin_reset::send_signed(
            &server,
            service,
            "GET",
            &format!("/{ACCOUNT}{path}"),
            &[("x-ms-version", version)],
            None,
            vec![],
        );
        assert_eq!(
            response.status(),
            200,
            "{service} {version}: {}",
            response.text().unwrap()
        );
        assert_eq!(
            response.headers()["x-ms-version"],
            reported,
            "{service} {version}"
        );
    }
}

#[test]
fn strict_mode_serves_only_published_versions_within_each_services_ceiling() {
    let server = Server::start(&[], &[]);
    for version in ["2009-09-19", "2014-02-14", "2020-12-06", BASELINE] {
        for (service, served, _) in check(&server, version) {
            assert!(served, "{service} must serve published {version}");
        }
    }
    let refused = [
        // Calendar-valid dates that Azure never published, older and newer than the baseline.
        "2021-01-01",
        "2014-12-01",
        "2023-11-02",
        "2024-02-05",
        "2026-10-07",
        // Published preview, above every service's ceiling.
        "2027-03-07",
        // Unpublished and newer; before the first version; not a calendar date.
        "2099-01-01",
        "2009-09-18",
        "2026-02-29",
        "2026-4-06",
        "nonsense",
    ];
    for version in refused {
        for (service, served, _) in check(&server, version) {
            assert!(!served, "{service} must refuse {version} in strict mode");
        }
    }
    for (service, served, _) in check(&server, "2026-12-06") {
        assert_eq!(served, matches!(service, "blob" | "dfs"), "{service}");
    }
    for (service, served, _) in check(&server, "2026-10-06") {
        assert_eq!(served, service != "table", "{service} storage SDK ceiling");
    }
}

#[test]
fn strict_admission_does_not_enable_a_files_feature_before_its_version() {
    let server = Server::start(&[], &[]);
    let put = |path, version, header| {
        admin_reset::send_signed(
            &server,
            "file",
            "PUT",
            path,
            &[("x-ms-version", version), header],
            None,
            vec![],
        )
    };
    assert_eq!(
        put(
            "/devstoreaccount1/nfs?restype=share",
            "2026-10-06",
            ("x-ms-enabled-protocols", "NFS")
        )
        .status(),
        201
    );
    let link = |version| {
        put(
            "/devstoreaccount1/nfs/link?restype=symboliclink",
            version,
            ("x-ms-link-text", "target"),
        )
    };
    let early = link("2025-01-05");
    assert_eq!(early.status(), 400);
    assert_eq!(
        early.headers()["x-ms-error-code"],
        "InvalidQueryParameterValue"
    );
    assert_eq!(link("2025-05-05").status(), 201);
}

#[test]
fn skipping_the_check_serves_newer_dates_but_never_an_unpublished_older_one() {
    let server = Server::start(&["--skip-api-version-check"], &[]);
    for version in ["2024-02-04", "2026-10-06", "2027-03-07", "2099-01-01"] {
        for (service, served, reported) in check(&server, version) {
            assert!(served, "{service} must serve newer {version}");
            assert_eq!(reported, BASELINE, "{service} reports the baseline it ran");
        }
    }
    for version in [
        "2021-01-01",
        "2014-12-01",
        "2009-09-18",
        "2026-02-29",
        "nonsense",
    ] {
        for (service, served, _) in check(&server, version) {
            assert!(!served, "{service} must still refuse {version}");
        }
    }
    for version in ["2009-09-19", "2020-12-06", BASELINE] {
        for (service, served, _) in check(&server, version) {
            assert!(served, "{service} still serves published {version}");
        }
    }
}

#[test]
fn only_table_reports_an_older_requested_version() {
    let server = Server::start(&[], &[]);
    for (service, served, reported) in check(&server, "2020-12-06") {
        assert!(served, "{service}");
        let expected = if service == "table" {
            "2020-12-06"
        } else {
            BASELINE
        };
        assert_eq!(reported, expected, "{service}");
    }
}
