//! CORS on all five services (ADR-0048): the same stored rule answers the same preflight
//! and decorates the same actual request on Blob, Queue, Table, Files and Data Lake, and a
//! preflight is anonymous.

use super::{
    accounts::{Signer, key, write_config},
    *,
};
use reqwest::{Method, blocking::Response};
use std::path::Path;

const ACCOUNT: &str = "lake";
const ORIGIN: &str = "https://app.test";
const FIVE: [&str; 5] = ["blob", "queue", "table", "file", "dfs"];
const PROPERTIES: &str = "/?restype=service&comp=properties";

const RULES: &str = "<StorageServiceProperties><Cors>\
    <CorsRule><AllowedOrigins>https://app.test</AllowedOrigins><AllowedMethods>GET,PUT</AllowedMethods>\
    <MaxAgeInSeconds>120</MaxAgeInSeconds><ExposedHeaders>x-ms-*</ExposedHeaders>\
    <AllowedHeaders>x-ms-meta-*,content-type</AllowedHeaders></CorsRule>\
    <CorsRule><AllowedOrigins>*</AllowedOrigins><AllowedMethods>HEAD</AllowedMethods>\
    <MaxAgeInSeconds>5</MaxAgeInSeconds><ExposedHeaders></ExposedHeaders>\
    <AllowedHeaders>*</AllowedHeaders></CorsRule></Cors></StorageServiceProperties>";
const NO_RULES: &str = "<StorageServiceProperties><Cors /></StorageServiceProperties>";

struct Lake {
    server: Server,
    key: String,
}

impl Lake {
    fn start(location: Option<&Path>) -> Self {
        let key = key(7);
        let dir = tempfile::tempdir().unwrap();
        let config = write_config(
            dir.path(),
            "lake.toml",
            &format!("[[accounts]]\nname = \"{ACCOUNT}\"\nkeys = [\"{key}\"]\nhns = true\n"),
        );
        let mut args = vec!["--config", config.as_str()];
        let location = location.map(|path| path.to_str().unwrap().to_owned());
        if let Some(location) = &location {
            args.extend(["--location", location.as_str()]);
        }
        Self {
            server: Server::start(&args, &[]),
            key,
        }
    }

    fn signer(&self) -> Signer<'_> {
        Signer::new(&self.server)
    }

    /// Stores `rules` as the CORS rules of a service. Data Lake has none of its own.
    fn set_rules(&self, service: &str, rules: &str) {
        let response = self.signer().send(
            service,
            (ACCOUNT, &self.key),
            Method::PUT,
            PROPERTIES,
            &[("content-type", "application/xml")],
            rules.as_bytes(),
        );
        assert_eq!(response.status(), 202, "set CORS on {service}");
    }

    fn set_all(&self, rules: &str) {
        for service in ["blob", "queue", "table", "file"] {
            self.set_rules(service, rules);
        }
    }

    fn preflight(&self, service: &str, headers: &[(&str, &str)]) -> Response {
        let resource = match service {
            "table" => "/Tables",
            "file" => "/share/dir/f.txt",
            "dfs" => "/fs/dir/f.txt",
            "queue" => "/jobs/messages",
            _ => "/box/blob.txt",
        };
        let mut request = client().request(
            Method::OPTIONS,
            format!("{}/{ACCOUNT}{resource}", self.server.url(service)),
        );
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().unwrap()
    }

    fn asked(&self, service: &str, origin: &str, method: &str, headers: &str) -> Response {
        let mut sent = vec![
            ("origin", origin),
            ("access-control-request-method", method),
        ];
        if !headers.is_empty() {
            sent.push(("access-control-request-headers", headers));
        }
        self.preflight(service, &sent)
    }

    /// A signed read of the account listing, as a browser's actual request would be.
    fn read_from(&self, service: &str, origin: &str) -> Response {
        let path = match service {
            "table" => "/Tables",
            "dfs" => "?resource=account",
            _ => "?comp=list",
        };
        self.signer().send(
            service,
            (ACCOUNT, &self.key),
            Method::GET,
            path,
            &[("origin", origin)],
            b"",
        )
    }
}

fn header(response: &Response, name: &str) -> String {
    response
        .headers()
        .get(name)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

fn code(response: &Response) -> (u16, String) {
    (
        response.status().as_u16(),
        header(response, "x-ms-error-code"),
    )
}

/// What a successful preflight tells the browser.
fn grant(response: &Response) -> [String; 6] {
    [
        "access-control-allow-origin",
        "access-control-allow-methods",
        "access-control-allow-headers",
        "access-control-max-age",
        "access-control-allow-credentials",
        "vary",
    ]
    .map(|name| header(response, name))
}

#[test]
fn a_preflight_with_no_rules_is_refused_and_a_malformed_one_is_a_bad_request() {
    let lake = Lake::start(None);
    for service in FIVE {
        assert_eq!(
            code(&lake.asked(service, ORIGIN, "GET", "")),
            (403, "CorsPreflightFailure".into()),
            "{service} with no rules"
        );
        for malformed in [
            vec![("origin", ORIGIN)],
            vec![("access-control-request-method", "GET")],
            vec![],
        ] {
            assert_eq!(
                code(&lake.preflight(service, &malformed)),
                (400, "InvalidHeaderValue".into()),
                "{service} {malformed:?}"
            );
        }
    }
}

#[test]
fn one_rule_gives_the_same_preflight_answer_on_every_service() {
    let lake = Lake::start(None);
    lake.set_all(RULES);
    let allowed = |service| lake.asked(service, ORIGIN, "PUT", "x-ms-meta-owner, Content-Type");
    for service in FIVE {
        let response = allowed(service);
        assert_eq!(response.status(), 200, "{service}");
        assert_eq!(
            grant(&response),
            [
                ORIGIN,
                "PUT",
                "x-ms-meta-owner, Content-Type",
                "120",
                "true",
                // Azure Files sends no Vary on a preflight (live, F-32); the other services are unrecorded.
                if service == "file" { "" } else { "Origin" }
            ],
            "{service}"
        );
        for standard in ["x-ms-request-id", "x-ms-version", "date"] {
            assert!(
                response.headers().contains_key(standard),
                "{service} {standard}"
            );
        }
    }
    for service in FIVE {
        for (origin, method, headers) in [
            ("https://other.test", "GET", ""),
            (ORIGIN, "DELETE", ""),
            (ORIGIN, "GET", "authorization"),
        ] {
            assert_eq!(
                code(&lake.asked(service, origin, method, headers)),
                (403, "CorsPreflightFailure".into()),
                "{service} {origin} {method} {headers}"
            );
        }
        // The second rule allows HEAD from anywhere, so the answer is `*` without credentials.
        let any = lake.asked(service, "https://anywhere.test", "HEAD", "x-custom");
        assert_eq!(any.status(), 200, "{service}");
        assert_eq!(
            header(&any, "access-control-allow-origin"),
            "*",
            "{service}"
        );
        assert!(
            !any.headers()
                .contains_key("access-control-allow-credentials"),
            "{service}"
        );
    }
}

#[test]
fn a_preflight_is_anonymous_and_ignores_credentials_and_the_api_version() {
    let lake = Lake::start(None);
    lake.set_all(RULES);
    for service in FIVE {
        let response = lake.preflight(
            service,
            &[
                ("origin", ORIGIN),
                ("access-control-request-method", "GET"),
                ("authorization", "SharedKey lake:not-a-signature"),
                ("x-ms-version", "1999-01-01"),
                ("x-undeclared-header", "ignored"),
            ],
        );
        assert_eq!(response.status(), 200, "{service}");
    }
}

#[test]
fn an_actual_request_gets_the_headers_of_the_first_matching_rule() {
    let lake = Lake::start(None);
    lake.set_all(RULES);
    for service in FIVE {
        let allowed = lake.read_from(service, ORIGIN);
        assert_eq!(allowed.status(), 200, "{service}");
        assert_eq!(
            header(&allowed, "access-control-allow-origin"),
            ORIGIN,
            "{service}"
        );
        assert_eq!(
            header(&allowed, "access-control-allow-credentials"),
            "true",
            "{service}"
        );
        assert_eq!(header(&allowed, "vary"), "Origin", "{service}");
        let exposed = header(&allowed, "access-control-expose-headers");
        for standard in ["x-ms-request-id", "x-ms-version"] {
            assert!(
                exposed.contains(standard),
                "{service} exposes {standard}: {exposed}"
            );
        }
        let foreign = lake.read_from(service, "https://other.test");
        assert_eq!(foreign.status(), 200, "{service}");
        assert!(
            !foreign
                .headers()
                .contains_key("access-control-allow-origin"),
            "{service}"
        );
        let plain = lake.signer().send(
            service,
            (ACCOUNT, &lake.key),
            Method::GET,
            if service == "table" {
                "/Tables"
            } else if service == "dfs" {
                "?resource=account"
            } else {
                "?comp=list"
            },
            &[],
            b"",
        );
        assert!(
            !plain.headers().contains_key("access-control-allow-origin"),
            "{service} without an Origin"
        );
    }
}

#[test]
fn data_lake_follows_the_blob_rules_of_its_account() {
    let lake = Lake::start(None);
    assert_eq!(code(&lake.asked("dfs", ORIGIN, "GET", "")).0, 403);
    // Data Lake has no properties of its own: the Blob rules decide.
    lake.set_rules("blob", RULES);
    assert_eq!(lake.asked("dfs", ORIGIN, "GET", "").status(), 200);
    assert_eq!(
        code(&lake.asked("file", ORIGIN, "GET", "")).0,
        403,
        "Files has its own"
    );
    assert_eq!(
        code(&lake.asked("queue", ORIGIN, "GET", "")).0,
        403,
        "Queue has its own"
    );
    // Addressed by host, the account comes from the host label.
    let by_host = client()
        .request(Method::OPTIONS, format!("{}/fs", lake.server.url("dfs")))
        .header("host", format!("{ACCOUNT}.dfs.localhost"))
        .header("origin", ORIGIN)
        .header("access-control-request-method", "PUT")
        .send()
        .unwrap();
    assert_eq!(by_host.status(), 200);
    lake.set_rules("blob", NO_RULES);
    assert_eq!(code(&lake.asked("dfs", ORIGIN, "GET", "")).0, 403);
    assert_eq!(code(&lake.asked("blob", ORIGIN, "GET", "")).0, 403);
}

#[test]
fn files_rules_are_its_own_and_survive_a_restart() {
    let data = tempfile::tempdir().unwrap();
    {
        let lake = Lake::start(Some(data.path()));
        lake.set_rules("file", RULES);
        assert_eq!(lake.asked("file", ORIGIN, "PUT", "").status(), 200);
        assert_eq!(code(&lake.asked("blob", ORIGIN, "PUT", "")).0, 403);
    }
    let lake = Lake::start(Some(data.path()));
    assert_eq!(lake.asked("file", ORIGIN, "PUT", "").status(), 200);
    lake.set_rules("file", NO_RULES);
    assert_eq!(code(&lake.asked("file", ORIGIN, "PUT", "")).0, 403);
}
