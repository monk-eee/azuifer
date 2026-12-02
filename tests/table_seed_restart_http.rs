//! Seeded tables on a persistent location: a restart keeps what users changed and puts back
//! only what is missing (ADR-0062).

mod common;

use crate::common::server;
use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};
use reqwest::{Method, blocking::Client};
use std::{fs, path::Path};

const ACCOUNT: &str = "seedacct";

fn token() -> String {
    let part = |value: serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let tenant = "72f988bf-86f1-41af-91ab-2d7cd011db47";
    format!(
        "{}.{}.",
        part(serde_json::json!({"alg": "none", "typ": "JWT"})),
        part(serde_json::json!({
            "iss": format!("https://sts.windows.net/{tenant}/"),
            "aud": "https://storage.azure.com",
            "iat": now, "nbf": now - 60, "exp": now + 3600,
            "oid": "11111111-2222-3333-4444-555555555555", "tid": tenant,
        }))
    )
}

struct Server {
    child: server::Process,
    url: String,
    client: Client,
}

impl Server {
    fn start(config: &Path, location: &Path) -> Self {
        let mut command = server::serve(
            server::command(&["AZURITE_"]),
            Some("table"),
            Some(location),
        );
        let (child, listeners) = server::spawn(command.arg("--config").arg(config).args([
            "--oauth",
            "basic",
            "--skip-api-version-check",
        ]));
        Self {
            child,
            url: listeners.url("table").into(),
            client: server::client(20),
        }
    }

    fn send(&self, method: Method, path: &str, body: &str, headers: &[(&str, &str)]) -> u16 {
        let mut request = self
            .client
            .request(method, format!("{}/{ACCOUNT}/{path}", self.url))
            .bearer_auth(token())
            .header("x-ms-version", "2024-11-04")
            .header("accept", "application/json;odata=nometadata")
            .header("content-type", "application/json")
            .body(body.to_owned());
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().unwrap().status().as_u16()
    }

    fn stop(mut self) {
        assert!(self.child.shutdown().unwrap().unwrap().success());
    }
}

const ONE: &str = "Products(PartitionKey='demo',RowKey='one')";
const TWO: &str = "Products(PartitionKey='demo',RowKey='two')";
const THREE: &str = "Products(PartitionKey='demo',RowKey='three')";

#[test]
fn a_restart_keeps_user_changes_and_restores_only_missing_seeded_entities() {
    let dir = tempfile::tempdir().unwrap();
    let key = STANDARD.encode([9u8; 32]);
    let config = dir.path().join("seed.toml");
    fs::write(
        &config,
        format!(
            "[[accounts]]\nname = \"{ACCOUNT}\"\nkeys = [\"{key}\"]\n\n[[accounts.tables]]\n\
             name = \"Products\"\nentities = [\n  {{ PartitionKey = \"demo\", RowKey = \"one\", Name = \"seeded one\" }},\n  \
             {{ PartitionKey = \"demo\", RowKey = \"two\", Name = \"seeded two\" }},\n]\n"
        ),
    )
    .unwrap();
    let data = dir.path().join("data");

    let first = Server::start(&config, &data);
    assert_eq!(first.send(Method::GET, ONE, "", &[]), 200);
    assert_eq!(
        first.send(Method::DELETE, ONE, "", &[("if-match", "*")]),
        204
    );
    let three = r#"{"PartitionKey":"demo","RowKey":"three","Name":"added by a user"}"#;
    assert_eq!(first.send(Method::POST, "Products", three, &[]), 201);
    let edited = r#"{"Name":"edited by a user"}"#;
    assert_eq!(
        first.send(Method::PATCH, TWO, edited, &[("if-match", "*")]),
        204
    );
    first.stop();

    let second = Server::start(&config, &data);
    assert_eq!(
        second.send(Method::GET, ONE, "", &[]),
        200,
        "a missing seeded entity returns"
    );
    assert_eq!(
        second.send(Method::GET, THREE, "", &[]),
        200,
        "a user's entity stays"
    );
    let response = second
        .client
        .get(format!("{}/{ACCOUNT}/{TWO}", second.url))
        .bearer_auth(token())
        .header("x-ms-version", "2024-11-04")
        .header("accept", "application/json;odata=nometadata")
        .send()
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&response.bytes().unwrap()).unwrap();
    assert_eq!(
        body["Name"], "edited by a user",
        "an existing entity is not overwritten"
    );
    second.stop();
}
