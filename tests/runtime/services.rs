use crate::common::server;

use reqwest::blocking::Client;
use std::collections::HashMap;

struct Server {
    _child: server::Process,
    urls: HashMap<String, String>,
}

impl Server {
    fn start(services: Option<&str>) -> Self {
        let (child, listeners) =
            server::spawn(&mut server::serve(server::command(&[]), services, None));
        Self {
            _child: child,
            urls: listeners.urls.into_iter().collect(),
        }
    }
}

fn client() -> Client {
    server::client(10)
}

#[test]
fn every_enabled_service_listens_on_its_own_port() {
    let server = Server::start(None);
    let mut names: Vec<_> = server.urls.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["admin", "blob", "dfs", "file", "queue", "table"]);
    let mut ports: Vec<_> = server.urls.values().collect();
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), 6, "each listener has its own address");

    let client = client();
    let queue = client
        .get(format!(
            "{}/devstoreaccount1?comp=list",
            server.urls["queue"]
        ))
        .send()
        .unwrap();
    assert_eq!(queue.status(), 403, "Queue rejects anonymous requests");
    assert_eq!(queue.headers()["x-ms-error-code"], "AuthenticationFailed");
    let table = client
        .get(format!("{}/devstoreaccount1/Tables", server.urls["table"]))
        .send()
        .unwrap();
    assert_eq!(table.status(), 403, "Table rejects anonymous requests");
    assert_eq!(table.headers()["x-ms-error-code"], "AuthenticationFailed");
    assert!(
        table.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("json")
    );
    let file = client
        .get(format!("{}/devstoreaccount1", server.urls["file"]))
        .send()
        .unwrap();
    assert!(
        file.status().is_client_error(),
        "File rejects anonymous requests, got {}",
        file.status()
    );
    assert_ne!(file.headers()["x-ms-error-code"], "NotImplemented");
    let dfs = client
        .get(format!(
            "{}/devstoreaccount1?resource=account",
            server.urls["dfs"]
        ))
        .header("x-ms-version", "2023-11-03")
        .send()
        .unwrap();
    assert_eq!(dfs.status(), 401);
    assert_eq!(
        dfs.headers()["x-ms-error-code"],
        "NoAuthenticationInformation"
    );
    let blob = client
        .get(format!("{}/devstoreaccount1", server.urls["blob"]))
        .send()
        .unwrap();
    assert!(
        blob.status().is_client_error(),
        "Blob requires a version and auth"
    );
}

#[test]
fn disabled_services_are_not_started() {
    let server = Server::start(Some("queue"));
    let mut names: Vec<_> = server.urls.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["admin", "queue"]);
}
