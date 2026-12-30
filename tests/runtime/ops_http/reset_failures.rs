//! Inject a failed SQLite statement into one disposable store at a time. Reset transactions
//! are per store; a failed reseed happens after that store's clear has already committed.

use super::{
    Server,
    admin_reset::{ACCOUNT, DEV_KEY, parse_json, send_signed},
    client,
};
use crate::common::server::AdminRequest as _;
use reqwest::{blocking::Response, header::HeaderValue};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::path::Path;

struct Store {
    service: &'static str,
    database: &'static str,
    parent: &'static str,
    read: &'static str,
    marker: &'static str,
    clear_label: &'static str,
    seed_label: &'static str,
}

const STORES: [Store; 4] = [
    Store {
        service: "dfs",
        database: "metadata.sqlite3",
        parent: "containers",
        read: "/devstoreaccount1/box/dir/item",
        marker: "blob payload",
        clear_label: "Blob/DFS store",
        seed_label: "Blob/DFS containers",
    },
    Store {
        service: "queue",
        database: "queue/queue.sqlite3",
        parent: "queues",
        read: "/devstoreaccount1/jobs/messages?peekonly=true",
        marker: "<MessageText>seed job</MessageText>",
        clear_label: "Queue store",
        seed_label: "Queue store",
    },
    Store {
        service: "table",
        database: "table/table.sqlite3",
        parent: "tables",
        read: "/devstoreaccount1/Items(PartitionKey='p',RowKey='r')",
        marker: "table payload",
        clear_label: "Table store",
        seed_label: "Table store",
    },
    Store {
        service: "file",
        database: "file/metadata.sqlite3",
        parent: "shares",
        read: "/devstoreaccount1/docs/dir/item",
        marker: "file payload",
        clear_label: "FileREST store",
        seed_label: "FileREST store",
    },
];

fn seeded(root: &Path, services: &str) -> Server {
    let config = root.join("test.toml");
    std::fs::write(&config, format!(r#"
[[accounts]]
name = "{ACCOUNT}"
keys = ["{DEV_KEY}"]
hns = true
containers = [{{ name = "box", blobs = [{{ name = "dir/item", content = "blob payload" }}] }}]
queues = [{{ name = "jobs", messages = [{{ content = "seed job" }}] }}]
tables = [{{ name = "Items", entities = [{{ PartitionKey = "p", RowKey = "r", Note = "table payload" }}] }}]
shares = [{{ name = "docs", files = [{{ path = "dir/item", content = "file payload" }}] }}]
"#)).unwrap();
    Server::start(
        &[
            "--config",
            config.to_str().unwrap(),
            "--location",
            root.to_str().unwrap(),
            "--admin-reset",
            "--services",
            services,
            "--fault-injection",
            "--test-clock",
        ],
        &[],
    )
}

impl Store {
    fn reject(&self, root: &Path, event: &str) -> Connection {
        let db = Connection::open_with_flags(
            root.join(self.database),
            OpenFlags::SQLITE_OPEN_READ_WRITE,
        )
        .unwrap();
        db.execute_batch(&format!(
            "CREATE TRIGGER reject_write BEFORE {event} ON {} BEGIN SELECT RAISE(ABORT, 'test write failure'); END;",
            self.parent
        )).unwrap();
        db
    }

    fn get(&self, server: &Server) -> Response {
        let headers: &[(&str, &str)] = if self.service == "table" {
            &[("accept", "application/json;odata=minimalmetadata")]
        } else {
            &[]
        };
        send_signed(
            server,
            self.service,
            "GET",
            self.read,
            headers,
            None,
            vec![],
        )
    }

    fn snapshot(&self, server: &Server) -> (Option<HeaderValue>, String) {
        let read = self.get(server);
        assert_eq!(read.status(), 200, "{}", self.service);
        let etag = read.headers().get("etag").cloned();
        let body = read.text().unwrap();
        assert!(
            body.contains(self.marker),
            "{} fixture not returned",
            self.service
        );
        (etag, body)
    }

    fn reset(&self, server: &Server, options: &str, status: u16) -> Value {
        let url = format!(
            "{}/_admin/reset?service={}{}",
            server.url("admin"),
            self.service,
            options
        );
        let resp = client().post(url).with_admin_token().send().unwrap();
        assert_eq!(resp.status().as_u16(), status, "{} {options}", self.service);
        assert_eq!(resp.headers()["content-type"], "application/json");
        parse_json(resp)
    }
}

#[test]
fn failed_store_clear_rolls_back_its_data_and_leaves_test_controls_active() {
    let root = tempfile::tempdir().unwrap();
    let server = seeded(root.path(), "blob,dfs,queue,table,file");
    let admin = server.url("admin");
    let rule = client()
        .post(format!("{admin}/_admin/faults"))
        .with_admin_token()
        .header("content-type", "application/json")
        .body(r#"{"method":"GET","path_prefix":"/not-a-fixture","remaining":2,"status":503}"#)
        .send()
        .unwrap();
    assert_eq!(rule.status(), 201);
    let rule = parse_json(rule);
    let advanced = parse_json(
        client()
            .post(format!("{admin}/_azuifer/clock/advance?seconds=300"))
            .with_admin_token()
            .send()
            .unwrap(),
    )["unix_ms"]
        .as_i64()
        .unwrap();
    for store in &STORES {
        let before = store.snapshot(&server);
        let db = store.reject(root.path(), "DELETE");
        assert_eq!(
            store.reset(&server, "&clock=true&faults=true", 500),
            json!({"error": format!("failed to reset {}", store.clear_label)})
        );
        assert_eq!(
            store.snapshot(&server),
            before,
            "{} rollback",
            store.service
        );
        db.execute_batch("DROP TRIGGER reject_write").unwrap();
    }
    // Namespace reset deletes directories before containers. The parent must have
    // rolled back too, not just the file bytes whose container delete was rejected.
    let parent = send_signed(
        &server,
        "dfs",
        "HEAD",
        "/devstoreaccount1/box/dir",
        &[],
        None,
        vec![],
    );
    assert_eq!(parent.status(), 200);
    assert_eq!(parent.headers()["x-ms-resource-type"], "directory");
    let rules = parse_json(
        client()
            .get(format!("{admin}/_admin/faults"))
            .with_admin_token()
            .send()
            .unwrap(),
    );
    assert_eq!(rules["rules"], json!([rule]));
    let clock = parse_json(
        client()
            .get(format!("{admin}/_azuifer/clock"))
            .with_admin_token()
            .send()
            .unwrap(),
    );
    assert!(clock["unix_ms"].as_i64().unwrap() >= advanced);
}

#[test]
fn failed_reseed_reports_the_store_and_can_be_retried_without_touching_other_services() {
    let root = tempfile::tempdir().unwrap();
    let server = seeded(root.path(), "blob,dfs,queue,table,file");
    for (i, store) in STORES.iter().enumerate() {
        let other = &STORES[(i + 1) % STORES.len()];
        let retained = other.snapshot(&server);
        store.snapshot(&server);
        let db = store.reject(root.path(), "INSERT");
        let answer = store.reset(&server, "&reseed=true", 500);
        let error = answer["error"].as_str().unwrap();
        assert!(
            error.starts_with(&format!("failed to reseed {}", store.seed_label)),
            "{error}"
        );
        assert_eq!(
            store.get(&server).status(),
            404,
            "{} was cleared before reseed",
            store.service
        );
        assert_eq!(
            other.snapshot(&server),
            retained,
            "{} changed",
            other.service
        );

        db.execute_batch("DROP TRIGGER reject_write").unwrap();
        assert_eq!(store.reset(&server, "&reseed=true", 200)["reseeded"], true);
        store.snapshot(&server);
    }
}

#[test]
fn selecting_dfs_and_table_without_a_blob_listener_preserves_queue_messages() {
    let root = tempfile::tempdir().unwrap();
    let server = seeded(root.path(), "dfs,queue,table");
    let [dfs, queue, table, _] = &STORES;
    dfs.snapshot(&server);
    table.snapshot(&server);
    let message = queue.snapshot(&server);
    let report = dfs.reset(&server, "&service=TABLE%2Cdfs", 200);
    assert_eq!(report["services"], json!(["table", "dfs"]));
    assert_eq!(
        report["cleared"],
        json!({
            "blob_dfs": {"containers": 1, "blobs": 1, "directories": 1},
            "table": {"tables": 1, "entities": 1}
        })
    );
    assert_eq!(dfs.get(&server).status(), 404);
    assert_eq!(table.get(&server).status(), 404);
    assert_eq!(queue.snapshot(&server), message);
}
