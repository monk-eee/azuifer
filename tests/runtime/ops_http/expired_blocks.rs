//! Blob requests go on while expired uncommitted blocks cannot be removed (ADR-0086).

use super::{
    Server,
    admin_reset::{ACCOUNT, send_signed},
    checkpoints::{advance, expect},
};
use reqwest::blocking::Response;
use rusqlite::Connection;
use std::time::{Duration, SystemTime};

const CONTAINER: &str = "/devstoreaccount1/box1?restype=container";
const LISTING: &str = "/devstoreaccount1/box1?restype=container&comp=list&include=uncommittedblobs";
const OLD: &str = "/devstoreaccount1/box1/old";
const KEPT: &str = "/devstoreaccount1/box1/kept";
const DAY: u64 = 24 * 3600;

/// Signs for the test clock, which runs `ahead` seconds ahead.
struct Client<'a> {
    server: &'a Server,
    ahead: u64,
}

impl Client<'_> {
    fn call(&self, method: &str, target: &str, body: &[u8]) -> Response {
        let date = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(self.ahead));
        let mut headers = vec![("x-ms-date", date.as_str())];
        if method == "PUT" && !target.contains('?') {
            headers.push(("x-ms-blob-type", "BlockBlob"));
        }
        send_signed(
            self.server,
            "blob",
            method,
            target,
            &headers,
            None,
            body.to_vec(),
        )
    }

    fn text(&self, target: &str) -> String {
        expect(self.call("GET", target, b""), 200).text().unwrap()
    }

    fn stage(&self, id: &str) -> Response {
        self.call("PUT", &format!("{OLD}?comp=block&blockid={id}"), b"block")
    }
}

#[test]
fn a_failing_clean_up_neither_stops_requests_nor_revives_expired_blocks() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("log");
    let location = dir.path().join("data");
    let args = [
        "--services",
        "blob,dfs",
        "--hns-accounts",
        ACCOUNT,
        "--test-clock",
        "--log-file",
        log.to_str().unwrap(),
        "--location",
        location.to_str().unwrap(),
    ];
    let mut server = Server::start(&args, &[]);
    let client = Client {
        server: &server,
        ahead: 0,
    };
    expect(client.call("PUT", CONTAINER, b""), 201);
    expect(client.stage("YQ=="), 201);
    expect(client.call("PUT", KEPT, b"kept"), 201);
    server._child.shutdown().unwrap();
    let database = location.join("metadata.sqlite3");
    let sql = |text: &str| {
        Connection::open(&database)
            .unwrap()
            .execute_batch(text)
            .unwrap();
    };
    let broken = "CREATE TRIGGER broken BEFORE DELETE ON staged_blocks
                  BEGIN SELECT RAISE(ABORT, 'injected'); END;";
    sql(broken);

    let mut server = Server::start(&args, &[]);
    let mut client = Client {
        server: &server,
        ahead: 0,
    };
    assert!(client.text(LISTING).contains("<Name>old</Name>"));
    advance(&server, 8 * DAY);
    client.ahead = 8 * DAY;
    let listed = client.text(LISTING);
    assert!(!listed.contains("<Name>old</Name>"), "{listed}");
    assert!(listed.contains("<Name>kept</Name>"), "{listed}");
    assert_eq!(client.text(KEPT), "kept");
    expect(
        client.call("PUT", "/devstoreaccount1/box1/new", b"new"),
        201,
    );
    expect(client.call("DELETE", KEPT, b""), 202);
    let blocks = format!("{OLD}?comp=blocklist&blocklisttype=all");
    expect(client.call("GET", &blocks, b""), 404);
    let list = b"<BlockList><Latest>YQ==</Latest></BlockList>";
    let commit = client.call("PUT", &format!("{OLD}?comp=blocklist"), list);
    let commit = expect(commit, 400);
    assert_eq!(commit.headers()["x-ms-error-code"], "InvalidBlockList");
    // A new block would give the expired one another week, so it has to wait.
    expect(client.stage("Yg=="), 500);
    expect(client.call("GET", &blocks, b""), 404);

    sql("DROP TRIGGER broken");
    advance(&server, 11);
    client.text(LISTING);
    expect(client.stage("Yg=="), 201);
    let left = client.text(&blocks);
    assert!(left.contains("Yg==") && !left.contains("YQ=="), "{left}");

    // The next failures are logged too, also when an overwrite ended the ones before.
    for _ in 0..2 {
        sql(broken);
        advance(&server, 8 * DAY);
        client.ahead += 8 * DAY;
        client.text(LISTING);
        sql("DROP TRIGGER broken");
        expect(client.call("PUT", OLD, b"overwritten"), 201);
        advance(&server, 11);
        expect(client.stage("Yg=="), 201);
    }
    server._child.shutdown().unwrap();
    let text = std::fs::read_to_string(&log).unwrap();
    let warnings = text
        .matches("could not remove expired uncommitted blocks")
        .count();
    assert_eq!(warnings, 3, "{text}");
}
