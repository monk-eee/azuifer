//! Blob requests go on while expired data cannot be removed (ADR-0086).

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
        self.send(method, target, &[], body)
    }

    fn send(&self, method: &str, target: &str, extra: &[(&str, &str)], body: &[u8]) -> Response {
        let date = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(self.ahead));
        let mut headers = vec![("x-ms-date", date.as_str())];
        if method == "PUT" && !target.contains('?') {
            headers.push(("x-ms-blob-type", "BlockBlob"));
        }
        headers.extend(extra);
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

#[test]
fn expired_blobs_and_containers_stay_gone_while_they_cannot_be_removed() {
    const GONE: &str = "/devstoreaccount1/box1/gone";
    const NEW: &str = "/devstoreaccount1/box1/new";
    const LIST: &str = "/devstoreaccount1/box1?restype=container&comp=list";
    const PATHS: &str = "/devstoreaccount1/box1?resource=filesystem&recursive=true";
    const OTHER: &str = "/devstoreaccount1/box2?restype=container";
    const CONTAINERS: &str = "/devstoreaccount1?comp=list&include=deleted";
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
    let retention = b"<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled>\
                      <Days>1</Days></DeleteRetentionPolicy></StorageServiceProperties>";
    let properties = "/devstoreaccount1?restype=service&comp=properties";
    expect(client.call("PUT", properties, retention), 202);
    for container in [CONTAINER, OTHER] {
        expect(client.call("PUT", container, b""), 201);
    }
    expect(client.call("PUT", GONE, b"gone"), 201);
    expect(client.call("PUT", KEPT, b"kept"), 201);
    let snapshot = expect(
        client.call("PUT", &format!("{GONE}?comp=snapshot"), b""),
        201,
    );
    let snapshot = snapshot.headers()["x-ms-snapshot"].to_str().unwrap();
    let snapshot = format!("{GONE}?snapshot={snapshot}");
    let expiry = [
        ("x-ms-expiry-option", "RelativeToNow"),
        ("x-ms-expiry-time", "60000"),
    ];
    let expiry = client.send("PUT", &format!("{GONE}?comp=expiry"), &expiry, b"");
    expect(expiry, 200);
    expect(client.call("DELETE", OTHER, b""), 202);
    let listed = client.text(CONTAINERS);
    let version = listed.split("<Version>").nth(1).unwrap();
    let version = version.split('<').next().unwrap().to_owned();
    server._child.shutdown().unwrap();
    let database = location.join("metadata.sqlite3");
    let sql = |text: &str| {
        Connection::open(&database)
            .unwrap()
            .execute_batch(text)
            .unwrap();
    };
    sql(
        "CREATE TRIGGER broken BEFORE DELETE ON blobs WHEN OLD.name='gone'
         BEGIN SELECT RAISE(ABORT, 'injected'); END;
         CREATE TRIGGER broken_containers BEFORE DELETE ON containers
         BEGIN SELECT RAISE(ABORT, 'injected'); END;",
    );

    let mut server = Server::start(&args, &[]);
    let mut client = Client {
        server: &server,
        ahead: 0,
    };
    assert_eq!(client.text(&snapshot), "gone");
    assert!(client.text(CONTAINERS).contains(&version));
    advance(&server, 2 * DAY);
    client.ahead = 2 * DAY;

    for target in [GONE, snapshot.as_str()] {
        expect(client.call("GET", target, b""), 404);
        let source = format!("{}{target}", server.url("blob"));
        let source = [("x-ms-copy-source", source.as_str())];
        expect(client.send("PUT", NEW, &source, b""), 404);
    }
    let lease = [
        ("x-ms-lease-action", "acquire"),
        ("x-ms-lease-duration", "-1"),
    ];
    let lease = client.send("PUT", &format!("{GONE}?comp=lease"), &lease, b"");
    expect(lease, 404);
    expect(client.call("DELETE", GONE, b""), 404);
    for list in [LIST.to_owned(), format!("{LIST}&include=snapshots")] {
        let listed = client.text(&list);
        assert!(!listed.contains("<Name>gone</Name>"), "{listed}");
        assert!(listed.contains("<Name>kept</Name>"), "{listed}");
    }
    let headers = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(client.ahead));
    let headers = [("x-ms-date", headers.as_str())];
    let dfs = |method, target| send_signed(&server, "dfs", method, target, &headers, None, vec![]);
    let paths = expect(dfs("GET", PATHS), 200).text().unwrap();
    assert!(!paths.contains("gone") && paths.contains("kept"), "{paths}");
    expect(dfs("GET", GONE), 404);
    assert!(!client.text(CONTAINERS).contains(&version));
    let deleted = [
        ("x-ms-deleted-container-name", "box2"),
        ("x-ms-deleted-container-version", version.as_str()),
    ];
    let restored = client.send("PUT", &format!("{OTHER}&comp=undelete"), &deleted, b"");
    expect(restored, 404);

    assert_eq!(client.text(KEPT), "kept");
    expect(client.call("PUT", NEW, b"new"), 201);
    expect(client.call("DELETE", KEPT, b""), 202);
    expect(
        dfs("PUT", "/devstoreaccount1/box1/other?resource=file"),
        201,
    );
    expect(dfs("DELETE", "/devstoreaccount1/box1/other"), 200);
    // Only what would mix with the rest of the expired blob has to wait.
    expect(client.call("PUT", GONE, b"again"), 500);

    sql("DROP TRIGGER broken; DROP TRIGGER broken_containers;");
    expect(client.call("PUT", GONE, b"again"), 201);
    assert_eq!(client.text(GONE), "again");
    advance(&server, 11);
    client.text(LIST);
    let left: i64 = Connection::open(&database)
        .unwrap()
        .query_row("SELECT COUNT(*) FROM containers", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 1);
    server._child.shutdown().unwrap();
    let text = std::fs::read_to_string(&log).unwrap();
    let warnings = text
        .matches("could not remove expired blobs or soft-deleted containers")
        .count();
    assert_eq!(warnings, 1, "{text}");
}
