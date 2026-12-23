//! Blob requests go on while expired uncommitted blocks cannot be removed (ADR-0086).

use super::{
    Server,
    admin_reset::{ACCOUNT, send_signed},
    checkpoints::{advance, expect, get, put},
};
use reqwest::blocking::Response;
use rusqlite::Connection;

const OLD: &str = "/devstoreaccount1/box1/old";
const KEPT: &str = "/devstoreaccount1/box1/kept";

fn stage(server: &Server, id: &str) -> Response {
    let target = format!("{OLD}?comp=block&blockid={id}");
    send_signed(server, "blob", "PUT", &target, &[], None, b"block".to_vec())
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
    let container = "/devstoreaccount1/box1?restype=container";
    expect(
        send_signed(&server, "blob", "PUT", container, &[], None, vec![]),
        201,
    );
    expect(stage(&server, "YQ=="), 201);
    put(&server, KEPT, b"kept");
    server._child.shutdown().unwrap();
    let database = location.join("metadata.sqlite3");
    let sql = |text: &str| {
        Connection::open(&database)
            .unwrap()
            .execute_batch(text)
            .unwrap();
    };
    sql("CREATE TRIGGER broken BEFORE DELETE ON staged_blobs
         BEGIN SELECT RAISE(ABORT, 'injected'); END;");

    let mut server = Server::start(&args, &[]);
    let listing = "/devstoreaccount1/box1?restype=container&comp=list&include=uncommittedblobs";
    let names = || expect(get(&server, "blob", listing), 200).text().unwrap();
    assert!(names().contains("<Name>old</Name>"));
    advance(&server, 8 * 24 * 3600);
    let listed = names();
    assert!(!listed.contains("<Name>old</Name>"), "{listed}");
    assert!(listed.contains("<Name>kept</Name>"), "{listed}");
    let read = expect(get(&server, "blob", KEPT), 200);
    assert_eq!(read.text().unwrap(), "kept");
    put(&server, "/devstoreaccount1/box1/new", b"new");
    expect(
        send_signed(&server, "blob", "DELETE", KEPT, &[], None, vec![]),
        202,
    );
    let blocks = format!("{OLD}?comp=blocklist&blocklisttype=all");
    expect(get(&server, "blob", &blocks), 404);
    let list = b"<BlockList><Latest>YQ==</Latest></BlockList>".to_vec();
    let target = format!("{OLD}?comp=blocklist");
    let commit = send_signed(&server, "blob", "PUT", &target, &[], None, list);
    assert_eq!(
        expect(commit, 400).headers()["x-ms-error-code"],
        "InvalidBlockList"
    );
    // A new block would give the expired one another week, so it has to wait.
    expect(stage(&server, "Yg=="), 500);
    expect(get(&server, "blob", &blocks), 404);

    sql("DROP TRIGGER broken");
    advance(&server, 11);
    names();
    expect(stage(&server, "Yg=="), 201);
    let left = expect(get(&server, "blob", &blocks), 200).text().unwrap();
    assert!(left.contains("Yg==") && !left.contains("YQ=="), "{left}");
    server._child.shutdown().unwrap();
    let text = std::fs::read_to_string(&log).unwrap();
    let warnings = text
        .matches("could not remove expired uncommitted blocks")
        .count();
    assert_eq!(warnings, 1, "{text}");
}
