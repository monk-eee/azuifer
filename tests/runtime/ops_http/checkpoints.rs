use super::{
    Server,
    admin_reset::{ACCOUNT, parse_json, populate_all_five_services, send_signed},
    client, status_json,
};
use crate::common::server::AdminRequest as _;
use reqwest::{Method, blocking::Response};
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const ROOT: &str = "/_admin/checkpoints";
const BLOB: &str = "/devstoreaccount1/box1/hello.txt";
const QUEUE: &str = "/devstoreaccount1/queue1/messages";

#[test]
fn checkpoint_waits_for_an_admitted_upload_before_capturing_its_bytes() {
    use std::{
        io::{Read as _, Write as _},
        net::TcpStream,
        sync::mpsc,
        thread,
        time::Instant,
    };
    let server = start(None);
    let path = "/devstoreaccount1/box1/in-progress";
    expect(
        send_signed(
            &server,
            "blob",
            "PUT",
            "/devstoreaccount1/box1?restype=container",
            &[],
            None,
            vec![],
        ),
        201,
    );
    add_fault(
        &server,
        json!({"method":"PUT","path_prefix":path,"remaining":1,"delay_ms":1}),
    );
    let host = server.url("blob").strip_prefix("http://").unwrap();
    let mut upload = TcpStream::connect(host).unwrap();
    upload
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        upload,
        "PUT {path} HTTP/1.1\r\nhost: {host}\r\ncontent-length: 5\r\nconnection: close\r\n"
    )
    .unwrap();
    for (name, value) in super::faults::sign_blob_put(path, 5, &[("x-ms-blob-type", "BlockBlob")]) {
        write!(upload, "{name}: {value}\r\n").unwrap();
    }
    upload.write_all(b"\r\nhe").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !parse_json(admin(&server, Method::GET, "/_admin/faults"))["rules"]
        .as_array()
        .unwrap()
        .is_empty()
    {
        assert!(
            Instant::now() < deadline,
            "upload never reached the service"
        );
        thread::sleep(Duration::from_millis(5));
    }
    let (send, receive) = mpsc::channel();
    thread::scope(|scope| {
        let server = &server;
        scope.spawn(move || {
            send.send(admin(server, Method::POST, &format!("{ROOT}/cut")).status())
                .unwrap();
        });
        assert!(matches!(
            receive.recv_timeout(Duration::from_millis(200)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        upload.write_all(b"llo").unwrap();
        let mut response = String::new();
        upload.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 201 "), "{response}");
        assert_eq!(receive.recv_timeout(Duration::from_secs(60)).unwrap(), 201);
    });
    expect(admin(&server, Method::POST, "/_admin/reset"), 200);
    op(&server, Method::POST, "/cut/restore", 204);
    assert_eq!(
        expect(get(&server, "blob", path), 200).text().unwrap(),
        "hello"
    );
}

fn snapshot_id(dir: &Path, name: &str) -> String {
    let index: Value =
        serde_json::from_slice(&fs::read(dir.join(".azuifer-checkpoints/index.json")).unwrap())
            .unwrap();
    index["names"][name].as_str().unwrap().to_owned()
}

#[test]
fn a_damaged_later_store_rolls_back_the_already_restored_namespace() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(Some(dir.path()));
    let container = "/devstoreaccount1/box1?restype=container";
    expect(
        send_signed(&server, "blob", "PUT", container, &[], None, vec![]),
        201,
    );
    put(&server, BLOB, b"checkpoint");
    op(&server, Method::POST, "/saved", 201);
    put(&server, BLOB, b"latest");
    let current = get(&server, "blob", BLOB).headers()["etag"].clone();
    expect(
        send_signed(
            &server,
            "queue",
            "PUT",
            "/devstoreaccount1/runtime",
            &[],
            None,
            vec![],
        ),
        201,
    );
    let id = snapshot_id(dir.path(), "saved");
    fs::remove_file(
        dir.path()
            .join(".azuifer-checkpoints")
            .join(format!("image-{id}"))
            .join("queue.sqlite3"),
    )
    .unwrap();
    op(&server, Method::POST, "/saved/restore", 500);
    let latest = expect(get(&server, "blob", BLOB), 200);
    assert_eq!(latest.headers()["etag"], current);
    assert_eq!(latest.text().unwrap(), "latest");
    expect(
        get(&server, "queue", "/devstoreaccount1/runtime?comp=metadata"),
        200,
    );
    op(&server, Method::POST, "/saved?overwrite=true", 201);
    op(&server, Method::POST, "/saved/restore", 204);
}

#[test]
fn failed_extent_install_leaves_no_unreferenced_live_files() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(Some(dir.path()));
    let container = "/devstoreaccount1/box1?restype=container";
    expect(
        send_signed(&server, "blob", "PUT", container, &[], None, vec![]),
        201,
    );
    put(&server, BLOB, b"one");
    put(&server, "/devstoreaccount1/box1/two", b"two");
    op(&server, Method::POST, "/saved", 201);
    expect(admin(&server, Method::POST, "/_admin/reset"), 200);
    let live = dir.path().join("content");
    assert_eq!(fs::read_dir(&live).unwrap().count(), 0);
    let id = snapshot_id(dir.path(), "saved");
    let saved = dir
        .path()
        .join(".azuifer-checkpoints")
        .join(format!("image-{id}"))
        .join("namespace");
    let mut extents: Vec<_> = fs::read_dir(saved)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    extents.sort();
    assert_eq!(extents.len(), 2);
    fs::remove_file(&extents[1]).unwrap();
    op(&server, Method::POST, "/saved/restore", 500);
    expect(get(&server, "blob", BLOB), 404);
    assert_eq!(
        fs::read_dir(live).unwrap().count(),
        0,
        "partial restore leaked an extent"
    );
}

#[test]
fn in_progress_download_keeps_its_original_bytes_across_restore() {
    use std::io::Read as _;
    let dir = tempfile::tempdir().unwrap();
    let server = start(Some(dir.path()));
    expect(
        send_signed(
            &server,
            "blob",
            "PUT",
            "/devstoreaccount1/box1?restype=container",
            &[],
            None,
            vec![],
        ),
        201,
    );
    put(&server, BLOB, b"before");
    op(&server, Method::POST, "/before", 201);
    let newer = vec![b'x'; 8 * 1024 * 1024];
    put(&server, BLOB, &newer);
    let mut download = expect(get(&server, "blob", BLOB), 200);
    let mut head = [0; 1024];
    download.read_exact(&mut head).unwrap();
    op(&server, Method::POST, "/before/restore", 204);
    assert_eq!(
        expect(get(&server, "blob", BLOB), 200)
            .bytes()
            .unwrap()
            .as_ref(),
        b"before"
    );
    let mut got = head.to_vec();
    download.read_to_end(&mut got).unwrap();
    assert!(got == newer, "the admitted download changed during restore");
}

#[test]
fn interrupted_restore_is_undone_before_serving_even_when_checkpoints_are_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(Some(dir.path()));
    expect(
        send_signed(
            &server,
            "blob",
            "PUT",
            "/devstoreaccount1/box1?restype=container",
            &[],
            None,
            vec![],
        ),
        201,
    );
    put(&server, BLOB, b"before");
    expect(
        send_signed(
            &server,
            "queue",
            "PUT",
            "/devstoreaccount1/before",
            &[],
            None,
            vec![],
        ),
        201,
    );
    op(&server, Method::POST, "/before", 201);
    put(&server, BLOB, b"partial");
    expect(
        send_signed(
            &server,
            "queue",
            "DELETE",
            "/devstoreaccount1/before",
            &[],
            None,
            vec![],
        ),
        204,
    );
    drop(server);
    // Reproduce a crash after two live DBs changed but before the restore commit point.
    let file = dir.path().join(".azuifer-checkpoints/index.json");
    let mut index: Value = serde_json::from_slice(&fs::read(&file).unwrap()).unwrap();
    index["undo"] = index["names"]["before"].clone();
    fs::write(file, serde_json::to_vec(&index).unwrap()).unwrap();
    let recovered = Server::start(
        &[
            "--location",
            dir.path().to_str().unwrap(),
            "--hns-accounts",
            ACCOUNT,
        ],
        &[],
    );
    let read = expect(get(&recovered, "blob", BLOB), 200);
    assert_eq!(read.text().unwrap(), "before");
    expect(
        get(
            &recovered,
            "queue",
            "/devstoreaccount1/before?comp=metadata",
        ),
        200,
    );
    op(&recovered, Method::GET, "", 404);
}

pub(super) fn start(location: Option<&Path>) -> Server {
    let mut args = vec![
        "--admin-checkpoints",
        "--admin-reset",
        "--fault-injection",
        "--test-clock",
        "--hns-accounts",
        ACCOUNT,
        "--async-copy-delay-seconds",
        "300",
    ];
    if let Some(dir) = location {
        args.extend(["--location", dir.to_str().unwrap()]);
    }
    Server::start(&args, &[])
}

#[test]
fn disk_restore_preserves_current_account_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let mut args = vec![
        "--location",
        dir.path().to_str().unwrap(),
        "--admin-checkpoints",
        "--services",
        "blob",
    ];
    let first = Server::start(&args, &[]);
    expect(
        send_signed(
            &first,
            "blob",
            "PUT",
            "/devstoreaccount1/box1?restype=container",
            &[],
            None,
            vec![],
        ),
        201,
    );
    op(&first, Method::POST, "/baseline", 201);
    drop(first);
    args.extend(["--versioning-accounts", ACCOUNT]);
    let second = Server::start(&args, &[]);
    op(&second, Method::POST, "/baseline/restore", 204);
    let write = expect(
        send_signed(
            &second,
            "blob",
            "PUT",
            BLOB,
            &[("x-ms-blob-type", "BlockBlob")],
            None,
            b"versioned".to_vec(),
        ),
        201,
    );
    assert!(
        write.headers().contains_key("x-ms-version-id"),
        "restore disabled configured Blob versioning"
    );
}

fn images(dir: &Path) -> usize {
    fs::read_dir(dir.join(".azuifer-checkpoints"))
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("image-")
        })
        .count()
}

#[test]
fn disk_images_exist_only_for_named_checkpoints_after_restore_and_delete() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(Some(dir.path()));
    expect(
        send_signed(
            &server,
            "blob",
            "PUT",
            "/devstoreaccount1/box1?restype=container",
            &[],
            None,
            vec![],
        ),
        201,
    );
    put(&server, BLOB, b"one");
    op(&server, Method::POST, "/keep", 201);
    op(&server, Method::POST, "/drop", 201);
    assert_eq!(images(dir.path()), 2);
    op(&server, Method::POST, "/keep/restore", 204);
    assert_eq!(
        images(dir.path()),
        2,
        "restore left its rollback image behind"
    );
    op(&server, Method::DELETE, "/drop", 204);
    assert_eq!(images(dir.path()), 1, "delete left the image on disk");
    assert_eq!(list(&server).len(), 1);
}

#[test]
fn disk_catalog_refuses_mismatched_services_and_offline_reset_requires_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let location = dir.path().to_str().unwrap();
    let first = Server::start(
        &[
            "--location",
            location,
            "--admin-checkpoints",
            "--services",
            "queue",
        ],
        &[],
    );
    op(&first, Method::POST, "/queues", 201);
    drop(first);
    let second = Server::start(&["--location", location, "--admin-checkpoints"], &[]);
    op(&second, Method::POST, "/queues/restore", 409);
    let reset = || {
        Command::new(env!("CARGO_BIN_EXE_azuifer"))
            .args(["reset", "--yes", "--location", location])
            .output()
            .unwrap()
    };
    assert!(!reset().status.success());
    assert_eq!(list(&second)[0]["name"], "queues");
    drop(second);
    fs::write(dir.path().join("unrelated"), b"keep").unwrap();
    assert!(reset().status.success());
    assert!(!dir.path().join(".azuifer-checkpoints").exists());
    assert_eq!(fs::read(dir.path().join("unrelated")).unwrap(), b"keep");
}

#[track_caller]
pub(super) fn expect(response: Response, status: u16) -> Response {
    assert_eq!(
        response.status().as_u16(),
        status,
        "{}",
        response.text().unwrap()
    );
    response
}

pub(super) fn admin(server: &Server, method: Method, path: &str) -> Response {
    // Checkpoint save/restore copies SQLite databases and extent trees across all five
    // services; give parallel NTFS CI runners headroom above the default 30 s ops client.
    crate::common::server::client(60)
        .request(method, format!("{}{path}", server.url("admin")))
        .with_admin_token()
        .send()
        .unwrap()
}

pub(super) fn op(server: &Server, method: Method, suffix: &str, status: u16) -> Response {
    expect(admin(server, method, &format!("{ROOT}{suffix}")), status)
}

pub(super) fn list(server: &Server) -> Vec<Value> {
    parse_json(op(server, Method::GET, "", 200))["checkpoints"]
        .as_array()
        .unwrap()
        .clone()
}

pub(super) fn get(server: &Server, service: &str, path: &str) -> Response {
    send_signed(server, service, "GET", path, &[], None, vec![])
}

pub(super) fn advance(server: &Server, seconds: u64) {
    expect(
        admin(
            server,
            Method::POST,
            &format!("/_azuifer/clock/advance?seconds={seconds}"),
        ),
        200,
    );
}

pub(super) fn offset(server: &Server) -> i64 {
    let clock = parse_json(expect(admin(server, Method::GET, "/_azuifer/clock"), 200))["unix_ms"]
        .as_i64()
        .unwrap();
    clock
        - SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64
}

pub(super) fn add_fault(server: &Server, rule: Value) -> Value {
    parse_json(expect(
        client()
            .post(format!("{}/_admin/faults", server.url("admin")))
            .with_admin_token()
            .header("content-type", "application/json")
            .body(rule.to_string())
            .send()
            .unwrap(),
        201,
    ))
}

#[test]
fn checkpoints_are_opt_in_bounded_and_only_available_on_admin() {
    let off = Server::start(&[], &[]);
    let status = status_json(&client(), &off);
    assert_eq!(status["admin_checkpoints"], false);
    assert_eq!(status["max_checkpoints"], 8);
    for (method, path) in [
        (Method::GET, ""),
        (Method::POST, "/one"),
        (Method::POST, "/one/restore"),
        (Method::DELETE, "/one"),
    ] {
        op(&off, method, path, 404);
    }
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("settings.toml");
    fs::write(&config, "admin_checkpoints=true\nmax_checkpoints=3\n").unwrap();
    let server = Server::start(
        &["--config", config.to_str().unwrap()],
        &[("AZUIFER_MAX_CHECKPOINTS", "1")],
    );
    let status = status_json(&client(), &server);
    assert_eq!(status["admin_checkpoints"], true);
    assert_eq!(status["max_checkpoints"], 1);
    assert!(list(&server).is_empty());
    for service in ["blob", "dfs", "file", "table", "queue"] {
        assert!(
            !client()
                .post(format!("{}{ROOT}/leak", server.url(service)))
                .send()
                .unwrap()
                .status()
                .is_success()
        );
    }
    for invalid in [
        "/bad%2Fname",
        "/foo..bar",
        "/Upper",
        "/_name",
        "/bad%5Cpath",
        "/hello%20world",
    ] {
        op(&server, Method::POST, invalid, 400);
    }
    assert!(
        !admin(&server, Method::POST, "/_admin/checkpoints/..")
            .status()
            .is_success()
    );
    for q in [
        "?unknown=true",
        "?overwrite=x",
        "?overwrite=true&overwrite=false",
    ] {
        op(&server, Method::POST, &format!("/one{q}"), 400);
    }
    op(&server, Method::POST, "/missing/restore", 404);
    op(&server, Method::DELETE, "/missing", 404);
    let saved = parse_json(op(&server, Method::POST, "/one", 201));
    assert_eq!(saved["name"], "one");
    assert!(saved["created_at"].as_str().unwrap().ends_with('Z'));
    assert!(saved["sqlite_bytes"].as_u64().unwrap() > 0);
    assert_eq!(saved["services"].as_array().unwrap().len(), 5);
    op(&server, Method::POST, "/one", 409);
    op(&server, Method::POST, "/one?overwrite=false", 409);
    op(&server, Method::POST, "/two", 409);
    // Overwrite at capacity changes the saved state, not just its name.
    expect(
        send_signed(
            &server,
            "queue",
            "PUT",
            "/devstoreaccount1/after",
            &[],
            None,
            vec![],
        ),
        201,
    );
    op(&server, Method::POST, "/one?overwrite=true", 201);
    expect(
        send_signed(
            &server,
            "queue",
            "DELETE",
            "/devstoreaccount1/after",
            &[],
            None,
            vec![],
        ),
        204,
    );
    op(&server, Method::POST, "/one/restore", 204);
    expect(
        get(&server, "queue", "/devstoreaccount1/after?comp=metadata"),
        200,
    );
    op(&server, Method::DELETE, "/one", 204);
    op(&server, Method::POST, "/one/restore", 404);
    op(&server, Method::POST, "/two", 201);
    assert_eq!(list(&server)[0]["name"], "two");

    for n in ["0", "33"] {
        let out = Command::new(env!("CARGO_BIN_EXE_azuifer"))
            .args(["config", "validate", "--in-memory", "--max-checkpoints", n])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("--max-checkpoints"));
    }
}

fn verify_contents(server: &Server, etag: &str) {
    for service in ["blob", "dfs"] {
        let response = expect(get(server, service, BLOB), 200);
        assert_eq!(response.headers()["etag"], etag);
        assert_eq!(response.bytes().unwrap().as_ref(), b"hello-blob");
    }
    for service in ["blob", "dfs"] {
        assert!(
            expect(
                get(server, service, "/devstoreaccount1/box1/dir/nested.txt"),
                200
            )
            .bytes()
            .unwrap()
            .is_empty()
        );
    }
    assert_eq!(
        expect(
            get(server, "file", "/devstoreaccount1/share1/sub/doc.txt"),
            200
        )
        .text()
        .unwrap(),
        "hello"
    );
    assert!(
        expect(get(server, "queue", &format!("{QUEUE}?peekonly=true")), 200)
            .text()
            .unwrap()
            .contains("<MessageText>hello-queue</MessageText>")
    );
    let entity = parse_json(expect(
        send_signed(
            server,
            "table",
            "GET",
            "/devstoreaccount1/Items(PartitionKey='p1',RowKey='r1')",
            &[("accept", "application/json;odata=minimalmetadata")],
            None,
            vec![],
        ),
        200,
    ));
    assert_eq!(entity["Value"], "v1");
}

fn round_trip(location: Option<&Path>) {
    let mut server = start(location);
    populate_all_five_services(&server);
    let etag = expect(get(&server, "blob", BLOB), 200).headers()["etag"]
        .to_str()
        .unwrap()
        .to_owned();
    advance(&server, 120);
    let fault_path = "/devstoreaccount1/box1/probe";
    let rule = add_fault(
        &server,
        json!({"service":"blob","method":"GET","path_prefix":fault_path,"remaining":3,"status":429}),
    );
    expect(get(&server, "blob", fault_path), 429);
    let saved = parse_json(op(&server, Method::POST, "/baseline", 201));
    assert!(saved["extent_count"].as_u64().unwrap() >= 2);
    assert!(saved["extent_bytes"].as_u64().unwrap() >= 15);
    for pass in 0..2 {
        expect(
            admin(
                &server,
                Method::POST,
                "/_admin/reset?clock=true&faults=true",
            ),
            200,
        );
        expect(get(&server, "blob", BLOB), 404);
        expect(
            get(&server, "file", "/devstoreaccount1/share1/sub/doc.txt"),
            404,
        );
        if pass == 1 && location.is_some() {
            drop(server);
            server = start(location);
        }
        assert_eq!(list(&server).as_slice(), std::slice::from_ref(&saved));
        op(&server, Method::POST, "/baseline/restore", 204);
        verify_contents(&server, &etag);
        assert!((offset(&server) - 120_000).abs() < 5_000);
        let faults = parse_json(expect(admin(&server, Method::GET, "/_admin/faults"), 200));
        assert_eq!(faults["rules"][0]["id"], rule["id"]);
        assert_eq!(faults["rules"][0]["remaining"], 2);
        expect(get(&server, "blob", fault_path), 429);
        expect(get(&server, "blob", fault_path), 429);
        expect(get(&server, "blob", fault_path), 404);
    }
    op(&server, Method::DELETE, "/baseline", 204);
    assert!(list(&server).is_empty());
    if let Some(dir) = location {
        drop(server);
        let restarted = start(Some(dir));
        verify_contents(&restarted, &etag);
        assert!(list(&restarted).is_empty());
        assert!(
            !fs::read_dir(dir.join(".azuifer-checkpoints"))
                .unwrap()
                .any(|entry| entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("image-"))
        );
    }
}

#[test]
fn checkpoints_rewind_five_services_clock_and_faults_in_memory() {
    round_trip(None);
}

#[test]
fn checkpoints_restore_persistent_extents_and_survive_reopening_the_store() {
    let location = tempfile::tempdir().unwrap();
    round_trip(Some(location.path()));
}

#[test]
fn a_checkpoint_keeps_whether_the_clock_was_frozen() {
    let location = tempfile::tempdir().unwrap();
    let mut server = start(Some(location.path()));
    let clock = |server: &Server, method, path: &str| {
        let shown = parse_json(expect(admin(server, method, path), 200));
        (shown["unix_ms"].as_i64().unwrap(), shown["frozen"] == true)
    };
    advance(&server, 7200);
    op(&server, Method::POST, "/running", 201);
    clock(&server, Method::POST, "/clock/freeze");
    let at = "/clock/set?at=2031-01-01T00:00:00.123Z";
    let frozen = clock(&server, Method::POST, at);
    assert_eq!(frozen, (1_924_992_000_123, true));
    op(&server, Method::POST, "/frozen", 201);
    clock(&server, Method::POST, "/clock/resume");
    advance(&server, 60);
    for restart in [false, true] {
        if restart {
            drop(server);
            server = start(Some(location.path()));
        }
        op(&server, Method::POST, "/frozen/restore", 204);
        assert_eq!(clock(&server, Method::GET, "/clock"), frozen);
        op(&server, Method::POST, "/running/restore", 204);
        assert!(!clock(&server, Method::GET, "/clock").1);
        assert!((offset(&server) - 7_200_000).abs() < 5_000);
    }
}

pub(super) fn put(server: &Server, path: &str, bytes: &[u8]) {
    expect(
        send_signed(
            server,
            "blob",
            "PUT",
            path,
            &[("x-ms-blob-type", "BlockBlob")],
            None,
            bytes.to_vec(),
        ),
        201,
    );
}

#[test]
fn checkpoints_preserve_in_flight_copy_payloads_in_both_backends() {
    let dir = tempfile::tempdir().unwrap();
    for loc in [None, Some(dir.path())] {
        let mut server = start(loc);
        expect(
            send_signed(
                &server,
                "blob",
                "PUT",
                "/devstoreaccount1/box1?restype=container",
                &[],
                None,
                vec![],
            ),
            201,
        );
        put(&server, BLOB, b"staged-source");
        let dest = "/devstoreaccount1/box1/copy";
        let src = format!("{}{BLOB}", server.url("blob"));
        let copy = expect(
            send_signed(
                &server,
                "blob",
                "PUT",
                dest,
                &[("x-ms-copy-source", &src)],
                None,
                vec![],
            ),
            202,
        );
        assert_eq!(copy.headers()["x-ms-copy-status"], "pending");
        let id = copy.headers()["x-ms-copy-id"].clone();
        op(&server, Method::POST, "/held", 201);
        advance(&server, 301);
        assert_eq!(
            expect(get(&server, "blob", dest), 200).text().unwrap(),
            "staged-source"
        );
        if loc.is_some() {
            drop(server);
            server = start(loc);
        }
        for _ in 0..2 {
            op(&server, Method::POST, "/held/restore", 204);
            let held = expect(get(&server, "blob", dest), 200);
            assert_eq!(held.headers()["x-ms-copy-status"], "pending");
            assert_eq!(held.headers()["x-ms-copy-id"], id);
            advance(&server, 301);
            let done = expect(get(&server, "blob", dest), 200);
            assert_eq!(done.headers()["x-ms-copy-status"], "success");
            assert_eq!(done.text().unwrap(), "staged-source");
        }
    }
}

#[test]
fn a_checkpoint_from_another_version_is_listed_as_unusable_and_says_what_to_do() {
    let dir = tempfile::tempdir().unwrap();
    let mut server = start(Some(dir.path()));
    let container = "/devstoreaccount1/box1?restype=container";
    expect(
        send_signed(&server, "blob", "PUT", container, &[], None, vec![]),
        201,
    );
    put(&server, BLOB, b"saved");
    op(&server, Method::POST, "/old", 201);
    put(&server, BLOB, b"current");
    server._child.shutdown().unwrap();
    let image = dir
        .path()
        .join(".azuifer-checkpoints")
        .join(format!("image-{}", snapshot_id(dir.path(), "old")))
        .join("namespace.sqlite3");
    rusqlite::Connection::open(image)
        .unwrap()
        .pragma_update(None, "user_version", 13)
        .unwrap();

    let server = start(Some(dir.path()));
    op(&server, Method::POST, "/new", 201);
    let restorable: Vec<_> = list(&server)
        .iter()
        .map(|entry| (entry["name"].clone(), entry["restorable"].clone()))
        .collect();
    assert_eq!(
        restorable,
        [(json!("new"), json!(true)), (json!("old"), json!(false))]
    );
    let refused = op(&server, Method::POST, "/old/restore", 409)
        .text()
        .unwrap();
    assert!(refused.contains("another Azuifer version"), "{refused}");
    let read = expect(get(&server, "blob", BLOB), 200);
    assert_eq!(read.text().unwrap(), "current");
    op(&server, Method::DELETE, "/old", 204);
}
