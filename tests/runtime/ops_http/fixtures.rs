use super::{
    Server,
    accounts::{Signer, key, write_config},
    client,
};
use crate::common::server::AdminRequest as _;
use reqwest::{Method, blocking::Response};
use std::fs;

const ACCOUNT: &str = "fixtureacct";
const BLOB: &str = "/uploads/reports/data.bin";
const FILE: &str = "/docs/team/notes/hello.txt";
const ENTITY: &str = "/Users(PartitionKey='p',RowKey='r')";
const JSON: &[(&str, &str)] = &[("accept", "application/json;odata=minimalmetadata")];
const BYTES: &[u8] = &[0, 0xff, 8, 0x80];

#[track_caller]
fn ok(response: Response, status: u16) -> Response {
    assert_eq!(
        response.status().as_u16(),
        status,
        "{}",
        response.text().unwrap()
    );
    response
}

fn get(signer: &Signer<'_>, k: &str, service: &str, path: &str) -> Response {
    let headers = if service == "table" { JSON } else { &[] };
    ok(
        signer.send(service, (ACCOUNT, k), Method::GET, path, headers, b""),
        200,
    )
}

fn peek(signer: &Signer<'_>, k: &str) -> String {
    get(
        signer,
        k,
        "queue",
        "/jobs/messages?peekonly=true&numofmessages=32",
    )
    .text()
    .unwrap()
}

fn reset(server: &Server, query: &str) {
    ok(
        client()
            .post(format!("{}/_admin/reset?{query}", server.url("admin")))
            .with_admin_token()
            .send()
            .unwrap(),
        200,
    );
}

fn advance(server: &Server, seconds: u64) {
    ok(
        client()
            .post(format!(
                "{}/_azuifer/clock/advance?seconds={seconds}",
                server.url("admin")
            ))
            .with_admin_token()
            .send()
            .unwrap(),
        200,
    );
}

fn check_baseline(signer: &Signer<'_>, k: &str) {
    let blob = get(signer, k, "blob", BLOB);
    assert_eq!(blob.headers()["content-type"], "application/x-test");
    assert_eq!(blob.headers()["x-ms-meta-origin"], "disk");
    assert_eq!(blob.bytes().unwrap().as_ref(), BYTES);
    assert_eq!(get(signer, k, "dfs", BLOB).bytes().unwrap().as_ref(), BYTES);
    let tags = get(signer, k, "blob", &format!("{BLOB}?comp=tags"))
        .text()
        .unwrap();
    assert!(
        tags.contains("<Key>stage</Key><Value>test</Value>"),
        "{tags}"
    );
    let file = get(signer, k, "file", FILE);
    assert_eq!(file.headers()["content-type"], "text/plain");
    assert_eq!(file.headers()["x-ms-meta-team"], "test");
    assert_eq!(file.text().unwrap(), "hello");
    assert_eq!(
        get(signer, k, "file", "/docs/team/bin/raw.bin")
            .bytes()
            .unwrap()
            .as_ref(),
        BYTES
    );
    let entity: serde_json::Value =
        serde_json::from_slice(&get(signer, k, "table", ENTITY).bytes().unwrap()).unwrap();
    assert_eq!(entity["Count"], "5000000000");
    assert_eq!(entity["Count@odata.type"], "Edm.Int64");
    assert_eq!(entity["Active"], true);
    let json_row = get(signer, k, "table", "/Users(PartitionKey='p',RowKey='json')")
        .text()
        .unwrap();
    assert!(json_row.contains("\"Age\":7"), "{json_row}");
    let visible = peek(signer, k);
    assert_eq!(
        visible
            .matches("<MessageText>first &amp; ready</MessageText>")
            .count(),
        1,
        "{visible}"
    );
    assert!(!visible.contains("delayed"), "{visible}");
}

#[test]
fn fixtures_preserve_runtime_changes_on_restart_and_restore_captured_data_on_reseed() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(8);
    fs::create_dir(dir.path().join("input")).unwrap();
    let source = dir.path().join("input").join("bytes.bin");
    fs::write(&source, BYTES).unwrap();
    let doc = r#"
[[accounts]]
name = "fixtureacct"
keys = ["KEY"]
hns = true
[[accounts.containers]]
name = "uploads"
blobs = [
  { name="reports/data.bin", file="input/bytes.bin", content_type="application/x-test", metadata={Origin="disk"}, tags={stage="test"} },
  { name="replace-if-deleted", content="declared" },
]
[[accounts.shares]]
name = "docs"
files = [
  { path="team/notes/hello.txt", content="hello", content_type="text/plain", metadata={Team="test"} },
  { path="team/bin/raw.bin", file="input/bytes.bin" },
]
[[accounts.queues]]
name = "jobs"
messages = [
  { content="first & ready", ttl_seconds=-1 },
  { content="delayed", visibility_timeout_seconds=120, ttl_seconds=300 },
]
[[accounts.tables]]
name = "Users"
entities = [
  { PartitionKey="p", RowKey="r", Active=true, Count="5000000000", "Count@odata.type"="Edm.Int64" },
  '{"PartitionKey":"p","RowKey":"json","Age":7}',
]
"#;
    let config = write_config(dir.path(), "azuifer.toml", &doc.replace("KEY", &k));
    let data = dir.path().join("store");
    let run = || {
        Server::start(
            &[
                "--config",
                &config,
                "--location",
                data.to_str().unwrap(),
                "--admin-reset",
                "--test-clock",
            ],
            &[],
        )
    };
    let acct = (ACCOUNT, k.as_str());
    let (blob_etag, file_etag, entity_etag) = {
        let server = run();
        let signer = Signer::new(&server);
        check_baseline(&signer, &k);
        advance(&server, 200);
        assert!(peek(&signer, &k).contains("delayed"));
        advance(&server, 200);
        assert!(!peek(&signer, &k).contains("delayed"));

        let blob = ok(
            signer.send(
                "blob",
                acct,
                Method::PUT,
                BLOB,
                &[
                    ("x-ms-blob-type", "BlockBlob"),
                    ("x-ms-meta-origin", "runtime"),
                ],
                b"changed",
            ),
            201,
        );
        let file = ok(
            signer.send(
                "file",
                acct,
                Method::PUT,
                &format!("{FILE}?comp=range"),
                &[("x-ms-range", "bytes=0-4"), ("x-ms-write", "update")],
                b"world",
            ),
            201,
        );
        let entity = ok(
            signer.send(
                "table",
                acct,
                Method::PUT,
                ENTITY,
                &[("content-type", "application/json"), ("if-match", "*")],
                br#"{"PartitionKey":"p","RowKey":"r","Active":false}"#,
            ),
            204,
        );
        ok(
            signer.send(
                "blob",
                acct,
                Method::DELETE,
                "/uploads/replace-if-deleted",
                &[],
                b"",
            ),
            202,
        );
        ok(
            signer.send("queue", acct, Method::DELETE, "/jobs/messages", &[], b""),
            204,
        );
        (
            blob.headers()["etag"].clone(),
            file.headers()["etag"].clone(),
            entity.headers()["etag"].clone(),
        )
    };

    let server = run();
    let signer = Signer::new(&server);
    let blob = get(&signer, &k, "blob", BLOB);
    assert_eq!(blob.headers()["etag"], blob_etag);
    assert_eq!(blob.headers()["x-ms-meta-origin"], "runtime");
    assert_eq!(blob.text().unwrap(), "changed");
    let file = get(&signer, &k, "file", FILE);
    assert_eq!(file.headers()["etag"], file_etag);
    assert_eq!(file.text().unwrap(), "world");
    let entity = get(&signer, &k, "table", ENTITY);
    assert_eq!(entity.headers()["etag"], entity_etag);
    assert!(entity.text().unwrap().contains("\"Active\":false"));
    assert_eq!(
        get(&signer, &k, "blob", "/uploads/replace-if-deleted")
            .text()
            .unwrap(),
        "declared"
    );
    assert!(!peek(&signer, &k).contains("<QueueMessage>"));

    fs::remove_file(source).unwrap();
    advance(&server, 600);
    reset(&server, "service=queue&reseed=true&clock=true");
    assert!(peek(&signer, &k).contains("first &amp; ready"));
    assert!(!peek(&signer, &k).contains("delayed"));
    assert_eq!(get(&signer, &k, "blob", BLOB).headers()["etag"], blob_etag);
    advance(&server, 200);
    assert!(peek(&signer, &k).contains("delayed"));
    reset(&server, "reseed=true");
    check_baseline(&signer, &k);
    reset(&server, "service=queue");
    ok(
        signer.send(
            "queue",
            acct,
            Method::GET,
            "/jobs/messages?peekonly=true",
            &[],
            b"",
        ),
        404,
    );
}

#[test]
fn adding_fixtures_to_existing_resources_backfills_named_data_but_not_queue_jobs() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(6);
    let account = format!("[[accounts]]\nname = '{ACCOUNT}'\nkeys = ['{k}']\n");
    let config = write_config(
        dir.path(),
        "seed.toml",
        &format!(
            "{account}containers=['uploads']\nqueues=['jobs']\ntables=['Users']\nshares=[{{name='docs', protocol='NFS'}}]"
        ),
    );
    let data = dir.path().join("store");
    let start = || {
        Server::start(
            &["--config", &config, "--location", data.to_str().unwrap()],
            &[],
        )
    };
    drop(start());
    fs::write(
        &config,
        account
            + r#"
containers=[{name='uploads', blobs=[{name='added',content='new blob'}]}]
queues=[{name='jobs',messages=[{content='not a new queue'}]}]
tables=[{name='Users',entities=[{PartitionKey='p',RowKey='r',Added=true}]}]
shares=[{name='docs',protocol='NFS',files=[{path='added/empty',content=''}]}]
"#,
    )
    .unwrap();
    let server = start();
    let signer = Signer::new(&server);
    assert_eq!(
        get(&signer, &k, "blob", "/uploads/added").text().unwrap(),
        "new blob"
    );
    assert!(
        get(&signer, &k, "file", "/docs/added/empty")
            .bytes()
            .unwrap()
            .is_empty()
    );
    assert!(
        get(&signer, &k, "table", ENTITY)
            .text()
            .unwrap()
            .contains("\"Added\":true")
    );
    assert!(!peek(&signer, &k).contains("<QueueMessage>"));
}

#[test]
fn running_out_of_memory_for_fixtures_names_the_way_out() {
    let dir = tempfile::tempdir().unwrap();
    let k = key(8);
    let doc = format!(
        r#"
[[accounts]]
name = "fixtureacct"
keys = ["{k}"]
containers = [{{ name = "uploads", blobs = [{{ name = "large.bin", content = "{}" }}] }}]
"#,
        "x".repeat(300_000)
    );
    let config = write_config(dir.path(), "azuifer.toml", &doc);
    let args = ["--services", "blob", "--config", &config];

    // Once for the reset and once in the store does not fit.
    let refused = crate::common::server::command(&[])
        .args(["serve", "--port", "0", "--admin-port", "0", "--in-memory"])
        .args(["--memory-limit", "500000"])
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success());
    assert!(
        text.contains("large.bin") && text.contains("--memory-limit"),
        "{text}"
    );

    // A checkpoint keeps the data from before the reset, so there is no room for a third copy.
    let limits = [
        "--memory-limit",
        "800000",
        "--admin-reset",
        "--admin-checkpoints",
    ];
    let server = Server::start(&[&args[..], &limits].concat(), &[]);
    let admin = server.url("admin");
    let post = |path: &str| {
        client()
            .post(format!("{admin}{path}"))
            .with_admin_token()
            .send()
            .unwrap()
    };
    ok(post("/_admin/checkpoints/before"), 201);
    let failed = ok(post("/_admin/reset?reseed=true"), 500).text().unwrap();
    assert!(failed.contains("delete the checkpoint"), "{failed}");
    ok(post("/_admin/checkpoints/before/restore"), 204);
    let signer = Signer::new(&server);
    let blob = get(&signer, &k, "blob", "/uploads/large.bin");
    assert_eq!(blob.bytes().unwrap().len(), 300_000);
}
