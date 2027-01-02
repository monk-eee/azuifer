//! Blob events (ADR-0090): `Microsoft.Storage.BlobCreated` and `BlobDeleted` delivered to a
//! loopback webhook in Azure's Event Grid and CloudEvents 1.0 envelopes.

use crate::common::{
    clients::{ACCOUNT, Auth, Expect as _, KEY, Node, VERSION},
    http::header_text as header,
    sas,
    signing::SharedKey,
};
use reqwest::{Method, Url, blocking::Response};
use serde_json::{Value, json};
use std::{
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant, SystemTime},
};

const RESOURCE: &str = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/azuifer/providers/Microsoft.Storage/storageAccounts/testaccount";

/// One POST the webhook received.
struct Delivery {
    content_type: String,
    body: Value,
}

/// A loopback webhook that answers every POST with one status and records what arrived.
struct Receiver {
    url: String,
    deliveries: Arc<Mutex<Vec<Delivery>>>,
}

impl Receiver {
    fn start(status: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/events", listener.local_addr().unwrap());
        let deliveries = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&deliveries);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                let recorded = Arc::clone(&recorded);
                thread::spawn(move || serve(stream, status, &recorded));
            }
        });
        Self { url, deliveries }
    }

    /// Waits until `count` deliveries arrived, then a little longer to catch any extra one.
    fn wait(&self, count: usize) -> Vec<Delivery> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while self.deliveries.lock().unwrap().len() < count {
            assert!(
                Instant::now() < deadline,
                "expected {count} deliveries, got {}",
                self.deliveries.lock().unwrap().len()
            );
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(300));
        let deliveries = std::mem::take(&mut *self.deliveries.lock().unwrap());
        assert_eq!(deliveries.len(), count, "unexpected extra deliveries");
        deliveries
    }

    /// Asserts nothing arrives for a while.
    fn quiet(&self) {
        thread::sleep(Duration::from_millis(500));
        assert_eq!(self.deliveries.lock().unwrap().len(), 0);
    }

    /// The single Event Grid event of each of `count` deliveries.
    fn events(&self, count: usize) -> Vec<Value> {
        self.wait(count)
            .into_iter()
            .map(|delivery| {
                assert_eq!(delivery.content_type, "application/json");
                let Value::Array(mut batch) = delivery.body else {
                    panic!("Event Grid posts an array: {}", delivery.body);
                };
                assert_eq!(batch.len(), 1);
                batch.remove(0)
            })
            .collect()
    }
}

/// Reads HTTP/1.1 requests from one connection until the client closes it.
fn serve(stream: TcpStream, status: u16, recorded: &Mutex<Vec<Delivery>>) {
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let (mut length, mut chunked, mut content_type) = (0, false, String::new());
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':').unwrap();
            let value = value.trim();
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.parse().unwrap(),
                "transfer-encoding" => chunked = value.eq_ignore_ascii_case("chunked"),
                "content-type" => content_type = value.to_owned(),
                _ => {}
            }
        }
        let mut body = Vec::new();
        if chunked {
            loop {
                let mut size = String::new();
                reader.read_line(&mut size).unwrap();
                let size = usize::from_str_radix(size.trim(), 16).unwrap();
                let mut chunk = vec![0; size + 2];
                reader.read_exact(&mut chunk).unwrap();
                if size == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..size]);
            }
        } else {
            body.resize(length, 0);
            reader.read_exact(&mut body).unwrap();
        }
        recorded.lock().unwrap().push(Delivery {
            content_type,
            body: serde_json::from_slice(&body).unwrap(),
        });
        write!(
            writer,
            "HTTP/1.1 {status} Status\r\ncontent-length: 0\r\n\r\n"
        )
        .unwrap();
    }
}

fn start(extra: &[&str]) -> Node {
    let node = Node::start("blob", None, extra, 10);
    node.blob_client()
        .request(Method::PUT, "/testaccount/box?restype=container", &[], b"")
        .expect(201);
    node
}

fn config(directory: &Path, text: &str) -> String {
    let path = directory.join("azuifer.toml");
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

fn put(node: &Node, name: &str, content_type: &str, body: &[u8]) -> Response {
    node.blob_client().put(
        &format!("/testaccount/box/{name}"),
        &[
            ("x-ms-client-request-id", "client-1"),
            ("x-ms-blob-content-type", content_type),
        ],
        body,
    )
}

fn delete(node: &Node, name: &str) -> Response {
    node.blob_client().request(
        Method::DELETE,
        &format!("/testaccount/box/{name}"),
        &[("x-ms-client-request-id", "client-2")],
        b"",
    )
}

fn unquoted(response: &Response) -> String {
    header(response, "etag").trim_matches('"').to_owned()
}

/// Checks the fields Azure fills in per event, then removes them so the rest compares exactly.
fn settle(mut event: Value) -> Value {
    let id = event["id"].as_str().unwrap();
    assert!(uuid::Uuid::parse_str(id).is_ok(), "{id}");
    let time = event["eventTime"].as_str().unwrap();
    assert!(time.ends_with('Z') && time.len() == 24, "{time}");
    let data = &event["data"];
    assert_eq!(data["sequencer"].as_str().unwrap().len(), 32);
    assert!(uuid::Uuid::parse_str(data["storageDiagnostics"]["batchId"].as_str().unwrap()).is_ok());
    let object = event.as_object_mut().unwrap();
    object.remove("id");
    object.remove("eventTime");
    let data = object["data"].as_object_mut().unwrap();
    data.remove("sequencer");
    data.remove("storageDiagnostics");
    event
}

#[test]
fn create_overwrite_copy_and_delete_carry_azures_event_fields() {
    let receiver = Receiver::start(200);
    let node = start(&["--event-webhook", &receiver.url]);
    let blob = node.blob.clone().unwrap();
    let url = format!("{blob}/testaccount/box/dir/my%20file.txt");
    let subject = "/blobServices/default/containers/box/blobs/dir/my file.txt";

    let created = put(&node, "dir/my%20file.txt", "text/plain", b"hello").expect(201);
    let overwritten = put(&node, "dir/my%20file.txt", "text/csv", b"hello world").expect(201);
    let events = receiver.events(2);
    let sequencers: Vec<_> = events
        .iter()
        .map(|event| event["data"]["sequencer"].as_str().unwrap().to_owned())
        .collect();
    assert!(sequencers[0] < sequencers[1]);
    for (event, (response, content_type, length)) in events
        .into_iter()
        .zip([(&created, "text/plain", 5), (&overwritten, "text/csv", 11)])
    {
        assert_eq!(
            settle(event),
            json!({
                "eventType": "Microsoft.Storage.BlobCreated",
                "subject": subject,
                "dataVersion": "",
                "metadataVersion": "1",
                "data": {
                    "api": "PutBlob",
                    "clientRequestId": "client-1",
                    "requestId": header(response, "x-ms-request-id"),
                    "eTag": unquoted(response),
                    "contentType": content_type,
                    "contentLength": length,
                    "blobType": "BlockBlob",
                    "url": url,
                },
            })
        );
    }

    let client = node.blob_client();
    client
        .request(
            Method::PUT,
            "/testaccount/box/list?comp=block&blockid=YQ%3D%3D",
            &[],
            b"abc",
        )
        .expect(201);
    let listed = client
        .request(
            Method::PUT,
            "/testaccount/box/list?comp=blocklist",
            &[],
            br#"<?xml version="1.0" encoding="utf-8"?><BlockList><Latest>YQ==</Latest></BlockList>"#,
        )
        .expect(201);
    let source = format!("{blob}/testaccount/box/list");
    let copied = client
        .request(
            Method::PUT,
            "/testaccount/box/copy",
            &[("x-ms-copy-source", &source)],
            b"",
        )
        .expect(202);
    let mut events = receiver.events(2).into_iter().map(settle);
    let event = events.next().unwrap();
    assert_eq!(event["data"]["api"], "PutBlockList");
    assert_eq!(event["data"]["eTag"], unquoted(&listed));
    assert_eq!(event["data"]["contentLength"], 3);
    assert_eq!(event["data"]["contentType"], "application/octet-stream");
    assert!(event["data"].get("clientRequestId").is_none());
    let event = events.next().unwrap();
    assert_eq!(event["data"]["api"], "CopyBlob");
    assert_eq!(event["data"]["eTag"], unquoted(&copied));
    assert_eq!(event["data"]["contentLength"], 3);

    let deleted = delete(&node, "dir/my%20file.txt").expect(202);
    assert_eq!(
        settle(receiver.events(1).remove(0)),
        json!({
            "eventType": "Microsoft.Storage.BlobDeleted",
            "subject": subject,
            "dataVersion": "",
            "metadataVersion": "1",
            "data": {
                "api": "DeleteBlob",
                "clientRequestId": "client-2",
                "requestId": header(&deleted, "x-ms-request-id"),
                "contentType": "text/csv",
                "blobType": "BlockBlob",
                "url": url,
            },
        })
    );

    // A failed write reports nothing.
    delete(&node, "dir/my%20file.txt").expect(404);
    receiver.quiet();
}

#[test]
fn the_url_never_carries_a_sas_and_page_blobs_name_their_type() {
    let receiver = Receiver::start(200);
    let node = start(&["--event-webhook", &receiver.url]);
    let token = sas::account_query(
        SharedKey(ACCOUNT, &KEY),
        VERSION,
        "cw",
        "b",
        "o",
        "2099-01-01T00:00:00Z",
    );
    let blob = node.blob.clone().unwrap();
    node.send(
        &blob,
        "PUT",
        "/testaccount/box/disk",
        &[
            ("x-ms-blob-type", "PageBlob"),
            ("x-ms-blob-content-length", "1024"),
        ],
        b"",
        &Auth::Sas(token),
    )
    .expect(201);
    let event = settle(receiver.events(1).remove(0));
    assert_eq!(event["data"]["url"], format!("{blob}/testaccount/box/disk"));
    assert_eq!(event["data"]["blobType"], "PageBlob");
    assert_eq!(event["data"]["contentLength"], 1024);
}

#[test]
fn subscriptions_filter_by_subject_and_type_and_cloudevents_arrive_one_by_one() {
    let filtered = Receiver::start(200);
    let cloud = Receiver::start(200);
    let directory = tempfile::tempdir().unwrap();
    let config = config(
        directory.path(),
        &format!(
            r#"
[events]
[[events.subscriptions]]
endpoint = "{}"
included_event_types = ["Microsoft.Storage.BlobCreated"]
subject_begins_with = "/blobServices/default/containers/box/blobs/images/"
subject_ends_with = ".PNG"

[[events.subscriptions]]
endpoint = "{}"
schema = "CloudEventSchemaV1_0"
"#,
            filtered.url, cloud.url
        ),
    );
    let node = start(&["--config", &config]);
    let blob = node.blob.clone().unwrap();
    for name in ["images/cat.png", "images/cat.txt", "docs/cat.png"] {
        put(&node, name, "image/png", b"x").expect(201);
    }
    delete(&node, "images/cat.png").expect(202);

    let event = settle(filtered.events(1).remove(0));
    assert_eq!(
        event["subject"],
        "/blobServices/default/containers/box/blobs/images/cat.png"
    );
    assert_eq!(event["eventType"], "Microsoft.Storage.BlobCreated");

    let deliveries = cloud.wait(4);
    let kinds: Vec<_> = deliveries
        .iter()
        .map(|delivery| {
            assert_eq!(delivery.content_type, "application/cloudevents+json");
            (
                delivery.body["type"].as_str().unwrap().to_owned(),
                delivery.body["subject"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("Microsoft.Storage.BlobCreated", "images/cat.png"),
            ("Microsoft.Storage.BlobCreated", "images/cat.txt"),
            ("Microsoft.Storage.BlobCreated", "docs/cat.png"),
            ("Microsoft.Storage.BlobDeleted", "images/cat.png"),
        ]
        .map(|(kind, name)| (
            kind.to_owned(),
            format!("/blobServices/default/containers/box/blobs/{name}")
        ))
    );
    let mut event = deliveries.into_iter().next().unwrap().body;
    assert!(uuid::Uuid::parse_str(event["id"].as_str().unwrap()).is_ok());
    assert!(event["time"].as_str().unwrap().ends_with('Z'));
    let data = event["data"].as_object_mut().unwrap();
    data.remove("requestId");
    data.remove("eTag");
    data.remove("sequencer");
    data.remove("storageDiagnostics");
    let object = event.as_object_mut().unwrap();
    object.remove("id");
    object.remove("time");
    assert_eq!(
        event,
        json!({
            "specversion": "1.0",
            "type": "Microsoft.Storage.BlobCreated",
            "source": RESOURCE,
            "subject": "/blobServices/default/containers/box/blobs/images/cat.png",
            "data": {
                "api": "PutBlob",
                "clientRequestId": "client-1",
                "contentType": "image/png",
                "contentLength": 1,
                "blobType": "BlockBlob",
                "url": format!("{blob}/testaccount/box/images/cat.png"),
            },
        })
    );
}

#[test]
fn a_failing_webhook_is_retried_then_dead_lettered_without_failing_the_write() {
    let receiver = Receiver::start(500);
    let directory = tempfile::tempdir().unwrap();
    let letters = directory.path().join("letters");
    let config = config(
        directory.path(),
        &format!(
            "[events]\ndead_letter_directory = {:?}\nmax_delivery_attempts = 3\n\
             [[events.subscriptions]]\nendpoint = \"{}\"\n",
            letters.to_str().unwrap(),
            receiver.url
        ),
    );
    let node = start(&["--config", &config]);
    let started = Instant::now();
    put(&node, "a.txt", "text/plain", b"a").expect(201);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(receiver.wait(3).len(), 3);
    let deadline = Instant::now() + Duration::from_secs(10);
    let record = loop {
        let found = std::fs::read_dir(&letters)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            });
        if let Some(path) = found {
            break std::fs::read_to_string(path).unwrap();
        }
        assert!(Instant::now() < deadline, "no dead letter was written");
        thread::sleep(Duration::from_millis(20));
    };
    let record: Value = serde_json::from_str(&record).unwrap();
    assert_eq!(record["schema"], "event_grid");
    assert_eq!(record["failure"], "http_status");
    assert_eq!(record["status"], 500);
    assert!(!record.to_string().contains("a.txt"), "metadata only");
    // The blob is there, and the service keeps answering.
    node.blob_client()
        .request(Method::GET, "/testaccount/box/a.txt", &[], b"")
        .expect(200);
}

#[test]
fn nothing_is_published_without_a_webhook() {
    let receiver = Receiver::start(200);
    let node = start(&[]);
    put(&node, "a.txt", "text/plain", b"a").expect(201);
    delete(&node, "a.txt").expect(202);
    receiver.quiet();
}

#[test]
fn a_held_copy_reports_when_it_completes() {
    let receiver = Receiver::start(200);
    let node = start(&[
        "--event-webhook",
        &receiver.url,
        "--test-clock",
        "--async-copy-delay-seconds",
        "60",
    ]);
    put(&node, "source", "text/plain", b"abc").expect(201);
    receiver.events(1);
    let source = format!("{}/testaccount/box/source", node.blob.as_deref().unwrap());
    node.blob_client()
        .request(
            Method::PUT,
            "/testaccount/box/copy",
            &[("x-ms-copy-source", &source)],
            b"",
        )
        .expect(202);
    receiver.quiet();
    node.advance(61);
    let properties = node
        .blob_client()
        .request(Method::HEAD, "/testaccount/box/copy", &[], b"")
        .expect(200);
    assert_eq!(header(&properties, "x-ms-copy-status"), "success");
    let event = settle(receiver.events(1).remove(0));
    assert_eq!(event["data"]["api"], "CopyBlob");
    assert_eq!(event["data"]["eTag"], unquoted(&properties));
    assert_eq!(event["data"]["contentLength"], 3);
}

/// One Submit Batch part: a Delete Blob signed with the account key, at the batch's version.
fn batch_delete(index: usize, name: &str, client_request_id: &str) -> String {
    let path = format!("/testaccount/box/{name}");
    let url = Url::parse(&format!("http://127.0.0.1{path}")).unwrap();
    let headers = SharedKey(ACCOUNT, &KEY).headers(
        "DELETE",
        &url,
        &[("x-ms-client-request-id", client_request_id)],
        Some(0),
        None,
        SystemTime::now(),
    );
    let mut part = format!(
        "--batch_events\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\nContent-ID: {index}\r\n\r\nDELETE {path} HTTP/1.1\r\n"
    );
    for (name, value) in headers {
        part.push_str(&format!("{name}: {value}\r\n"));
    }
    part.push_str("\r\n\r\n");
    part
}

/// `(status, x-ms-request-id)` of each part of a batch response, in order.
fn batch_replies(text: &str) -> Vec<(u16, String)> {
    text.split("--batchresponse_")
        .filter(|part| part.contains("Content-ID: "))
        .map(|part| {
            let after = |marker: &str| {
                part.split_once(marker)
                    .map(|(_, rest)| rest.split("\r\n").next().unwrap().to_owned())
                    .unwrap()
            };
            let status = after("HTTP/1.1 ")
                .split(' ')
                .next()
                .unwrap()
                .parse()
                .unwrap();
            (status, after("x-ms-request-id: "))
        })
        .collect()
}

#[test]
fn each_delete_in_a_batch_reports_its_own_event() {
    let receiver = Receiver::start(200);
    let node = start(&["--event-webhook", &receiver.url]);
    put(&node, "a.txt", "text/plain", b"a").expect(201);
    put(&node, "b.csv", "text/csv", b"b").expect(201);
    receiver.events(2);
    let blob = node.blob.clone().unwrap();

    let mut body = [
        batch_delete(0, "a.txt", "batch-a"),
        batch_delete(1, "absent", "batch-absent"),
        batch_delete(2, "b.csv", "batch-b"),
    ]
    .concat();
    body.push_str("--batch_events--\r\n");
    let response = node
        .send(
            &blob,
            "POST",
            "/testaccount?comp=batch",
            &[("content-type", "multipart/mixed; boundary=batch_events")],
            body.as_bytes(),
            &Auth::Key,
        )
        .expect(202);
    let batch_id = header(&response, "x-ms-request-id");
    let replies = batch_replies(&response.text().unwrap());
    assert_eq!(
        replies.iter().map(|reply| reply.0).collect::<Vec<_>>(),
        [202, 404, 202]
    );
    assert!(replies.iter().all(|reply| reply.1 != batch_id));

    let events: Vec<_> = receiver.events(2).into_iter().map(settle).collect();
    for (event, (name, client, content_type, reply)) in events.into_iter().zip([
        ("a.txt", "batch-a", "text/plain", &replies[0]),
        ("b.csv", "batch-b", "text/csv", &replies[2]),
    ]) {
        assert_eq!(
            event,
            json!({
                "eventType": "Microsoft.Storage.BlobDeleted",
                "subject": format!("/blobServices/default/containers/box/blobs/{name}"),
                "dataVersion": "",
                "metadataVersion": "1",
                "data": {
                    "api": "DeleteBlob",
                    "clientRequestId": client,
                    "requestId": reply.1,
                    "contentType": content_type,
                    "blobType": "BlockBlob",
                    "url": format!("{blob}/testaccount/box/{name}"),
                },
            })
        );
    }
}

#[test]
fn page_and_append_blobs_report_create_copy_and_delete_but_not_append_block() {
    let receiver = Receiver::start(200);
    let node = start(&["--event-webhook", &receiver.url]);
    let client = node.blob_client();
    let blob = node.blob.clone().unwrap();
    client
        .request(
            Method::PUT,
            "/testaccount/box/disk",
            &[
                ("x-ms-blob-type", "PageBlob"),
                ("x-ms-blob-content-length", "1024"),
                ("x-ms-blob-content-type", "application/x-disk"),
            ],
            b"",
        )
        .expect(201);
    receiver.events(1);
    let source = format!("{blob}/testaccount/box/disk");
    let copied = client
        .request(
            Method::PUT,
            "/testaccount/box/disk-copy",
            &[
                ("x-ms-copy-source", &source),
                ("x-ms-client-request-id", "copy-1"),
            ],
            b"",
        )
        .expect(202);
    assert_eq!(header(&copied, "x-ms-copy-status"), "success");
    assert_eq!(
        settle(receiver.events(1).remove(0)),
        json!({
            "eventType": "Microsoft.Storage.BlobCreated",
            "subject": "/blobServices/default/containers/box/blobs/disk-copy",
            "dataVersion": "",
            "metadataVersion": "1",
            "data": {
                "api": "CopyBlob",
                "clientRequestId": "copy-1",
                "requestId": header(&copied, "x-ms-request-id"),
                "eTag": unquoted(&copied),
                "contentType": "application/x-disk",
                "contentLength": 1024,
                "blobType": "PageBlob",
                "url": format!("{blob}/testaccount/box/disk-copy"),
            },
        })
    );

    let created = client
        .request(
            Method::PUT,
            "/testaccount/box/log",
            &[
                ("x-ms-blob-type", "AppendBlob"),
                ("x-ms-blob-content-type", "text/plain"),
                ("x-ms-client-request-id", "append-1"),
            ],
            b"",
        )
        .expect(201);
    let log_url = format!("{blob}/testaccount/box/log");
    let log_subject = "/blobServices/default/containers/box/blobs/log";
    assert_eq!(
        settle(receiver.events(1).remove(0)),
        json!({
            "eventType": "Microsoft.Storage.BlobCreated",
            "subject": log_subject,
            "dataVersion": "",
            "metadataVersion": "1",
            "data": {
                "api": "PutBlob",
                "clientRequestId": "append-1",
                "requestId": header(&created, "x-ms-request-id"),
                "eTag": unquoted(&created),
                "contentType": "text/plain",
                "contentLength": 0,
                "blobType": "AppendBlob",
                "url": log_url,
            },
        })
    );

    // Append Block is not one of Azure's listed triggers.
    client
        .request(
            Method::PUT,
            "/testaccount/box/log?comp=appendblock",
            &[],
            b"line",
        )
        .expect(201);
    receiver.quiet();

    let copied = client
        .request(
            Method::PUT,
            "/testaccount/box/log-copy",
            &[("x-ms-copy-source", &log_url)],
            b"",
        )
        .expect(202);
    assert_eq!(header(&copied, "x-ms-copy-status"), "success");
    assert_eq!(
        settle(receiver.events(1).remove(0)),
        json!({
            "eventType": "Microsoft.Storage.BlobCreated",
            "subject": "/blobServices/default/containers/box/blobs/log-copy",
            "dataVersion": "",
            "metadataVersion": "1",
            "data": {
                "api": "CopyBlob",
                "requestId": header(&copied, "x-ms-request-id"),
                "eTag": unquoted(&copied),
                "contentType": "text/plain",
                "contentLength": 4,
                "blobType": "AppendBlob",
                "url": format!("{blob}/testaccount/box/log-copy"),
            },
        })
    );

    let deleted = delete(&node, "log").expect(202);
    assert_eq!(
        settle(receiver.events(1).remove(0)),
        json!({
            "eventType": "Microsoft.Storage.BlobDeleted",
            "subject": log_subject,
            "dataVersion": "",
            "metadataVersion": "1",
            "data": {
                "api": "DeleteBlob",
                "clientRequestId": "client-2",
                "requestId": header(&deleted, "x-ms-request-id"),
                "contentType": "text/plain",
                "blobType": "AppendBlob",
                "url": log_url,
            },
        })
    );
}
#[test]
fn a_data_lake_flush_with_close_reports_its_offset() {
    let receiver = Receiver::start(200);
    let node = Node::start(
        "blob,dfs",
        None,
        &[
            "--event-webhook",
            &receiver.url,
            "--hns-accounts",
            "testaccount",
        ],
        10,
    );
    let lake = node.dfs_client();
    lake.request(
        Method::PUT,
        "/testaccount/lake?resource=filesystem",
        &[],
        b"",
    )
    .expect(201);
    lake.request(
        Method::PUT,
        "/testaccount/lake/f.txt?resource=file",
        &[],
        b"",
    )
    .expect(201);
    lake.send(
        "PATCH",
        "/testaccount/lake/f.txt?action=append&position=0",
        &[],
        b"hello",
        &Auth::Key,
    )
    .expect(202);
    lake.send(
        "PATCH",
        "/testaccount/lake/f.txt?action=flush&position=5",
        &[],
        b"",
        &Auth::Key,
    )
    .expect(200);
    receiver.quiet();
    let flushed = lake
        .send(
            "PATCH",
            "/testaccount/lake/f.txt?action=flush&position=5&close=true",
            &[("x-ms-content-type", "text/plain")],
            b"",
            &Auth::Key,
        )
        .expect(200);
    let event = settle(receiver.events(1).remove(0));
    assert_eq!(
        event,
        json!({
            "eventType": "Microsoft.Storage.BlobCreated",
            "subject": "/blobServices/default/containers/lake/blobs/f.txt",
            "dataVersion": "2",
            "metadataVersion": "1",
            "data": {
                "api": "FlushWithClose",
                "requestId": header(&flushed, "x-ms-request-id"),
                "eTag": unquoted(&flushed),
                "contentType": "text/plain",
                "contentLength": 5,
                "contentOffset": 5,
                "blobType": "BlockBlob",
                "url": format!("{}/testaccount/lake/f.txt", node.dfs.as_deref().unwrap()),
            },
        })
    );
}
