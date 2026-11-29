//! Every service, the admin listener and the CLI with the server bound to the IPv6 loopback
//! (`--bind ::1`), against the real binary. Requests carry an account SAS so one signer covers
//! Blob, DFS, Files, Queue and Table, and a `sip` range checks the peer address the listener
//! sees. Nothing here depends on Docker or on name resolution.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{Method, Url, blocking::Client};
use serde_json::Value;
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    io::{BufRead as _, BufReader},
    net::{Ipv6Addr, TcpListener},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

const ACCOUNT: &str = "testaccount";
const VERSION: &str = "2023-11-03";
const KEY: [u8; 32] = [41; 32];
const FAR_FUTURE: &str = "2100-01-01T00:00:00Z";

/// The loopback must exist; every supported CI platform has it, so a host without it is a
/// failure of the host rather than a reason to skip.
fn require_ipv6_loopback() {
    TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).expect("this host has no IPv6 loopback (::1)");
}

fn command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_azuifer"));
    for (name, _) in std::env::vars_os() {
        if name
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("AZUIFER_")
        {
            command.env_remove(name);
        }
    }
    command
        .env("AZUIFER_ACCOUNT_NAME", ACCOUNT)
        .env("AZUIFER_ACCOUNT_KEY", STANDARD.encode(KEY))
        .args(args);
    command
}

struct Server {
    child: Child,
    urls: BTreeMap<String, String>,
    client: Client,
}

struct Reply {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

impl Reply {
    fn code(&self) -> &str {
        self.headers
            .get("x-ms-error-code")
            .map_or("", String::as_str)
    }
}

impl Server {
    fn start(extra: &[&str]) -> Self {
        Self::start_with_client(extra, Client::builder())
    }

    fn start_with_client(extra: &[&str], client: reqwest::blocking::ClientBuilder) -> Self {
        Self::start_on("::1", extra, client)
    }

    fn start_on(bind: &str, extra: &[&str], client: reqwest::blocking::ClientBuilder) -> Self {
        require_ipv6_loopback();
        let mut command = command(&[
            "serve",
            "--bind",
            bind,
            "--port",
            "0",
            "--admin-port",
            "0",
            "--in-memory",
            "--hns-accounts",
            ACCOUNT,
            "--shutdown-on-stdin-eof",
        ]);
        let mut child = command
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start Azuifer");
        let mut lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
        let mut urls = BTreeMap::new();
        for line in lines.by_ref() {
            let line = line.expect("startup line");
            let (name, value) = line.split_once('=').expect("a `name=value` line");
            if let Some(service) = name.strip_suffix("_url") {
                urls.insert(service.to_owned(), value.to_owned());
            }
            if name == "admin_url" {
                break;
            }
        }
        thread::spawn(move || lines.for_each(drop));
        Self {
            child,
            urls,
            client: client
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap(),
        }
    }

    fn url(&self, service: &str) -> &str {
        &self.urls[service]
    }

    /// `http://[::1]:{port}` (or `https`), as a client must spell it.
    fn origin(&self, service: &str) -> String {
        self.url(service).to_owned()
    }

    fn call(
        &self,
        service: &str,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Reply {
        self.call_from(service, method, target, headers, body, None)
    }

    /// A request signed with an account SAS, optionally one restricted to `sip`.
    fn call_from(
        &self,
        service: &str,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        sip: Option<&str>,
    ) -> Reply {
        let separator = if target.contains('?') { '&' } else { '?' };
        let token = sas_query(service, sip);
        let url = format!("{}/{ACCOUNT}{target}{separator}{token}", self.url(service));
        self.send(
            Method::from_bytes(method.as_bytes()).unwrap(),
            &url,
            headers,
            body,
        )
    }

    fn send(&self, method: Method, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let mut request = self
            .client
            .request(method.clone(), Url::parse(url).unwrap())
            .header("x-ms-version", VERSION);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        if matches!(method, Method::PUT | Method::POST | Method::PATCH) {
            request = request.body(body.to_vec());
        }
        let response = request
            .send()
            .unwrap_or_else(|error| panic!("{url}: {error}"));
        Reply {
            status: response.status().as_u16(),
            headers: response
                .headers()
                .iter()
                .map(|(name, value)| {
                    (
                        name.as_str().to_owned(),
                        value.to_str().unwrap_or_default().to_owned(),
                    )
                })
                .collect(),
            body: response.text().unwrap_or_default(),
        }
    }

    /// The SAS query that makes `target` readable by another service's copy.
    fn sas_for(&self, service: &str) -> String {
        sas_query(service, None)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.wait();
    }
}

fn hmac(message: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(&KEY).unwrap();
    mac.update(message.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

/// An account SAS for the service level, container and object resources and every permission.
fn sas_query(service: &str, sip: Option<&str>) -> String {
    let services = match service {
        "queue" => "q",
        "table" => "t",
        "file" => "f",
        _ => "b",
    };
    let permissions = "rwdlacup";
    let ip = sip.unwrap_or("");
    let message =
        format!("{ACCOUNT}\n{permissions}\n{services}\nsco\n\n{FAR_FUTURE}\n{ip}\n\n{VERSION}\n\n");
    let mut url = Url::parse("http://x/").unwrap();
    {
        let mut pairs = url.query_pairs_mut();
        pairs
            .append_pair("sv", VERSION)
            .append_pair("ss", services)
            .append_pair("srt", "sco")
            .append_pair("sp", permissions)
            .append_pair("se", FAR_FUTURE);
        if let Some(ip) = sip {
            pairs.append_pair("sip", ip);
        }
        pairs.append_pair("sig", &hmac(&message));
    }
    url.query().unwrap().to_owned()
}

fn expect(reply: Reply, status: u16) -> Reply {
    assert_eq!(reply.status, status, "{}: {}", reply.code(), reply.body);
    reply
}

/// A read SAS that names `::1` is accepted and one that names `::2` is refused.
fn sip_is_checked(server: &Server, service: &str, target: &str, headers: &[(&str, &str)]) {
    let allowed = server.call_from(service, "GET", target, headers, b"", Some("::1"));
    assert_eq!(allowed.status, 200, "{service} sip=::1: {}", allowed.body);
    let range = server.call_from(service, "GET", target, headers, b"", Some("::1-::ffff"));
    assert_eq!(range.status, 200, "{service} sip range: {}", range.body);
    let refused = server.call_from(service, "GET", target, headers, b"", Some("::2"));
    assert_eq!(refused.status, 403, "{service} sip=::2: {}", refused.body);
    assert_eq!(
        refused.code(),
        "AuthorizationSourceIPMismatch",
        "{service}: {}",
        refused.body
    );
}

fn base64_id(text: &str) -> String {
    STANDARD.encode(text)
}

#[test]
fn blob_serves_and_copies_over_ipv6() {
    let server = Server::start(&[]);
    assert!(server.url("blob").starts_with("http://[::1]:"));
    expect(
        server.call("blob", "PUT", "/box?restype=container", &[], b""),
        201,
    );
    let put = |name: &str, body: &[u8]| {
        expect(
            server.call(
                "blob",
                "PUT",
                &format!("/box/{name}"),
                &[("x-ms-blob-type", "BlockBlob")],
                body,
            ),
            201,
        )
    };
    put("a.txt", b"hello over ipv6");
    let got = expect(server.call("blob", "GET", "/box/a.txt", &[], b""), 200);
    assert_eq!(got.body, "hello over ipv6");

    let listed = expect(
        server.call("blob", "GET", "/box?restype=container&comp=list", &[], b""),
        200,
    );
    let origin = server.origin("blob");
    assert!(
        listed
            .body
            .contains(&format!("ServiceEndpoint=\"{origin}/{ACCOUNT}/\"")),
        "{}",
        listed.body
    );
    let containers = expect(server.call("blob", "GET", "?comp=list", &[], b""), 200);
    assert!(
        containers
            .body
            .contains(&format!("ServiceEndpoint=\"{origin}/{ACCOUNT}/\"")),
        "{}",
        containers.body
    );

    // Copy Blob and Put Block From URL read a source spelled with a bracketed address.
    let source = format!("{origin}/{ACCOUNT}/box/a.txt?{}", server.sas_for("blob"));
    expect(
        server.call(
            "blob",
            "PUT",
            "/box/copy.txt",
            &[("x-ms-copy-source", &source)],
            b"",
        ),
        202,
    );
    let copied = expect(server.call("blob", "GET", "/box/copy.txt", &[], b""), 200);
    assert_eq!(copied.body, "hello over ipv6");
    let block = base64_id("0001");
    expect(
        server.call(
            "blob",
            "PUT",
            &format!(
                "/box/staged.txt?comp=block&blockid={}",
                block.replace('=', "%3D")
            ),
            &[("x-ms-copy-source", &source)],
            b"",
        ),
        201,
    );
    let list = format!("<BlockList><Latest>{block}</Latest></BlockList>");
    expect(
        server.call(
            "blob",
            "PUT",
            "/box/staged.txt?comp=blocklist",
            &[],
            list.as_bytes(),
        ),
        201,
    );
    let staged = expect(server.call("blob", "GET", "/box/staged.txt", &[], b""), 200);
    assert_eq!(staged.body, "hello over ipv6");

    sip_is_checked(&server, "blob", "/box/a.txt", &[]);
}

#[test]
fn dfs_serves_paths_over_ipv6() {
    let server = Server::start(&[]);
    assert!(server.url("dfs").starts_with("http://[::1]:"));
    expect(
        server.call("dfs", "PUT", "/lake?resource=filesystem", &[], b""),
        201,
    );
    expect(
        server.call("dfs", "PUT", "/lake/dir/f.txt?resource=file", &[], b""),
        201,
    );
    expect(
        server.call(
            "dfs",
            "PATCH",
            "/lake/dir/f.txt?action=append&position=0&flush=true",
            &[],
            b"flushed in one request",
        ),
        202,
    );
    let read = expect(server.call("dfs", "GET", "/lake/dir/f.txt", &[], b""), 200);
    assert_eq!(read.body, "flushed in one request");
    expect(
        server.call(
            "dfs",
            "PUT",
            "/lake/dir/g.txt",
            &[("x-ms-rename-source", "/lake/dir/f.txt")],
            b"",
        ),
        201,
    );
    let listing = expect(
        server.call(
            "dfs",
            "GET",
            "/lake?resource=filesystem&recursive=true",
            &[],
            b"",
        ),
        200,
    );
    let listing: Value = serde_json::from_str(&listing.body).unwrap();
    let names: Vec<&str> = listing["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| path["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["dir", "dir/g.txt"]);
    // Blob reads the same file on its own listener.
    let through_blob = expect(server.call("blob", "GET", "/lake/dir/g.txt", &[], b""), 200);
    assert_eq!(through_blob.body, "flushed in one request");
    sip_is_checked(&server, "dfs", "/lake/dir/g.txt", &[]);
}

#[test]
fn files_copy_and_range_operations_read_ipv6_sources() {
    let server = Server::start(&[]);
    assert!(server.url("file").starts_with("http://[::1]:"));
    expect(
        server.call("file", "PUT", "/share?restype=share", &[], b""),
        201,
    );
    expect(
        server.call(
            "file",
            "PUT",
            "/share/f.txt",
            &[("x-ms-type", "file"), ("x-ms-content-length", "5")],
            b"",
        ),
        201,
    );
    expect(
        server.call(
            "file",
            "PUT",
            "/share/f.txt?comp=range",
            &[("x-ms-write", "update"), ("x-ms-range", "bytes=0-4")],
            b"ipv6!",
        ),
        201,
    );
    let read = expect(server.call("file", "GET", "/share/f.txt", &[], b""), 200);
    assert_eq!(read.body, "ipv6!");

    let origin = server.origin("file");
    let source = format!("{origin}/{ACCOUNT}/share/f.txt?{}", server.sas_for("file"));
    expect(
        server.call(
            "file",
            "PUT",
            "/share/copy.txt",
            &[("x-ms-copy-source", &source)],
            b"",
        ),
        202,
    );
    let copied = expect(server.call("file", "GET", "/share/copy.txt", &[], b""), 200);
    assert_eq!(copied.body, "ipv6!");

    expect(
        server.call(
            "file",
            "PUT",
            "/share/ranged.txt",
            &[("x-ms-type", "file"), ("x-ms-content-length", "5")],
            b"",
        ),
        201,
    );
    expect(
        server.call(
            "file",
            "PUT",
            "/share/ranged.txt?comp=range",
            &[
                ("x-ms-write", "update"),
                ("x-ms-range", "bytes=0-4"),
                ("x-ms-copy-source", &source),
                ("x-ms-source-range", "bytes=0-4"),
            ],
            b"",
        ),
        201,
    );
    let ranged = expect(
        server.call("file", "GET", "/share/ranged.txt", &[], b""),
        200,
    );
    assert_eq!(ranged.body, "ipv6!");

    expect(
        server.call(
            "file",
            "PUT",
            "/share/renamed.txt?comp=rename",
            &[(
                "x-ms-file-rename-source",
                &format!("{origin}/{ACCOUNT}/share/copy.txt"),
            )],
            b"",
        ),
        200,
    );
    let shares = expect(server.call("file", "GET", "?comp=list", &[], b""), 200);
    assert!(
        shares
            .body
            .contains(&format!("ServiceEndpoint=\"{origin}/{ACCOUNT}/\"")),
        "{}",
        shares.body
    );
    let files = expect(
        server.call(
            "file",
            "GET",
            "/share?restype=directory&comp=list",
            &[],
            b"",
        ),
        200,
    );
    for name in ["f.txt", "ranged.txt", "renamed.txt"] {
        assert!(
            files.body.contains(&format!("<Name>{name}</Name>")),
            "{}",
            files.body
        );
    }
    assert!(
        !files.body.contains("<Name>copy.txt</Name>"),
        "{}",
        files.body
    );
    sip_is_checked(&server, "file", "/share/f.txt", &[]);
}

#[test]
fn queue_serves_messages_over_ipv6() {
    let server = Server::start(&[]);
    assert!(server.url("queue").starts_with("http://[::1]:"));
    expect(server.call("queue", "PUT", "/jobs", &[], b""), 201);
    expect(
        server.call(
            "queue",
            "POST",
            "/jobs/messages",
            &[],
            b"<QueueMessage><MessageText>hello</MessageText></QueueMessage>",
        ),
        201,
    );
    let got = expect(server.call("queue", "GET", "/jobs/messages", &[], b""), 200);
    assert!(
        got.body.contains("<MessageText>hello</MessageText>"),
        "{}",
        got.body
    );
    let queues = expect(server.call("queue", "GET", "?comp=list", &[], b""), 200);
    let origin = server.origin("queue");
    assert!(
        queues
            .body
            .contains(&format!("ServiceEndpoint=\"{origin}/{ACCOUNT}/\"")),
        "{}",
        queues.body
    );
    sip_is_checked(&server, "queue", "/jobs/messages?peekonly=true", &[]);
}

#[test]
fn table_links_and_continuations_carry_a_bracketed_address() {
    let server = Server::start(&[]);
    assert!(server.url("table").starts_with("http://[::1]:"));
    let json = [
        ("content-type", "application/json"),
        ("accept", "application/json;odata=fullmetadata"),
        ("prefer", "return-content"),
    ];
    expect(
        server.call(
            "table",
            "POST",
            "/Tables",
            &json,
            br#"{"TableName":"people"}"#,
        ),
        201,
    );
    let origin = server.origin("table");
    let inserted = expect(
        server.call(
            "table",
            "POST",
            "/people",
            &json,
            br#"{"PartitionKey":"p","RowKey":"r1","name":"ada"}"#,
        ),
        201,
    );
    let location = &inserted.headers["location"];
    assert_eq!(
        location,
        &format!("{origin}/{ACCOUNT}/people(PartitionKey='p',RowKey='r1')")
    );
    let created: Value = serde_json::from_str(&inserted.body).unwrap();
    assert_eq!(created["odata.id"], location.as_str(), "{}", inserted.body);
    assert_eq!(
        created["odata.metadata"],
        format!("{origin}/{ACCOUNT}/people/$metadata#people/@Element").as_str(),
        "{}",
        inserted.body
    );
    expect(
        server.call(
            "table",
            "POST",
            "/people",
            &json,
            br#"{"PartitionKey":"p","RowKey":"r2","name":"grace"}"#,
        ),
        201,
    );
    let page = expect(
        server.call("table", "GET", "/people()?$top=1", &json, b""),
        200,
    );
    let query: Value = serde_json::from_str(&page.body).unwrap();
    assert_eq!(
        query["odata.metadata"],
        format!("{origin}/{ACCOUNT}/$metadata#people").as_str(),
        "{}",
        page.body
    );
    assert_eq!(
        query["value"][0]["odata.id"],
        location.as_str(),
        "{}",
        page.body
    );
    assert_eq!(page.headers["x-ms-continuation-nextrowkey"], "1!3!cjI");
    let tables = expect(server.call("table", "GET", "/Tables", &json, b""), 200);
    let tables: Value = serde_json::from_str(&tables.body).unwrap();
    assert_eq!(
        tables["odata.metadata"],
        format!("{origin}/{ACCOUNT}/$metadata#Tables").as_str()
    );
    sip_is_checked(&server, "table", "/people()", &json);
}

#[path = "ipv6_http/operations.rs"]
mod operations;
