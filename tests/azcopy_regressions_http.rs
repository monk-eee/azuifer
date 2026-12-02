//! Regression tests for incompatibilities found by running AzCopy 10.34.2 against
//! Azuifer (see the AzCopy sections of `docs/compatibility/blob.md` and `files.md`).
//!
//! The helpers are a local copy of the harness in `blob_http.rs` and `files_http.rs`.
//! Set `AZCOPY_REGRESSION_BINARY` to run the suite against another build, for example
//! one made before a fix, to see the test fail.

mod common;

use crate::common::{sas, server, signing::SharedKey};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{Method, Url, blocking::Client, header::HeaderMap};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    io::Write as _,
    net::TcpStream,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime},
};

const ACCOUNT: &str = "testaccount";
const VERSION: &str = "2023-11-03";
const KEY: [u8; 32] = [41; 32];
const FAR: &str = "2099-01-01T00:00:00Z";
const MIB: usize = 1024 * 1024;

struct Server {
    _child: server::Process,
    blob: String,
    file: String,
    client: Client,
}

struct Reply {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .unwrap_or_else(|| panic!("missing header {name}: {:?}", self.headers))
            .to_str()
            .unwrap()
    }
}

impl Server {
    fn start(location: Option<&Path>) -> Self {
        let binary = std::env::var_os("AZCOPY_REGRESSION_BINARY")
            .unwrap_or_else(|| OsString::from(env!("CARGO_BIN_EXE_azuifer")));
        let mut command = Command::new(binary);
        server::clear_env(&mut command, &[]);
        command
            .env("AZUIFER_ACCOUNT_NAME", ACCOUNT)
            .env("AZUIFER_ACCOUNT_KEY", STANDARD.encode(KEY));
        let (child, listeners) = server::spawn(
            server::serve(command, Some("blob,file"), location).stderr(Stdio::null()),
        );
        Self {
            _child: child,
            blob: listeners.url("blob").into(),
            file: listeners.url("file").into(),
            client: server::client(20),
        }
    }

    /// A Shared Key request to the Blob listener.
    fn blob(&self, method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Reply {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let url = Url::parse(&format!("{}{path}", self.blob)).unwrap();
        let length = (method == Method::PUT).then_some(body.len());
        let headers = signed(&method, &url, extra, length);
        self.dispatch(method, url, headers, body, length.is_some())
    }

    /// A SAS request to the Files listener, as AzCopy sends them.
    fn file(&self, method: &str, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Reply {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let url = Url::parse(&format!("{}{path}", self.file)).unwrap();
        let mut headers: BTreeMap<String, String> =
            BTreeMap::from([("x-ms-version".into(), VERSION.into())]);
        for (name, value) in extra {
            headers.insert((*name).into(), (*value).into());
        }
        let with_body = method == Method::PUT;
        self.dispatch(method, url, headers, body, with_body)
    }

    fn dispatch(
        &self,
        method: Method,
        url: Url,
        headers: BTreeMap<String, String>,
        body: &[u8],
        with_body: bool,
    ) -> Reply {
        let mut request = self.client.request(method, url);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if with_body {
            request = request.body(body.to_vec());
        }
        let response = request.send().expect("HTTP request completed");
        Reply {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            body: response.bytes().expect("response body").to_vec(),
        }
    }

    fn start_partial_upload(&self, path: &str, length: usize) -> TcpStream {
        let url = Url::parse(&format!("{}{path}", self.blob)).unwrap();
        let address = url.socket_addrs(|| None).unwrap()[0];
        let mut socket = TcpStream::connect(address).unwrap();
        let headers = signed(
            &Method::PUT,
            &url,
            &[("x-ms-blob-type", "BlockBlob")],
            Some(length),
        );
        write!(
            socket,
            "PUT {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n"
        )
        .unwrap();
        for (name, value) in headers {
            write!(socket, "{name}: {value}\r\n").unwrap();
        }
        socket.write_all(b"\r\n").unwrap();
        socket.write_all(b"incomplete").unwrap();
        socket
    }
}

fn signed(
    method: &Method,
    url: &Url,
    extra: &[(&str, &str)],
    length: Option<usize>,
) -> BTreeMap<String, String> {
    SharedKey(ACCOUNT, &KEY).headers(
        method.as_str(),
        url,
        extra,
        length,
        Some(VERSION),
        SystemTime::now(),
    )
}

/// An account SAS for the File service covering shares, directories, and files.
fn file_sas() -> String {
    sas::literal_query(&sas::account_sas(
        ACCOUNT,
        &KEY,
        &[
            ("sv", VERSION),
            ("ss", "f"),
            ("srt", "sco"),
            ("sp", "rwdlc"),
            ("se", FAR),
        ],
    ))
}

fn expect(reply: Reply, status: u16) -> Reply {
    assert_eq!(
        reply.status,
        status,
        "body: {}",
        String::from_utf8_lossy(&reply.body)
    );
    reply
}

fn expect_error(reply: Reply, status: u16, code: &str) {
    let reply = expect(reply, status);
    assert_eq!(reply.header("x-ms-error-code"), code);
}

fn wait_for_staged_uploads(directory: &Path, count: usize) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let staged = fs::read_dir(directory)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with("incoming-")
            })
            .count();
        if staged == count {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "expected {count} staged uploads, got {staged}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn append_block_accepts_the_8_mib_blocks_azcopy_sends() {
    let server = Server::start(None);
    let container = format!("/{ACCOUNT}/azcopy");
    expect(
        server.blob("PUT", &format!("{container}?restype=container"), &[], b""),
        201,
    );
    let log = format!("{container}/log.bin");
    expect(
        server.blob("PUT", &log, &[("x-ms-blob-type", "AppendBlob")], b""),
        201,
    );
    let block = vec![7u8; 8 * MIB];
    for offset in [0, 8 * MIB] {
        let reply = expect(
            server.blob(
                "PUT",
                &format!("{log}?comp=appendblock"),
                &[("x-ms-blob-condition-appendpos", &offset.to_string())],
                &block,
            ),
            201,
        );
        assert_eq!(reply.header("x-ms-blob-append-offset"), offset.to_string());
    }
    let head = expect(server.blob("HEAD", &log, &[], b""), 200);
    assert_eq!(head.header("content-length"), (16 * MIB).to_string());
}

#[test]
fn set_blob_properties_accepts_the_empty_content_md5_azcopy_sends() {
    let server = Server::start(None);
    let container = format!("/{ACCOUNT}/azcopy");
    expect(
        server.blob("PUT", &format!("{container}?restype=container"), &[], b""),
        201,
    );
    let page = format!("{container}/page.bin");
    expect(
        server.blob(
            "PUT",
            &page,
            &[
                ("x-ms-blob-type", "PageBlob"),
                ("x-ms-blob-content-length", "512"),
            ],
            b"",
        ),
        201,
    );
    // Without --put-md5, AzCopy follows every page and append upload with this call.
    expect(
        server.blob(
            "PUT",
            &format!("{page}?comp=properties"),
            &[
                ("x-ms-blob-content-md5", ""),
                ("x-ms-blob-content-type", "application/octet-stream"),
            ],
            b"",
        ),
        200,
    );
    let head = expect(server.blob("HEAD", &page, &[], b""), 200);
    assert_eq!(head.header("content-type"), "application/octet-stream");
    assert!(!head.headers.contains_key("content-md5"));
}

#[test]
fn requests_queue_for_a_permit_instead_of_failing_with_server_busy() {
    let location = tempfile::tempdir().unwrap();
    let server = Server::start(Some(location.path()));
    let container = format!("/{ACCOUNT}/azcopy");
    expect(
        server.blob("PUT", &format!("{container}?restype=container"), &[], b""),
        201,
    );
    let blob = format!("{container}/keep.txt");
    expect(
        server.blob("PUT", &blob, &[("x-ms-blob-type", "BlockBlob")], b"keep me"),
        201,
    );
    let stalled: Vec<_> = (0..16)
        .map(|_| server.start_partial_upload(&blob, 32))
        .collect();
    wait_for_staged_uploads(&location.path().join("content"), stalled.len());
    let release = thread::spawn(move || {
        thread::sleep(Duration::from_millis(500));
        drop(stalled);
    });
    // AzCopy opens hundreds of connections at once, so a burst above the 16 active
    // requests must wait for a permit rather than be answered 503.
    let reply = expect(server.blob("GET", &blob, &[], b""), 200);
    assert_eq!(reply.body, b"keep me");
    release.join().unwrap();
}

#[test]
fn put_range_accepts_the_capitalised_preserve_keyword() {
    let server = Server::start(None);
    let sas = file_sas();
    expect(
        server.file(
            "PUT",
            &format!("/{ACCOUNT}/ranges?restype=share&{sas}"),
            &[],
            b"",
        ),
        201,
    );
    let path = format!("/{ACCOUNT}/ranges/f.bin");
    let created = expect(
        server.file(
            "PUT",
            &format!("{path}?{sas}"),
            &[
                ("x-ms-type", "file"),
                ("x-ms-content-length", "4"),
                ("x-ms-file-last-write-time", "2020-01-02T03:04:05.0000000Z"),
            ],
            b"",
        ),
        201,
    );
    let last_write = created.header("x-ms-file-last-write-time").to_owned();
    for keyword in ["Preserve", "PRESERVE"] {
        let written = expect(
            server.file(
                "PUT",
                &format!("{path}?comp=range&{sas}"),
                &[
                    ("x-ms-range", "bytes=0-3"),
                    ("x-ms-write", "update"),
                    ("x-ms-file-last-write-time", keyword),
                ],
                b"data",
            ),
            201,
        );
        assert_eq!(written.header("x-ms-file-last-write-time"), last_write);
    }
    expect_error(
        server.file(
            "PUT",
            &format!("{path}?comp=range&{sas}"),
            &[
                ("x-ms-range", "bytes=0-3"),
                ("x-ms-write", "update"),
                ("x-ms-file-last-write-time", "later"),
            ],
            b"data",
        ),
        400,
        "InvalidHeaderValue",
    );
}

#[test]
fn smb_timestamps_keep_100_nanosecond_precision() {
    let server = Server::start(None);
    let sas = file_sas();
    expect(
        server.file(
            "PUT",
            &format!("/{ACCOUNT}/stamps?restype=share&{sas}"),
            &[],
            b"",
        ),
        201,
    );
    let path = format!("/{ACCOUNT}/stamps/f.txt");
    // AzCopy creates a file with the epoch as its write time, uploads, then sets the
    // source's NTFS timestamp, and `sync` re-sends any file whose source time is newer.
    expect(
        server.file(
            "PUT",
            &format!("{path}?{sas}"),
            &[
                ("x-ms-type", "file"),
                ("x-ms-content-length", "0"),
                ("x-ms-file-creation-time", "2026-11-25T09:36:06.2670280Z"),
                ("x-ms-file-last-write-time", "1970-01-01T00:00:00.0000000Z"),
            ],
            b"",
        ),
        201,
    );
    expect(
        server.file(
            "PUT",
            &format!("{path}?comp=properties&{sas}"),
            &[
                ("x-ms-file-last-write-time", "2026-11-25T09:42:48.4240173Z"),
                ("x-ms-file-change-time", "2026-11-25T09:42:49.0000001Z"),
            ],
            b"",
        ),
        200,
    );
    let head = expect(server.file("HEAD", &format!("{path}?{sas}"), &[], b""), 200);
    assert_eq!(
        head.header("x-ms-file-creation-time"),
        "2026-11-25T09:36:06.2670280Z"
    );
    assert_eq!(
        head.header("x-ms-file-last-write-time"),
        "2026-11-25T09:42:48.4240173Z"
    );
    assert_eq!(
        head.header("x-ms-file-change-time"),
        "2026-11-25T09:42:49.0000001Z"
    );
    let listing = expect(
        server.file(
            "GET",
            &format!("/{ACCOUNT}/stamps?restype=directory&comp=list&include=Timestamps&{sas}"),
            &[],
            b"",
        ),
        200,
    );
    assert!(
        String::from_utf8(listing.body)
            .unwrap()
            .contains("<LastWriteTime>2026-11-25T09:42:48.4240173Z</LastWriteTime>")
    );
}

#[test]
fn put_range_from_url_copies_a_source_range_within_the_account() {
    let server = Server::start(None);
    let sas = file_sas();
    for share in ["src", "dst"] {
        expect(
            server.file(
                "PUT",
                &format!("/{ACCOUNT}/{share}?restype=share&{sas}"),
                &[],
                b"",
            ),
            201,
        );
    }
    let create = |share: &str, length: &str| {
        expect(
            server.file(
                "PUT",
                &format!("/{ACCOUNT}/{share}/dir%2Fa.bin?{sas}"),
                &[("x-ms-type", "file"), ("x-ms-content-length", length)],
                b"",
            ),
            201,
        );
    };
    expect(
        server.file(
            "PUT",
            &format!("/{ACCOUNT}/src/dir?restype=directory&{sas}"),
            &[],
            b"",
        ),
        201,
    );
    expect(
        server.file(
            "PUT",
            &format!("/{ACCOUNT}/dst/dir?restype=directory&{sas}"),
            &[],
            b"",
        ),
        201,
    );
    create("src", "8");
    create("dst", "4");
    expect(
        server.file(
            "PUT",
            &format!("/{ACCOUNT}/src/dir/a.bin?comp=range&{sas}"),
            &[("x-ms-range", "bytes=0-7"), ("x-ms-write", "update")],
            b"abcdefgh",
        ),
        201,
    );
    let source = format!("{}/{ACCOUNT}/src/dir/a.bin?{sas}", server.file);
    let destination = format!("/{ACCOUNT}/dst/dir/a.bin?comp=range&{sas}");
    let copy = |range: &str, source: &str| {
        server.file(
            "PUT",
            &destination,
            &[
                ("x-ms-range", "bytes=0-3"),
                ("x-ms-source-range", range),
                ("x-ms-copy-source", source),
                ("x-ms-write", "update"),
                ("x-ms-file-last-write-time", "Preserve"),
            ],
            b"",
        )
    };
    expect_error(copy("bytes=2-4", &source), 400, "InvalidHeaderValue");
    expect_error(copy("bytes=6-9", &source), 416, "InvalidRange");
    let missing = source.replace("a.bin", "missing.bin");
    expect_error(copy("bytes=2-5", &missing), 404, "ResourceNotFound");
    expect(copy("bytes=2-5", &source), 201);
    let read = expect(
        server.file("GET", &format!("/{ACCOUNT}/dst/dir/a.bin?{sas}"), &[], b""),
        200,
    );
    assert_eq!(read.body, b"cdef");
}
