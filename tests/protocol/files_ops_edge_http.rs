//! FileREST error and boundary paths of the operation dispatcher that the lifecycle suites do
//! not reach: bad header values, snapshot-and-metadata combinations, lease timing limits,
//! rename and copy source checks, handle operations and oversized XML bodies.

use crate::common::{
    http::{self, Reply},
    server,
    signing::{KeyScheme, SharedKey},
};
use reqwest::{Method, Url, blocking::Client};
use std::{
    io::{Read as _, Write as _},
    net::TcpStream,
    process::Stdio,
    time::{Duration, SystemTime},
};

const ACCOUNT: &str = "testaccount";
const VERSION: &str = "2023-11-03";
const NFS_VERSION: &str = "2025-07-05";
const KEY: [u8; 32] = [41; 32];

struct Emulator {
    _child: server::Process,
    base: String,
    client: Client,
}

impl Emulator {
    fn start() -> Self {
        let mut command = server::serve(server::account(ACCOUNT, &KEY), Some("file"), None);
        command.arg("--skip-api-version-check");
        command.stderr(Stdio::null());
        let (child, listeners) = server::spawn(&mut command);
        Self {
            _child: child,
            base: listeners.url("file").into(),
            client: server::client(20),
        }
    }

    fn send_at(
        &self,
        version: &str,
        method: &str,
        target: &str,
        extra: &[(&str, &str)],
        body: &[u8],
    ) -> Reply {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let url = Url::parse(&format!("{}{target}", self.base)).unwrap();
        let length = (method == Method::PUT).then_some(body.len());
        let headers = SharedKey(ACCOUNT, &KEY)
            .at(version, SystemTime::now())
            .headers(KeyScheme::Full, method.as_str(), &url, extra, length);
        http::request(&self.client, method, url, headers, length.map(|_| body))
            .send()
            .expect("HTTP request completed")
            .into()
    }

    fn send(&self, method: &str, target: &str, extra: &[(&str, &str)], body: &[u8]) -> Reply {
        self.send_at(VERSION, method, target, extra, body)
    }

    fn share(&self, name: &str) {
        let created = self.send("PUT", &format!("/{ACCOUNT}/{name}?restype=share"), &[], b"");
        assert_eq!(created.status, 201, "{}", created.text());
    }

    fn file(&self, share: &str, name: &str, content: &[u8]) {
        let target = format!("/{ACCOUNT}/{share}/{name}");
        let length = content.len().to_string();
        let created = self.send(
            "PUT",
            &target,
            &[("x-ms-type", "file"), ("x-ms-content-length", &length)],
            b"",
        );
        assert_eq!(created.status, 201, "{}", created.text());
        if !content.is_empty() {
            let range = format!("bytes=0-{}", content.len() - 1);
            let written = self.send(
                "PUT",
                &format!("{target}?comp=range"),
                &[("x-ms-write", "update"), ("x-ms-range", &range)],
                content,
            );
            assert_eq!(written.status, 201, "{}", written.text());
        }
    }

    /// Sends only the signed HTTP/1.1 headers declaring `content_length` body bytes and
    /// reads the early refusal. The server rejects an oversized XML body before reading it,
    /// so writing >1 MiB through `reqwest` races the closing socket (`ECONNRESET` on macOS).
    fn send_headers_only(&self, method: &str, target: &str, content_length: usize) -> String {
        let url = Url::parse(&format!("{}{target}", self.base)).unwrap();
        let headers = SharedKey(ACCOUNT, &KEY)
            .at(VERSION, SystemTime::now())
            .headers(KeyScheme::Full, method, &url, &[], Some(content_length));
        let authority = self.base.trim_start_matches("http://");
        let mut raw = format!("{method} {target} HTTP/1.1\r\nhost: {authority}\r\n");
        for (name, value) in headers {
            if !name.eq_ignore_ascii_case("content-length") {
                raw.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        raw.push_str(&format!(
            "content-length: {content_length}\r\nconnection: close\r\n\r\n"
        ));
        let mut stream = TcpStream::connect(authority).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        response
    }

    fn url(&self, share: &str, name: &str) -> String {
        format!("{}/{ACCOUNT}/{share}/{name}", self.base)
    }
}

fn expect_error(reply: &Reply, status: u16, code: &str) {
    assert_eq!(reply.status, status, "{}", reply.text());
    assert_eq!(reply.header("x-ms-error-code"), code, "{}", reply.text());
}

#[test]
fn delete_share_accepts_the_snapshot_policies_and_refuses_unknown_ones() {
    let server = Emulator::start();
    server.share("sss");
    let target = format!("/{ACCOUNT}/sss?restype=share");
    let snapshot = server.send("PUT", &format!("{target}&comp=snapshot"), &[], b"");
    assert_eq!(snapshot.status, 201);
    expect_error(
        &server.send(
            "DELETE",
            &target,
            &[("x-ms-delete-snapshots", "bogus")],
            b"",
        ),
        400,
        "InvalidHeaderValue",
    );
    expect_error(
        &server.send("DELETE", &target, &[], b""),
        409,
        "ShareHasSnapshots",
    );
    let deleted = server.send(
        "DELETE",
        &target,
        &[("x-ms-delete-snapshots", "include-leased")],
        b"",
    );
    assert_eq!(deleted.status, 202, "{}", deleted.text());
}

#[test]
fn a_share_snapshot_keeps_the_metadata_it_was_given() {
    let server = Emulator::start();
    server.share("sss");
    let target = format!("/{ACCOUNT}/sss?restype=share");
    let snapshot = server.send(
        "PUT",
        &format!("{target}&comp=snapshot"),
        &[("x-ms-meta-owner", "tests")],
        b"",
    );
    assert_eq!(snapshot.status, 201, "{}", snapshot.text());
    let taken = snapshot.header("x-ms-snapshot").to_owned();
    let read = server.send(
        "GET",
        &format!("{target}&comp=metadata&sharesnapshot={taken}"),
        &[],
        b"",
    );
    assert_eq!(read.status, 200, "{}", read.text());
    assert_eq!(read.header("x-ms-meta-owner"), "tests");
}

#[test]
fn abort_copy_needs_the_abort_action_and_a_copy_id() {
    let server = Emulator::start();
    server.share("sss");
    server.file("sss", "f.txt", b"data");
    let target = format!("/{ACCOUNT}/sss/f.txt?comp=copy");
    expect_error(
        &server.send("PUT", &format!("{target}&copyid=x"), &[], b""),
        400,
        "InvalidHeaderValue",
    );
    expect_error(
        &server.send("PUT", &target, &[("x-ms-copy-action", "abort")], b""),
        400,
        "InvalidQueryParameterValue",
    );
    expect_error(
        &server.send(
            "PUT",
            &format!("{target}&copyid=missing"),
            &[("x-ms-copy-action", "abort")],
            b"",
        ),
        409,
        "NoPendingCopyOperation",
    );
}

#[test]
fn xml_bodies_over_a_mebibyte_are_refused_before_they_are_read() {
    let server = Emulator::start();
    server.share("sss");
    let target = format!("/{ACCOUNT}/sss?restype=share&comp=acl");
    let refusal = server.send_headers_only("PUT", &target, 1024 * 1024 + 1);
    assert!(refusal.starts_with("HTTP/1.1 413"), "{refusal}");
    assert!(
        refusal
            .lines()
            .any(|line| line.eq_ignore_ascii_case("x-ms-error-code: RequestBodyTooLarge")),
        "{refusal}"
    );
    assert!(
        refusal.contains("<Code>RequestBodyTooLarge</Code>"),
        "{refusal}"
    );
    // The refusal is per request: the server still answers normally afterwards.
    let ok = server.send("GET", &target, &[], b"");
    assert_eq!(ok.status, 200, "{}", ok.text());
}

#[test]
fn lease_requests_validate_their_durations_periods_and_actions() {
    let server = Emulator::start();
    server.share("sss");
    server.file("sss", "f.txt", b"data");
    let lease = |headers: &[(&str, &str)]| {
        server.send(
            "PUT",
            &format!("/{ACCOUNT}/sss/f.txt?comp=lease"),
            headers,
            b"",
        )
    };
    expect_error(
        &lease(&[
            ("x-ms-lease-action", "acquire"),
            ("x-ms-lease-duration", "soon"),
        ]),
        400,
        "InvalidHeaderValue",
    );
    expect_error(
        &lease(&[("x-ms-lease-action", "acquire")]),
        400,
        "MissingRequiredHeader",
    );
    expect_error(
        &lease(&[("x-ms-lease-action", "bogus")]),
        400,
        "InvalidHeaderValue",
    );
    expect_error(
        &lease(&[("x-ms-lease-action", "renew")]),
        400,
        "MissingRequiredHeader",
    );
    expect_error(
        &lease(&[
            ("x-ms-lease-action", "break"),
            ("x-ms-lease-break-period", "61"),
        ]),
        400,
        "InvalidHeaderValue",
    );
    expect_error(
        &lease(&[
            ("x-ms-lease-action", "break"),
            ("x-ms-lease-break-period", "abc"),
        ]),
        400,
        "InvalidHeaderValue",
    );
}

#[test]
fn a_content_md5_range_read_needs_a_range() {
    let server = Emulator::start();
    server.share("sss");
    server.file("sss", "f.txt", b"data");
    expect_error(
        &server.send(
            "GET",
            &format!("/{ACCOUNT}/sss/f.txt"),
            &[("x-ms-range-get-content-md5", "true")],
            b"",
        ),
        400,
        "InvalidHeaderValue",
    );
    let ranged = server.send(
        "GET",
        &format!("/{ACCOUNT}/sss/f.txt"),
        &[
            ("x-ms-range-get-content-md5", "true"),
            ("x-ms-range", "bytes=0-3"),
        ],
        b"",
    );
    assert_eq!(ranged.status, 206, "{}", ranged.text());
    assert!(ranged.headers.contains_key("content-md5"));
}

#[test]
fn a_rename_checks_its_source_snapshot_and_flag_combinations() {
    let server = Emulator::start();
    server.share("sss");
    server.share("ttt");
    server.file("sss", "src.txt", b"data");
    let target = |query: &str| format!("/{ACCOUNT}/sss/dst.txt?comp=rename{query}");
    let rename =
        |query: &str, headers: &[(&str, &str)]| server.send("PUT", &target(query), headers, b"");
    let source = server.url("sss", "src.txt");
    expect_error(
        &rename(
            "",
            &[(
                "x-ms-file-rename-source",
                &format!("{source}?sharesnapshot=2020-01-01T00:00:00.0000000Z"),
            )],
        ),
        400,
        "InvalidQueryParameterValue",
    );
    expect_error(
        &rename(
            "&sharesnapshot=2020-01-01T00:00:00.0000000Z",
            &[("x-ms-file-rename-source", &source)],
        ),
        404,
        "ShareSnapshotNotFound",
    );
    expect_error(
        &rename(
            "",
            &[("x-ms-file-rename-source", &server.url("ttt", "src.txt"))],
        ),
        400,
        "RenameAcrossAccountsAndSharesNotSupported",
    );
    expect_error(
        &rename(
            "",
            &[
                ("x-ms-file-rename-source", &source),
                ("x-ms-file-rename-ignore-readonly", "true"),
            ],
        ),
        400,
        "InvalidHeaderValue",
    );
    expect_error(
        &rename(
            "",
            &[(
                "x-ms-file-rename-source",
                &format!("{}/{ACCOUNT}/sss/a%5Cb", server.base),
            )],
        ),
        400,
        "InvalidHeaderValue",
    );
    let renamed = rename(
        "",
        &[
            ("x-ms-file-rename-source", &source),
            ("x-ms-meta-kept", "yes"),
        ],
    );
    assert_eq!(renamed.status, 200, "{}", renamed.text());
    let props = server.send("HEAD", &format!("/{ACCOUNT}/sss/dst.txt"), &[], b"");
    assert_eq!(props.header("x-ms-meta-kept"), "yes");
}

#[test]
fn a_copy_source_must_be_a_url_or_an_absolute_path() {
    let server = Emulator::start();
    server.share("sss");
    expect_error(
        &server.send(
            "PUT",
            &format!("/{ACCOUNT}/sss/dst.txt"),
            &[("x-ms-copy-source", "not a url")],
            b"",
        ),
        400,
        "InvalidHeaderValue",
    );
    expect_error(
        &server.send(
            "PUT",
            &format!("/{ACCOUNT}/sss/dst.txt"),
            &[(
                "x-ms-copy-source",
                &format!("{}/{ACCOUNT}/Bad_Share/f.txt", server.base),
            )],
            b"",
        ),
        400,
        "InvalidHeaderValue",
    );
}

#[test]
fn handle_operations_on_files_and_directories_find_nothing_to_close() {
    let server = Emulator::start();
    server.share("sss");
    server.file("sss", "f.txt", b"data");
    let made = server.send(
        "PUT",
        &format!("/{ACCOUNT}/sss/d?restype=directory"),
        &[],
        b"",
    );
    assert_eq!(made.status, 201);
    for target in [
        format!("/{ACCOUNT}/sss/d?comp=listhandles&restype=directory"),
        format!("/{ACCOUNT}/sss/d?comp=listhandles"),
        format!("/{ACCOUNT}/sss/f.txt?comp=listhandles"),
    ] {
        let listed = server.send("GET", &target, &[], b"");
        assert_eq!(listed.status, 200, "{target}: {}", listed.text());
        assert!(listed.text().contains("<EnumerationResults"), "{target}");
    }
    for target in [
        format!("/{ACCOUNT}/sss/d?comp=forceclosehandles&restype=directory"),
        format!("/{ACCOUNT}/sss/d?comp=forceclosehandles"),
        format!("/{ACCOUNT}/sss/f.txt?comp=forceclosehandles"),
    ] {
        expect_error(
            &server.send("PUT", &target, &[], b""),
            400,
            "MissingRequiredHeader",
        );
        let closed = server.send("PUT", &target, &[("x-ms-handle-id", "*")], b"");
        assert_eq!(closed.status, 200, "{target}: {}", closed.text());
        assert_eq!(closed.header("x-ms-number-of-handles-closed"), "0");
    }
}

#[test]
fn a_hard_link_target_must_name_a_file_of_the_same_share() {
    let server = Emulator::start();
    let created = server.send_at(
        NFS_VERSION,
        "PUT",
        &format!("/{ACCOUNT}/nnn?restype=share"),
        &[
            ("x-ms-enabled-protocols", "NFS"),
            ("x-ms-share-quota", "100"),
        ],
        b"",
    );
    assert_eq!(created.status, 201, "{}", created.text());
    let at = |method: &str, target: &str, headers: &[(&str, &str)]| {
        server.send_at(NFS_VERSION, method, target, headers, b"")
    };
    let made = at(
        "PUT",
        &format!("/{ACCOUNT}/nnn/orig.txt"),
        &[("x-ms-type", "file"), ("x-ms-content-length", "0")],
    );
    assert_eq!(made.status, 201, "{}", made.text());
    let link = |value: &str| {
        at(
            "PUT",
            &format!("/{ACCOUNT}/nnn/link.txt?restype=hardlink"),
            &[("x-ms-type", "file"), ("x-ms-file-target-file", value)],
        )
    };
    expect_error(&link(""), 400, "InvalidHeaderValue");
    expect_error(&link(&"a".repeat(2049)), 400, "InvalidHeaderValue");
    expect_error(
        &link(&format!("{}/{ACCOUNT}/other/orig.txt", server.base)),
        400,
        "InvalidHeaderValue",
    );
    expect_error(&link("bad\\name"), 400, "InvalidHeaderValue");
    let ok = link(&format!("{}/{ACCOUNT}/nnn/orig.txt", server.base));
    assert_eq!(ok.status, 201, "{}", ok.text());
}
