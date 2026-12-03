//! FileREST HTTP protocol tests against the real binary.

mod common;

use crate::common::{
    clients::{ACCOUNT, KEY, Node, VERSION},
    http::Reply,
    sas, server,
    signing::SharedKey,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use crc::{CRC_64_NVME, Crc};
use md5::{Digest as _, Md5};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Method, Url};
use std::{
    collections::BTreeMap,
    io::Write as _,
    net::TcpStream,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, SystemTime},
};

#[path = "files_http/auth_edges.rs"]
mod auth_edges;
#[path = "files_http/header_contracts.rs"]
mod header_contracts;
#[path = "files_http/nfs_trailing_dots.rs"]
mod nfs_trailing_dots;
#[path = "files_http/range_allocation.rs"]
mod range_allocation;

const SDDL: &str = "O:SYG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;S-1-5-21-1-2-3-4)";
const POLICIES: &str = "<SignedIdentifiers><SignedIdentifier><Id>read-only</Id><AccessPolicy>\
    <Start>2020-01-01T00:00:00.0000000Z</Start><Expiry>2099-01-01T00:00:00.0000000Z</Expiry>\
    <Permission>rl</Permission></AccessPolicy></SignedIdentifier></SignedIdentifiers>";

struct Emulator(Node);

impl std::ops::Deref for Emulator {
    type Target = Node;

    fn deref(&self) -> &Node {
        &self.0
    }
}

impl Emulator {
    fn start(location: Option<&Path>, extra: &[&str]) -> Self {
        let mut command = server::serve(server::account(ACCOUNT, &KEY), Some("file"), location);
        command.args(extra);
        command.stderr(Stdio::null());
        let node = Node::from_command(command, 20);
        assert_eq!(node.listeners[0], "file", "first listener");
        Self(node)
    }

    fn base(&self) -> &str {
        self.files_client().endpoint()
    }

    fn url(&self, target: &str) -> Url {
        self.files_client().url(target)
    }

    fn shutdown(&mut self) {
        if self.0.process.shutdown().expect("stop server").is_none() {
            self.crash();
        }
    }

    fn crash(&mut self) {
        self.0.process.crash();
    }

    fn send(&self, method: &str, target: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        self.files_client().send(method, target, headers, body)
    }

    fn send_signed(
        &self,
        method: &str,
        target: &str,
        extra: &[(&str, &str)],
        body: &[u8],
        key: &[u8],
        lite: bool,
    ) -> Reply {
        self.files_client()
            .send_signed(method, target, extra, body, key, lite)
    }

    fn send_raw(&self, method: &str, target: &str, headers: &[(&str, &str)]) -> Reply {
        self.files_client().send_raw(method, target, headers)
    }

    fn dispatch(
        &self,
        method: Method,
        url: Url,
        headers: BTreeMap<String, String>,
        body: Option<&[u8]>,
    ) -> Reply {
        self.files_client().dispatch(method, url, headers, body)
    }
}
fn share(emulator: &Emulator, name: &str) {
    emulator
        .send("PUT", &format!("/{ACCOUNT}/{name}?restype=share"), &[], b"")
        .expect(201);
}

fn directory(emulator: &Emulator, share: &str, path: &str) -> Reply {
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/{share}/{path}?restype=directory"),
            &[],
            b"",
        )
        .expect(201)
}

fn file(emulator: &Emulator, share: &str, path: &str, length: usize) -> Reply {
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/{share}/{path}"),
            &[
                ("x-ms-type", "file"),
                ("x-ms-content-length", &length.to_string()),
            ],
            b"",
        )
        .expect(201)
}

fn put(emulator: &Emulator, share: &str, path: &str, offset: usize, data: &[u8]) -> Reply {
    let range = format!("bytes={offset}-{}", offset + data.len() - 1);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/{share}/{path}?comp=range"),
            &[("x-ms-range", &range), ("x-ms-write", "update")],
            data,
        )
        .expect(201)
}

fn get(emulator: &Emulator, share: &str, path: &str, range: Option<&str>) -> Reply {
    let headers: Vec<(&str, &str)> = range
        .map(|range| ("x-ms-range", range))
        .into_iter()
        .collect();
    emulator.send("GET", &format!("/{ACCOUNT}/{share}/{path}"), &headers, b"")
}

fn pairs(reply: &Reply, tag: &str) -> Vec<String> {
    let text = reply.text();
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    text.split(&open)
        .skip(1)
        .map(|part| part.split(&close).next().unwrap().to_owned())
        .collect()
}

#[test]
fn share_lifecycle_properties_listing_acl_and_stats() {
    let emulator = Emulator::start(None, &[]);
    let create = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/alpha?restype=share"),
            &[
                ("x-ms-share-quota", "7"),
                ("x-ms-meta-owner", "ada"),
                ("x-ms-access-tier", "Hot"),
            ],
            b"",
        )
        .expect(201);
    assert!(create.header("etag").starts_with("\"0x"));
    assert!(create.headers.contains_key("last-modified"));
    emulator
        .send("PUT", &format!("/{ACCOUNT}/alpha?restype=share"), &[], b"")
        .expect_error(409, "ShareAlreadyExists");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/Bad_Name?restype=share"),
            &[],
            b"",
        )
        .expect_error(400, "InvalidResourceName");

    let props = emulator
        .send("HEAD", &format!("/{ACCOUNT}/alpha?restype=share"), &[], b"")
        .expect(200);
    assert_eq!(props.header("x-ms-share-quota"), "7");
    assert_eq!(props.header("x-ms-meta-owner"), "ada");
    assert_eq!(props.header("x-ms-access-tier"), "Hot");
    assert_eq!(props.header("x-ms-lease-state"), "available");
    assert_eq!(props.header("x-ms-lease-status"), "unlocked");

    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/alpha?restype=share&comp=properties"),
            &[("x-ms-share-quota", "9")],
            b"",
        )
        .expect(200);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/alpha?restype=share&comp=properties"),
            &[("x-ms-share-quota", "0")],
            b"",
        )
        .expect_error(400, "InvalidHeaderValue");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/alpha?restype=share&comp=metadata"),
            &[("x-ms-meta-stage", "two")],
            b"",
        )
        .expect(200);
    let props = emulator
        .send("GET", &format!("/{ACCOUNT}/alpha?restype=share"), &[], b"")
        .expect(200);
    assert_eq!(props.header("x-ms-share-quota"), "9");
    assert_eq!(props.header("x-ms-meta-stage"), "two");
    assert!(!props.headers.contains_key("x-ms-meta-owner"));
    emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/missing?restype=share"),
            &[],
            b"",
        )
        .expect_error(404, "ShareNotFound");

    share(&emulator, "beta");
    share(&emulator, "gamma");
    let first = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}?comp=list&maxresults=2"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(pairs(&first, "Name"), ["alpha", "beta"]);
    let marker = pairs(&first, "NextMarker").remove(0);
    assert!(!marker.is_empty());
    let second = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}?comp=list&maxresults=2&marker={marker}"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(pairs(&second, "Name"), ["gamma"]);
    assert!(second.text().contains("<NextMarker></NextMarker>"));
    let filtered = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}?comp=list&prefix=al&include=metadata"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(pairs(&filtered, "Name"), ["alpha"]);
    assert!(
        filtered
            .text()
            .contains("<Metadata><stage>two</stage></Metadata>")
    );
    assert!(filtered.text().contains("<Quota>9</Quota>"));
    emulator
        .send("GET", &format!("/{ACCOUNT}?comp=list&marker=!!"), &[], b"")
        .expect_error(400, "InvalidContinuationToken");

    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/alpha?restype=share&comp=acl"),
            &[],
            POLICIES.as_bytes(),
        )
        .expect(200);
    let acl = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/alpha?restype=share&comp=acl"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(pairs(&acl, "Id"), ["read-only"]);
    assert_eq!(pairs(&acl, "Permission"), ["rl"]);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/alpha?restype=share&comp=acl"),
            &[],
            b"<SignedIdentifiers><Bogus/></SignedIdentifiers>",
        )
        .expect_error(400, "InvalidXmlDocument");

    let stats = |expected: &str| {
        let reply = emulator
            .send(
                "GET",
                &format!("/{ACCOUNT}/alpha?restype=share&comp=stats"),
                &[],
                b"",
            )
            .expect(200);
        assert_eq!(pairs(&reply, "ShareUsageBytes"), [expected]);
    };
    stats("0");
    file(&emulator, "alpha", "f.bin", 100);
    put(&emulator, "alpha", "f.bin", 10, b"12345");
    stats("5");

    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/alpha?restype=share"),
            &[],
            b"",
        )
        .expect(202);
    emulator
        .send("HEAD", &format!("/{ACCOUNT}/alpha?restype=share"), &[], b"")
        .expect_error(404, "ShareNotFound");
}

#[test]
fn directories_files_properties_listing_and_errors() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "docs");
    let created = directory(&emulator, "docs", "Reports");
    assert_eq!(created.header("x-ms-file-attributes"), "Directory");
    assert!(created.header("x-ms-file-permission-key").ends_with("*1"));
    assert!(created.headers.contains_key("x-ms-file-id"));
    assert!(created.header("x-ms-file-creation-time").ends_with("0000Z"));
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports?restype=directory"),
            &[],
            b"",
        )
        .expect_error(409, "ResourceAlreadyExists");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/missing/child?restype=directory"),
            &[],
            b"",
        )
        .expect_error(404, "ParentNotFound");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/bad%3Aname?restype=directory"),
            &[],
            b"",
        )
        .expect_error(400, "InvalidResourceName");
    directory(&emulator, "docs", "REPORTS/2026");

    let create = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/Q1.TXT"),
            &[
                ("x-ms-type", "file"),
                ("x-ms-content-length", "20"),
                ("x-ms-content-type", "text/plain"),
                ("x-ms-content-language", "en"),
                ("x-ms-cache-control", "no-cache"),
                ("x-ms-meta-source", "test"),
                ("x-ms-file-attributes", "ReadOnly|Archive"),
                ("x-ms-file-creation-time", "2020-02-03T04:05:06.0000000Z"),
                ("x-ms-file-last-write-time", "2021-02-03T04:05:06.0000000Z"),
            ],
            b"",
        )
        .expect(201);
    assert_eq!(
        create.header("x-ms-file-creation-time"),
        "2020-02-03T04:05:06.0000000Z"
    );
    assert_eq!(create.header("x-ms-file-attributes"), "ReadOnly|Archive");
    let parent = directory_id(&emulator, "docs", "reports");
    assert_eq!(create.header("x-ms-file-parent-id"), parent);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports"),
            &[("x-ms-type", "file"), ("x-ms-content-length", "1")],
            b"",
        )
        .expect_error(409, "ResourceTypeMismatch");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/other"),
            &[("x-ms-content-length", "1")],
            b"",
        )
        .expect_error(400, "MissingRequiredHeader");

    let head = emulator
        .send("HEAD", &format!("/{ACCOUNT}/docs/REPORTS/q1.txt"), &[], b"")
        .expect(200);
    assert_eq!(head.header("content-length"), "20");
    assert_eq!(head.header("content-type"), "text/plain");
    assert_eq!(head.header("content-language"), "en");
    assert_eq!(head.header("cache-control"), "no-cache");
    assert_eq!(head.header("x-ms-meta-source"), "test");
    assert_eq!(head.header("x-ms-type"), "File");
    assert_eq!(head.header("x-ms-lease-state"), "available");
    assert!(head.body.is_empty());

    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/Q1.TXT?comp=range"),
            &[("x-ms-range", "bytes=0-4"), ("x-ms-write", "update")],
            b"12345",
        )
        .expect_error(409, "ReadOnlyAttribute");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/Q1.TXT?comp=properties"),
            &[("x-ms-file-attributes", "None")],
            b"",
        )
        .expect(200);
    let md5 = STANDARD.encode(Md5::digest(b"hello world"));
    let written = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/Q1.TXT?comp=range"),
            &[
                ("x-ms-range", "bytes=4-14"),
                ("x-ms-write", "update"),
                ("content-md5", &md5),
            ],
            b"hello world",
        )
        .expect(201);
    assert_eq!(written.header("content-md5"), md5);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/Q1.TXT?comp=range"),
            &[
                ("x-ms-range", "bytes=0-4"),
                ("x-ms-write", "update"),
                ("content-md5", &md5),
            ],
            b"12345",
        )
        .expect_error(400, "Md5Mismatch");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/Q1.TXT?comp=range"),
            &[("x-ms-range", "bytes=18-22"), ("x-ms-write", "update")],
            b"12345",
        )
        .expect_error(416, "InvalidRange");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/Q1.TXT?comp=range"),
            &[("x-ms-range", "bytes=0-4"), ("x-ms-write", "update")],
            b"1234",
        )
        .expect_error(400, "InvalidHeaderValue");

    let full = get(&emulator, "docs", "reports/q1.txt", None).expect(200);
    let mut expected = vec![0; 4];
    expected.extend_from_slice(b"hello world");
    expected.extend_from_slice(&[0; 5]);
    assert_eq!(full.body, expected);
    let part = get(&emulator, "docs", "reports/q1.txt", Some("bytes=4-8")).expect(206);
    assert_eq!(part.body, b"hello");
    assert_eq!(part.header("content-range"), "bytes 4-8/20");
    let open_ended = get(&emulator, "docs", "reports/q1.txt", Some("bytes=15-")).expect(206);
    assert_eq!(open_ended.body, [0; 5]);
    get(&emulator, "docs", "reports/q1.txt", Some("bytes=20-30")).expect_error(416, "InvalidRange");
    let hashed = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/docs/reports/q1.txt"),
            &[
                ("x-ms-range", "bytes=4-14"),
                ("x-ms-range-get-content-md5", "true"),
            ],
            b"",
        )
        .expect(206);
    assert_eq!(hashed.header("content-md5"), md5);

    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/q1.txt?comp=properties"),
            &[
                ("x-ms-content-length", "8"),
                ("x-ms-content-type", "text/csv"),
            ],
            b"",
        )
        .expect(200);
    let resized = get(&emulator, "docs", "reports/q1.txt", None).expect(200);
    assert_eq!(resized.body, [&[0u8; 4][..], b"hell"].concat());
    assert_eq!(resized.header("content-type"), "text/csv");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports/q1.txt?comp=metadata"),
            &[("x-ms-meta-reviewed", "yes")],
            b"",
        )
        .expect(200);
    let metadata = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/docs/reports/q1.txt?comp=metadata"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(metadata.header("x-ms-meta-reviewed"), "yes");
    assert!(!metadata.headers.contains_key("x-ms-meta-source"));

    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/docs/reports?restype=directory"),
            &[],
            b"",
        )
        .expect_error(409, "DirectoryNotEmpty");
    emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/docs/reports/none.txt"),
            &[],
            b"",
        )
        .expect_error(404, "ResourceNotFound");
    emulator
        .send("GET", &format!("/{ACCOUNT}/docs/nodir/none.txt"), &[], b"")
        .expect_error(404, "ParentNotFound");
    emulator
        .send("GET", &format!("/{ACCOUNT}/nosuch/f"), &[], b"")
        .expect_error(404, "ShareNotFound");

    for name in ["b.txt", "A.txt", "c.txt"] {
        file(&emulator, "docs", &format!("reports/{name}"), 1);
    }
    let all = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/docs/Reports?restype=directory&comp=list"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(
        pairs(&all, "Name"),
        ["2026", "A.txt", "b.txt", "c.txt", "Q1.TXT"]
    );
    assert!(all.text().contains("DirectoryPath=\"Reports\""));
    // Azure lists `Name` before `FileId` (live recording, F-09).
    assert!(all.text().contains("<Directory><Name>"));
    let first = emulator.send(
            "GET",
            &format!("/{ACCOUNT}/docs/reports?restype=directory&comp=list&maxresults=2&include=Timestamps,ETag,Attributes,PermissionKey"),
            &[],
            b"",
        ).expect(200);
    assert_eq!(pairs(&first, "Name"), ["2026", "A.txt"]);
    assert!(first.text().contains("<CreationTime>"));
    assert!(first.text().contains("<Attributes>Directory</Attributes>"));
    assert!(first.text().contains("<PermissionKey>"));
    let marker = pairs(&first, "NextMarker").remove(0);
    let rest = emulator
        .send(
            "GET",
            &format!(
                "/{ACCOUNT}/docs/reports?restype=directory&comp=list&maxresults=2&marker={marker}"
            ),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(pairs(&rest, "Name"), ["b.txt", "c.txt"]);
    let prefixed = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/docs/reports?restype=directory&comp=list&prefix=Q"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(pairs(&prefixed, "Name"), ["Q1.TXT"]);
    assert_eq!(pairs(&prefixed, "Content-Length"), ["8"]);

    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/docs/reports/q1.txt"),
            &[],
            b"",
        )
        .expect(202);
    emulator
        .send("HEAD", &format!("/{ACCOUNT}/docs/reports/q1.txt"), &[], b"")
        .expect_error(404, "ResourceNotFound");
    emulator
        .send("GET", &format!("/{ACCOUNT}/docs/reports/%00x"), &[], b"")
        .expect_error(400, "InvalidResourceName");
    let handles = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/docs/reports/a.txt?comp=listhandles"),
            &[],
            b"",
        )
        .expect(200);
    assert!(handles.text().contains("<Entries></Entries>"));
    let closed = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/docs/reports?restype=directory&comp=forceclosehandles"),
            &[("x-ms-handle-id", "*")],
            b"",
        )
        .expect(200);
    assert_eq!(closed.header("x-ms-number-of-handles-closed"), "0");
}

fn directory_id(emulator: &Emulator, share: &str, path: &str) -> String {
    emulator
        .send(
            "HEAD",
            &format!("/{ACCOUNT}/{share}/{path}?restype=directory"),
            &[],
            b"",
        )
        .header("x-ms-file-id")
        .to_owned()
}

#[test]
fn clear_range_list_ranges_and_snapshot_diffs() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "snap");
    file(&emulator, "snap", "data.bin", 4096);
    put(&emulator, "snap", "data.bin", 0, &[1; 512]);
    put(&emulator, "snap", "data.bin", 512, &[2; 512]);
    put(&emulator, "snap", "data.bin", 2048, &[3; 100]);
    let ranges = |target: &str| {
        let reply = emulator.send("GET", target, &[], b"").expect(200);
        (pairs(&reply, "Start"), pairs(&reply, "End"), reply)
    };
    let (starts, ends, reply) = ranges(&format!("/{ACCOUNT}/snap/data.bin?comp=rangelist"));
    assert_eq!(
        (starts, ends),
        (
            vec!["0".into(), "2048".into()],
            vec!["1023".into(), "2559".into()]
        )
    );
    assert_eq!(reply.header("x-ms-content-length"), "4096");
    let (starts, _, _) = ranges(&format!("/{ACCOUNT}/snap/data.bin?comp=rangelist"));
    assert_eq!(starts.len(), 2);

    let windowed = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/snap/data.bin?comp=rangelist"),
            &[("x-ms-range", "bytes=512-2063")],
            b"",
        )
        .expect(200);
    assert_eq!(pairs(&windowed, "Start"), ["512", "2048"]);
    assert_eq!(pairs(&windowed, "End"), ["1023", "2063"]);

    let snapshot = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/snap?restype=share&comp=snapshot"),
            &[],
            b"",
        )
        .expect(201);
    let id = snapshot.header("x-ms-snapshot").to_owned();
    assert!(id.ends_with("0000Z"));
    put(&emulator, "snap", "data.bin", 256, &[9; 100]);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/snap/data.bin?comp=range"),
            &[("x-ms-range", "bytes=2048-2559"), ("x-ms-write", "clear")],
            b"",
        )
        .expect(201);
    let (starts, ends, _) = ranges(&format!("/{ACCOUNT}/snap/data.bin?comp=rangelist"));
    assert_eq!((starts, ends), (vec!["0".into()], vec!["1023".into()]));

    let old = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/snap/data.bin?sharesnapshot={id}"),
            &[("x-ms-range", "bytes=256-355")],
            b"",
        )
        .expect(206);
    assert_eq!(old.body, [1; 100]);
    let diff = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/snap/data.bin?comp=rangelist&prevsharesnapshot={id}"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(pairs(&diff, "Start"), ["256", "2048"]);
    assert_eq!(pairs(&diff, "End"), ["355", "2147"]);
    assert!(
        diff.text()
            .contains("<ClearRange><Start>2048</Start><End>2147</End></ClearRange>")
    );

    emulator.send(
            "GET",
            &format!("/{ACCOUNT}/snap/data.bin?comp=rangelist&prevsharesnapshot=2001-01-01T00:00:00.0000000Z"),
            &[],
            b"",
        ).expect_error(409, "PreviousSnapshotNotFound");
    emulator
        .send(
            "GET",
            &format!(
                "/{ACCOUNT}/snap/data.bin?comp=rangelist&sharesnapshot={id}&prevsharesnapshot={id}"
            ),
            &[],
            b"",
        )
        .expect_error(400, "PreviousSnapshotCannotBeNewer");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/snap/data.bin?sharesnapshot={id}&comp=range"),
            &[("x-ms-range", "bytes=0-0"), ("x-ms-write", "update")],
            b"x",
        )
        .expect_error(400, "ShareSnapshotOperationNotSupported");
    emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/snap/data.bin?sharesnapshot=2001-01-01T00:00:00.0000000Z"),
            &[],
            b"",
        )
        .expect_error(404, "ShareSnapshotNotFound");

    let listing = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}?comp=list&include=snapshots"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(pairs(&listing, "Snapshot"), std::slice::from_ref(&id));
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/snap?restype=share"),
            &[],
            b"",
        )
        .expect_error(409, "ShareHasSnapshots");
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/snap?restype=share&sharesnapshot={id}"),
            &[],
            b"",
        )
        .expect(202);
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/snap?restype=share"),
            &[],
            b"",
        )
        .expect(202);
}

#[test]
fn rename_and_copy_sources_may_encode_separators_but_never_double_decode() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "enc");
    directory(&emulator, "enc", "d");
    file(&emulator, "enc", "d/a.txt", 5);
    put(&emulator, "enc", "d/a.txt", 0, b"hello");
    file(&emulator, "enc", "d/p%252Fq", 3);
    let base = &emulator.base();
    let encoded = [
        format!("{base}/{ACCOUNT}/enc/d%2Fa.txt"),
        format!("{base}/{ACCOUNT}/enc/d%2fa.txt"),
        format!("{base}/{ACCOUNT}%2Fenc%2Fd%2Fa.txt"),
        format!("/{ACCOUNT}/enc/d%2Fa.txt"),
    ];
    for (index, source) in encoded.iter().enumerate() {
        let copy = emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/enc/d/copy{index}.txt"),
            &[("x-ms-copy-source", source)],
            b"",
        );
        copy.expect(202);
        assert_eq!(
            get(&emulator, "enc", &format!("d/copy{index}.txt"), None).body,
            b"hello"
        );
    }
    for (index, source) in encoded.iter().enumerate() {
        file(&emulator, "enc", &format!("d/mv{index}.txt"), 1);
        let renamed = emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/enc/d/moved{index}.txt?comp=rename"),
            &[(
                "x-ms-file-rename-source",
                &source.replace("a.txt", &format!("mv{index}.txt")),
            )],
            b"",
        );
        // Azure takes only the URL of a rename source; the bare path is 400 (live, F-06).
        if source.starts_with('/') {
            renamed.expect_error(400, "InvalidHeaderValue");
        } else {
            renamed.expect(200);
        }
    }
    // `%252F` is a name holding the text `%2F`, not a separator and not decoded twice.
    let literal = format!("{base}/{ACCOUNT}/enc/d/p%252Fq");
    let copied = emulator.send(
        "PUT",
        &format!("/{ACCOUNT}/enc/d/literal-copy"),
        &[("x-ms-copy-source", &literal)],
        b"",
    );
    copied.expect(202);
    let wrong = format!("{base}/{ACCOUNT}/enc/d%252Fa.txt");
    let missing = emulator.send(
        "PUT",
        &format!("/{ACCOUNT}/enc/d/none"),
        &[("x-ms-copy-source", &wrong)],
        b"",
    );
    assert_ne!(
        missing.status, 202,
        "a doubly encoded separator is not a separator"
    );
    for bad in ["d%2F..%2Fd%2Fa.txt", "d%2F%00a.txt"] {
        let refused = emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/enc/d/bad"),
            &[("x-ms-copy-source", &format!("{base}/{ACCOUNT}/enc/{bad}"))],
            b"",
        );
        refused.expect_error(400, "InvalidHeaderValue");
    }
}

#[test]
fn rename_and_copy_move_content_without_changing_it() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "move");
    directory(&emulator, "move", "src");
    directory(&emulator, "move", "src/inner");
    file(&emulator, "move", "src/inner/a.txt", 5);
    put(&emulator, "move", "src/inner/a.txt", 0, b"hello");
    file(&emulator, "move", "keep.txt", 3);
    let source = |path: &str| format!("{}/{ACCOUNT}/move/{path}", emulator.base());

    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/move/src/inner/sub?restype=directory&comp=rename"),
            &[("x-ms-file-rename-source", &source("src/inner"))],
            b"",
        )
        .expect_error(409, "RenameCycle");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/move/keep.txt?comp=rename"),
            &[("x-ms-file-rename-source", &source("src/inner/a.txt"))],
            b"",
        )
        .expect_error(409, "ResourceAlreadyExists");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/move/keep.txt?comp=rename"),
            &[
                (
                    "x-ms-file-rename-source",
                    &format!("{}/{ACCOUNT}/other/x", emulator.base()),
                ),
                ("x-ms-file-rename-replace-if-exists", "true"),
            ],
            b"",
        )
        .expect_error(400, "RenameAcrossAccountsAndSharesNotSupported");
    let renamed = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/move/keep.txt?comp=rename"),
            &[
                ("x-ms-file-rename-source", &source("src/inner/a.txt")),
                ("x-ms-file-rename-replace-if-exists", "true"),
            ],
            b"",
        )
        .expect(200);
    assert!(renamed.headers.contains_key("etag"));
    assert_eq!(get(&emulator, "move", "keep.txt", None).body, b"hello");
    emulator
        .send(
            "HEAD",
            &format!("/{ACCOUNT}/move/src/inner/a.txt"),
            &[],
            b"",
        )
        .expect_error(404, "ResourceNotFound");

    file(&emulator, "move", "src/inner/b.txt", 3);
    put(&emulator, "move", "src/inner/b.txt", 0, b"abc");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/move/Archive?restype=directory&comp=rename"),
            &[("x-ms-file-rename-source", &source("SRC"))],
            b"",
        )
        .expect(200);
    assert_eq!(
        get(&emulator, "move", "archive/inner/b.txt", None).body,
        b"abc"
    );
    emulator
        .send(
            "HEAD",
            &format!("/{ACCOUNT}/move/src?restype=directory"),
            &[],
            b"",
        )
        .expect_error(404, "ResourceNotFound");

    let copy = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/move/archive/copy.txt"),
            &[
                ("x-ms-copy-source", &source("archive/inner/b.txt")),
                ("x-ms-meta-copied", "yes"),
            ],
            b"",
        )
        .expect(202);
    assert_eq!(copy.header("x-ms-copy-status"), "success");
    let copy_id = copy.header("x-ms-copy-id").to_owned();
    let props = emulator
        .send(
            "HEAD",
            &format!("/{ACCOUNT}/move/archive/copy.txt"),
            &[],
            b"",
        )
        .expect(200);
    assert_eq!(props.header("x-ms-copy-status"), "success");
    assert_eq!(props.header("x-ms-copy-id"), copy_id);
    assert_eq!(props.header("x-ms-copy-progress"), "3/3");
    assert_eq!(props.header("x-ms-meta-copied"), "yes");
    assert_eq!(
        get(&emulator, "move", "archive/copy.txt", None).body,
        b"abc"
    );
    put(&emulator, "move", "archive/inner/b.txt", 0, b"XYZ");
    assert_eq!(
        get(&emulator, "move", "archive/copy.txt", None).body,
        b"abc",
        "copies are independent afterwards"
    );
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/move/archive/copy.txt?comp=copy&copyid={copy_id}"),
            &[("x-ms-copy-action", "abort")],
            b"",
        )
        .expect_error(409, "NoPendingCopyOperation");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/move/archive/gone.txt"),
            &[("x-ms-copy-source", &source("archive/missing.txt"))],
            b"",
        )
        .expect_error(404, "ResourceNotFound");
}

#[test]
fn file_and_share_leases_follow_their_state_machines() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "locks");
    file(&emulator, "locks", "a.txt", 10);
    let lease = |target: &str, headers: &[(&str, &str)]| {
        emulator.send("PUT", &format!("/{ACCOUNT}/{target}"), headers, b"")
    };
    let id = "1f812371-a41d-49e6-b123-f4b542e851c5";
    let other = "2f812371-a41d-49e6-b123-f4b542e851c5";

    lease(
        "locks/a.txt?comp=lease",
        &[
            ("x-ms-lease-action", "acquire"),
            ("x-ms-lease-duration", "30"),
        ],
    )
    .expect_error(400, "InvalidHeaderValue");
    let acquired = lease(
        "locks/a.txt?comp=lease",
        &[
            ("x-ms-lease-action", "acquire"),
            ("x-ms-lease-duration", "-1"),
            ("x-ms-proposed-lease-id", id),
        ],
    )
    .expect(201);
    assert_eq!(acquired.header("x-ms-lease-id"), id);
    let head = emulator
        .send("HEAD", &format!("/{ACCOUNT}/locks/a.txt"), &[], b"")
        .expect(200);
    assert_eq!(head.header("x-ms-lease-state"), "leased");
    assert_eq!(head.header("x-ms-lease-status"), "locked");
    assert_eq!(head.header("x-ms-lease-duration"), "infinite");
    let write = |lease: Option<&str>| {
        let mut headers = vec![("x-ms-range", "bytes=0-0"), ("x-ms-write", "update")];
        if let Some(lease) = lease {
            headers.push(("x-ms-lease-id", lease));
        }
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/locks/a.txt?comp=range"),
            &headers,
            b"x",
        )
    };
    write(None).expect_error(412, "LeaseIdMissing");
    write(Some(other)).expect_error(412, "LeaseIdMismatchWithFileOperation");
    write(Some(id)).expect(201);
    emulator
        .send("DELETE", &format!("/{ACCOUNT}/locks/a.txt"), &[], b"")
        .expect_error(412, "LeaseIdMissing");
    lease(
        "locks/a.txt?comp=lease",
        &[
            ("x-ms-lease-action", "acquire"),
            ("x-ms-lease-duration", "-1"),
            ("x-ms-proposed-lease-id", other),
        ],
    )
    .expect_error(409, "LeaseAlreadyPresent");
    let changed = lease(
        "locks/a.txt?comp=lease",
        &[
            ("x-ms-lease-action", "change"),
            ("x-ms-lease-id", id),
            ("x-ms-proposed-lease-id", other),
        ],
    )
    .expect(200);
    assert_eq!(changed.header("x-ms-lease-id"), other);
    let broken = lease("locks/a.txt?comp=lease", &[("x-ms-lease-action", "break")]).expect(202);
    assert_eq!(broken.header("x-ms-lease-time"), "0");
    write(Some(other)).expect_error(412, "LeaseLostWithFileOperation");
    write(None).expect(201);
    lease(
        "locks/a.txt?comp=lease",
        &[("x-ms-lease-action", "release"), ("x-ms-lease-id", other)],
    )
    .expect_error(409, "LeaseNotPresentWithFileLeaseOperation");

    let share_lease = |headers: &[(&str, &str)]| lease("locks?restype=share&comp=lease", headers);
    let held = share_lease(&[
        ("x-ms-lease-action", "acquire"),
        ("x-ms-lease-duration", "60"),
        ("x-ms-proposed-lease-id", id),
    ])
    .expect(201);
    assert_eq!(held.header("x-ms-lease-id"), id);
    let props = emulator
        .send("HEAD", &format!("/{ACCOUNT}/locks?restype=share"), &[], b"")
        .expect(200);
    assert_eq!(props.header("x-ms-lease-state"), "leased");
    assert_eq!(props.header("x-ms-lease-duration"), "fixed");
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/locks?restype=share"),
            &[],
            b"",
        )
        .expect_error(412, "LeaseIdMissingWithFileShareOperation");
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/locks?restype=share"),
            &[("x-ms-lease-id", other)],
            b"",
        )
        .expect_error(412, "LeaseIdMismatchWithFileShareOperation");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/locks?restype=share&comp=metadata"),
            &[("x-ms-meta-a", "b")],
            b"",
        )
        .expect_error(412, "LeaseIdMissingWithFileShareOperation");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/locks?restype=share&comp=metadata"),
            &[("x-ms-meta-a", "b"), ("x-ms-lease-id", id)],
            b"",
        )
        .expect(200);
    share_lease(&[("x-ms-lease-action", "renew"), ("x-ms-lease-id", id)]).expect(200);
    let broken = share_lease(&[
        ("x-ms-lease-action", "break"),
        ("x-ms-lease-break-period", "30"),
    ])
    .expect(202);
    assert!(broken.header("x-ms-lease-time").parse::<u32>().unwrap() <= 30);
    let state = emulator
        .send("HEAD", &format!("/{ACCOUNT}/locks?restype=share"), &[], b"")
        .expect(200);
    assert_eq!(state.header("x-ms-lease-state"), "breaking");
    share_lease(&[("x-ms-lease-action", "renew"), ("x-ms-lease-id", id)])
        .expect_error(409, "LeaseIsBrokenAndCannotBeRenewed");
    share_lease(&[("x-ms-lease-action", "release"), ("x-ms-lease-id", id)]).expect(200);
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/locks?restype=share"),
            &[],
            b"",
        )
        .expect(202);
}

#[test]
fn permissions_are_stored_per_share_and_referenced_by_key() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "perm");
    let body = format!("{{\"permission\":\"{SDDL}\"}}");
    let created = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/perm?restype=share&comp=filepermission"),
            &[],
            body.as_bytes(),
        )
        .expect(201);
    let key = created.header("x-ms-file-permission-key").to_owned();
    let again = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/perm?restype=share&comp=filepermission"),
            &[],
            body.as_bytes(),
        )
        .expect(201);
    assert_eq!(
        again.header("x-ms-file-permission-key"),
        key,
        "the same descriptor reuses its key"
    );
    let fetched = emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/perm?restype=share&comp=filepermission"),
            &[("x-ms-file-permission-key", &key)],
            b"",
        )
        .expect(200);
    assert!(fetched.text().contains("S-1-5-21-1-2-3-4"));
    emulator
        .send(
            "GET",
            &format!("/{ACCOUNT}/perm?restype=share&comp=filepermission"),
            &[("x-ms-file-permission-key", "nope")],
            b"",
        )
        .expect_error(400, "FileInvalidPermissionKey");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/perm?restype=share&comp=filepermission"),
            &[],
            b"{\"permission\":\"junk\"}",
        )
        .expect_error(400, "FileInvalidPermission");
    let dir = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/perm/d?restype=directory"),
            &[("x-ms-file-permission-key", &key)],
            b"",
        )
        .expect(201);
    assert_eq!(dir.header("x-ms-file-permission-key"), key);
    let inherited = file(&emulator, "perm", "d/f.txt", 1);
    assert_eq!(
        inherited.header("x-ms-file-permission-key"),
        key,
        "new entries inherit by default"
    );
    let with_sddl = emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/perm/d/g.txt"),
            &[
                ("x-ms-type", "file"),
                ("x-ms-content-length", "1"),
                ("x-ms-file-permission", SDDL),
            ],
            b"",
        )
        .expect(201);
    assert_eq!(with_sddl.header("x-ms-file-permission-key"), key);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/perm/d/h.txt"),
            &[
                ("x-ms-type", "file"),
                ("x-ms-content-length", "1"),
                ("x-ms-file-permission-key", "bogus"),
            ],
            b"",
        )
        .expect_error(400, "FileInvalidPermissionKey");
}

fn service_sas(permissions: &str, expiry: &str, resource: &str, path: &str) -> String {
    service_sas_for(ACCOUNT, &KEY, permissions, expiry, resource, path)
}

fn service_sas_for(
    account: &str,
    key: &[u8],
    permissions: &str,
    expiry: &str,
    resource: &str,
    path: &str,
) -> String {
    sas::literal_query(&sas::file_sas(
        SharedKey(account, key),
        VERSION,
        resource,
        (!path.is_empty()).then_some(path),
        permissions,
        expiry,
    ))
}

fn account_sas(permissions: &str, types: &str, expiry: &str) -> String {
    account_sas_for(ACCOUNT, &KEY, permissions, types, expiry)
}

fn account_sas_for(
    account: &str,
    key: &[u8],
    permissions: &str,
    types: &str,
    expiry: &str,
) -> String {
    sas::literal_query(&sas::account_sas(
        account,
        key,
        &[
            ("sv", VERSION),
            ("ss", "f"),
            ("srt", types),
            ("sp", permissions),
            ("se", expiry),
        ],
    ))
}

#[test]
fn authentication_accepts_valid_credentials_and_rejects_the_rest() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "auth");
    file(&emulator, "auth", "f.txt", 4);
    put(&emulator, "auth", "f.txt", 0, b"data");
    let target = format!("/{ACCOUNT}/auth/f.txt");

    let lite = emulator.send_signed("GET", &target, &[], b"", &KEY, true);
    assert_eq!(lite.expect(200).body, b"data");
    let lite_meta = emulator.send_signed(
        "GET",
        &format!("{target}?comp=metadata"),
        &[],
        b"",
        &KEY,
        true,
    );
    lite_meta.expect(200);
    emulator
        .send_signed("GET", &target, &[], b"", &[7; 32], false)
        .expect_error(403, "AuthenticationFailed");
    emulator
        .send_raw("GET", &target, &[("x-ms-version", VERSION)])
        .expect_error(403, "NoAuthenticationInformation");
    emulator
        .send_raw(
            "GET",
            &target,
            &[("authorization", "Bearer abc"), ("x-ms-version", VERSION)],
        )
        .expect_error(401, "InvalidAuthenticationInfo");
    emulator
        .send_raw(
            "GET",
            &target,
            &[
                ("authorization", &format!("SharedKey {ACCOUNT}:AAAA")),
                ("x-ms-date", "Mon, 01 Jan 2001 00:00:00 GMT"),
                ("x-ms-version", VERSION),
            ],
        )
        .expect_error(403, "AuthenticationFailed");
    emulator
        .send_raw(
            "GET",
            &target,
            &[("authorization", &format!("SharedKey {ACCOUNT}:AAAA"))],
        )
        .expect_error(400, "MissingRequiredHeader");
    emulator
        .send_raw(
            "GET",
            &target,
            &[
                ("authorization", &format!("SharedKey {ACCOUNT}:AAAA")),
                ("x-ms-version", "2009-09-18"),
            ],
        )
        .expect_error(400, "InvalidHeaderValue");
    emulator
        .send_raw(
            "GET",
            &target,
            &[
                ("authorization", &format!("SharedKey {ACCOUNT}:AAAA")),
                ("x-ms-version", "2999-01-01"),
            ],
        )
        .expect_error(400, "InvalidHeaderValue");
    emulator
        .send("GET", "/unknownacct/auth/f.txt", &[], b"")
        .expect_error(403, "AuthenticationFailed");

    let far = "2099-01-01T00:00:00Z";
    let read = service_sas("r", far, "auth", "f.txt");
    let sas_get = |sas: &str, method: &str, path: &str| {
        emulator.send_raw(
            method,
            &format!(
                "/{ACCOUNT}/{path}{}{sas}",
                if path.contains('?') { '&' } else { '?' }
            ),
            &[],
        )
    };
    assert_eq!(
        sas_get(&read, "GET", "auth/f.txt").expect(200).body,
        b"data"
    );
    sas_get(&read, "GET", "auth/other.txt").expect_error(403, "AuthenticationFailed");
    sas_get(&read, "DELETE", "auth/f.txt").expect_error(403, "AuthorizationPermissionMismatch");
    sas_get(
        &service_sas("r", "2001-01-01T00:00:00Z", "auth", "f.txt"),
        "GET",
        "auth/f.txt",
    )
    .expect_error(403, "AuthenticationFailed");
    sas_get(&format!("{read}x"), "GET", "auth/f.txt").expect_error(403, "AuthenticationFailed");
    sas_get(
        &service_sas("r", far, "auth", "f.txt"),
        "GET",
        "auth?restype=share",
    )
    .expect_error(403, "AuthenticationFailed");
    let share_sas = service_sas("rl", far, "auth", "");
    assert_eq!(
        sas_get(&share_sas, "GET", "auth/f.txt").expect(200).body,
        b"data"
    );
    let listing = sas_get(&share_sas, "GET", "auth?restype=directory&comp=list").expect(200);
    assert_eq!(pairs(&listing, "Name"), ["f.txt"]);
    sas_get(&share_sas, "GET", "auth?restype=share").expect_error(403, "AuthorizationFailure");
    let overridden = service_sas_with_overrides(far);
    let reply = sas_get(&overridden, "GET", "auth/f.txt").expect(200);
    assert_eq!(reply.header("content-disposition"), "attachment");

    let account = account_sas("rwdlc", "sco", far);
    assert_eq!(
        pairs(&sas_get(&account, "GET", "?comp=list").expect(200), "Name"),
        ["auth"]
    );
    sas_get(&account, "GET", "auth?restype=share").expect(200);
    let narrow = account_sas("rl", "o", far);
    sas_get(&narrow, "GET", "?comp=list").expect_error(403, "AuthorizationPermissionMismatch");
    assert_eq!(
        sas_get(&narrow, "GET", "auth/f.txt").expect(200).body,
        b"data"
    );
    sas_get(&narrow, "DELETE", "auth/f.txt").expect_error(403, "AuthorizationPermissionMismatch");

    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/auth?restype=share&comp=acl"),
            &[],
            POLICIES.as_bytes(),
        )
        .expect(200);
    let policy = |id: &str| {
        sas::literal_query(&sas::service_sas(
            sas::Service::File,
            &format!("/file/{ACCOUNT}/auth"),
            &KEY,
            &[("sv", VERSION), ("sr", "s"), ("si", id)],
        ))
    };
    let policy_sas = policy("read-only");
    assert_eq!(
        sas_get(&policy_sas, "GET", "auth/f.txt").expect(200).body,
        b"data"
    );
    sas_get(&policy_sas, "DELETE", "auth/f.txt")
        .expect_error(403, "AuthorizationPermissionMismatch");
    let unknown = policy("nope");
    sas_get(&unknown, "GET", "auth/f.txt").expect_error(403, "AuthenticationFailed");
}

fn service_sas_with_overrides(expiry: &str) -> String {
    sas::literal_query(&sas::service_sas(
        sas::Service::File,
        &format!("/file/{ACCOUNT}/auth/f.txt"),
        &KEY,
        &[
            ("sv", VERSION),
            ("sr", "f"),
            ("sp", "r"),
            ("se", expiry),
            ("rscd", "attachment"),
        ],
    ))
}

#[test]
fn conditional_reads_use_etags_and_modification_times() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "cond");
    let created = file(&emulator, "cond", "f.txt", 1);
    let etag = created.header("etag").to_owned();
    let modified = created.header("last-modified").to_owned();
    let target = format!("/{ACCOUNT}/cond/f.txt");
    emulator
        .send("GET", &target, &[("if-match", &etag)], b"")
        .expect(200);
    assert_eq!(
        emulator
            .send("GET", &target, &[("if-none-match", &etag)], b"")
            .status,
        304
    );
    emulator
        .send("GET", &target, &[("if-match", "\"0x1\"")], b"")
        .expect_error(412, "ConditionNotMet");
    assert_eq!(
        emulator
            .send("HEAD", &target, &[("if-modified-since", &modified)], b"")
            .status,
        304
    );
}

#[test]
fn file_service_properties_round_trip_and_survive_restart() {
    let directory = tempfile::tempdir().unwrap();
    let target = format!("/{ACCOUNT}?restype=service&comp=properties");
    {
        let mut emulator = Emulator::start(Some(directory.path()), &[]);
        let defaults = emulator.send("GET", &target, &[], b"");
        assert_eq!(defaults.status, 200);
        let text = String::from_utf8(defaults.body).unwrap();
        assert!(text.contains("<HourMetrics><Version>1.0</Version><Enabled>false</Enabled>"));
        assert!(text.contains("<Cors></Cors>") || text.contains("<Cors/>"));
        assert!(text.contains("<SMB><Multichannel><Enabled>false</Enabled></Multichannel></SMB>"));

        let update = "<StorageServiceProperties><Cors><CorsRule>\
            <AllowedOrigins>http://app.example</AllowedOrigins><AllowedMethods>GET,PUT</AllowedMethods>\
            <MaxAgeInSeconds>120</MaxAgeInSeconds><ExposedHeaders>x-ms-*</ExposedHeaders>\
            <AllowedHeaders>*</AllowedHeaders></CorsRule></Cors></StorageServiceProperties>";
        let set = emulator.send("PUT", &target, &[], update.as_bytes());
        assert_eq!(set.status, 202);
        emulator
            .send("PUT", &target, &[], b"<StorageServiceProperties><Cors>")
            .expect_error(400, "InvalidXmlDocument");
        emulator.shutdown();
    }
    let emulator = Emulator::start(Some(directory.path()), &[]);
    let kept = String::from_utf8(emulator.send("GET", &target, &[], b"").body).unwrap();
    assert!(kept.contains("<AllowedOrigins>http://app.example</AllowedOrigins>"));
    assert!(kept.contains("<HourMetrics><Version>1.0</Version><Enabled>false</Enabled>"));
}
#[test]
fn a_deleted_share_is_listed_and_restorable_when_retention_is_on() {
    let emulator = Emulator::start(None, &["--share-retention-days", "3"]);
    share(&emulator, "gone");
    file(&emulator, "gone", "f.txt", 10);
    emulator
        .send(
            "DELETE",
            &format!("/{ACCOUNT}/gone?restype=share"),
            &[],
            b"",
        )
        .expect(202);
    emulator
        .send("GET", &format!("/{ACCOUNT}/gone?restype=share"), &[], b"")
        .expect_error(404, "ShareNotFound");
    let live = emulator.send("GET", &format!("/{ACCOUNT}?comp=list"), &[], b"");
    assert!(!live.text().contains("<Name>gone</Name>"));
    let listing = emulator.send(
        "GET",
        &format!("/{ACCOUNT}?comp=list&include=deleted"),
        &[],
        b"",
    );
    assert_eq!(listing.status, 200);
    assert!(
        listing
            .text()
            .contains("<Name>gone</Name><Deleted>true</Deleted><Version>")
    );
    assert!(
        listing
            .text()
            .contains("<RemainingRetentionDays>3</RemainingRetentionDays>")
    );
    let version = listing
        .text()
        .split("<Version>")
        .nth(1)
        .and_then(|rest| rest.split("</Version>").next())
        .unwrap()
        .to_owned();

    let restore = |target: &str, name: &str, version: &str| {
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/{target}?restype=share&comp=undelete"),
            &[
                ("x-ms-deleted-share-name", name),
                ("x-ms-deleted-share-version", version),
            ],
            b"",
        )
    };
    restore("elsewhere", "gone", "1").expect_error(404, "ShareNotFound");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/elsewhere?restype=share&comp=undelete"),
            &[],
            b"",
        )
        .expect_error(400, "MissingRequiredHeader");
    share(&emulator, "taken");
    restore("taken", "gone", &version).expect_error(409, "ShareAlreadyExists");
    let restored = restore("elsewhere", "gone", &version);
    assert_eq!(restored.status, 201);
    assert!(!restored.header("etag").is_empty());
    let read = get(&emulator, "elsewhere", "f.txt", None);
    assert_eq!(read.status, 200);
    assert_eq!(read.body.len(), 10);
    let after = emulator.send(
        "GET",
        &format!("/{ACCOUNT}?comp=list&include=deleted"),
        &[],
        b"",
    );
    assert!(!after.text().contains("<Deleted>"));
}
#[test]
fn unknown_routes_and_verbs_return_stable_errors() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "later");
    file(&emulator, "later", "f.txt", 1);
    // Azure routes the link operations on restype; the old comp spelling is not one.
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/later/f.txt?comp=hardlink"),
            &[],
            b"",
        )
        .expect_error(400, "InvalidQueryParameterValue");
    emulator
        .send("POST", &format!("/{ACCOUNT}/later/f.txt"), &[], b"")
        .expect_error(405, "UnsupportedHttpVerb");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/other?restype=share"),
            &[("x-ms-enabled-protocols", "ext4")],
            b"",
        )
        .expect_error(400, "InvalidHeaderValue");
}

#[test]
fn state_survives_restart_and_abrupt_termination() {
    let directory = tempfile::tempdir().unwrap();
    let location = directory.path();
    let digest_of = |emulator: &Emulator| {
        let reply = get(emulator, "keep", "Dir/data.bin", None);
        assert_eq!(reply.status, 200);
        reply.body
    };
    let mut expected = vec![0u8; 3000];
    {
        let mut emulator = Emulator::start(Some(location), &[]);
        share(&emulator, "keep");
        emulator
            .send(
                "PUT",
                &format!("/{ACCOUNT}/keep?restype=share&comp=metadata"),
                &[("x-ms-meta-persisted", "yes")],
                b"",
            )
            .expect(200);
        directory_create(&emulator);
        file(&emulator, "keep", "Dir/data.bin", 3000);
        put(&emulator, "keep", "Dir/data.bin", 100, &[7; 200]);
        put(&emulator, "keep", "Dir/data.bin", 2900, &[9; 100]);
        expected[100..300].fill(7);
        expected[2900..].fill(9);
        let snapshot = emulator
            .send(
                "PUT",
                &format!("/{ACCOUNT}/keep?restype=share&comp=snapshot"),
                &[],
                b"",
            )
            .expect(201);
        let id = snapshot.header("x-ms-snapshot").to_owned();
        put(&emulator, "keep", "Dir/data.bin", 100, &[8; 50]);
        expected[100..150].fill(8);
        emulator
            .send(
                "PUT",
                &format!("/{ACCOUNT}/keep/Dir/data.bin?comp=lease"),
                &[
                    ("x-ms-lease-action", "acquire"),
                    ("x-ms-lease-duration", "-1"),
                    (
                        "x-ms-proposed-lease-id",
                        "1f812371-a41d-49e6-b123-f4b542e851c5",
                    ),
                ],
                b"",
            )
            .expect(201);
        std::fs::write(location.join("snapshot-id"), &id).unwrap();
        emulator.shutdown();
    }
    let id = std::fs::read_to_string(location.join("snapshot-id")).unwrap();
    {
        let mut emulator = Emulator::start(Some(location), &[]);
        let props = emulator
            .send("HEAD", &format!("/{ACCOUNT}/keep?restype=share"), &[], b"")
            .expect(200);
        assert_eq!(props.header("x-ms-meta-persisted"), "yes");
        assert_eq!(digest_of(&emulator).len(), 3000);
        let head = emulator
            .send("HEAD", &format!("/{ACCOUNT}/keep/dir/DATA.bin"), &[], b"")
            .expect(200);
        assert_eq!(
            head.header("x-ms-lease-state"),
            "leased",
            "leases survive restart"
        );
        let snap = emulator
            .send(
                "GET",
                &format!("/{ACCOUNT}/keep/Dir/data.bin?sharesnapshot={id}"),
                &[("x-ms-range", "bytes=100-149")],
                b"",
            )
            .expect(206);
        assert_eq!(
            snap.body, [7; 50],
            "the snapshot keeps its bytes across restart"
        );

        // A partial upload that never completes must not change the committed content.
        let url = emulator.url(&format!("/{ACCOUNT}/keep/Dir/data.bin?comp=range"));
        let address = url.socket_addrs(|| None).unwrap()[0];
        let mut socket = TcpStream::connect(address).unwrap();
        let headers = SharedKey(ACCOUNT, &KEY).headers(
            "PUT",
            &url,
            &[
                ("x-ms-range", "bytes=0-1999"),
                ("x-ms-write", "update"),
                ("x-ms-lease-id", "1f812371-a41d-49e6-b123-f4b542e851c5"),
            ],
            Some(2000),
            Some(VERSION),
            SystemTime::now(),
        );
        write!(
            socket,
            "PUT {}?comp=range HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n",
            url.path()
        )
        .unwrap();
        for (name, value) in headers {
            write!(socket, "{name}: {value}\r\n").unwrap();
        }
        socket.write_all(b"\r\n").unwrap();
        socket.write_all(&[5; 500]).unwrap();
        socket.flush().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        emulator.crash();
        drop(socket);
    }
    {
        let mut emulator = Emulator::start(Some(location), &[]);
        assert_eq!(
            digest_of(&emulator),
            expected,
            "the interrupted write left the prior content"
        );
        let content = location.join("file").join("content");
        let leftovers: Vec<_> = std::fs::read_dir(&content)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("incoming-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "recovery removed staging files: {leftovers:?}"
        );
        // Stray content that no range references is reclaimed on the next start.
        std::fs::write(
            content.join("extent-00000000000000000000000000000000"),
            b"orphan",
        )
        .unwrap();
        emulator.shutdown();
    }
    let emulator = Emulator::start(Some(location), &[]);
    assert_eq!(digest_of(&emulator), expected);
    assert!(
        !location
            .join("file")
            .join("content")
            .join("extent-00000000000000000000000000000000")
            .exists()
    );
    let entries: Vec<_> = std::fs::read_dir(location)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name != "snapshot-id")
        .collect();
    assert_eq!(
        entries,
        ["file"],
        "FileREST keeps all its state in its own directory"
    );
}

fn directory_create(emulator: &Emulator) {
    directory(emulator, "keep", "Dir");
}

#[test]
fn a_second_process_cannot_share_the_storage_directory() {
    let directory = tempfile::tempdir().unwrap();
    let first = Emulator::start(Some(directory.path()), &[]);
    let status = Command::new(env!("CARGO_BIN_EXE_azuifer"))
        .args([
            "serve",
            "--port",
            "0",
            "--admin-port",
            "0",
            "--services",
            "file",
            "--location",
        ])
        .arg(directory.path())
        .env("AZUIFER_ACCOUNT_NAME", ACCOUNT)
        .env("AZUIFER_ACCOUNT_KEY", STANDARD.encode(KEY))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(!status.success());
    drop(first);
}

#[test]
fn memory_mode_fails_predictably_at_its_limit_and_writes_nothing_to_disk() {
    let directory = tempfile::tempdir().unwrap();
    let emulator = Emulator::start(None, &["--memory-limit", "4096"]);
    share(&emulator, "tiny");
    file(&emulator, "tiny", "f.bin", 100_000);
    put(&emulator, "tiny", "f.bin", 0, &[1; 3000]);
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/tiny/f.bin?comp=range"),
            &[("x-ms-range", "bytes=3000-5999"), ("x-ms-write", "update")],
            &[2; 3000],
        )
        .expect_error(507, "InsufficientStorage");
    for _ in 0..3 {
        put(&emulator, "tiny", "f.bin", 0, &[3; 3000]);
    }
    assert_eq!(
        get(&emulator, "tiny", "f.bin", Some("bytes=0-2999")).body,
        [3; 3000]
    );
    assert!(
        std::fs::read_dir(directory.path())
            .unwrap()
            .next()
            .is_none()
    );
}

#[test]
fn every_handled_operation_is_in_the_conformance_manifest() {
    let manifest: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/specs/conformance/file.json"
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(manifest["service"], "file");
    assert_eq!(manifest["api_version"], VERSION);
    for entry in manifest["operations"].as_array().unwrap() {
        let state = entry["state"].as_str().unwrap();
        assert!(
            ["compatible", "known-difference", "unsupported"].contains(&state),
            "{entry}"
        );
        let authorization = entry["authorization"].as_array().unwrap();
        assert_eq!(authorization.is_empty(), state == "unsupported", "{entry}");
        if state != "unsupported" {
            assert!(!entry["notes"].as_str().unwrap().is_empty(), "{entry}");
        }
    }
}

/// Binary descriptor of `O:SYG:SYD:(A;;FA;;;SY)`, the vector `src/files/sd.rs` also tests.
fn simple_binary_descriptor() -> String {
    let sid = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
    let mut bytes = vec![1, 0, 0x04, 0x80];
    for offset in [48u32, 60, 0, 20] {
        bytes.extend(offset.to_le_bytes());
    }
    bytes.extend([2, 0, 28, 0, 1, 0, 0, 0, 0, 0, 20, 0]);
    bytes.extend(0x001f_01ffu32.to_le_bytes());
    for _ in 0..3 {
        bytes.extend(sid);
    }
    STANDARD.encode(bytes)
}

#[test]
fn binary_security_descriptors_convert_to_the_stored_sddl_by_version() {
    let emulator = Emulator::start(None, &["--skip-api-version-check"]);
    share(&emulator, "bin");
    let binary = simple_binary_descriptor();
    let path = format!("/{ACCOUNT}/bin?restype=share&comp=filepermission");
    let at = |version: &'static str| [("x-ms-version", version)];
    let json = |format: &str, permission: &str| {
        format!("{{\"format\":\"{format}\",\"permission\":\"{permission}\"}}")
    };

    let created = emulator
        .send(
            "PUT",
            &path,
            &at("2024-11-04"),
            json("binary", &binary).as_bytes(),
        )
        .expect(201);
    let key = created.header("x-ms-file-permission-key").to_owned();
    let same = emulator
        .send(
            "PUT",
            &path,
            &at("2024-11-04"),
            json("sddl", "O:SYG:SYD:(A;;FA;;;SY)").as_bytes(),
        )
        .expect(201);
    // Azure stores a posted SDDL with a null SACL named, so the two forms have two keys (F-26).
    let same_key = same.header("x-ms-file-permission-key").to_owned();
    assert_ne!(same_key, key);

    let get = |version: &'static str, format: Option<&'static str>| {
        let mut headers = vec![
            ("x-ms-version", version),
            ("x-ms-file-permission-key", key.as_str()),
        ];
        headers.extend(format.map(|format| ("x-ms-file-permission-format", format)));
        emulator.send("GET", &path, &headers, b"")
    };
    let as_json = |reply: Reply| -> serde_json::Value {
        serde_json::from_slice(&reply.expect(200).body).unwrap()
    };
    assert_eq!(
        as_json(get("2024-11-04", None)),
        serde_json::json!({"format": "sddl", "permission": "O:SYG:SYD:(A;;FA;;;SY)"})
    );
    let posted = |format: Option<(&'static str, &'static str)>| {
        let mut headers = vec![
            ("x-ms-version", "2024-11-04"),
            ("x-ms-file-permission-key", same_key.as_str()),
        ];
        headers.extend(format);
        as_json(emulator.send("GET", &path, &headers, b""))
    };
    assert_eq!(
        posted(None),
        serde_json::json!({"format": "sddl", "permission": "O:SYG:SYD:(A;;FA;;;SY)S:NO_ACCESS_CONTROL"})
    );
    assert_eq!(
        as_json(get("2024-11-04", Some("binary"))),
        serde_json::json!({"format": "binary", "permission": binary})
    );
    assert_eq!(
        as_json(get(VERSION, Some("binary"))),
        serde_json::json!({"permission": "O:SYG:SYD:(A;;FA;;;SY)"}),
        "before 2024-11-04 the answer is SDDL only, with no format"
    );
    get("2024-11-04", Some("xml")).expect_error(400, "InvalidHeaderValue");

    for bad in [
        json("binary", "not base64!"),
        json("binary", &binary[..20]),
        json("binary", &STANDARD.encode([0u8; 4])),
    ] {
        emulator
            .send("PUT", &path, &at("2024-11-04"), bad.as_bytes())
            .expect_error(400, "FileInvalidPermission");
    }
    emulator
        .send("PUT", &path, &at("2024-11-04"), json("xml", "x").as_bytes())
        .expect_error(400, "InvalidJsonNodeValue");
    emulator
        .send(
            "PUT",
            &path,
            &at(VERSION),
            json("binary", &binary).as_bytes(),
        )
        .expect_error(400, "FileInvalidPermission");

    let create_with = |name: &str, version: &'static str, format: &'static str, text: &str| {
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/bin/{name}"),
            &[
                ("x-ms-version", version),
                ("x-ms-type", "file"),
                ("x-ms-content-length", "1"),
                ("x-ms-file-permission", text),
                ("x-ms-file-permission-format", format),
            ],
            b"",
        )
    };
    let from_header = create_with("a.txt", "2025-01-05", "binary", &binary).expect(201);
    assert_eq!(from_header.header("x-ms-file-permission-key"), key);
    create_with("b.txt", "2025-01-05", "binary", "O:SYG:SYD:(A;;FA;;;SY)")
        .expect_error(400, "FileInvalidPermission");
    create_with("c.txt", "2025-01-05", "xml", &binary).expect_error(400, "InvalidHeaderValue");
    let sddl_header =
        create_with("d.txt", "2025-01-05", "sddl", "O:SYG:SYD:(A;;FA;;;SY)").expect(201);
    assert_eq!(sddl_header.header("x-ms-file-permission-key"), same_key);
    // Azure reads the format header from 2024-11-04 (live, F-27), and sizes it by its base64 text.
    create_with("e.txt", "2024-11-04", "binary", "O:SYG:SYD:(A;;FA;;;SY)")
        .expect_error(400, "FileInvalidPermission");
    create_with("f.txt", "2025-01-05", "binary", &"A".repeat(8 * 1024 + 4))
        .expect_error(400, "OutOfRangeInput");
}

#[test]
fn a_source_url_sas_must_allow_reading_the_source() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "from");
    file(&emulator, "from", "a.txt", 5);
    put(&emulator, "from", "a.txt", 0, b"hello");
    file(&emulator, "from", "range.txt", 5);
    let far = "2099-01-01T00:00:00Z";
    let url = |sas: &str| format!("{}/{ACCOUNT}/from/a.txt?{sas}", emulator.base());
    let copy = |name: &str, source: &str| {
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/from/{name}"),
            &[("x-ms-copy-source", source)],
            b"",
        )
    };
    let range = |source: &str| {
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/from/range.txt?comp=range"),
            &[
                ("x-ms-copy-source", source),
                ("x-ms-source-range", "bytes=0-4"),
                ("x-ms-range", "bytes=0-4"),
                ("x-ms-write", "update"),
            ],
            b"",
        )
    };
    let plain = format!("{}/{ACCOUNT}/from/a.txt", emulator.base());
    let valid = service_sas("r", far, "from", "a.txt");
    let no_read = service_sas("w", far, "from", "a.txt");
    let expired = service_sas("r", "2001-01-01T00:00:00Z", "from", "a.txt");
    let tampered = format!("{valid}x");
    let other_file = service_sas("r", far, "from", "b.txt");
    let account_wide = account_sas("r", "o", far);
    let account_no_read = account_sas("w", "o", far);

    copy("plain.txt", &plain).expect(202);
    copy("valid.txt", &url(&valid)).expect(202);
    copy("account.txt", &url(&account_wide)).expect(202);
    assert_eq!(get(&emulator, "from", "valid.txt", None).body, b"hello");
    for (label, sas) in [
        ("without read permission", &no_read),
        ("expired", &expired),
        ("tampered", &tampered),
        ("for another file", &other_file),
        ("account SAS without read", &account_no_read),
    ] {
        let reply = copy("denied.txt", &url(sas));
        assert_eq!(reply.status, 403, "{label}: {}", reply.text());
        assert_eq!(
            reply.header("x-ms-error-code"),
            "CannotVerifyCopySource",
            "{label}"
        );
        let reply = range(&url(sas));
        assert_eq!(reply.status, 403, "{label}: {}", reply.text());
        assert_eq!(
            reply.header("x-ms-error-code"),
            "CannotVerifyCopySource",
            "{label}"
        );
    }
    emulator
        .send("HEAD", &format!("/{ACCOUNT}/from/denied.txt"), &[], b"")
        .expect_error(404, "ResourceNotFound");

    range(&plain).expect(201);
    range(&url(&valid)).expect(201);
    assert_eq!(get(&emulator, "from", "range.txt", None).body, b"hello");
}

fn md5_of(bytes: &[u8]) -> String {
    STANDARD.encode(Md5::digest(bytes))
}

fn crc64_text(bytes: &[u8]) -> String {
    STANDARD.encode(Crc::<u64>::new(&CRC_64_NVME).checksum(bytes).to_le_bytes())
}

#[test]
fn put_range_from_url_checks_the_source_crc64_before_writing() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "from");
    file(&emulator, "from", "a.txt", 10);
    put(&emulator, "from", "a.txt", 0, b"helloworld");
    file(&emulator, "from", "dest.txt", 10);
    let source = format!("{}/{ACCOUNT}/from/a.txt", emulator.base());
    let write = |range: &str, extra: &[(&str, &str)]| {
        let mut headers = vec![
            ("x-ms-copy-source", source.as_str()),
            ("x-ms-source-range", "bytes=0-4"),
            ("x-ms-range", range),
            ("x-ms-write", "update"),
        ];
        headers.extend_from_slice(extra);
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/from/dest.txt?comp=range"),
            &headers,
            b"",
        )
    };
    let dest = || get(&emulator, "from", "dest.txt", None).body;
    let (good, other) = (crc64_text(b"hello"), crc64_text(b"other"));

    let mismatch = write("bytes=5-9", &[("x-ms-source-content-crc64", &other)]);
    let text = mismatch.text();
    assert!(
        text.contains(&format!(
            "<ServerCalculatedCrc>{good}</ServerCalculatedCrc>"
        )) && text.contains(&format!("<UserSpecifiedCrc>{other}</UserSpecifiedCrc>")),
        "{text}"
    );
    mismatch.expect_error(400, "Crc64Mismatch");
    write(
        "bytes=5-9",
        &[("x-ms-source-content-crc64", &STANDARD.encode([1u8; 16]))],
    )
    .expect_error(400, "InvalidHeaderValue");
    assert_eq!(dest(), [0u8; 10], "a rejected source writes nothing");

    let written = write("bytes=5-9", &[("x-ms-source-content-crc64", &good)]).expect(201);
    assert_eq!(written.header("x-ms-content-crc64"), good);
    assert_eq!(dest(), b"\0\0\0\0\0hello");

    write("bytes=0-4", &[("x-ms-source-if-match-crc64", &other)])
        .expect_error(412, "Crc64ConditionNotMet");
    write("bytes=0-4", &[("x-ms-source-if-none-match-crc64", &good)])
        .expect_error(412, "Crc64ConditionNotMet");
    assert_eq!(&dest()[..5], [0u8; 5], "a failed condition writes nothing");
    write("bytes=0-4", &[("x-ms-source-if-match-crc64", &good)]).expect(201);
    write("bytes=0-4", &[("x-ms-source-if-none-match-crc64", &other)]).expect(201);
    // Azure defines no source MD5 for Files and ignores the header, even when it differs from
    // the source (live, F-28).
    write(
        "bytes=0-4",
        &[("x-ms-source-content-md5", &md5_of(b"other"))],
    )
    .expect(201);
    assert_eq!(dest(), b"hellohello");
}

const OTHER: &str = "otheraccount";
const OTHER_KEY: [u8; 32] = [43; 32];

/// Starts the emulator with a second configured account named `OTHER`.
fn start_with_other_account(location: Option<&Path>, config: &Path) -> Emulator {
    let accounts = format!(
        "[[accounts]]\nname = \"{OTHER}\"\nkeys = [\"{}\"]\n",
        STANDARD.encode(OTHER_KEY)
    );
    std::fs::write(config, accounts).unwrap();
    Emulator::start(location, &["--config", config.to_str().unwrap()])
}

/// A request to the second account, authorized by an account SAS of its own.
fn as_other(
    emulator: &Emulator,
    method: &str,
    target: &str,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Reply {
    let sas = account_sas_for(OTHER, &OTHER_KEY, "rwdlc", "sco", "2099-01-01T00:00:00Z");
    let mut headers = BTreeMap::from([("x-ms-version".to_owned(), VERSION.to_owned())]);
    for (name, value) in extra {
        headers.insert((*name).to_owned(), (*value).to_owned());
    }
    emulator.dispatch(
        Method::from_bytes(method.as_bytes()).unwrap(),
        emulator.url(&sas::with_token(target, &sas)),
        headers,
        (method == "PUT").then_some(body),
    )
}

#[test]
fn copies_read_another_account_only_with_a_sas_of_that_account() {
    let root = tempfile::tempdir().unwrap();
    for (mode, location) in [("memory", None), ("disk", Some(root.path().join("data")))] {
        let config = root.path().join(format!("accounts-{mode}.toml"));
        let emulator = start_with_other_account(location.as_deref(), &config);
        share(&emulator, "dst");
        file(&emulator, "dst", "range.txt", 5);
        as_other(
            &emulator,
            "PUT",
            &format!("/{OTHER}/src?restype=share"),
            &[],
            b"",
        )
        .expect(201);
        let created = [("x-ms-type", "file"), ("x-ms-content-length", "5")];
        let file_path = format!("/{OTHER}/src/a.txt");
        as_other(&emulator, "PUT", &file_path, &created, b"").expect(201);
        let write = [("x-ms-range", "bytes=0-4"), ("x-ms-write", "update")];
        as_other(
            &emulator,
            "PUT",
            &format!("{file_path}?comp=range"),
            &write,
            b"hello",
        )
        .expect(201);

        let far = "2099-01-01T00:00:00Z";
        let url = |sas: &str| format!("{}/{OTHER}/src/a.txt?{sas}", emulator.base());
        let copy = |name: &str, source: &str| {
            emulator.send(
                "PUT",
                &format!("/{ACCOUNT}/dst/{name}"),
                &[("x-ms-copy-source", source)],
                b"",
            )
        };
        let range = |source: &str| {
            emulator.send(
                "PUT",
                &format!("/{ACCOUNT}/dst/range.txt?comp=range"),
                &[
                    ("x-ms-copy-source", source),
                    ("x-ms-source-range", "bytes=0-4"),
                    ("x-ms-range", "bytes=0-4"),
                    ("x-ms-write", "update"),
                ],
                b"",
            )
        };
        let valid = service_sas_for(OTHER, &OTHER_KEY, "r", far, "src", "a.txt");

        let started = copy("ok.txt", &url(&valid)).expect(202);
        assert_eq!(started.header("x-ms-copy-status"), "success", "{mode}");
        assert_eq!(
            get(&emulator, "dst", "ok.txt", None).body,
            b"hello",
            "{mode}"
        );
        range(&url(&valid)).expect(201);
        assert_eq!(
            get(&emulator, "dst", "range.txt", None).body,
            b"hello",
            "{mode}"
        );
        let host_style = format!("http://{OTHER}.file.core.windows.net/src/a.txt?{valid}");
        copy("host.txt", &host_style).expect(202);
        let properties = emulator
            .send("HEAD", &format!("/{ACCOUNT}/dst/ok.txt"), &[], b"")
            .expect(200);
        assert!(
            !properties.header("x-ms-copy-source").contains("sig="),
            "the recorded source omits the SAS"
        );

        let no_read = service_sas_for(OTHER, &OTHER_KEY, "w", far, "src", "a.txt");
        let expired = service_sas_for(
            OTHER,
            &OTHER_KEY,
            "r",
            "2001-01-01T00:00:00Z",
            "src",
            "a.txt",
        );
        let wrong_key = service_sas_for(OTHER, &KEY, "r", far, "src", "a.txt");
        let other_name = service_sas_for(ACCOUNT, &KEY, "r", far, "src", "a.txt");
        let plain = format!("{}/{OTHER}/src/a.txt", emulator.base());
        let unknown = format!("{}/ghost/src/a.txt?{valid}", emulator.base());
        for (label, source) in [
            ("no SAS", plain),
            ("SAS without read", url(&no_read)),
            ("expired SAS", url(&expired)),
            ("SAS signed with the destination key", url(&wrong_key)),
            ("SAS naming the destination account", url(&other_name)),
            ("account that is not configured", unknown),
        ] {
            // Azure answers a source of another account with no SAS with 401 (live, F-29).
            let status = if label == "no SAS" { 401 } else { 403 };
            for reply in [copy("denied.txt", &source), range(&source)] {
                assert_eq!(reply.status, status, "{mode}: {label}: {}", reply.text());
                assert_eq!(reply.header("x-ms-error-code"), "CannotVerifyCopySource");
            }
        }
        emulator
            .send("HEAD", &format!("/{ACCOUNT}/dst/denied.txt"), &[], b"")
            .expect_error(404, "ResourceNotFound");
        let snapshot = format!(
            "{}/{OTHER}/src/a.txt?sharesnapshot=2020-01-01T00:00:00.0000000Z&{valid}",
            emulator.base()
        );
        // A snapshot of another account is read like any source; this one does not exist.
        copy("snap.txt", &snapshot).expect_error(404, "CannotVerifyCopySource");
        range(&snapshot).expect_error(404, "ShareSnapshotNotFound");

        as_other(&emulator, "DELETE", &file_path, &[], b"").expect(202);
        as_other(
            &emulator,
            "DELETE",
            &format!("/{OTHER}/src?restype=share"),
            &[],
            b"",
        )
        .expect(202);
        assert_eq!(
            get(&emulator, "dst", "ok.txt", None).body,
            b"hello",
            "{mode}: the copy keeps its bytes after the source account's share is deleted"
        );
    }
}

#[test]
fn put_range_from_url_accepts_percent_encoded_slashes_in_copy_source() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "src");
    emulator
        .send(
            "PUT",
            &format!("/{ACCOUNT}/src/d1?restype=directory"),
            &[],
            b"",
        )
        .expect(201);
    file(&emulator, "src", "d1/data.bin", 5);
    put(&emulator, "src", "d1/data.bin", 0, b"hello");
    file(&emulator, "src", "d1/out.bin", 5);

    let read_sas = service_sas("r", "2099-01-01T00:00:00Z", "src", "d1/data.bin");
    let write_sas = service_sas("w", "2099-01-01T00:00:00Z", "src", "d1/data.bin");
    // Java's ShareFileClient calls Utility.encodeUrlPath on the source URL, turning
    // `/src/d1/data.bin` into `/src%2Fd1%2Fdata.bin`.
    let encoded_read = format!("http://{ACCOUNT}.file.localhost/src%2Fd1%2Fdata.bin?{read_sas}");
    let encoded_write = format!("http://{ACCOUNT}.file.localhost/src%2Fd1%2Fdata.bin?{write_sas}");

    let call = |source: &str| {
        emulator.send(
            "PUT",
            &format!("/{ACCOUNT}/src/d1/out.bin?comp=range"),
            &[
                ("x-ms-range", "bytes=0-4"),
                ("x-ms-source-range", "bytes=0-4"),
                ("x-ms-copy-source", source),
                ("x-ms-write", "update"),
            ],
            b"",
        )
    };
    call(&encoded_write).expect_error(403, "CannotVerifyCopySource");
    call(&encoded_read).expect(201);
    assert_eq!(get(&emulator, "src", "d1/out.bin", None).body, b"hello");
}

#[test]
fn sas_enforces_signed_ip_range_for_account_and_service_tokens() {
    let emulator = Emulator::start(None, &[]);
    share(&emulator, "ipshare");
    file(&emulator, "ipshare", "doc.txt", 4);
    put(&emulator, "ipshare", "doc.txt", 0, b"data");
    let expiry = "2099-01-01T00:00:00Z";

    let ip_query = |pairs: &sas::Pairs| {
        sas::query_with(pairs, |k, v| {
            if matches!(k, "sip" | "sig") {
                utf8_percent_encode(v, NON_ALPHANUMERIC).to_string()
            } else {
                v.to_owned()
            }
        })
    };
    let acct_sip = |sip: &str| {
        ip_query(&sas::account_sas(
            ACCOUNT,
            &KEY,
            &[
                ("sv", VERSION),
                ("ss", "f"),
                ("srt", "s"),
                ("sp", "l"),
                ("se", expiry),
                ("sip", sip),
            ],
        ))
    };
    let svc_sip = |sip: &str| {
        ip_query(&sas::service_sas(
            sas::Service::File,
            &format!("/file/{ACCOUNT}/ipshare/doc.txt"),
            &KEY,
            &[
                ("sv", VERSION),
                ("sr", "f"),
                ("sp", "r"),
                ("se", expiry),
                ("sip", sip),
            ],
        ))
    };

    for sip in ["127.0.0.1", "127.0.0.0-127.0.0.255"] {
        emulator
            .send_raw(
                "GET",
                &format!("/{ACCOUNT}?comp=list&{}", acct_sip(sip)),
                &[],
            )
            .expect(200);
        emulator
            .send_raw(
                "GET",
                &format!("/{ACCOUNT}/ipshare/doc.txt?{}", svc_sip(sip)),
                &[],
            )
            .expect(200);
    }
    for sip in ["203.0.113.10", "10.0.0.1-10.0.0.5"] {
        emulator
            .send_raw(
                "GET",
                &format!("/{ACCOUNT}?comp=list&{}", acct_sip(sip)),
                &[],
            )
            .expect_error(403, "AuthorizationSourceIPMismatch");
        emulator
            .send_raw(
                "GET",
                &format!("/{ACCOUNT}/ipshare/doc.txt?{}", svc_sip(sip)),
                &[],
            )
            .expect_error(403, "AuthorizationSourceIPMismatch");
    }
    for sip in ["not-an-ip", "127.0.0.10-127.0.0.1"] {
        emulator
            .send_raw(
                "GET",
                &format!("/{ACCOUNT}?comp=list&{}", acct_sip(sip)),
                &[],
            )
            .expect_error(403, "AuthenticationFailed");
        emulator
            .send_raw(
                "GET",
                &format!("/{ACCOUNT}/ipshare/doc.txt?{}", svc_sip(sip)),
                &[],
            )
            .expect_error(403, "AuthenticationFailed");
    }
}
