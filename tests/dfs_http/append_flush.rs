//! Append Data with `flush=true` (ADR-0050): one request stages the bytes and publishes
//! them, atomically, so a rejected request changes nothing.

use super::*;

const PROPOSED: &str = "5a2c8f10-0d3e-4b5f-9a61-1c2d3e4f5a6b";

fn create(server: &Emulator, name: &str) -> (String, String) {
    let url = format!("{LAKE}/{name}");
    let created = server.dfs("PUT", &format!("{url}?resource=file"), &[], b"");
    assert_eq!(created.status(), 201, "create {name}");
    (url, etag(&created))
}

fn append(server: &Emulator, url: &str, position: u64, flush: &str, data: &[u8]) -> Response {
    server.dfs(
        "PATCH",
        &format!("{url}?action=append&position={position}{flush}"),
        &[],
        data,
    )
}

fn read(server: &Emulator, url: &str) -> (Vec<u8>, String) {
    let response = server.dfs("GET", url, &[], b"");
    assert_eq!(response.status(), 200);
    let tag = etag(&response);
    (response.bytes().unwrap().to_vec(), tag)
}

/// Nothing is published or staged: the file still has `bytes`, and a flush finds nothing
/// to publish beyond them.
fn untouched(server: &Emulator, url: &str, bytes: &[u8], tag: &str) {
    assert_eq!(read(server, url), (bytes.to_vec(), tag.to_owned()));
    dfs_error(
        server.dfs(
            "PATCH",
            &format!("{url}?action=flush&position={}", bytes.len() + 5),
            &[],
            b"",
        ),
        400,
        "InvalidFlushPosition",
    );
}

fn single_request_upload(server: &Emulator) {
    server.filesystem();
    let (url, empty) = create(server, "one.txt");
    let blob = "/testaccount/lake/one.txt";

    let appended = append(server, &url, 0, "&flush=true", b"hello");
    assert_eq!(appended.status(), 202, "flush=true is still an Append Data");
    assert_eq!(header(&appended, "x-ms-request-server-encrypted"), "true");
    let tag = etag(&appended);
    assert_ne!(tag, empty, "the flush gave the file a new ETag");
    assert_eq!(read(server, &url), (b"hello".to_vec(), tag.clone()));
    let as_blob = server.blob("GET", blob, &[], b"");
    assert_eq!(etag(&as_blob), tag, "Blob sees the same ETag at once");
    assert_eq!(as_blob.bytes().unwrap().as_ref(), b"hello");
    assert_eq!(
        header(&server.dfs("HEAD", &url, &[], b""), "content-length"),
        "5"
    );

    // Chunks staged without a flush stay invisible; the last one publishes them all.
    let (url, empty) = create(server, "chunks.txt");
    let staged = append(server, &url, 0, "", b"hello ");
    assert_eq!(staged.status(), 202);
    assert!(!staged.headers().contains_key("etag"), "no flush, no ETag");
    let explicit = append(server, &url, 6, "&flush=false", b"wor");
    assert_eq!(explicit.status(), 202);
    assert_eq!(read(server, &url), (Vec::new(), empty));
    assert!(
        server
            .blob("GET", "/testaccount/lake/chunks.txt", &[], b"")
            .bytes()
            .unwrap()
            .is_empty(),
        "unflushed data is invisible to Blob"
    );
    let last = append(server, &url, 9, "&flush=true", b"ld");
    assert_eq!(last.status(), 202);
    assert_eq!(
        read(server, &url),
        (b"hello world".to_vec(), etag(&last)),
        "the final request published every contiguous chunk"
    );

    // A later flush=true appends to the committed file.
    let more = append(server, &url, 11, "&flush=true", b"!");
    assert_eq!(read(server, &url), (b"hello world!".to_vec(), etag(&more)));
    assert_ne!(etag(&more), etag(&last));
}

fn staged_data_beyond_the_flush_stays_staged(server: &Emulator) {
    server.filesystem();
    let (url, _) = create(server, "ooo.txt");
    assert_eq!(append(server, &url, 5, "", b"world").status(), 202);
    let first = append(server, &url, 0, "&flush=true", b"hello");
    assert_eq!(read(server, &url), (b"hello".to_vec(), etag(&first)));
    let rest = server.dfs(
        "PATCH",
        &format!("{url}?action=flush&position=10"),
        &[],
        b"",
    );
    assert_eq!(rest.status(), 200, "the chunk after the flush was kept");
    assert_eq!(read(server, &url).0, b"helloworld");
}

fn a_rejected_request_changes_nothing(server: &Emulator) {
    server.filesystem();
    let (url, empty) = create(server, "atomic.txt");

    for bad in ["maybe", "1", "TRUE", ""] {
        dfs_error(
            append(server, &url, 0, &format!("&flush={bad}"), b"hello"),
            400,
            "InvalidQueryParameterValue",
        );
    }
    untouched(server, &url, b"", &empty);

    let wrong = STANDARD.encode(md5(b"something else"));
    let tampered = server.dfs(
        "PATCH",
        &format!("{url}?action=append&position=0&flush=true"),
        &[("content-md5", &wrong)],
        b"hello",
    );
    dfs_error(tampered, 400, "Md5Mismatch");
    untouched(server, &url, b"", &empty);

    // A gap before the data cannot be published, so nothing is staged either.
    dfs_error(
        append(server, &url, 5, "&flush=true", b"world"),
        400,
        "InvalidFlushPosition",
    );
    untouched(server, &url, b"", &empty);
    let ok = append(server, &url, 0, "&flush=true", b"hello");
    assert_eq!(read(server, &url), (b"hello".to_vec(), etag(&ok)));
    dfs_error(
        server.dfs(
            "PATCH",
            &format!("{url}?action=flush&position=10"),
            &[],
            b"",
        ),
        400,
        "InvalidFlushPosition",
    );

    // Flush-only content headers on Append Data return 400 InvalidInput (live Azure D-18).
    for header_name in ["x-ms-content-type", "x-ms-content-md5"] {
        dfs_error(
            server.dfs(
                "PATCH",
                &format!("{url}?action=append&position=5&flush=true"),
                &[(header_name, "text/x-log")],
                b"more",
            ),
            400,
            "InvalidInput",
        );
    }
    // Parameters that belong only to action=flush without flush=true stay 501.
    for query in ["&close=true", "&retainUncommittedData=true"] {
        let refused = server.dfs(
            "PATCH",
            &format!("{url}?action=append&position=5{query}"),
            &[],
            b"more",
        );
        assert_eq!(refused.status(), 501, "{query}");
    }
    assert_eq!(read(server, &url).0, b"hello");

    dfs_error(
        append(
            server,
            &format!("{LAKE}/missing.txt"),
            0,
            "&flush=true",
            b"x",
        ),
        404,
        "PathNotFound",
    );
    server.directory("folder");
    dfs_error(
        append(server, &format!("{LAKE}/folder"), 0, "&flush=true", b"x"),
        404,
        "PathNotFound",
    );
}

fn leases(server: &Emulator) {
    server.filesystem();
    let (url, _) = create(server, "leased.txt");
    let state = |server: &Emulator| header(&server.dfs("HEAD", &url, &[], b""), "x-ms-lease-state");
    let send = |position: u64, flush: &str, headers: &[(&str, &str)], data: &[u8]| {
        server.dfs(
            "PATCH",
            &format!("{url}?action=append&position={position}{flush}"),
            headers,
            data,
        )
    };

    let acquired = send(
        0,
        "&flush=true",
        &[
            ("x-ms-lease-action", "acquire"),
            ("x-ms-lease-duration", "-1"),
            ("x-ms-proposed-lease-id", PROPOSED),
        ],
        b"abc",
    );
    assert_eq!(acquired.status(), 202);
    assert_eq!(header(&acquired, "x-ms-lease-id"), PROPOSED);
    assert_eq!(state(server), "leased");
    assert_eq!(read(server, &url).0, b"abc");

    // A leased file needs its lease, and a refused request leaves it as it was.
    let (before, tag) = read(server, &url);
    dfs_error(send(3, "&flush=true", &[], b"def"), 412, "LeaseIdMissing");
    assert_eq!(read(server, &url), (before, tag));
    dfs_error(
        server.dfs(
            "PATCH",
            &format!("{url}?action=flush&position=8"),
            &[("x-ms-lease-id", PROPOSED)],
            b"",
        ),
        400,
        "InvalidFlushPosition",
    );

    let renewed = send(
        3,
        "&flush=true",
        &[
            ("x-ms-lease-action", "auto-renew"),
            ("x-ms-lease-id", PROPOSED),
        ],
        b"def",
    );
    assert_eq!(renewed.status(), 202);
    assert_eq!(read(server, &url).0, b"abcdef");
    assert_eq!(state(server), "leased");

    // Release belongs to a flush: refused on a plain append, accepted with flush=true.
    dfs_error(
        send(
            6,
            "",
            &[
                ("x-ms-lease-action", "release"),
                ("x-ms-lease-id", PROPOSED),
            ],
            b"g",
        ),
        400,
        "InvalidHeaderValue",
    );
    assert_eq!(state(server), "leased");
    let released = send(
        6,
        "&flush=true",
        &[
            ("x-ms-lease-action", "release"),
            ("x-ms-lease-id", PROPOSED),
        ],
        b"g",
    );
    assert_eq!(released.status(), 202);
    assert_eq!(read(server, &url).0, b"abcdefg");
    assert_eq!(state(server), "available");

    let transient = send(
        7,
        "&flush=true",
        &[
            ("x-ms-lease-action", "acquire-release"),
            ("x-ms-lease-duration", "-1"),
        ],
        b"h",
    );
    assert_eq!(transient.status(), 202);
    assert_eq!(read(server, &url).0, b"abcdefgh");
    assert_eq!(state(server), "available");
}

#[test]
fn append_with_flush_publishes_in_one_request_in_memory() {
    single_request_upload(&Emulator::start(&[]));
    staged_data_beyond_the_flush_stays_staged(&Emulator::start(&[]));
}

#[test]
fn append_with_flush_publishes_in_one_request_on_disk() {
    let location = tempfile::tempdir().unwrap();
    single_request_upload(&Emulator::start_on_disk(location.path(), &[]));
    let location = tempfile::tempdir().unwrap();
    staged_data_beyond_the_flush_stays_staged(&Emulator::start_on_disk(location.path(), &[]));
}

#[test]
fn a_rejected_append_with_flush_stages_and_publishes_nothing() {
    a_rejected_request_changes_nothing(&Emulator::start(&[]));
    let location = tempfile::tempdir().unwrap();
    a_rejected_request_changes_nothing(&Emulator::start_on_disk(location.path(), &[]));
}

#[test]
fn append_with_flush_honors_the_lease_actions_of_a_flush() {
    leases(&Emulator::start(&[]));
    let location = tempfile::tempdir().unwrap();
    leases(&Emulator::start_on_disk(location.path(), &[]));
}

#[test]
fn data_flushed_by_an_append_survives_a_restart() {
    let location = tempfile::tempdir().unwrap();
    let tag = {
        let server = Emulator::start_on_disk(location.path(), &[]);
        server.filesystem();
        let (url, _) = create(&server, "kept.txt");
        etag(&append(&server, &url, 0, "&flush=true", b"durable"))
    };
    let server = Emulator::start_on_disk(location.path(), &[]);
    let url = format!("{LAKE}/kept.txt");
    assert_eq!(read(&server, &url), (b"durable".to_vec(), tag));
}
