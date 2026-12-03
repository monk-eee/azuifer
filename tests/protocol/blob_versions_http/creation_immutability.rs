//! Immutability policies and legal holds applied when a blob is created (ADR-0041):
//! Put Blob (block, page, append), Put Block List, and Copy Blob.

use super::*;

const UNTIL_SECONDS: u64 = 120;

fn clocked(location: Option<&Path>, versioned: bool) -> Emulator {
    let mut extra = vec!["--test-clock"];
    if versioned {
        extra.extend(["--versioning-accounts", ACCOUNT]);
    }
    Emulator::start(location, &extra)
}

fn in_the_past() -> String {
    httpdate::fmt_http_date(server_now() - Duration::from_secs(60))
}

fn head(server: &Emulator, path: &str) -> Response {
    server.send(Method::HEAD, path, &[], b"")
}

fn delete(server: &Emulator, path: &str) -> Response {
    server.send(Method::DELETE, path, &[], b"")
}

fn assert_protected(response: &Response, until: &str, mode: &str, hold: bool) {
    assert_eq!(
        header(response, "x-ms-immutability-policy-until-date"),
        until
    );
    assert_eq!(header(response, "x-ms-immutability-policy-mode"), mode);
    assert_eq!(header(response, "x-ms-legal-hold"), hold.to_string());
}

fn assert_unprotected(response: &Response) {
    for name in [
        "x-ms-immutability-policy-until-date",
        "x-ms-immutability-policy-mode",
        "x-ms-legal-hold",
    ] {
        assert!(!response.headers().contains_key(name), "{name} is present");
    }
}

fn clear_hold(server: &Emulator, name: &str) {
    let cleared = server.send(
        Method::PUT,
        &format!("{}?comp=legalhold", blob(name)),
        &[("x-ms-legal-hold", "false")],
        b"",
    );
    assert_eq!(status_of(cleared), 200);
}

/// Put Blob with a Locked policy and a legal hold: protected from the first byte, in
/// memory and on disk, until the hold is cleared and the policy runs out.
fn a_created_blob_is_protected_at_once(location: Option<&Path>) {
    let server = clocked(location, false);
    server.create_container();
    let until = http_date_in(UNTIL_SECONDS);
    let created = server.put(
        "worm.txt",
        &[
            ("x-ms-immutability-policy-until-date", &until),
            ("x-ms-immutability-policy-mode", "locked"),
            ("x-ms-legal-hold", "true"),
        ],
        b"payload",
    );
    assert_eq!(status_of(created), 201);
    assert_protected(&head(&server, &blob("worm.txt")), &until, "locked", true);
    let read = server.get(&blob("worm.txt"));
    assert_protected(&read, &until, "locked", true);
    assert_eq!(read.bytes().unwrap().as_ref(), b"payload");

    let listed = server.list("include=immutabilitypolicy,legalhold");
    assert!(listed.contains("<ImmutabilityPolicyMode>locked</ImmutabilityPolicyMode>"));
    assert!(listed.contains("<LegalHold>true</LegalHold>"));
    assert!(listed.contains(&format!(
        "<ImmutabilityPolicyUntilDate>{until}</ImmutabilityPolicyUntilDate>"
    )));

    let refused = delete(&server, &blob("worm.txt"));
    assert_eq!(error_code(refused), "BlobImmutableDueToLegalHold");
    let overwrite = server.put("worm.txt", &[], b"replaced");
    assert_eq!(error_code(overwrite), "BlobImmutableDueToLegalHold");

    clear_hold(&server, "worm.txt");
    assert_eq!(
        error_code(delete(&server, &blob("worm.txt"))),
        "BlobImmutableDueToPolicy"
    );
    let overwrite = server.put("worm.txt", &[], b"replaced");
    assert_eq!(error_code(overwrite), "BlobImmutableDueToPolicy");
    assert_eq!(
        server.get(&blob("worm.txt")).bytes().unwrap().as_ref(),
        b"payload"
    );
    if let Some(location) = location {
        drop(server);
        let restarted = Emulator::start(Some(location), &["--test-clock"]);
        assert_protected(
            &head(&restarted, &blob("worm.txt")),
            &until,
            "locked",
            false,
        );
        assert_eq!(
            error_code(delete(&restarted, &blob("worm.txt"))),
            "BlobImmutableDueToPolicy"
        );
        restarted.advance(UNTIL_SECONDS + 1);
        assert_eq!(status_of(delete(&restarted, &blob("worm.txt"))), 202);
    } else {
        server.advance(UNTIL_SECONDS + 1);
        assert_eq!(status_of(delete(&server, &blob("worm.txt"))), 202);
    }
}

#[test]
fn put_blob_applies_a_policy_and_a_hold_in_memory() {
    a_created_blob_is_protected_at_once(None);
}

#[test]
fn put_blob_applies_a_policy_and_a_hold_on_disk_and_keeps_them_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    a_created_blob_is_protected_at_once(Some(dir.path()));
}

#[test]
fn the_mode_defaults_to_unlocked_and_an_unlocked_policy_can_be_removed() {
    let server = clocked(None, false);
    server.create_container();
    let until = http_date_in(UNTIL_SECONDS);
    let created = server.put(
        "unlocked.txt",
        &[("x-ms-immutability-policy-until-date", &until)],
        b"data",
    );
    assert_eq!(status_of(created), 201);
    assert_protected(
        &head(&server, &blob("unlocked.txt")),
        &until,
        "unlocked",
        false,
    );
    let removed = server.send(
        Method::DELETE,
        &format!("{}?comp=immutabilityPolicies", blob("unlocked.txt")),
        &[],
        b"",
    );
    assert_eq!(status_of(removed), 200);
    assert_eq!(status_of(delete(&server, &blob("unlocked.txt"))), 202);

    let released = server.put("hold-off.txt", &[("x-ms-legal-hold", "false")], b"data");
    assert_eq!(status_of(released), 201);
    assert_eq!(status_of(delete(&server, &blob("hold-off.txt"))), 202);
}

#[test]
fn on_a_versioned_account_an_overwrite_keeps_the_old_version_protected() {
    let server = clocked(None, true);
    server.create_container();
    let until = http_date_in(UNTIL_SECONDS);
    let first = server.put(
        "versioned.txt",
        &[
            ("x-ms-immutability-policy-until-date", &until),
            ("x-ms-immutability-policy-mode", "Unlocked"),
            ("x-ms-legal-hold", "true"),
        ],
        b"one",
    );
    assert_eq!(first.status().as_u16(), 201);
    let v1 = header(&first, "x-ms-version-id");

    let second = server.put("versioned.txt", &[], b"two");
    assert_eq!(status_of(second), 201, "an overwrite makes a new version");
    assert_unprotected(&head(&server, &blob("versioned.txt")));
    let selector = format!("{}?versionid={}", blob("versioned.txt"), encode(&v1));
    assert_protected(&head(&server, &selector), &until, "unlocked", true);
    assert_eq!(
        error_code(delete(&server, &selector)),
        "BlobImmutableDueToLegalHold"
    );

    let third = server.put(
        "versioned.txt",
        &[("x-ms-immutability-policy-until-date", &until)],
        b"three",
    );
    assert_eq!(status_of(third), 201);
    assert_protected(
        &head(&server, &blob("versioned.txt")),
        &until,
        "unlocked",
        false,
    );
}

#[test]
fn put_block_list_applies_a_policy_and_a_hold() {
    let server = clocked(None, false);
    server.create_container();
    let id = STANDARD.encode("block-0001");
    let block = server.send(
        Method::PUT,
        &format!("{}?comp=block&blockid={}", blob("blocks.bin"), encode(&id)),
        &[],
        b"block data",
    );
    assert_eq!(status_of(block), 201);
    let list = format!("<BlockList><Latest>{id}</Latest></BlockList>");
    let until = http_date_in(UNTIL_SECONDS);
    let committed = server.send(
        Method::PUT,
        &format!("{}?comp=blocklist", blob("blocks.bin")),
        &[
            ("x-ms-immutability-policy-until-date", &until),
            ("x-ms-immutability-policy-mode", "Locked"),
            ("x-ms-legal-hold", "true"),
        ],
        list.as_bytes(),
    );
    assert_eq!(status_of(committed), 201);
    assert_protected(&head(&server, &blob("blocks.bin")), &until, "locked", true);
    assert_eq!(
        error_code(delete(&server, &blob("blocks.bin"))),
        "BlobImmutableDueToLegalHold"
    );
}

#[test]
fn copy_blob_protects_the_destination_and_leaves_the_source_alone() {
    let server = clocked(None, false);
    server.create_container();
    server.put("source.txt", &[], b"copied");
    let source = format!("{}{}", server.blob, blob("source.txt"));
    let until = http_date_in(UNTIL_SECONDS);
    let copy = server.send(
        Method::PUT,
        &blob("copy.txt"),
        &[
            ("x-ms-copy-source", &source),
            ("x-ms-immutability-policy-until-date", &until),
            ("x-ms-immutability-policy-mode", "Locked"),
            ("x-ms-legal-hold", "true"),
        ],
        b"",
    );
    assert_eq!(status_of(copy), 202);
    assert_protected(&head(&server, &blob("copy.txt")), &until, "locked", true);
    assert_unprotected(&head(&server, &blob("source.txt")));
    assert_eq!(
        error_code(delete(&server, &blob("copy.txt"))),
        "BlobImmutableDueToLegalHold"
    );

    let protected = format!("{}{}", server.blob, blob("copy.txt"));
    let plain = server.send(
        Method::PUT,
        &blob("plain.txt"),
        &[("x-ms-copy-source", &protected)],
        b"",
    );
    assert_eq!(status_of(plain), 202);
    assert_unprotected(&head(&server, &blob("plain.txt")));

    let sync = server.send(
        Method::PUT,
        &blob("sync.txt"),
        &[
            ("x-ms-copy-source", &source),
            ("x-ms-requires-sync", "true"),
            ("x-ms-legal-hold", "true"),
        ],
        b"",
    );
    assert!(sync.status().is_success(), "{}", sync.text().unwrap());
    assert_eq!(
        header(&head(&server, &blob("sync.txt")), "x-ms-legal-hold"),
        "true"
    );
}

#[test]
fn page_and_append_blobs_are_protected_when_created() {
    let server = clocked(None, false);
    server.create_container();
    let until = http_date_in(UNTIL_SECONDS);
    let protection = [
        ("x-ms-immutability-policy-until-date", until.as_str()),
        ("x-ms-immutability-policy-mode", "Unlocked"),
        ("x-ms-legal-hold", "true"),
    ];
    let mut page = vec![
        ("x-ms-blob-type", "PageBlob"),
        ("x-ms-blob-content-length", "512"),
    ];
    page.extend(protection);
    let created = server.send(Method::PUT, &blob("page"), &page, b"");
    assert_eq!(status_of(created), 201);
    let mut append = vec![("x-ms-blob-type", "AppendBlob")];
    append.extend(protection);
    let created = server.send(Method::PUT, &blob("append"), &append, b"");
    assert_eq!(status_of(created), 201);
    for name in ["page", "append"] {
        assert_protected(&head(&server, &blob(name)), &until, "unlocked", true);
        assert_eq!(
            error_code(delete(&server, &blob(name))),
            "BlobImmutableDueToLegalHold"
        );
    }
}

struct Case<'a> {
    label: &'static str,
    headers: Vec<(&'a str, &'a str)>,
    code: &'static str,
}

enum Create {
    PutBlob,
    PutBlockList,
    CopyBlob,
    PageBlob,
}

impl Create {
    fn send(&self, server: &Emulator, name: &str, extra: &[(&str, &str)]) -> Response {
        match self {
            Self::PutBlob => server.put(name, extra, b"new content"),
            Self::PutBlockList => {
                let id = STANDARD.encode("block-0001");
                let block = server.send(
                    Method::PUT,
                    &format!("{}?comp=block&blockid={}", blob(name), encode(&id)),
                    &[],
                    b"new content",
                );
                assert_eq!(status_of(block), 201);
                let list = format!("<BlockList><Latest>{id}</Latest></BlockList>");
                server.send(
                    Method::PUT,
                    &format!("{}?comp=blocklist", blob(name)),
                    extra,
                    list.as_bytes(),
                )
            }
            Self::CopyBlob => {
                server.put("origin", &[], b"new content");
                let source = format!("{}{}", server.blob, blob("origin"));
                let mut headers = vec![("x-ms-copy-source", source.as_str())];
                headers.extend_from_slice(extra);
                server.send(Method::PUT, &blob(name), &headers, b"")
            }
            Self::PageBlob => {
                let mut headers = vec![
                    ("x-ms-blob-type", "PageBlob"),
                    ("x-ms-blob-content-length", "512"),
                ];
                headers.extend_from_slice(extra);
                server.send(Method::PUT, &blob(name), &headers, b"")
            }
        }
    }
}

fn bad_or_incomplete_headers_fail_and_create_nothing(location: Option<&Path>) {
    let server = clocked(location, false);
    server.create_container();
    let future = http_date_in(UNTIL_SECONDS);
    let past = in_the_past();
    let cases = [
        Case {
            label: "a past date",
            headers: vec![("x-ms-immutability-policy-until-date", &past)],
            code: "InvalidHeaderValue",
        },
        Case {
            label: "a mode without a date",
            headers: vec![("x-ms-immutability-policy-mode", "Locked")],
            code: "ImmutableStorageWithVersioningHeaderConflict",
        },
        Case {
            label: "an unknown mode",
            headers: vec![
                ("x-ms-immutability-policy-until-date", &future),
                ("x-ms-immutability-policy-mode", "Mutable"),
            ],
            code: "InvalidHeaderValue",
        },
        Case {
            label: "a malformed date",
            headers: vec![("x-ms-immutability-policy-until-date", "tomorrow")],
            code: "InvalidHeaderValue",
        },
        Case {
            label: "a bad legal hold",
            headers: vec![("x-ms-legal-hold", "maybe")],
            code: "InvalidHeaderValue",
        },
    ];
    for create in [
        Create::PutBlob,
        Create::PutBlockList,
        Create::CopyBlob,
        Create::PageBlob,
    ] {
        for Case {
            label,
            headers,
            code,
        } in &cases
        {
            let name = "fresh";
            let failed = create.send(&server, name, headers);
            assert_eq!(failed.status().as_u16(), 400, "{label}");
            assert_eq!(error_code(failed), *code, "{label}");
            assert_eq!(
                status_of(server.get(&blob(name))),
                404,
                "{label}: a blob was created"
            );
        }
    }

    let kept = server.put("kept", &[], b"original");
    let etag = header(&kept, "etag");
    for Case { label, headers, .. } in &cases {
        let failed = server.put("kept", headers, b"replacement");
        assert_eq!(status_of(failed), 400, "{label}");
        let read = server.get(&blob("kept"));
        assert_eq!(header(&read, "etag"), etag, "{label}: the blob changed");
        assert_unprotected(&read);
        assert_eq!(read.bytes().unwrap().as_ref(), b"original");
    }
}

#[test]
fn bad_or_incomplete_headers_create_nothing_in_memory() {
    bad_or_incomplete_headers_fail_and_create_nothing(None);
}

#[test]
fn bad_or_incomplete_headers_create_nothing_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    bad_or_incomplete_headers_fail_and_create_nothing(Some(dir.path()));
}

#[test]
fn operations_that_define_no_such_headers_still_refuse_them() {
    let server = clocked(None, false);
    server.create_container();
    server.put("source.txt", &[], b"content");
    let source = format!("{}{}", server.blob, blob("source.txt"));
    let id = STANDARD.encode("block-0001");
    let hold = ("x-ms-legal-hold", "true");

    // Live Azure B-50 proved Put Blob From URL applies creation-time x-ms-legal-hold (201 + held).
    let from_url = server.send(
        Method::PUT,
        &blob("from-url"),
        &[
            ("x-ms-blob-type", "BlockBlob"),
            ("x-ms-copy-source", &source),
            hold,
        ],
        b"",
    );
    assert_eq!(
        status_of(from_url),
        201,
        "Put Blob From URL applies legal hold"
    );
    let head_resp = head(&server, &blob("from-url"));
    assert_eq!(header(&head_resp, "x-ms-legal-hold"), "true");
    clear_hold(&server, "from-url");

    let block = server.send(
        Method::PUT,
        &format!("{}?comp=block&blockid={}", blob("blocks"), encode(&id)),
        &[hold],
        b"data",
    );
    assert_eq!(status_of(block), 501, "Put Block");

    let append = server.send(
        Method::PUT,
        &blob("log"),
        &[("x-ms-blob-type", "AppendBlob")],
        b"",
    );
    assert_eq!(status_of(append), 201);
    // Live Azure B-50 (WD-059) returns 201 and ignores x-ms-legal-hold on Append Block and Put Page.
    let appended = server.send(
        Method::PUT,
        &format!("{}?comp=appendblock", blob("log")),
        &[hold],
        b"line",
    );
    assert_eq!(status_of(appended), 201, "Append Block ignores legal hold");
    assert_unprotected(&head(&server, &blob("log")));

    let page = server.send(
        Method::PUT,
        &blob("disk"),
        &[
            ("x-ms-blob-type", "PageBlob"),
            ("x-ms-blob-content-length", "512"),
        ],
        b"",
    );
    assert_eq!(status_of(page), 201);
    let written = server.send(
        Method::PUT,
        &format!("{}?comp=page", blob("disk")),
        &[
            ("x-ms-page-write", "update"),
            ("x-ms-range", "bytes=0-511"),
            hold,
        ],
        &[0; 512],
    );
    assert_eq!(status_of(written), 201, "Put Page ignores legal hold");
    assert_unprotected(&head(&server, &blob("disk")));
}
