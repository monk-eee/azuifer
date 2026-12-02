//! Held (pending) Copy Blob, Abort Copy Blob, and the container version-level WORM flag
//! (ADR-0068).

use super::*;

const SECONDS: &str = "60";

fn held() -> Emulator {
    let server = Emulator::start(
        None,
        &["--test-clock", "--async-copy-delay-seconds", SECONDS],
    );
    server.create_container();
    server
}

fn header(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .map(|value| value.to_str().unwrap().to_owned())
}

fn start_copy(server: &Emulator, destination: &str, extra: &[(&str, &str)]) -> String {
    let source = format!("{}{}", server.blob, blob("source"));
    let mut headers = vec![("x-ms-copy-source", source.as_str())];
    headers.extend_from_slice(extra);
    let response = server.send(Method::PUT, &blob(destination), &headers, b"");
    assert_eq!(response.status(), 202, "{}", response.text().unwrap());
    assert_eq!(
        header(&response, "x-ms-copy-status").as_deref(),
        Some("pending")
    );
    header(&response, "x-ms-copy-id").expect("copy id")
}

fn head(server: &Emulator, name: &str) -> Response {
    server.send(Method::HEAD, &blob(name), &[], b"")
}

fn abort(server: &Emulator, name: &str, copy_id: &str) -> Response {
    server.send(
        Method::PUT,
        &format!("{}?comp=copy&copyid={copy_id}", blob(name)),
        &[("x-ms-copy-action", "abort")],
        b"",
    )
}

#[test]
fn a_held_copy_is_pending_refuses_changes_and_completes_when_the_clock_passes_its_delay() {
    let server = held();
    server.put(
        "source",
        &[
            ("x-ms-meta-origin", "source"),
            ("x-ms-blob-content-type", "text/plain"),
        ],
        b"hello world",
    );
    let id = start_copy(&server, "copy", &[("x-ms-tags", "stage=copied")]);

    let pending = head(&server, "copy");
    assert_eq!(pending.status(), 200);
    assert_eq!(
        header(&pending, "x-ms-copy-status").as_deref(),
        Some("pending")
    );
    assert_eq!(header(&pending, "x-ms-copy-id"), Some(id.clone()));
    assert_eq!(
        header(&pending, "x-ms-copy-progress").as_deref(),
        Some("0/11")
    );
    assert!(header(&pending, "x-ms-copy-source").is_some());
    assert!(header(&pending, "x-ms-copy-completion-time").is_none());
    assert_eq!(header(&pending, "content-length").as_deref(), Some("0"));
    let pending_etag = header(&pending, "etag").unwrap();
    assert!(server.get(&blob("copy")).bytes().unwrap().is_empty());

    let listing = server.list("include=copy");
    assert!(
        listing.contains("<CopyStatus>pending</CopyStatus>"),
        "{listing}"
    );
    assert!(
        listing.contains("<CopyProgress>0/11</CopyProgress>"),
        "{listing}"
    );
    assert!(!listing.contains("CopyCompletionTime"), "{listing}");

    let blocked = [
        (
            "Put Blob",
            Method::PUT,
            blob("copy"),
            vec![("x-ms-blob-type", "BlockBlob")],
        ),
        (
            "Put Block",
            Method::PUT,
            format!("{}?comp=block&blockid=AAAA", blob("copy")),
            vec![],
        ),
        (
            "Set Metadata",
            Method::PUT,
            format!("{}?comp=metadata", blob("copy")),
            vec![("x-ms-meta-a", "b")],
        ),
        (
            "Set Properties",
            Method::PUT,
            format!("{}?comp=properties", blob("copy")),
            vec![("x-ms-blob-content-type", "x/y")],
        ),
        (
            "Set Tier",
            Method::PUT,
            format!("{}?comp=tier", blob("copy")),
            vec![("x-ms-access-tier", "Cool")],
        ),
        (
            "Snapshot",
            Method::PUT,
            format!("{}?comp=snapshot", blob("copy")),
            vec![],
        ),
        (
            "Lease",
            Method::PUT,
            format!("{}?comp=lease", blob("copy")),
            vec![
                ("x-ms-lease-action", "acquire"),
                ("x-ms-lease-duration", "-1"),
            ],
        ),
        ("Delete", Method::DELETE, blob("copy"), vec![]),
    ];
    for (name, method, path, headers) in blocked {
        let body: &[u8] = if name == "Put Block" { b"x" } else { b"" };
        let response = server.send(method, &path, &headers, body);
        assert_eq!(response.status(), 409, "{name}");
        assert_eq!(
            header(&response, "x-ms-error-code").as_deref(),
            Some("PendingCopyOperation"),
            "{name}"
        );
    }
    let again = format!("{}{}", server.blob, blob("source"));
    let second = server.send(
        Method::PUT,
        &blob("copy"),
        &[("x-ms-copy-source", &again)],
        b"",
    );
    assert_eq!(second.status(), 409);

    // Test time is wall time plus the offset, so check halfway and leave slack for a loaded machine.
    server.advance(30);
    assert_eq!(
        header(&head(&server, "copy"), "x-ms-copy-status").as_deref(),
        Some("pending")
    );
    server.advance(30);
    let done = head(&server, "copy");
    assert_eq!(
        header(&done, "x-ms-copy-status").as_deref(),
        Some("success")
    );
    assert_eq!(header(&done, "x-ms-copy-id"), Some(id.clone()));
    assert_eq!(
        header(&done, "x-ms-copy-progress").as_deref(),
        Some("11/11")
    );
    assert!(header(&done, "x-ms-copy-completion-time").is_some());
    assert_eq!(header(&done, "content-length").as_deref(), Some("11"));
    assert_eq!(header(&done, "content-type").as_deref(), Some("text/plain"));
    assert_eq!(header(&done, "x-ms-meta-origin").as_deref(), Some("source"));
    assert_ne!(header(&done, "etag"), Some(pending_etag));
    assert_eq!(
        server.get(&blob("copy")).bytes().unwrap().as_ref(),
        b"hello world"
    );
    let tags = server
        .get(&format!("{}?comp=tags", blob("copy")))
        .text()
        .unwrap();
    assert!(
        tags.contains("<Key>stage</Key>") && tags.contains("<Value>copied</Value>"),
        "{tags}"
    );
    assert!(
        server
            .list("include=copy")
            .contains("<CopyStatus>success</CopyStatus>")
    );

    assert_eq!(abort(&server, "copy", &id).status(), 409);
    let code = |response: Response| header(&response, "x-ms-error-code");
    assert_eq!(
        code(abort(&server, "copy", &id)).as_deref(),
        Some("NoPendingCopyOperation")
    );
    assert_eq!(
        code(abort(
            &server,
            "copy",
            "00000000-0000-0000-0000-000000000000"
        ))
        .as_deref(),
        Some("CopyIdMismatch")
    );
}

#[test]
fn a_held_copy_completes_on_disk_and_the_bytes_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let flags = ["--test-clock", "--async-copy-delay-seconds", SECONDS];
    {
        let server = Emulator::start(Some(dir.path()), &flags);
        server.create_container();
        server.put("source", &[], b"hello world");
        start_copy(&server, "copy", &[]);
        server.advance(60);
        assert_eq!(
            header(&head(&server, "copy"), "x-ms-copy-status").as_deref(),
            Some("success")
        );
        assert_eq!(
            server.get(&blob("copy")).bytes().unwrap().as_ref(),
            b"hello world"
        );
    }
    let server = Emulator::start(Some(dir.path()), &[]);
    let after = head(&server, "copy");
    assert_eq!(
        header(&after, "x-ms-copy-status").as_deref(),
        Some("success")
    );
    assert_eq!(header(&after, "content-length").as_deref(), Some("11"));
    assert_eq!(
        server.get(&blob("copy")).bytes().unwrap().as_ref(),
        b"hello world"
    );
}

#[test]
fn abort_cancels_a_pending_copy_and_leaves_an_empty_blob_that_can_be_copied_again() {
    let server = held();
    server.put("source", &[], b"hello world");
    let id = start_copy(&server, "copy", &[("x-ms-meta-kept", "yes")]);

    let wrong = abort(&server, "copy", "00000000-0000-0000-0000-000000000000");
    assert_eq!(wrong.status(), 409);
    assert_eq!(
        header(&wrong, "x-ms-error-code").as_deref(),
        Some("CopyIdMismatch")
    );
    assert_eq!(
        header(&head(&server, "copy"), "x-ms-copy-status").as_deref(),
        Some("pending")
    );

    assert_eq!(abort(&server, "copy", &id).status(), 204);
    let aborted = head(&server, "copy");
    assert_eq!(
        header(&aborted, "x-ms-copy-status").as_deref(),
        Some("aborted")
    );
    assert_eq!(header(&aborted, "content-length").as_deref(), Some("0"));
    assert_eq!(header(&aborted, "x-ms-meta-kept").as_deref(), Some("yes"));
    assert!(header(&aborted, "x-ms-copy-completion-time").is_some());
    assert_eq!(abort(&server, "copy", &id).status(), 409);

    server.advance(120);
    let later = head(&server, "copy");
    assert_eq!(
        header(&later, "x-ms-copy-status").as_deref(),
        Some("aborted")
    );
    assert_eq!(header(&later, "content-length").as_deref(), Some("0"));

    let retry = start_copy(&server, "copy", &[]);
    assert_ne!(retry, id);
    server.advance(60);
    assert_eq!(
        server.get(&blob("copy")).bytes().unwrap().as_ref(),
        b"hello world"
    );
}

#[test]
fn requires_sync_completes_a_copy_before_the_response() {
    let server = held();
    server.put("source", &[], b"hello world");
    let source = format!("{}{}", server.blob, blob("source"));
    let sync = server.send(
        Method::PUT,
        &blob("copy"),
        &[
            ("x-ms-copy-source", &source),
            ("x-ms-requires-sync", "True"),
        ],
        b"",
    );
    assert_eq!(sync.status(), 202);
    assert_eq!(
        header(&sync, "x-ms-copy-status").as_deref(),
        Some("success")
    );
    assert_eq!(
        server.get(&blob("copy")).bytes().unwrap().as_ref(),
        b"hello world"
    );

    let bad = server.send(
        Method::PUT,
        &blob("other"),
        &[
            ("x-ms-copy-source", &source),
            ("x-ms-requires-sync", "maybe"),
        ],
        b"",
    );
    assert_eq!(bad.status(), 400);
    assert_eq!(
        header(&bad, "x-ms-error-code").as_deref(),
        Some("InvalidHeaderValue")
    );
}

#[test]
fn a_pending_copy_fails_when_the_server_restarts_because_its_bytes_were_only_in_memory() {
    let dir = tempfile::tempdir().unwrap();
    let flags = ["--test-clock", "--async-copy-delay-seconds", SECONDS];
    let id = {
        let server = Emulator::start(Some(dir.path()), &flags);
        server.create_container();
        server.put("source", &[], b"hello world");
        start_copy(&server, "copy", &[])
    };
    let server = Emulator::start(Some(dir.path()), &flags);
    let failed = head(&server, "copy");
    assert_eq!(
        header(&failed, "x-ms-copy-status").as_deref(),
        Some("failed")
    );
    assert!(header(&failed, "x-ms-copy-status-description").is_some());
    assert_eq!(
        header(&failed, "x-ms-copy-progress").as_deref(),
        Some("0/11")
    );
    assert_eq!(header(&failed, "content-length").as_deref(), Some("0"));
    assert_eq!(abort(&server, "copy", &id).status(), 409);
    server.put("copy", &[], b"replaced");
    assert_eq!(
        server.get(&blob("copy")).bytes().unwrap().as_ref(),
        b"replaced"
    );
}

#[test]
fn a_due_copy_that_exceeds_memory_quota_fails_without_delivering_partial_bytes() {
    let server = Emulator::start(
        None,
        &[
            "--test-clock",
            "--async-copy-delay-seconds",
            SECONDS,
            "--memory-limit",
            "5",
        ],
    );
    server.create_container();
    assert_eq!(server.put("source", &[], b"hello").status(), 201);
    let id = start_copy(&server, "copy", &[("x-ms-meta-origin", "held")]);
    let pending_etag = head(&server, "copy").headers()["etag"].clone();

    server.advance(60);
    let failed = server.get(&blob("copy"));
    assert_eq!(failed.status(), 200);
    let headers = failed.headers();
    assert_eq!(headers["x-ms-copy-id"], id);
    assert_eq!(headers["x-ms-copy-status"], "failed");
    assert_eq!(headers["x-ms-copy-progress"], "0/5");
    assert_eq!(
        headers["x-ms-copy-status-description"],
        "The destination could not hold the copied bytes."
    );
    assert!(headers.contains_key("x-ms-copy-completion-time"));
    assert_eq!(headers["etag"], pending_etag);
    assert_eq!(headers["x-ms-meta-origin"], "held");
    assert!(failed.bytes().unwrap().is_empty());
    assert_eq!(
        server.get(&blob("source")).bytes().unwrap().as_ref(),
        b"hello"
    );

    assert_eq!(
        server
            .send(Method::DELETE, &blob("source"), &[], b"")
            .status(),
        202
    );
    server.advance(60);
    assert_eq!(
        head(&server, "copy").headers()["x-ms-copy-status"],
        "failed"
    );
    assert_eq!(server.put("copy", &[], b"retry").status(), 201);
    assert_eq!(
        server.get(&blob("copy")).bytes().unwrap().as_ref(),
        b"retry"
    );
}

#[test]
fn stale_copies_do_not_resurrect_or_overwrite_blobs_in_a_recreated_container() {
    let server = held();
    assert_eq!(server.put("source", &[], b"old bytes").status(), 201);
    start_copy(&server, "gone", &[]);
    start_copy(&server, "reused", &[]);
    let deleted = server.send(
        Method::DELETE,
        &format!("{CONTAINER}?restype=container"),
        &[],
        b"",
    );
    assert_eq!(deleted.status(), 202);
    server.create_container();
    let replacement = server.put("reused", &[], b"new bytes");
    assert_eq!(replacement.status(), 201);

    server.advance(60);
    let gone = head(&server, "gone");
    assert_eq!(gone.status(), 404);
    assert_eq!(gone.headers()["x-ms-error-code"], "BlobNotFound");
    let reused = server.get(&blob("reused"));
    assert_eq!(reused.status(), 200);
    assert_eq!(reused.headers()["etag"], replacement.headers()["etag"]);
    assert!(!reused.headers().contains_key("x-ms-copy-id"));
    assert_eq!(reused.bytes().unwrap().as_ref(), b"new bytes");
}

fn seeded(dir: &Path, vault_flag: bool) -> Vec<String> {
    let key = STANDARD.encode(KEY);
    let flag = if vault_flag {
        ", immutable_storage_with_versioning = true"
    } else {
        ""
    };
    let path = dir.join("azuifer.toml");
    fs::write(
        &path,
        format!(
            "[[accounts]]\nname = \"{ACCOUNT}\"\nkeys = [\"{key}\"]\n\
             containers = [{{ name = \"vault\"{flag} }}, \"plain\"]\n"
        ),
    )
    .unwrap();
    vec!["--config".into(), path.to_str().unwrap().to_owned()]
}

fn start_seeded(dir: &Path, vault_flag: bool) -> Emulator {
    let args = seeded(dir, vault_flag);
    let extra: Vec<&str> = args.iter().map(String::as_str).collect();
    Emulator::start(Some(&dir.join("data")), &extra)
}

#[test]
fn a_seeded_container_reports_version_level_immutability_and_keeps_it_across_restarts() {
    let dir = tempfile::tempdir().unwrap();
    for _ in 0..2 {
        let server = start_seeded(dir.path(), true);
        let vault = server.send(
            Method::GET,
            "/testaccount/vault?restype=container",
            &[],
            b"",
        );
        assert_eq!(vault.status(), 200);
        assert_eq!(
            header(&vault, "x-ms-immutable-storage-with-versioning-enabled").as_deref(),
            Some("true")
        );
        let head = server.send(
            Method::HEAD,
            "/testaccount/vault?restype=container",
            &[],
            b"",
        );
        assert_eq!(
            header(&head, "x-ms-immutable-storage-with-versioning-enabled").as_deref(),
            Some("true")
        );
        let plain = server.send(
            Method::GET,
            "/testaccount/plain?restype=container",
            &[],
            b"",
        );
        assert!(header(&plain, "x-ms-immutable-storage-with-versioning-enabled").is_none());

        let list = server
            .send(Method::GET, "/testaccount?comp=list", &[], b"")
            .text()
            .unwrap();
        let container = |name: &str| {
            list.split("<Container>")
                .find(|part| part.contains(&format!("<Name>{name}</Name>")))
                .unwrap_or_else(|| panic!("{name} missing from {list}"))
        };
        assert!(container("vault").contains(
            "<ImmutableStorageWithVersioningEnabled>true</ImmutableStorageWithVersioningEnabled>"
        ));
        assert!(container("plain").contains(
            "<ImmutableStorageWithVersioningEnabled>false</ImmutableStorageWithVersioningEnabled>"
        ));
    }
}

#[test]
fn seeding_only_sets_the_flag_when_it_creates_the_container() {
    let dir = tempfile::tempdir().unwrap();
    drop(start_seeded(dir.path(), false));
    let server = start_seeded(dir.path(), true);
    let vault = server.send(
        Method::GET,
        "/testaccount/vault?restype=container",
        &[],
        b"",
    );
    assert_eq!(vault.status(), 200);
    assert!(header(&vault, "x-ms-immutable-storage-with-versioning-enabled").is_none());
}

#[test]
fn create_container_has_no_request_header_for_the_flag() {
    let server = Emulator::memory();
    let response = server.send(
        Method::PUT,
        "/testaccount/vault?restype=container",
        &[("x-ms-immutable-storage-with-versioning-enabled", "true")],
        b"",
    );
    assert_eq!(response.status(), 501);
    let missing = server.send(
        Method::GET,
        "/testaccount/vault?restype=container",
        &[],
        b"",
    );
    assert_eq!(missing.status(), 404);
}
