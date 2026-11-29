//! Blob immutability policies and legal holds are enforced by every mutating DFS operation
//! (ADR-0054): the two protocols share one file, so a protected file must not change, move or
//! disappear through DFS while Blob refuses the same.

use super::*;

const POLICY: &str = "BlobImmutableDueToPolicy";
const HOLD: &str = "BlobImmutableDueToLegalHold";
const FILE: &str = "/testaccount/lake/dir/locked.txt";
const BYTES: &[u8] = b"original";

fn until(seconds: u64) -> String {
    httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(seconds))
}

fn server(versioned: bool) -> Emulator {
    let mut extra = vec!["--test-clock"];
    if versioned {
        extra.extend(["--versioning-accounts", ACCOUNT]);
    }
    let server = Emulator::launch(None, &extra);
    server.filesystem();
    server.dfs_file("dir/locked.txt", BYTES);
    server.dfs_file("dir/free.txt", b"free");
    server.dfs_file("other.txt", b"other");
    server
}

fn set_policy(server: &Emulator, mode: &str, seconds: u64) {
    let until = until(seconds);
    let response = server.blob(
        "PUT",
        &format!("{FILE}?comp=immutabilityPolicies"),
        &[
            ("x-ms-immutability-policy-until-date", &until),
            ("x-ms-immutability-policy-mode", mode),
        ],
        b"",
    );
    assert_eq!(response.status(), 200, "set policy");
}

fn clear_policy(server: &Emulator) {
    let response = server.blob(
        "DELETE",
        &format!("{FILE}?comp=immutabilityPolicies"),
        &[],
        b"",
    );
    assert_eq!(response.status(), 200, "clear policy");
}

fn set_hold_on(server: &Emulator, path: &str, on: bool) {
    let response = server.blob(
        "PUT",
        &format!("{path}?comp=legalhold"),
        &[("x-ms-legal-hold", if on { "true" } else { "false" })],
        b"",
    );
    assert_eq!(response.status(), 200, "legal hold");
}

fn set_hold(server: &Emulator, on: bool) {
    set_hold_on(server, FILE, on);
}

fn rename(server: &Emulator, from: &str, to: &str) -> Response {
    server.dfs(
        "PUT",
        &format!("{LAKE}/{to}"),
        &[("x-ms-rename-source", &format!("/lake/{from}"))],
        b"",
    )
}

const OPERATIONS: [&str; 11] = [
    "create over the file",
    "append",
    "append and flush",
    "flush",
    "set properties",
    "rename the file",
    "rename a parent directory",
    "rename another file onto it",
    "delete the file",
    "delete the parent directory recursively",
    "delete the filesystem",
];

fn attempt(server: &Emulator, operation: &str) -> Response {
    let append = format!("{FILE}?action=append&position=8");
    match operation {
        "create over the file" => server.dfs("PUT", &format!("{FILE}?resource=file"), &[], b""),
        "append" => server.dfs("PATCH", &append, &[], b"!"),
        "append and flush" => server.dfs("PATCH", &format!("{append}&flush=true"), &[], b"!"),
        "flush" => server.dfs(
            "PATCH",
            &format!("{FILE}?action=flush&position=8"),
            &[],
            b"",
        ),
        "set properties" => server.dfs(
            "PATCH",
            &format!("{FILE}?action=setProperties"),
            &[("x-ms-properties", "a=MQ==")],
            b"",
        ),
        "rename the file" => rename(server, "dir/locked.txt", "moved.txt"),
        "rename a parent directory" => rename(server, "dir", "moved"),
        "rename another file onto it" => rename(server, "other.txt", "dir/locked.txt"),
        "delete the file" => server.dfs("DELETE", FILE, &[], b""),
        "delete the parent directory recursively" => {
            server.dfs("DELETE", &format!("{LAKE}/dir?recursive=true"), &[], b"")
        }
        "delete the filesystem" => {
            server.dfs("DELETE", &format!("{LAKE}?resource=filesystem"), &[], b"")
        }
        other => panic!("unknown operation {other}"),
    }
}

fn names(server: &Emulator, query: &str) -> Vec<(String, bool)> {
    let listing = server.dfs(
        "GET",
        &format!("{LAKE}?resource=filesystem&{query}"),
        &[],
        b"",
    );
    assert_eq!(listing.status(), 200);
    let listing: Value = serde_json::from_slice(&listing.bytes().unwrap()).unwrap();
    let mut found: Vec<(String, bool)> = listing["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|path| {
            (
                path["name"].as_str().unwrap().to_owned(),
                path["isDirectory"] == "true",
            )
        })
        .collect();
    found.sort();
    found
}

#[derive(Debug, PartialEq)]
struct State {
    bytes: Vec<u8>,
    etag: String,
    names: Vec<(String, bool)>,
    free: Vec<u8>,
}

/// The protected file's bytes and ETag as Blob reads them, and every path in the filesystem.
fn state(server: &Emulator) -> State {
    let blob = server.blob("GET", FILE, &[], b"");
    assert_eq!(blob.status(), 200, "the protected file is still there");
    let etag = etag(&blob);
    let bytes = blob.bytes().unwrap().to_vec();
    let free = server.blob("GET", &format!("{LAKE}/dir/free.txt"), &[], b"");
    State {
        bytes,
        etag,
        names: names(server, "recursive=true"),
        free: free.bytes().unwrap().to_vec(),
    }
}

fn every_mutation_is_refused_and_changes_nothing(server: &Emulator, code: &str) {
    let before = state(server);
    assert_eq!(before.bytes, BYTES);
    for operation in OPERATIONS {
        dfs_error(attempt(server, operation), 409, code);
        assert_eq!(state(server), before, "{operation} left a trace");
    }
    // Blob refuses the same file the same way.
    dfs_error(server.blob("DELETE", FILE, &[], b""), 409, code);
}

#[test]
fn an_unlocked_policy_protects_a_file_from_every_dfs_mutation() {
    let server = server(false);
    set_policy(&server, "unlocked", 3600);
    every_mutation_is_refused_and_changes_nothing(&server, POLICY);
}

#[test]
fn a_locked_policy_protects_a_file_from_every_dfs_mutation() {
    let server = server(false);
    set_policy(&server, "locked", 3600);
    every_mutation_is_refused_and_changes_nothing(&server, POLICY);
}

#[test]
fn a_legal_hold_protects_a_file_from_every_dfs_mutation() {
    let server = server(false);
    set_hold(&server, true);
    every_mutation_is_refused_and_changes_nothing(&server, HOLD);
}

#[test]
fn dfs_mutations_work_again_once_the_protection_is_gone() {
    let server = server(false);
    set_policy(&server, "unlocked", 3600);
    set_hold(&server, true);
    // The hold is reported first while both apply.
    dfs_error(attempt(&server, "append and flush"), 409, HOLD);
    set_hold(&server, false);
    dfs_error(attempt(&server, "append and flush"), 409, POLICY);
    clear_policy(&server);
    assert_eq!(attempt(&server, "append and flush").status(), 202);
    assert_eq!(attempt(&server, "set properties").status(), 200);
    assert_eq!(rename(&server, "dir", "moved").status(), 201);
    let moved = server.blob("GET", "/testaccount/lake/moved/locked.txt", &[], b"");
    assert_eq!(moved.bytes().unwrap().as_ref(), b"original!");
    let deleted = server.dfs("DELETE", &format!("{LAKE}/moved?recursive=true"), &[], b"");
    assert_eq!(deleted.status(), 200);
}

#[test]
fn an_unlocked_policy_stops_protecting_a_file_when_it_expires() {
    let server = server(false);
    set_policy(&server, "unlocked", 60);
    dfs_error(attempt(&server, "delete the file"), 409, POLICY);
    server.advance(61);
    assert_eq!(attempt(&server, "append and flush").status(), 202);
    assert_eq!(rename(&server, "dir/locked.txt", "moved.txt").status(), 201);
    let deleted = server.dfs("DELETE", &format!("{LAKE}/moved.txt"), &[], b"");
    assert_eq!(deleted.status(), 200);
}

/// A recursive delete is refused before it removes anything, even when the protected file
/// would only have been reached by a later batch of the same delete.
#[test]
fn a_recursive_delete_refused_for_a_protected_file_removes_nothing_in_any_batch() {
    let server = server(false);
    for index in 0..1005 {
        let path = format!("{LAKE}/big/dir{}/f{index}?resource=file", index % 7);
        assert_eq!(server.dfs("PUT", &path, &[], b"").status(), 201);
    }
    // Entries go deepest and last name first, so this one is in the second batch.
    server.dfs_file("big/a-protected.txt", b"held");
    set_hold_on(&server, "/testaccount/lake/big/a-protected.txt", true);
    let big = format!("{LAKE}/big?recursive=true");
    dfs_error(server.dfs("DELETE", &big, &[], b""), 409, HOLD);
    let files = names(&server, "recursive=true&directory=big")
        .into_iter()
        .filter(|(_, directory)| !directory)
        .count();
    assert_eq!(files, 1006, "no file was deleted");
}

/// With versions kept, Blob lets a protected file be overwritten (the protected state stays
/// behind as a version) but never deleted; DFS does the same and never moves it.
#[test]
fn a_versioned_account_keeps_the_blob_rule_for_dfs_writes_and_refuses_deletes_and_renames() {
    let server = server(true);
    set_policy(&server, "unlocked", 3600);
    for operation in [
        "delete the file",
        "delete the parent directory recursively",
        "rename the file",
        "rename a parent directory",
        "delete the filesystem",
    ] {
        dfs_error(attempt(&server, operation), 409, POLICY);
    }
    assert_eq!(attempt(&server, "append and flush").status(), 202);
    // The protected version stays behind at this name, so the name still cannot move.
    dfs_error(attempt(&server, "rename a parent directory"), 409, POLICY);
    dfs_error(attempt(&server, "rename the file"), 409, POLICY);
    let current = server.blob("GET", FILE, &[], b"");
    assert!(
        !current
            .headers()
            .contains_key("x-ms-immutability-policy-mode")
    );
    assert_eq!(current.bytes().unwrap().as_ref(), b"original!");
    let listing = server.blob(
        "GET",
        &format!("{LAKE}?restype=container&comp=list&include=versions"),
        &[],
        b"",
    );
    let listing = listing.text().unwrap();
    assert!(
        listing.matches("<Name>dir/locked.txt</Name>").count() >= 2,
        "{listing}"
    );
}
