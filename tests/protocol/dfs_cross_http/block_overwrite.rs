//! Put Block and Put Block List over files Data Lake created (ADR-0085).

use super::{encryption_soft_delete::enable_soft_delete, *};

const FILE: &str = "/testaccount/lake/dir/file.txt";
const LIST: &[u8] = b"<BlockList><Latest>YQ==</Latest></BlockList>";

fn stage(server: &Emulator, path: &str) -> Response {
    let path = format!("{path}?comp=block&blockid=YQ%3D%3D");
    server.blob("PUT", &path, &[], b"replaced")
}

fn commit(server: &Emulator, path: &str) -> Response {
    server.blob("PUT", &format!("{path}?comp=blocklist"), &[], LIST)
}

#[track_caller]
fn refused(response: Response) {
    assert_eq!(response.status(), 409);
    assert_eq!(
        header(&response, "x-ms-error-code"),
        "BlobOperationNotSupported"
    );
    let body = response.text().unwrap();
    assert!(
        body.contains("Data Lake API") && body.contains("Put Blob"),
        "{body}"
    );
}

#[track_caller]
fn replaced_by_blocks(server: &Emulator, path: &str) {
    assert_eq!(stage(server, path).status(), 201);
    assert_eq!(commit(server, path).status(), 201);
    let read = server.dfs("GET", path, &[], b"");
    assert_eq!(read.bytes().unwrap().as_ref(), b"replaced");
}

#[test]
fn a_file_created_through_dfs_refuses_blocks_and_takes_a_put_blob() {
    let server = Emulator::start(None);
    server.filesystem();
    // A block staged while the name was free cannot be committed over the file either.
    assert_eq!(stage(&server, FILE).status(), 201);
    let written = server.dfs_file("dir/file.txt", b"original");
    let source = format!("{}{LAKE}/source", server.blob);
    server.put_blob("source", &[], b"from url");

    refused(stage(&server, FILE));
    refused(server.blob(
        "PUT",
        &format!("{FILE}?comp=block&blockid=YQ%3D%3D"),
        &[("x-ms-copy-source", source.as_str())],
        b"",
    ));
    refused(commit(&server, FILE));
    let empty = server.blob(
        "PUT",
        &format!("{FILE}?comp=blocklist"),
        &[],
        b"<BlockList/>",
    );
    refused(empty);
    let after = server.dfs("GET", FILE, &[], b"");
    assert_eq!(etag(&after), etag(&written));
    assert_eq!(after.bytes().unwrap().as_ref(), b"original");

    server.put_blob("dir/file.txt", &[], b"put blob");
    replaced_by_blocks(&server, FILE);
}

#[test]
fn files_the_blob_api_created_still_take_blocks_after_a_data_lake_append() {
    let server = Emulator::start(None);
    server.filesystem();
    server.put_blob("dir/file.txt", &[], b"blob");
    for (query, body) in [
        ("action=append&position=4", b"+dfs".as_slice()),
        ("action=flush&position=8", b""),
    ] {
        let response = server.dfs("PATCH", &format!("{FILE}?{query}"), &[], body);
        assert!(response.status().is_success(), "{query}");
    }
    replaced_by_blocks(&server, FILE);

    // Path - Create over the same name makes it a Data Lake file.
    server.dfs_file("dir/file.txt", b"original");
    refused(stage(&server, FILE));
}

#[test]
fn a_file_keeps_its_origin_through_rename_undelete_and_restart() {
    let state = tempfile::tempdir().unwrap();
    let server = Emulator::start(Some(state.path()));
    server.filesystem();
    enable_soft_delete(&server, 3);
    server.dfs_file("dir/old.txt", b"original");
    let renamed = server.dfs(
        "PUT",
        FILE,
        &[("x-ms-rename-source", "/lake/dir/old.txt")],
        b"",
    );
    assert_eq!(renamed.status(), 201);
    refused(stage(&server, FILE));

    let deleted = server.dfs("DELETE", FILE, &[], b"");
    assert_eq!(deleted.status(), 200);
    let id = header(&deleted, "x-ms-deletion-id").to_owned();
    let undelete = server.blob(
        "PUT",
        &format!("{FILE}?comp=undelete"),
        &[(
            "x-ms-undelete-source",
            &format!("/dir/file.txt?deletionid={id}"),
        )],
        b"",
    );
    assert_eq!(undelete.status(), 200);
    refused(stage(&server, FILE));

    drop(server);
    let server = Emulator::start(Some(state.path()));
    refused(stage(&server, FILE));
    refused(commit(&server, FILE));
}
