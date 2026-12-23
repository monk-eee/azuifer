//! Cross-protocol Blob ↔ DFS tests for encryption scopes, CPK, and path soft delete (ADR-0067).

use super::*;
use sha2::Digest as _;

fn cpk_pair(seed: u8) -> (String, String) {
    let raw = [seed; 32];
    (STANDARD.encode(raw), STANDARD.encode(Sha256::digest(raw)))
}

fn cpk_headers<'a>(key: &'a str, sha: &'a str) -> [(&'a str, &'a str); 3] {
    [
        ("x-ms-encryption-key", key),
        ("x-ms-encryption-key-sha256", sha),
        ("x-ms-encryption-algorithm", "AES256"),
    ]
}

pub(super) fn enable_soft_delete(server: &Emulator, days: u32) {
    let xml = format!(
        r#"<?xml version="1.0" encoding="utf-8"?>
<StorageServiceProperties>
  <DeleteRetentionPolicy>
    <Enabled>true</Enabled>
    <Days>{days}</Days>
  </DeleteRetentionPolicy>
</StorageServiceProperties>"#
    );
    let response = server.blob(
        "PUT",
        "/testaccount?restype=service&comp=properties",
        &[("content-type", "application/xml")],
        xml.as_bytes(),
    );
    assert_eq!(response.status(), 202);
}

#[test]
fn blob_and_dfs_share_encryption_scopes_and_cpk_interoperably() {
    let server = Emulator::start(None);
    let (key_a, sha_a) = cpk_pair(0x44);
    let (key_b, sha_b) = cpk_pair(0x88);
    let cpk_a = cpk_headers(&key_a, &sha_a);
    let cpk_b = cpk_headers(&key_b, &sha_b);

    // 1. Container created via Blob with a default scope is visible on DFS HEAD and List File Systems.
    assert_eq!(
        server
            .blob(
                "PUT",
                &format!("{LAKE}?restype=container"),
                &[
                    ("x-ms-default-encryption-scope", "shared-scope"),
                    ("x-ms-deny-encryption-scope-override", "false"),
                ],
                b"",
            )
            .status(),
        201
    );
    let dfs_fs_head = server.dfs("HEAD", &format!("{LAKE}?resource=filesystem"), &[], b"");
    assert_eq!(dfs_fs_head.status(), 200);
    assert_eq!(
        header(&dfs_fs_head, "x-ms-default-encryption-scope"),
        "shared-scope"
    );
    assert_eq!(
        header(&dfs_fs_head, "x-ms-deny-encryption-scope-override"),
        "false"
    );

    // 2. Filesystem created via DFS with deny_override=true is enforced by Blob Put Blob too.
    assert_eq!(
        server
            .dfs(
                "PUT",
                "/testaccount/lockedfs?resource=filesystem",
                &[
                    ("x-ms-default-encryption-scope", "dfs-locked"),
                    ("x-ms-deny-encryption-scope-override", "true"),
                ],
                b"",
            )
            .status(),
        201
    );
    let blob_c_head = server.blob("HEAD", "/testaccount/lockedfs?restype=container", &[], b"");
    assert_eq!(blob_c_head.status(), 200);
    assert_eq!(
        header(&blob_c_head, "x-ms-default-encryption-scope"),
        "dfs-locked"
    );
    assert_eq!(
        header(&blob_c_head, "x-ms-deny-encryption-scope-override"),
        "true"
    );
    let forbidden = server.blob(
        "PUT",
        "/testaccount/lockedfs/blocked.txt",
        &[
            ("x-ms-blob-type", "BlockBlob"),
            ("x-ms-encryption-scope", "other-scope"),
        ],
        b"nope",
    );
    assert_eq!(forbidden.status(), 403);
    assert_eq!(
        header(&forbidden, "x-ms-error-code"),
        "RequestForbiddenByContainerEncryptionPolicy"
    );

    // 3. Blob writes CPK blob -> DFS requires matching CPK for GET/HEAD/Append/Flush and preserves it on Rename.
    let put_cpk = server.put_blob("from-blob/secret.bin", &cpk_a, b"blob-cpk-");
    assert_eq!(header(&put_cpk, "x-ms-encryption-key-sha256"), sha_a);

    assert_eq!(
        server
            .dfs("GET", &format!("{LAKE}/from-blob/secret.bin"), &[], b"")
            .status(),
        409
    );
    assert_eq!(
        server
            .dfs("GET", &format!("{LAKE}/from-blob/secret.bin"), &cpk_b, b"")
            .status(),
        409
    );
    let dfs_read = server.dfs("GET", &format!("{LAKE}/from-blob/secret.bin"), &cpk_a, b"");
    assert_eq!(dfs_read.status(), 200);
    assert_eq!(header(&dfs_read, "x-ms-encryption-key-sha256"), sha_a);
    assert_eq!(dfs_read.bytes().unwrap().as_ref(), b"blob-cpk-");

    // Append + flush via DFS with matching CPK, then rename via DFS.
    assert_eq!(
        server
            .dfs(
                "PATCH",
                &format!("{LAKE}/from-blob/secret.bin?action=append&position=9&flush=true"),
                &cpk_a,
                b"extended",
            )
            .status(),
        202
    );
    assert_eq!(
        server
            .dfs(
                "PUT",
                &format!("{LAKE}/moved-cpk.bin"),
                &[("x-ms-rename-source", "/lake/from-blob/secret.bin")],
                b"",
            )
            .status(),
        201
    );
    // Blob GET on renamed path enforces CPK and returns extended bytes.
    assert_eq!(
        server
            .blob("GET", &format!("{LAKE}/moved-cpk.bin"), &[], b"")
            .status(),
        409
    );
    let blob_after = server.blob("GET", &format!("{LAKE}/moved-cpk.bin"), &cpk_a, b"");
    assert_eq!(blob_after.status(), 200);
    assert_eq!(header(&blob_after, "x-ms-encryption-key-sha256"), sha_a);
    assert_eq!(blob_after.bytes().unwrap().as_ref(), b"blob-cpk-extended");

    // 4. DFS writes CPK directory + CPK file + scoped file -> Blob enforces CPK and lists scopes/digests.
    assert_eq!(
        server
            .dfs(
                "PUT",
                &format!("{LAKE}/dfs-dir?resource=directory"),
                &cpk_a,
                b"",
            )
            .status(),
        201
    );
    assert_eq!(
        server
            .dfs(
                "PUT",
                &format!("{LAKE}/dfs-dir/cpk-file.txt?resource=file"),
                &cpk_a,
                b"",
            )
            .status(),
        201
    );
    assert_eq!(
        server
            .dfs(
                "PATCH",
                &format!("{LAKE}/dfs-dir/cpk-file.txt?action=append&position=0&flush=true"),
                &cpk_a,
                b"from-dfs",
            )
            .status(),
        202
    );
    assert_eq!(
        server
            .dfs(
                "PUT",
                &format!("{LAKE}/dfs-dir/scoped.txt?resource=file"),
                &[("x-ms-encryption-scope", "custom-dfs")],
                b"",
            )
            .status(),
        201
    );

    // Blob HEAD on CPK directory requires CPK and returns x-ms-encryption-key-sha256.
    assert_eq!(
        server
            .blob("HEAD", &format!("{LAKE}/dfs-dir"), &[], b"")
            .status(),
        409
    );
    let blob_dir_head = server.blob("HEAD", &format!("{LAKE}/dfs-dir"), &cpk_a, b"");
    assert_eq!(blob_dir_head.status(), 200);
    assert_eq!(header(&blob_dir_head, "x-ms-server-encrypted"), "true");
    assert_eq!(header(&blob_dir_head, "x-ms-encryption-key-sha256"), sha_a);

    // Rename directory through DFS and confirm Blob sees preserved CPK + scope under new prefix.
    assert_eq!(
        server
            .dfs(
                "PUT",
                &format!("{LAKE}/dfs-dir-v2"),
                &[("x-ms-rename-source", "/lake/dfs-dir")],
                b"",
            )
            .status(),
        201
    );
    let blob_file = server.blob(
        "GET",
        &format!("{LAKE}/dfs-dir-v2/cpk-file.txt"),
        &cpk_a,
        b"",
    );
    assert_eq!(blob_file.status(), 200);
    assert_eq!(header(&blob_file, "x-ms-encryption-key-sha256"), sha_a);
    assert_eq!(blob_file.bytes().unwrap().as_ref(), b"from-dfs");

    let blob_list = server
        .blob(
            "GET",
            &format!("{LAKE}?restype=container&comp=list&prefix=dfs-dir-v2/"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert!(
        blob_list.contains(&format!(
            "<CustomerProvidedKeySha256>{sha_a}</CustomerProvidedKeySha256>"
        )),
        "{blob_list}"
    );
    assert!(
        blob_list.contains("<EncryptionScope>custom-dfs</EncryptionScope>"),
        "{blob_list}"
    );
}

#[test]
fn undeleted_dfs_paths_are_coherent_across_blob_and_dfs() {
    let server = Emulator::start_with_clock();
    server.filesystem();
    enable_soft_delete(&server, 5);
    let (key_a, sha_a) = cpk_pair(0x66);
    let cpk_a = cpk_headers(&key_a, &sha_a);

    // Write a CPK blob via Blob and a scoped file via DFS under `shared/`.
    server.put_blob("shared/blob-cpk.txt", &cpk_a, b"secret-blob");
    assert_eq!(
        server
            .dfs(
                "PUT",
                &format!("{LAKE}/shared/dfs-scoped.txt?resource=file"),
                &[("x-ms-encryption-scope", "analytics-scope")],
                b"",
            )
            .status(),
        201
    );
    assert_eq!(
        server
            .dfs(
                "PATCH",
                &format!("{LAKE}/shared/dfs-scoped.txt?action=append&position=0&flush=true"),
                &[],
                b"scoped-data",
            )
            .status(),
        202
    );

    // Soft-delete the directory recursively via DFS.
    let del = server.dfs("DELETE", &format!("{LAKE}/shared?recursive=true"), &[], b"");
    assert_eq!(del.status(), 200);
    let del_id = header(&del, "x-ms-deletion-id");

    // While soft-deleted, both Blob and DFS report 404.
    assert_eq!(
        server
            .blob("HEAD", &format!("{LAKE}/shared/blob-cpk.txt"), &cpk_a, b"")
            .status(),
        404
    );
    assert_eq!(
        server
            .dfs("HEAD", &format!("{LAKE}/shared/dfs-scoped.txt"), &[], b"")
            .status(),
        404
    );

    // Undelete via Azure SDK wire form (?comp=undelete).
    let src = format!("/shared?deletionid={del_id}");
    let restored = server.blob(
        "PUT",
        &format!("{LAKE}/shared?comp=undelete"),
        &[("x-ms-undelete-source", &src)],
        b"",
    );
    assert_eq!(restored.status(), 200);
    assert_eq!(header(&restored, "x-ms-resource-type"), "directory");

    // Both Blob and DFS see identical bytes, ETag, CPK, and encryption scope on the restored tree.
    let blob_cpk = server.blob("GET", &format!("{LAKE}/shared/blob-cpk.txt"), &cpk_a, b"");
    let dfs_cpk = server.dfs("GET", &format!("{LAKE}/shared/blob-cpk.txt"), &cpk_a, b"");
    assert_eq!(blob_cpk.status(), 200);
    assert_eq!(dfs_cpk.status(), 200);
    assert_eq!(etag(&blob_cpk), etag(&dfs_cpk));
    assert_eq!(blob_cpk.bytes().unwrap().as_ref(), b"secret-blob");
    assert_eq!(dfs_cpk.bytes().unwrap().as_ref(), b"secret-blob");
    assert_eq!(
        server
            .blob("GET", &format!("{LAKE}/shared/blob-cpk.txt"), &[], b"")
            .status(),
        409
    );

    let blob_scoped = server.blob("GET", &format!("{LAKE}/shared/dfs-scoped.txt"), &[], b"");
    let dfs_scoped = server.dfs("GET", &format!("{LAKE}/shared/dfs-scoped.txt"), &[], b"");
    assert_eq!(blob_scoped.status(), 200);
    assert_eq!(dfs_scoped.status(), 200);
    assert_eq!(etag(&blob_scoped), etag(&dfs_scoped));
    assert_eq!(
        header(&blob_scoped, "x-ms-encryption-scope"),
        "analytics-scope"
    );
    assert_eq!(
        header(&dfs_scoped, "x-ms-encryption-scope"),
        "analytics-scope"
    );
    assert_eq!(blob_scoped.bytes().unwrap().as_ref(), b"scoped-data");
    assert_eq!(dfs_scoped.bytes().unwrap().as_ref(), b"scoped-data");
}
