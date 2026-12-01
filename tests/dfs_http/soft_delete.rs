//! DFS path soft delete, deleted-path listing, and `Undelete Path` (ADR-0067).

use super::*;
use serde::Deserialize;
use sha2::Digest as _;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DeletedListing {
    blobs: DeletedBlobs,
    next_marker: String,
}

#[derive(Deserialize)]
struct DeletedBlobs {
    #[serde(default, rename = "Blob")]
    entries: Vec<DeletedEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DeletedEntry {
    name: String,
    deletion_id: String,
    deleted: bool,
    properties: DeletedProperties,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DeletedProperties {
    resource_type: String,
    remaining_retention_days: u32,
    #[serde(rename = "Content-CRC64")]
    crc64: String,
    #[serde(rename = "Content-Length")]
    length: u64,
    customer_provided_key_sha256: Option<String>,
    encryption_scope: Option<String>,
}

fn deleted_listing(server: &Emulator, params: &str) -> DeletedListing {
    let response = server.blob(
        "GET",
        &format!("{LAKE}?restype=container&comp=list&showonly=deleted{params}"),
        &[],
        b"",
    );
    assert_eq!(response.status(), 200);
    quick_xml::de::from_str(&response.text().unwrap()).unwrap()
}

fn enable_soft_delete(server: &Emulator, days: u32) {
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
    assert_eq!(response.status(), 202, "enable DeleteRetentionPolicy");
}

fn cpk_pair(seed: u8) -> (String, String) {
    let raw = [seed; 32];
    (STANDARD.encode(raw), STANDARD.encode(Sha256::digest(raw)))
}

fn write_dfs_file(server: &Emulator, path: &str, headers: &[(&str, &str)], body: &[u8]) {
    let created = server.dfs("PUT", &format!("{LAKE}/{path}?resource=file"), headers, b"");
    assert_eq!(created.status(), 201, "create {path}");
    if !body.is_empty() {
        let cpk: Vec<(&str, &str)> = headers
            .iter()
            .copied()
            .filter(|(k, _)| k.starts_with("x-ms-encryption-"))
            .collect();
        let app = server.dfs(
            "PATCH",
            &format!("{LAKE}/{path}?action=append&position=0&flush=true"),
            &cpk,
            body,
        );
        assert_eq!(app.status(), 202, "append+flush {path}");
    }
}

#[test]
fn soft_delete_disabled_permanently_deletes_without_deletion_id() {
    let server = Emulator::start(&[]);
    server.filesystem();
    write_dfs_file(&server, "perm/a.txt", &[], b"gone");
    let del = server.dfs("DELETE", &format!("{LAKE}/perm/a.txt"), &[], b"");
    assert_eq!(del.status(), 200);
    assert!(del.headers().get("x-ms-deletion-id").is_none());

    assert!(deleted_listing(&server, "").blobs.entries.is_empty());
}

#[test]
fn soft_delete_file_multiple_versions_listing_and_undelete_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let (key_a, sha_a) = cpk_pair(0x33);
    let cpk_a = [
        ("x-ms-encryption-key", key_a.as_str()),
        ("x-ms-encryption-key-sha256", sha_a.as_str()),
        ("x-ms-encryption-algorithm", "AES256"),
    ];

    let restart_id: String;
    {
        let server = Emulator::start_on_disk(dir.path(), &["--test-clock"]);
        server.filesystem();
        enable_soft_delete(&server, 7);

        // Version 1: CPK, custom properties, custom POSIX permissions.
        let props_v1 = format!("rev={}", STANDARD.encode("one"));
        let mut v1_headers = cpk_a.to_vec();
        v1_headers.push(("x-ms-properties", &props_v1));
        v1_headers.push(("x-ms-permissions", "0640"));
        write_dfs_file(&server, "docs/report.txt", &v1_headers, b"payload-v1");
        let del1 = server.dfs("DELETE", &format!("{LAKE}/docs/report.txt"), &[], b"");
        assert_eq!(del1.status(), 200);
        let id1 = header(&del1, "x-ms-deletion-id");
        assert!(!id1.is_empty());

        // Version 2 at the same path with an encryption scope gets a distinct deletion_id.
        write_dfs_file(
            &server,
            "docs/report.txt",
            &[("x-ms-encryption-scope", "scope-v2")],
            b"payload-v2",
        );
        let del2 = server.dfs("DELETE", &format!("{LAKE}/docs/report.txt"), &[], b"");
        assert_eq!(del2.status(), 200);
        let id2 = header(&del2, "x-ms-deletion-id");
        assert_ne!(id1, id2);

        // Also soft-delete a path with spaces for restart durability & percent-encoding checks.
        write_dfs_file(
            &server,
            "docs/my%20file.txt",
            &[],
            b"persisted-across-restart",
        );
        let del_restart = server.dfs("DELETE", &format!("{LAKE}/docs/my%20file.txt"), &[], b"");
        assert_eq!(del_restart.status(), 200);
        restart_id = header(&del_restart, "x-ms-deletion-id");

        // WD-079: ignoring showDeleted means returning live paths, not an always-empty array.
        write_dfs_file(&server, "docs/live.txt", &[], b"live");
        let paths = |suffix: &str| {
            let resp = server.dfs(
                "GET",
                &format!("{LAKE}?resource=filesystem&directory=docs&recursive=true{suffix}"),
                &[],
                b"",
            );
            assert_eq!(resp.status(), 200);
            serde_json::from_str::<Value>(&resp.text().unwrap()).unwrap()
        };
        let live = paths("");
        assert_eq!(paths("&showDeleted=true"), live);
        assert_eq!(live["paths"].as_array().unwrap().len(), 1);
        assert_eq!(live["paths"][0]["name"], "docs/live.txt");

        let filter = "&prefix=docs/report&maxresults=1";
        let first = deleted_listing(&server, filter);
        assert!(!first.next_marker.is_empty());
        let second = deleted_listing(&server, &format!("{filter}&marker={}", first.next_marker));
        assert!(second.next_marker.is_empty());
        let ([a], [b]) = (
            first.blobs.entries.as_slice(),
            second.blobs.entries.as_slice(),
        ) else {
            panic!("expected one deletion per page")
        };
        for (entry, id, bytes) in [(a, &id1, b"payload-v1"), (b, &id2, b"payload-v2")] {
            assert!(entry.deleted);
            assert_eq!(&entry.deletion_id, id);
            assert_eq!(entry.name, "docs/report.txt");
            assert_eq!(entry.properties.remaining_retention_days, 7);
            assert_eq!(entry.properties.length, 10);
            assert_eq!(entry.properties.resource_type, "file");
            let crc = crc::Crc::<u64>::new(&crc::CRC_64_NVME).checksum(bytes);
            assert_eq!(entry.properties.crc64, STANDARD.encode(crc.to_le_bytes()));
        }
        assert_eq!(
            a.properties.customer_provided_key_sha256.as_deref(),
            Some(sha_a.as_str())
        );
        assert_eq!(b.properties.encryption_scope.as_deref(), Some("scope-v2"));

        // A DFS address refuses either selector even with a valid source. Neither restores it.
        let source1 = format!("/docs/report.txt?deletionid={id1}");
        for query in ["action=undelete", "comp=undelete", "comp=%75ndelete"] {
            dfs_error(
                server.dfs(
                    "PUT",
                    &format!("{LAKE}/docs/report.txt?{query}"),
                    &[("x-ms-undelete-source", &source1)],
                    b"",
                ),
                400,
                "MissingRequiredHeader",
            );
        }
        let restored1 = server.blob(
            "PUT",
            &format!("{LAKE}/docs/report.txt?comp=undelete"),
            &[("x-ms-undelete-source", &source1)],
            b"",
        );
        assert_eq!(restored1.status(), 200);
        assert_eq!(header(&restored1, "x-ms-resource-type"), "file");
        assert!(!etag(&restored1).is_empty());
        assert!(
            !restored1
                .headers()
                .contains_key("x-ms-encryption-key-sha256"),
            "undelete did not present a CPK to acknowledge"
        );

        // Restored v1 keeps bytes, properties, POSIX permissions, and CPK enforcement.
        dfs_error(
            server.dfs("GET", &format!("{LAKE}/docs/report.txt"), &[], b""),
            409,
            "BlobUsesCustomerSpecifiedEncryption",
        );
        let read1 = server.dfs("GET", &format!("{LAKE}/docs/report.txt"), &cpk_a, b"");
        assert_eq!(read1.status(), 200);
        assert_eq!(header(&read1, "x-ms-encryption-key-sha256"), sha_a);
        assert_eq!(header(&read1, "x-ms-properties"), props_v1);
        assert_eq!(header(&read1, "x-ms-permissions"), "rw-r-----");
        assert_eq!(read1.bytes().unwrap().as_ref(), b"payload-v1");

        // Trying to restore v2 while live path exists fails with 409 PathAlreadyExists.
        let source2 = format!("docs/report.txt?deletionid={id2}");
        blob_error(
            server.blob(
                "PUT",
                &format!("{LAKE}/docs/report.txt?comp=undelete"),
                &[("x-ms-undelete-source", &source2)],
                b"",
            ),
            409,
            "PathAlreadyExists",
        );

        // Delete live v1, then restore v2 via Azure SDK ?comp=undelete with bare x-ms-undelete-source.
        assert_eq!(
            server
                .dfs("DELETE", &format!("{LAKE}/docs/report.txt"), &[], b"")
                .status(),
            200
        );
        let restored2 = server.blob(
            "PUT",
            &format!("{LAKE}/docs/report.txt?comp=undelete"),
            &[("x-ms-undelete-source", &source2)],
            b"",
        );
        assert_eq!(restored2.status(), 200);
        assert_eq!(header(&restored2, "x-ms-resource-type"), "file");
        assert_eq!(header(&restored2, "x-ms-encryption-scope"), "scope-v2");
        let read2 = server.dfs("GET", &format!("{LAKE}/docs/report.txt"), &[], b"");
        assert_eq!(read2.status(), 200);
        assert_eq!(read2.bytes().unwrap().as_ref(), b"payload-v2");
    }

    // Restart from disk: pinned extent of soft-deleted "docs/my file.txt" survives startup recovery.
    let restarted = Emulator::start_on_disk(dir.path(), &["--test-clock"]);
    let source = format!("/docs/my%20file.txt?deletionid={restart_id}");
    let restored = restarted.blob(
        "PUT",
        &format!("{LAKE}/docs/my%20file.txt?comp=undelete"),
        &[("x-ms-undelete-source", &source)],
        b"",
    );
    assert_eq!(restored.status(), 200);
    let read = restarted.dfs("GET", &format!("{LAKE}/docs/my%20file.txt"), &[], b"");
    assert_eq!(read.status(), 200);
    assert_eq!(read.bytes().unwrap().as_ref(), b"persisted-across-restart");
}

#[test]
fn soft_delete_directory_subtree_preserves_independent_deletions_and_acls() {
    let server = Emulator::start(&["--test-clock"]);
    server.filesystem();
    enable_soft_delete(&server, 7);

    // Create directory with custom ACL + files; independently delete tree/old.txt first.
    let acl = format!(
        "user::rwx,user:{OID}:r-x,group::r-x,mask::r-x,other::---,default:user::rwx,default:group::r-x,default:other::---"
    );
    assert_eq!(
        server
            .dfs(
                "PUT",
                &format!("{LAKE}/tree?resource=directory"),
                &[("x-ms-acl", &acl)],
                b"",
            )
            .status(),
        201
    );
    write_dfs_file(&server, "tree/old.txt", &[], b"old");
    write_dfs_file(&server, "tree/sub/keep.txt", &[], b"nested-payload");

    let del_old = server.dfs("DELETE", &format!("{LAKE}/tree/old.txt"), &[], b"");
    assert_eq!(del_old.status(), 200);
    let old_id = header(&del_old, "x-ms-deletion-id");

    // Recursive soft delete of `tree`.
    let del_tree = server.dfs("DELETE", &format!("{LAKE}/tree?recursive=true"), &[], b"");
    assert_eq!(del_tree.status(), 200);
    let tree_id = header(&del_tree, "x-ms-deletion-id");
    assert_ne!(old_id, tree_id);

    let entries = deleted_listing(&server, "").blobs.entries;
    let names: Vec<_> = entries.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        ["tree", "tree/old.txt", "tree/sub", "tree/sub/keep.txt"]
    );
    assert_eq!(entries[0].properties.resource_type, "directory");
    assert_eq!(entries[0].deletion_id, tree_id);
    assert!(entries[0].properties.crc64.is_empty());

    // Undeleting tree/old.txt while parent `tree` is missing fails with 404 DestinationParentDirectoryNotFound.
    let old_src = format!("/tree/old.txt?deletionid={old_id}");
    blob_error(
        server.blob(
            "PUT",
            &format!("{LAKE}/tree/old.txt?comp=undelete"),
            &[("x-ms-undelete-source", &old_src)],
            b"",
        ),
        404,
        "DestinationParentDirectoryNotFound",
    );

    // Restore `tree`: restores tree (with ACL), tree/sub, and tree/sub/keep.txt, NOT tree/old.txt.
    let tree_src = format!("/tree?deletionid={tree_id}");
    let restored_dir = server.blob(
        "PUT",
        &format!("{LAKE}/tree?comp=undelete"),
        &[("x-ms-undelete-source", &tree_src)],
        b"",
    );
    assert_eq!(restored_dir.status(), 200);
    assert_eq!(header(&restored_dir, "x-ms-resource-type"), "directory");

    let head_acl = server.dfs(
        "HEAD",
        &format!("{LAKE}/tree?action=getAccessControl"),
        &[],
        b"",
    );
    assert_eq!(head_acl.status(), 200);
    assert!(header(&head_acl, "x-ms-acl").contains(&format!("user:{OID}:r-x")));

    let keep = server.dfs("GET", &format!("{LAKE}/tree/sub/keep.txt"), &[], b"");
    assert_eq!(keep.status(), 200);
    assert_eq!(keep.bytes().unwrap().as_ref(), b"nested-payload");

    dfs_error(
        server.dfs("HEAD", &format!("{LAKE}/tree/old.txt"), &[], b""),
        404,
        "PathNotFound",
    );

    // Now that `tree` is restored, tree/old.txt can be restored independently.
    assert_eq!(
        server
            .blob(
                "PUT",
                &format!("{LAKE}/tree/old.txt?comp=undelete"),
                &[("x-ms-undelete-source", &old_src)],
                b"",
            )
            .status(),
        200
    );
    assert_eq!(
        server
            .dfs("GET", &format!("{LAKE}/tree/old.txt"), &[], b"")
            .bytes()
            .unwrap()
            .as_ref(),
        b"old"
    );
}

#[test]
fn restoring_a_listed_child_directory_does_not_restore_its_siblings() {
    let server = Emulator::start(&[]);
    server.filesystem();
    enable_soft_delete(&server, 1);
    write_dfs_file(&server, "root/sub/a", &[], b"keep");
    write_dfs_file(&server, "root/other/b", &[], b"still deleted");
    assert_eq!(
        server
            .dfs("DELETE", &format!("{LAKE}/root?recursive=true"), &[], b"")
            .status(),
        200
    );
    let entries = deleted_listing(&server, "").blobs.entries;
    let id = &entries
        .iter()
        .find(|e| e.name == "root/sub")
        .unwrap()
        .deletion_id;
    server.directory("root");
    let response = server.blob(
        "PUT",
        &format!("{LAKE}/root/sub?comp=undelete"),
        &[("x-ms-undelete-source", &format!("?deletionid={id}"))],
        b"",
    );
    assert_eq!(response.status(), 200);
    let restored = server.dfs("GET", &format!("{LAKE}/root/sub/a"), &[], b"");
    assert_eq!(restored.status(), 200);
    assert_eq!(restored.text().unwrap(), "keep");
    dfs_error(
        server.dfs("GET", &format!("{LAKE}/root/other/b"), &[], b""),
        404,
        "PathNotFound",
    );
    let names: Vec<_> = deleted_listing(&server, "")
        .blobs
        .entries
        .into_iter()
        .map(|e| e.name)
        .collect();
    assert_eq!(names, ["root", "root/other", "root/other/b"]);
}

#[test]
fn soft_delete_expiry_and_error_paths() {
    let server = Emulator::start(&["--test-clock"]);
    server.filesystem();
    enable_soft_delete(&server, 2);

    write_dfs_file(&server, "exp/file.txt", &[], b"temp");
    let del = server.dfs("DELETE", &format!("{LAKE}/exp/file.txt"), &[], b"");
    assert_eq!(del.status(), 200);
    let del_id = header(&del, "x-ms-deletion-id");
    let valid_src = format!("/exp/file.txt?deletionid={del_id}");

    // Header and body validation errors on Undelete Path.
    dfs_error(
        server.dfs(
            "PUT",
            &format!("{LAKE}/exp/file.txt?action=undelete"),
            &[],
            b"",
        ),
        400,
        "MissingRequiredHeader",
    );
    dfs_error(
        server.dfs(
            "PUT",
            &format!("{LAKE}/exp/file.txt?comp=undelete"),
            &[],
            b"",
        ),
        400,
        "MissingRequiredHeader",
    );
    for bad_src in [
        "/exp/file.txt",
        "/exp/file.txt?deletionid=",
        "/other/file.txt?deletionid=123",
    ] {
        blob_error(
            server.blob(
                "PUT",
                &format!("{LAKE}/exp/file.txt?comp=undelete"),
                &[("x-ms-undelete-source", bad_src)],
                b"",
            ),
            400,
            "InvalidHeaderValue",
        );
    }
    blob_error(
        server.blob(
            "PUT",
            &format!("{LAKE}/exp/file.txt?comp=undelete"),
            &[("x-ms-undelete-source", &valid_src)],
            b"non-empty",
        ),
        400,
        "ContentLengthMustBeZero",
    );
    blob_error(
        server.blob(
            "PUT",
            "/testaccount/missingfs/exp/file.txt?comp=undelete",
            &[("x-ms-undelete-source", &valid_src)],
            b"",
        ),
        404,
        "ContainerNotFound",
    );
    blob_error(
        server.blob(
            "PUT",
            &format!("{LAKE}/exp/file.txt?comp=undelete"),
            &[("x-ms-undelete-source", "/exp/file.txt?deletionid=999999")],
            b"",
        ),
        404,
        "SoftDeletedBlobNotFound",
    );
    blob_error(
        server.blob(
            "GET",
            &format!("{LAKE}?restype=container&comp=list&showonly=bogus"),
            &[],
            b"",
        ),
        400,
        "InvalidQueryParameterValue",
    );

    // Parent replaced by a file -> 409 PathConflict.
    assert_eq!(
        server
            .dfs("DELETE", &format!("{LAKE}/exp"), &[], b"")
            .status(),
        200
    );
    write_dfs_file(&server, "exp", &[], b"i am a file");
    blob_error(
        server.blob(
            "PUT",
            &format!("{LAKE}/exp/file.txt?comp=undelete"),
            &[("x-ms-undelete-source", &valid_src)],
            b"",
        ),
        409,
        "PathConflict",
    );

    // Advance past 2-day retention window: soft-deleted entry expires and is lazily purged.
    server.advance(2 * 86_400 + 5);
    assert!(deleted_listing(&server, "").blobs.entries.is_empty());
    blob_error(
        server.blob(
            "PUT",
            &format!("{LAKE}/exp/file.txt?comp=undelete"),
            &[("x-ms-undelete-source", &valid_src)],
            b"",
        ),
        404,
        "SoftDeletedBlobNotFound",
    );

    // Both endpoints still enforce the HNS account boundary.
    let flat = Emulator::start_flat(&[]);
    dfs_error(
        flat.dfs(
            "PUT",
            &format!("{LAKE}/a.txt?action=undelete"),
            &[("x-ms-undelete-source", "/a.txt?deletionid=1")],
            b"",
        ),
        409,
        "HierarchicalNamespaceNotEnabled",
    );
    blob_error(
        flat.blob(
            "PUT",
            &format!("{LAKE}/a.txt?comp=undelete"),
            &[("x-ms-undelete-source", "/a.txt?deletionid=1")],
            b"",
        ),
        409,
        "HierarchicalNamespaceNotEnabled",
    );
    blob_error(
        flat.blob(
            "GET",
            &format!("{LAKE}?restype=container&comp=list&showonly=deleted"),
            &[],
            b"",
        ),
        409,
        "HierarchicalNamespaceNotEnabled",
    );
}

#[test]
fn blob_deleted_listing_and_restore_still_enforce_hns_permissions() {
    let server = Emulator::start(&["--oauth", "basic"]);
    server.filesystem();
    enable_soft_delete(&server, 1);
    write_dfs_file(&server, "dir/a", &[], b"protected");
    let path = format!("{LAKE}/dir/a");
    let id = header(&server.dfs("DELETE", &path, &[], b""), "x-ms-deletion-id");
    let who = server.token(OID);
    let list = || {
        server.send(
            &server.blob,
            "GET",
            &format!("{LAKE}?restype=container&comp=list&showonly=deleted"),
            &[],
            b"",
            &who,
        )
    };
    let restore = || {
        server.send(
            &server.blob,
            "PUT",
            &format!("{path}?comp=undelete"),
            &[("x-ms-undelete-source", &format!("?deletionid={id}"))],
            b"",
            &who,
        )
    };
    blob_error(list(), 403, "AuthorizationPermissionMismatch");
    grant(&server, "", "user::rwx,group::r-x,other::r-x");
    assert_eq!(list().status(), 200);
    blob_error(restore(), 403, "AuthorizationPermissionMismatch");
    assert_eq!(server.dfs("GET", &path, &[], b"").status(), 404);
    grant(
        &server,
        "dir",
        &format!("user::rwx,user:{OID}:rwx,group::---,mask::rwx,other::---"),
    );
    assert_eq!(restore().status(), 200);
    assert_eq!(
        server.dfs("GET", &path, &[], b"").text().unwrap(),
        "protected"
    );
}

#[test]
fn the_sdks_deleted_path_listing_on_its_blob_host_is_served_by_the_dfs_listener() {
    let server = Emulator::start(&[]);
    server.filesystem();
    enable_soft_delete(&server, 7);
    write_dfs_file(&server, "docs/a.txt", &[], b"a");
    let deleted = server.dfs("DELETE", &format!("{LAKE}/docs/a.txt"), &[], b"");
    assert_eq!(deleted.status(), 200);
    let deletion_id = header(&deleted, "x-ms-deletion-id");

    // The Data Lake SDKs derive `{account}.blob.{domain}` from their DFS URL and send
    // `list_deleted_paths` there, on the DFS port, signed as a host-style request.
    let port = server.dfs.rsplit(':').next().unwrap();
    let host = format!("{ACCOUNT}.blob.localhost:{port}");
    let dfs_host = format!("{ACCOUNT}.dfs.localhost:{port}");
    let id_only = format!("?deletionid={deletion_id}");
    for selector in ["action=undelete", "comp=undelete"] {
        dfs_error(
            server.dfs(
                "PUT",
                &format!("/lake/docs/a.txt?{selector}"),
                &[("host", &dfs_host), ("x-ms-undelete-source", &id_only)],
                b"",
            ),
            400,
            "MissingRequiredHeader",
        );
    }
    let listing = server.dfs(
        "GET",
        "/lake?restype=container&comp=list&showonly=deleted",
        &[("host", host.as_str())],
        b"",
    );
    assert_eq!(listing.status(), 200);
    let xml = listing.text().unwrap();
    assert!(xml.contains("<Name>docs/a.txt</Name>"), "{xml}");
    assert!(
        xml.contains(&format!("<DeletionId>{deletion_id}</DeletionId>")),
        "{xml}"
    );

    // Its `_undelete_path` goes to the same blob host: `PUT ?comp=undelete` carrying
    // `x-ms-undelete-source`, which Blob's own Undelete Blob never sends.
    let source = format!("docs/a.txt?deletionid={deletion_id}");
    let restored = server.dfs(
        "PUT",
        "/lake/docs/a.txt?comp=undelete",
        &[
            ("host", host.as_str()),
            ("x-ms-undelete-source", source.as_str()),
        ],
        b"",
    );
    assert_eq!(restored.status(), 200);
    assert_eq!(header(&restored, "x-ms-resource-type"), "file");
    let read = server.dfs("GET", &format!("{LAKE}/docs/a.txt"), &[], b"");
    assert_eq!(read.text().unwrap(), "a");

    // JS sends only the deletion ID in the header; the request URI supplies the path.
    let deleted = server.dfs("DELETE", &format!("{LAKE}/docs/a.txt"), &[], b"");
    assert_eq!(deleted.status(), 200);
    let source = format!("?deletionid={}", header(&deleted, "x-ms-deletion-id"));
    let headers = [("host", host.as_str()), ("x-ms-undelete-source", &source)];
    let other = server.dfs("PUT", "/lake/docs/other.txt?comp=undelete", &headers, b"");
    let restored = server.dfs("PUT", "/lake/docs/a.txt?comp=undelete", &headers, b"");
    assert_eq!(restored.status(), 200);
    blob_error(other, 404, "SoftDeletedBlobNotFound");
    assert_eq!(header(&restored, "x-ms-resource-type"), "file");
    assert_eq!(
        server
            .blob("GET", &format!("{LAKE}/docs/a.txt"), &[], b"")
            .text()
            .unwrap(),
        "a"
    );
}
