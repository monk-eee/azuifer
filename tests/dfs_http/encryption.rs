//! DFS encryption scopes and customer-provided encryption keys (CPK, ADR-0067).

use super::*;
use sha2::Digest as _;

fn cpk_pair(seed: u8) -> (String, String) {
    let raw = [seed; 32];
    let key_b64 = STANDARD.encode(raw);
    let sha_b64 = STANDARD.encode(Sha256::digest(raw));
    (key_b64, sha_b64)
}

fn cpk_headers<'a>(key: &'a str, sha: &'a str) -> [(&'a str, &'a str); 3] {
    [
        ("x-ms-encryption-key", key),
        ("x-ms-encryption-key-sha256", sha),
        ("x-ms-encryption-algorithm", "AES256"),
    ]
}

fn opt_header(response: &Response, name: &str) -> Option<String> {
    response
        .headers()
        .get(name)
        .map(|v| v.to_str().unwrap().to_owned())
}

#[test]
fn filesystem_encryption_scope_create_head_list_and_deny_override() {
    let server = Emulator::start(&[]);
    let (key_a, sha_a) = cpk_pair(0x21);
    let cpk_a = cpk_headers(&key_a, &sha_a);

    // Default filesystem reports $account-encryption-key and deny=false.
    let default_fs = server.dfs("PUT", "/testaccount/plain?resource=filesystem", &[], b"");
    assert_eq!(default_fs.status(), 201);
    assert_eq!(
        header(&default_fs, "x-ms-default-encryption-scope"),
        "$account-encryption-key"
    );
    assert_eq!(
        header(&default_fs, "x-ms-deny-encryption-scope-override"),
        "false"
    );

    // Invalid filesystem encryption headers are rejected with 400 InvalidHeaderValue.
    dfs_error(
        server.dfs(
            "PUT",
            "/testaccount/bad1?resource=filesystem",
            &[("x-ms-deny-encryption-scope-override", "true")],
            b"",
        ),
        400,
        "InvalidHeaderValue",
    );
    dfs_error(
        server.dfs(
            "PUT",
            "/testaccount/bad2?resource=filesystem",
            &[("x-ms-default-encryption-scope", "-invalid")],
            b"",
        ),
        400,
        "InvalidHeaderValue",
    );
    dfs_error(
        server.dfs(
            "PUT",
            "/testaccount/bad3?resource=filesystem",
            &[
                ("x-ms-default-encryption-scope", "team-alpha"),
                ("x-ms-deny-encryption-scope-override", "yes"),
            ],
            b"",
        ),
        400,
        "InvalidHeaderValue",
    );

    // Scoped filesystem with deny-override enabled.
    let locked_fs = server.dfs(
        "PUT",
        "/testaccount/locked?resource=filesystem",
        &[
            ("x-ms-default-encryption-scope", "team-alpha"),
            ("x-ms-deny-encryption-scope-override", "true"),
        ],
        b"",
    );
    assert_eq!(locked_fs.status(), 201);
    assert_eq!(
        header(&locked_fs, "x-ms-default-encryption-scope"),
        "team-alpha"
    );
    assert_eq!(
        header(&locked_fs, "x-ms-deny-encryption-scope-override"),
        "true"
    );

    // HEAD filesystem surfaces persisted policy.
    let head = server.dfs("HEAD", "/testaccount/locked?resource=filesystem", &[], b"");
    assert_eq!(head.status(), 200);
    assert_eq!(header(&head, "x-ms-default-encryption-scope"), "team-alpha");
    assert_eq!(header(&head, "x-ms-deny-encryption-scope-override"), "true");

    // List File Systems includes defaultEncryptionScope and denyEncryptionScopeOverride.
    let listed: Value = serde_json::from_str(
        &server
            .dfs("GET", "/testaccount?resource=account", &[], b"")
            .text()
            .unwrap(),
    )
    .unwrap();
    let filesystems = listed["filesystems"].as_array().unwrap();
    let locked_item = filesystems.iter().find(|f| f["name"] == "locked").unwrap();
    assert_eq!(locked_item["defaultEncryptionScope"], "team-alpha");
    assert_eq!(locked_item["denyEncryptionScopeOverride"], "true");
    let plain_item = filesystems.iter().find(|f| f["name"] == "plain").unwrap();
    assert_eq!(
        plain_item["defaultEncryptionScope"],
        "$account-encryption-key"
    );
    assert_eq!(plain_item["denyEncryptionScopeOverride"], "false");

    // Creating a nested file inherits team-alpha on both the file and its implicit parent dir.
    let file = server.dfs(
        "PUT",
        "/testaccount/locked/nested/a.txt?resource=file",
        &[],
        b"",
    );
    assert_eq!(file.status(), 201);
    assert_eq!(header(&file, "x-ms-request-server-encrypted"), "true");
    assert_eq!(header(&file, "x-ms-encryption-scope"), "team-alpha");

    let parent_head = server.dfs("HEAD", "/testaccount/locked/nested", &[], b"");
    assert_eq!(parent_head.status(), 200);
    assert_eq!(header(&parent_head, "x-ms-server-encrypted"), "true");
    assert_eq!(header(&parent_head, "x-ms-encryption-scope"), "team-alpha");

    // Explicit matching scope succeeds. Live Azure answers Create Path with another scope or the
    // account key as an unsupported header (400); a customer key is forbidden by the policy (403).
    assert_eq!(
        server
            .dfs(
                "PUT",
                "/testaccount/locked/same.txt?resource=file",
                &[("x-ms-encryption-scope", "team-alpha")],
                b"",
            )
            .status(),
        201
    );
    dfs_error(
        server.dfs(
            "PUT",
            "/testaccount/locked/other.txt?resource=file",
            &[("x-ms-encryption-scope", "team-beta")],
            b"",
        ),
        400,
        "UnsupportedHeader",
    );
    dfs_error(
        server.dfs(
            "PUT",
            "/testaccount/locked/acctkey.txt?resource=file",
            &[("x-ms-encryption-scope", "$account-encryption-key")],
            b"",
        ),
        400,
        "UnsupportedHeader",
    );
    dfs_error(
        server.dfs(
            "PUT",
            "/testaccount/locked/cpk.txt?resource=file",
            &cpk_a,
            b"",
        ),
        403,
        "RequestForbiddenByContainerEncryptionPolicy",
    );
    dfs_error(
        server.dfs(
            "PUT",
            "/testaccount/locked/bad-dir?resource=directory",
            &[("x-ms-encryption-scope", "team-beta")],
            b"",
        ),
        400,
        "UnsupportedHeader",
    );

    // Append, Flush, Set Properties, and Rename also enforce deny_override on explicit scopes.
    dfs_error(
        server.dfs(
            "PATCH",
            "/testaccount/locked/same.txt?action=append&position=0",
            &[("x-ms-encryption-scope", "team-beta")],
            b"hi",
        ),
        403,
        "RequestForbiddenByContainerEncryptionPolicy",
    );
    dfs_error(
        server.dfs(
            "PATCH",
            "/testaccount/locked/same.txt?action=flush&position=0",
            &[("x-ms-encryption-scope", "team-beta")],
            b"",
        ),
        403,
        "RequestForbiddenByContainerEncryptionPolicy",
    );
    dfs_error(
        server.dfs(
            "PATCH",
            "/testaccount/locked/same.txt?action=setProperties",
            &[("x-ms-encryption-scope", "team-beta")],
            b"",
        ),
        403,
        "RequestForbiddenByContainerEncryptionPolicy",
    );
    dfs_error(
        server.dfs(
            "PUT",
            "/testaccount/locked/moved.txt",
            &[
                ("x-ms-rename-source", "/locked/same.txt"),
                ("x-ms-encryption-scope", "team-beta"),
            ],
            b"",
        ),
        403,
        "RequestForbiddenByContainerEncryptionPolicy",
    );
}

#[test]
fn path_cpk_and_scope_full_lifecycle_and_restart_durability() {
    let dir = tempfile::tempdir().unwrap();
    let (key_a, sha_a) = cpk_pair(0x5A);
    let (key_b, sha_b) = cpk_pair(0x9C);
    let cpk_a = cpk_headers(&key_a, &sha_a);
    let cpk_b = cpk_headers(&key_b, &sha_b);

    {
        let server = Emulator::start_on_disk(dir.path(), &[]);
        assert_eq!(
            server
                .dfs(
                    "PUT",
                    &format!("{LAKE}?resource=filesystem"),
                    &[("x-ms-default-encryption-scope", "corp-scope")],
                    b"",
                )
                .status(),
            201
        );

        // Validation errors: mutually exclusive scope+CPK, partial CPK, bad algo, bad key len, bad sha.
        let mut both = cpk_a.to_vec();
        both.push(("x-ms-encryption-scope", "corp-scope"));
        dfs_error(
            server.dfs("PUT", &format!("{LAKE}/bad.txt?resource=file"), &both, b""),
            400,
            "InvalidHeaderValue",
        );
        dfs_error(
            server.dfs(
                "PUT",
                &format!("{LAKE}/bad.txt?resource=file"),
                &[
                    ("x-ms-encryption-key", &key_a),
                    ("x-ms-encryption-algorithm", "AES256"),
                ],
                b"",
            ),
            400,
            "InvalidHeaderValue",
        );
        dfs_error(
            server.dfs(
                "PUT",
                &format!("{LAKE}/bad.txt?resource=file"),
                &[
                    ("x-ms-encryption-key", &key_a),
                    ("x-ms-encryption-key-sha256", &sha_a),
                    ("x-ms-encryption-algorithm", "AES128"),
                ],
                b"",
            ),
            400,
            "InvalidHeaderValue",
        );
        let short_key = STANDARD.encode([0x11u8; 16]);
        let short_sha = STANDARD.encode(Sha256::digest([0x11u8; 16]));
        dfs_error(
            server.dfs(
                "PUT",
                &format!("{LAKE}/bad.txt?resource=file"),
                &cpk_headers(&short_key, &short_sha),
                b"",
            ),
            400,
            "InvalidHeaderValue",
        );
        dfs_error(
            server.dfs(
                "PUT",
                &format!("{LAKE}/bad.txt?resource=file"),
                &cpk_headers(&key_a, &sha_b),
                b"",
            ),
            400,
            "InvalidHeaderValue",
        );

        // Explicit scope override and explicit $account-encryption-key on files.
        let scoped = server.dfs(
            "PUT",
            &format!("{LAKE}/override.txt?resource=file"),
            &[("x-ms-encryption-scope", "override-scope")],
            b"",
        );
        assert_eq!(scoped.status(), 201);
        assert_eq!(header(&scoped, "x-ms-encryption-scope"), "override-scope");
        let acct_key = server.dfs(
            "PUT",
            &format!("{LAKE}/defaultkey.txt?resource=file"),
            &[("x-ms-encryption-scope", "$account-encryption-key")],
            b"",
        );
        assert_eq!(acct_key.status(), 201);
        assert_eq!(opt_header(&acct_key, "x-ms-encryption-scope"), None);

        // Passing CPK on a non-CPK file is rejected with 409 BlobDoesNotUseCustomerSpecifiedEncryption.
        for (method, path, body) in [
            ("GET", format!("{LAKE}/override.txt"), &b""[..]),
            ("HEAD", format!("{LAKE}/override.txt"), &b""[..]),
            (
                "PATCH",
                format!("{LAKE}/override.txt?action=append&position=0"),
                &b"abc"[..],
            ),
            (
                "PATCH",
                format!("{LAKE}/override.txt?action=flush&position=0"),
                &b""[..],
            ),
            (
                "PATCH",
                format!("{LAKE}/override.txt?action=setProperties"),
                &b""[..],
            ),
        ] {
            dfs_error(
                server.dfs(method, &path, &cpk_a, body),
                409,
                "BlobDoesNotUseCustomerSpecifiedEncryption",
            );
        }

        // Create CPK directory + CPK file inside it, append (flush=false & flush=true), flush, properties, read.
        let cpk_dir = server.dfs(
            "PUT",
            &format!("{LAKE}/vault?resource=directory"),
            &cpk_a,
            b"",
        );
        assert_eq!(cpk_dir.status(), 201);
        assert_eq!(header(&cpk_dir, "x-ms-request-server-encrypted"), "true");
        assert_eq!(header(&cpk_dir, "x-ms-encryption-key-sha256"), sha_a);

        let cpk_file = server.dfs(
            "PUT",
            &format!("{LAKE}/vault/secret.txt?resource=file"),
            &cpk_a,
            b"",
        );
        assert_eq!(cpk_file.status(), 201);
        assert_eq!(header(&cpk_file, "x-ms-encryption-key-sha256"), sha_a);

        // Append without CPK is BlobUsesCustomerSpecifiedEncryption; a wrong CPK is the Mismatch (live, D-20).
        dfs_error(
            server.dfs(
                "PATCH",
                &format!("{LAKE}/vault/secret.txt?action=append&position=0"),
                &[],
                b"hello ",
            ),
            409,
            "BlobUsesCustomerSpecifiedEncryption",
        );
        dfs_error(
            server.dfs(
                "PATCH",
                &format!("{LAKE}/vault/secret.txt?action=append&position=0"),
                &cpk_b,
                b"hello ",
            ),
            409,
            "BlobCustomerSpecifiedEncryptionMismatch",
        );
        let app1 = server.dfs(
            "PATCH",
            &format!("{LAKE}/vault/secret.txt?action=append&position=0"),
            &cpk_a,
            b"hello ",
        );
        assert_eq!(app1.status(), 202);
        assert_eq!(header(&app1, "x-ms-encryption-key-sha256"), sha_a);

        // Flush without CPK -> 409; flush with matching CPK -> 200.
        dfs_error(
            server.dfs(
                "PATCH",
                &format!("{LAKE}/vault/secret.txt?action=flush&position=6"),
                &[],
                b"",
            ),
            409,
            "BlobUsesCustomerSpecifiedEncryption",
        );
        let fl = server.dfs(
            "PATCH",
            &format!("{LAKE}/vault/secret.txt?action=flush&position=6"),
            &cpk_a,
            b"",
        );
        assert_eq!(fl.status(), 200);
        assert_eq!(header(&fl, "x-ms-encryption-key-sha256"), sha_a);

        // Append with flush=true enforces CPK and echoes digest.
        let app2 = server.dfs(
            "PATCH",
            &format!("{LAKE}/vault/secret.txt?action=append&position=6&flush=true"),
            &cpk_a,
            b"world",
        );
        assert_eq!(app2.status(), 202);
        assert_eq!(header(&app2, "x-ms-encryption-key-sha256"), sha_a);

        // Set Properties on CPK file and CPK directory enforce CPK.
        let props = format!("tag={}", STANDARD.encode("topsecret"));
        dfs_error(
            server.dfs(
                "PATCH",
                &format!("{LAKE}/vault/secret.txt?action=setProperties"),
                &[("x-ms-properties", &props)],
                b"",
            ),
            409,
            "BlobUsesCustomerSpecifiedEncryption",
        );
        let mut set_props_headers = cpk_a.to_vec();
        set_props_headers.push(("x-ms-properties", &props));
        let set_f = server.dfs(
            "PATCH",
            &format!("{LAKE}/vault/secret.txt?action=setProperties"),
            &set_props_headers,
            b"",
        );
        assert_eq!(set_f.status(), 200);
        assert_eq!(header(&set_f, "x-ms-encryption-key-sha256"), sha_a);
        let set_d = server.dfs(
            "PATCH",
            &format!("{LAKE}/vault?action=setProperties"),
            &set_props_headers,
            b"",
        );
        assert_eq!(set_d.status(), 200);
        assert_eq!(header(&set_d, "x-ms-encryption-key-sha256"), sha_a);

        // Read & HEAD (getProperties, getStatus) enforce CPK; getAccessControl allows omitting CPK
        // but rejects a wrong CPK.
        for path in [
            format!("{LAKE}/vault/secret.txt"),
            format!("{LAKE}/vault/secret.txt?action=getProperties"),
            format!("{LAKE}/vault/secret.txt?action=getStatus"),
            format!("{LAKE}/vault"),
            format!("{LAKE}/vault?action=getStatus"),
        ] {
            dfs_error(
                server.dfs("HEAD", &path, &[], b""),
                409,
                "BlobUsesCustomerSpecifiedEncryption",
            );
            dfs_error(
                server.dfs("HEAD", &path, &cpk_b, b""),
                409,
                "BlobCustomerSpecifiedEncryptionMismatch",
            );
            let ok = server.dfs("HEAD", &path, &cpk_a, b"");
            assert_eq!(ok.status(), 200, "HEAD {path}");
            assert_eq!(header(&ok, "x-ms-server-encrypted"), "true");
            assert_eq!(header(&ok, "x-ms-encryption-key-sha256"), sha_a);
        }
        dfs_error(
            server.dfs("GET", &format!("{LAKE}/vault/secret.txt"), &[], b""),
            409,
            "BlobUsesCustomerSpecifiedEncryption",
        );
        let read = server.dfs("GET", &format!("{LAKE}/vault/secret.txt"), &cpk_a, b"");
        assert_eq!(read.status(), 200);
        assert_eq!(header(&read, "x-ms-server-encrypted"), "true");
        assert_eq!(header(&read, "x-ms-encryption-key-sha256"), sha_a);
        assert_eq!(read.bytes().unwrap().as_ref(), b"hello world");

        // getAccessControl succeeds without CPK on both CPK file and directory, rejects wrong CPK.
        for path in [
            format!("{LAKE}/vault/secret.txt?action=getAccessControl"),
            format!("{LAKE}/vault?action=getAccessControl"),
        ] {
            let acl = server.dfs("HEAD", &path, &[], b"");
            assert_eq!(acl.status(), 200, "getAccessControl {path}");
            assert!(!header(&acl, "x-ms-acl").is_empty());
            dfs_error(
                server.dfs("HEAD", &path, &cpk_b, b""),
                409,
                "BlobCustomerSpecifiedEncryptionMismatch",
            );
        }

        // Rename CPK file with x-ms-properties requires CPK; plain rename preserves CPK without it.
        dfs_error(
            server.dfs(
                "PUT",
                &format!("{LAKE}/vault/secret-renamed.txt"),
                &[
                    ("x-ms-rename-source", "/lake/vault/secret.txt"),
                    ("x-ms-properties", &props),
                ],
                b"",
            ),
            409,
            "BlobUsesCustomerSpecifiedEncryption",
        );
        let moved_file = server.dfs(
            "PUT",
            &format!("{LAKE}/vault/secret-renamed.txt"),
            &[("x-ms-rename-source", "/lake/vault/secret.txt")],
            b"",
        );
        assert_eq!(moved_file.status(), 201);
        assert_eq!(header(&moved_file, "x-ms-request-server-encrypted"), "true");
        assert_eq!(header(&moved_file, "x-ms-encryption-key-sha256"), sha_a);

        // Add a scoped sibling inside vault, then rename the whole directory and confirm preservation.
        assert_eq!(
            server
                .dfs(
                    "PUT",
                    &format!("{LAKE}/vault/scoped-child.txt?resource=file"),
                    &[("x-ms-encryption-scope", "child-scope")],
                    b"",
                )
                .status(),
            201
        );
        let moved_dir = server.dfs(
            "PUT",
            &format!("{LAKE}/vault-moved"),
            &[("x-ms-rename-source", "/lake/vault")],
            b"",
        );
        assert_eq!(moved_dir.status(), 201);
        assert_eq!(header(&moved_dir, "x-ms-encryption-key-sha256"), sha_a);

        // List Paths emits EncryptionScope only on non-default scopes.
        let listed: Value = serde_json::from_str(
            &server
                .dfs(
                    "GET",
                    &format!("{LAKE}?resource=filesystem&recursive=true"),
                    &[],
                    b"",
                )
                .text()
                .unwrap(),
        )
        .unwrap();
        let paths = listed["paths"].as_array().unwrap();
        let by_name = |name: &str| paths.iter().find(|p| p["name"] == name).unwrap();
        assert_eq!(by_name("override.txt")["EncryptionScope"], "override-scope");
        assert_eq!(
            by_name("vault-moved/scoped-child.txt")["EncryptionScope"],
            "child-scope"
        );
        assert!(by_name("defaultkey.txt").get("EncryptionScope").is_none());
        assert!(by_name("vault-moved").get("EncryptionScope").is_none());
    }

    // Security invariant: raw key material must NEVER appear in metadata.sqlite3.
    let db_bytes = std::fs::read(dir.path().join("metadata.sqlite3")).unwrap();
    assert!(
        !db_bytes.windows(32).any(|w| w == [0x5Au8; 32]),
        "raw CPK key bytes leaked into metadata.sqlite3"
    );
    assert!(
        !db_bytes.windows(key_a.len()).any(|w| w == key_a.as_bytes()),
        "base64 CPK key leaked into metadata.sqlite3"
    );
    assert!(
        db_bytes.windows(sha_a.len()).any(|w| w == sha_a.as_bytes()),
        "SHA-256 digest should be persisted in metadata.sqlite3"
    );

    // Restart durability: CPK and scopes remain enforced after reopening from disk.
    let restarted = Emulator::start_on_disk(dir.path(), &[]);
    dfs_error(
        restarted.dfs(
            "GET",
            &format!("{LAKE}/vault-moved/secret-renamed.txt"),
            &[],
            b"",
        ),
        409,
        "BlobUsesCustomerSpecifiedEncryption",
    );
    let read_after = restarted.dfs(
        "GET",
        &format!("{LAKE}/vault-moved/secret-renamed.txt"),
        &cpk_a,
        b"",
    );
    assert_eq!(read_after.status(), 200);
    assert_eq!(read_after.bytes().unwrap().as_ref(), b"hello world");
    let head_dir = restarted.dfs("HEAD", &format!("{LAKE}/vault-moved"), &cpk_a, b"");
    assert_eq!(head_dir.status(), 200);
    assert_eq!(header(&head_dir, "x-ms-encryption-key-sha256"), sha_a);
    let head_child = restarted.dfs(
        "HEAD",
        &format!("{LAKE}/vault-moved/scoped-child.txt"),
        &[],
        b"",
    );
    assert_eq!(head_child.status(), 200);
    assert_eq!(header(&head_child, "x-ms-encryption-scope"), "child-scope");
}
