use super::{ACCOUNT, Emulator, cpk_pair, header_str};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;
use sha2::{Digest, Sha256};
use std::fs;

#[test]
fn cpk_header_validation_errors() {
    let emu = Emulator::start(None);
    assert_eq!(
        emu.send(Method::PUT, "/box?restype=container", &[], b"")
            .status(),
        201
    );
    let (key_a, sha_a) = cpk_pair(0x21);
    let (_, sha_b) = cpk_pair(0x22);
    let short_key = STANDARD.encode([0x55u8; 16]);
    let short_sha = STANDARD.encode(Sha256::digest([0x55u8; 16]));

    let cases: [(&str, Vec<(&str, &str)>); 5] = [
        (
            "missing-sha",
            vec![
                ("x-ms-blob-type", "BlockBlob"),
                ("x-ms-encryption-key", &key_a),
                ("x-ms-encryption-algorithm", "AES256"),
            ],
        ),
        (
            "bad-algo",
            vec![
                ("x-ms-blob-type", "BlockBlob"),
                ("x-ms-encryption-key", &key_a),
                ("x-ms-encryption-key-sha256", &sha_a),
                ("x-ms-encryption-algorithm", "AES128"),
            ],
        ),
        (
            "wrong-length",
            vec![
                ("x-ms-blob-type", "BlockBlob"),
                ("x-ms-encryption-key", &short_key),
                ("x-ms-encryption-key-sha256", &short_sha),
                ("x-ms-encryption-algorithm", "AES256"),
            ],
        ),
        (
            "wrong-sha",
            vec![
                ("x-ms-blob-type", "BlockBlob"),
                ("x-ms-encryption-key", &key_a),
                ("x-ms-encryption-key-sha256", &sha_b),
                ("x-ms-encryption-algorithm", "AES256"),
            ],
        ),
        (
            "scope-plus-cpk",
            vec![
                ("x-ms-blob-type", "BlockBlob"),
                ("x-ms-encryption-scope", "tenant-a"),
                ("x-ms-encryption-key", &key_a),
                ("x-ms-encryption-key-sha256", &sha_a),
                ("x-ms-encryption-algorithm", "AES256"),
            ],
        ),
    ];

    for (label, hdrs) in cases {
        let resp = emu.send(Method::PUT, "/box/invalid.txt", &hdrs, b"data");
        assert_eq!(resp.status(), 400, "{label}");
        assert_eq!(
            header_str(&resp, "x-ms-error-code"),
            Some("InvalidHeaderValue"),
            "{label}"
        );
    }
}

#[test]
fn cpk_block_blob_lifecycle_metadata_snapshot_list_copy_and_rotation() {
    let emu = Emulator::start(None);
    assert_eq!(
        emu.send(Method::PUT, "/cpk?restype=container", &[], b"")
            .status(),
        201
    );
    let (key_a, sha_a) = cpk_pair(0x31);
    let (key_b, sha_b) = cpk_pair(0x32);
    let cpk_a = [
        ("x-ms-encryption-key", key_a.as_str()),
        ("x-ms-encryption-key-sha256", sha_a.as_str()),
        ("x-ms-encryption-algorithm", "AES256"),
    ];
    let cpk_b = [
        ("x-ms-encryption-key", key_b.as_str()),
        ("x-ms-encryption-key-sha256", sha_b.as_str()),
        ("x-ms-encryption-algorithm", "AES256"),
    ];

    // Put Blob with CPK key A and metadata.
    let put = emu.send(
        Method::PUT,
        "/cpk/secret.txt",
        &[
            ("x-ms-blob-type", "BlockBlob"),
            ("x-ms-meta-classified", "topsecret"),
            cpk_a[0],
            cpk_a[1],
            cpk_a[2],
        ],
        b"classified-body",
    );
    assert_eq!(put.status(), 201);
    assert_eq!(
        header_str(&put, "x-ms-request-server-encrypted"),
        Some("true")
    );
    assert_eq!(
        header_str(&put, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );

    // Reads, HEAD, metadata, Set Metadata, and Snapshot without CPK or with wrong key fail with 409.
    for (method, path, extra) in [
        (Method::GET, "/cpk/secret.txt", &[][..]),
        (Method::GET, "/cpk/secret.txt", &cpk_b[..]),
        (Method::HEAD, "/cpk/secret.txt", &[][..]),
        (Method::GET, "/cpk/secret.txt?comp=metadata", &[][..]),
        (Method::PUT, "/cpk/secret.txt?comp=metadata", &[][..]),
        (Method::PUT, "/cpk/secret.txt?comp=snapshot", &[][..]),
        (Method::PUT, "/cpk/secret.txt?comp=snapshot", &cpk_b[..]),
    ] {
        let resp = emu.send(method.clone(), path, extra, b"");
        assert_eq!(resp.status(), 409, "{method} {path}");
        let expected = if extra.is_empty() {
            "BlobUsesCustomerSpecifiedEncryption"
        } else {
            "BlobCustomerSpecifiedEncryptionMismatch"
        };
        assert_eq!(
            header_str(&resp, "x-ms-error-code"),
            Some(expected),
            "{method} {path}"
        );
    }

    // Matching CPK succeeds for GET, HEAD, GET/PUT metadata, and Snapshot.
    let get = emu.send(Method::GET, "/cpk/secret.txt", &cpk_a, b"");
    assert_eq!(get.status(), 200);
    assert_eq!(header_str(&get, "x-ms-server-encrypted"), Some("true"));
    assert_eq!(
        header_str(&get, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );
    assert_eq!(header_str(&get, "x-ms-meta-classified"), Some("topsecret"));
    assert_eq!(get.text().expect("body"), "classified-body");

    let set_meta = emu.send(
        Method::PUT,
        "/cpk/secret.txt?comp=metadata",
        &[
            ("x-ms-meta-classified", "updated"),
            cpk_a[0],
            cpk_a[1],
            cpk_a[2],
        ],
        b"",
    );
    assert_eq!(set_meta.status(), 200);
    assert_eq!(
        header_str(&set_meta, "x-ms-request-server-encrypted"),
        Some("true")
    );
    assert_eq!(
        header_str(&set_meta, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );

    let get_meta = emu.send(Method::GET, "/cpk/secret.txt?comp=metadata", &cpk_a, b"");
    assert_eq!(get_meta.status(), 200);
    assert_eq!(
        header_str(&get_meta, "x-ms-meta-classified"),
        Some("updated")
    );
    assert_eq!(
        header_str(&get_meta, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );

    let snap = emu.send(Method::PUT, "/cpk/secret.txt?comp=snapshot", &cpk_a, b"");
    assert_eq!(snap.status(), 201);
    assert_eq!(
        header_str(&snap, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );
    let snap_id = header_str(&snap, "x-ms-snapshot")
        .expect("snapshot id")
        .to_owned();
    let snap_path = format!("/cpk/secret.txt?snapshot={snap_id}");
    assert_eq!(emu.send(Method::GET, &snap_path, &[], b"").status(), 409);
    let snap_get = emu.send(Method::GET, &snap_path, &cpk_a, b"");
    assert_eq!(snap_get.status(), 200);
    assert_eq!(snap_get.text().expect("snap body"), "classified-body");

    // List Blobs with include=metadata exposes SHA-256 and Encrypted="true", never plaintext metadata.
    let list = emu.send(
        Method::GET,
        "/cpk?restype=container&comp=list&include=metadata",
        &[],
        b"",
    );
    assert_eq!(list.status(), 200);
    let xml = list.text().expect("list xml");
    assert!(xml.contains(&format!(
        "<CustomerProvidedKeySha256>{sha_a}</CustomerProvidedKeySha256>"
    )));
    assert!(xml.contains("<Metadata Encrypted=\"true\"></Metadata>"));
    assert!(
        !xml.contains("updated"),
        "CPK metadata leaked in List Blobs: {xml}"
    );

    // Same-instance Copy Blob from a CPK source is rejected; copying plain -> CPK works.
    let copy_from_cpk = emu.send(
        Method::PUT,
        "/cpk/stolen.txt",
        &[(
            "x-ms-copy-source",
            &format!("{}/{ACCOUNT}/cpk/secret.txt", emu.blob),
        )],
        b"",
    );
    assert_eq!(copy_from_cpk.status(), 409);
    assert_eq!(
        header_str(&copy_from_cpk, "x-ms-error-code"),
        Some("BlobUsesCustomerSpecifiedEncryption")
    );

    assert_eq!(
        emu.send(
            Method::PUT,
            "/cpk/plain.txt",
            &[("x-ms-blob-type", "BlockBlob")],
            b"open-data",
        )
        .status(),
        201
    );
    // Sending CPK on a non-CPK blob fails with 409 BlobDoesNotUseCustomerSpecifiedEncryption.
    let cpk_on_plain = emu.send(Method::GET, "/cpk/plain.txt", &cpk_a, b"");
    assert_eq!(cpk_on_plain.status(), 409);
    assert_eq!(
        header_str(&cpk_on_plain, "x-ms-error-code"),
        Some("BlobDoesNotUseCustomerSpecifiedEncryption")
    );

    let copy_to_cpk = emu.send(
        Method::PUT,
        "/cpk/copied-cpk.txt",
        &[
            (
                "x-ms-copy-source",
                &format!("{}/{ACCOUNT}/cpk/plain.txt", emu.blob),
            ),
            cpk_b[0],
            cpk_b[1],
            cpk_b[2],
        ],
        b"",
    );
    assert_eq!(copy_to_cpk.status(), 202);
    assert_eq!(
        header_str(&copy_to_cpk, "x-ms-encryption-key-sha256"),
        Some(sha_b.as_str())
    );
    assert_eq!(
        emu.send(Method::GET, "/cpk/copied-cpk.txt", &[], b"")
            .status(),
        409
    );
    assert_eq!(
        emu.send(Method::GET, "/cpk/copied-cpk.txt", &cpk_b, b"")
            .text()
            .expect("copied body"),
        "open-data"
    );

    // Key rotation via Put Blob overwrite with key B replaces key A.
    let rotated = emu.send(
        Method::PUT,
        "/cpk/secret.txt",
        &[
            ("x-ms-blob-type", "BlockBlob"),
            cpk_b[0],
            cpk_b[1],
            cpk_b[2],
        ],
        b"rotated-body",
    );
    assert_eq!(rotated.status(), 201);
    assert_eq!(
        emu.send(Method::GET, "/cpk/secret.txt", &cpk_a, b"")
            .status(),
        409
    );
    let after_rotate = emu.send(Method::GET, "/cpk/secret.txt", &cpk_b, b"");
    assert_eq!(after_rotate.status(), 200);
    assert_eq!(after_rotate.text().expect("rotated"), "rotated-body");

    // Delete Blob succeeds without CPK headers (with snapshots included).
    let del = emu.send(
        Method::DELETE,
        "/cpk/secret.txt",
        &[("x-ms-delete-snapshots", "include")],
        b"",
    );
    assert_eq!(del.status(), 202);
}

#[test]
fn cpk_staged_blocks_page_and_append_blobs() {
    let emu = Emulator::start(None);
    assert_eq!(
        emu.send(Method::PUT, "/kinds?restype=container", &[], b"")
            .status(),
        201
    );
    let (key_a, sha_a) = cpk_pair(0x41);
    let (key_b, sha_b) = cpk_pair(0x42);
    let cpk_a = [
        ("x-ms-encryption-key", key_a.as_str()),
        ("x-ms-encryption-key-sha256", sha_a.as_str()),
        ("x-ms-encryption-algorithm", "AES256"),
    ];
    let cpk_b = [
        ("x-ms-encryption-key", key_b.as_str()),
        ("x-ms-encryption-key-sha256", sha_b.as_str()),
        ("x-ms-encryption-algorithm", "AES256"),
    ];

    // Staged blocks with CPK key A.
    let blk1 = emu.send(
        Method::PUT,
        "/kinds/staged.txt?comp=block&blockid=YmxrMQ%3D%3D",
        &cpk_a,
        b"part1-",
    );
    assert_eq!(blk1.status(), 201);
    assert_eq!(
        header_str(&blk1, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );
    let list_xml = b"<BlockList><Latest>YmxrMQ==</Latest></BlockList>";

    // Committing without CPK or with key B is rejected.
    assert_eq!(
        emu.send(
            Method::PUT,
            "/kinds/staged.txt?comp=blocklist",
            &[],
            list_xml
        )
        .status(),
        409
    );
    assert_eq!(
        emu.send(
            Method::PUT,
            "/kinds/staged.txt?comp=blocklist",
            &cpk_b,
            list_xml
        )
        .status(),
        409
    );
    // Committing with matching key A succeeds.
    let commit = emu.send(
        Method::PUT,
        "/kinds/staged.txt?comp=blocklist",
        &cpk_a,
        list_xml,
    );
    assert_eq!(commit.status(), 201);
    assert_eq!(
        header_str(&commit, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );

    // Plain staged block committed with CPK fails with BlobDoesNotUseCustomerSpecifiedEncryption.
    assert_eq!(
        emu.send(
            Method::PUT,
            "/kinds/plain-staged.txt?comp=block&blockid=YmxrMQ%3D%3D",
            &[],
            b"plain",
        )
        .status(),
        201
    );
    let mismatch = emu.send(
        Method::PUT,
        "/kinds/plain-staged.txt?comp=blocklist",
        &cpk_a,
        list_xml,
    );
    assert_eq!(mismatch.status(), 409);
    assert_eq!(
        header_str(&mismatch, "x-ms-error-code"),
        Some("BlobDoesNotUseCustomerSpecifiedEncryption")
    );

    // Get Block List works without CPK.
    assert_eq!(
        emu.send(
            Method::GET,
            "/kinds/staged.txt?comp=blocklist&blocklisttype=committed",
            &[],
            b"",
        )
        .status(),
        200
    );

    // Page blob with CPK key A.
    let create_page = emu.send(
        Method::PUT,
        "/kinds/disk.vhd",
        &[
            ("x-ms-blob-type", "PageBlob"),
            ("x-ms-blob-content-length", "512"),
            cpk_a[0],
            cpk_a[1],
            cpk_a[2],
        ],
        b"",
    );
    assert_eq!(create_page.status(), 201);
    assert_eq!(
        header_str(&create_page, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );
    let page_bytes = [0xABu8; 512];
    assert_eq!(
        emu.send(
            Method::PUT,
            "/kinds/disk.vhd?comp=page",
            &[("x-ms-page-write", "update"), ("x-ms-range", "bytes=0-511")],
            &page_bytes,
        )
        .status(),
        409
    );
    let put_page = emu.send(
        Method::PUT,
        "/kinds/disk.vhd?comp=page",
        &[
            ("x-ms-page-write", "update"),
            ("x-ms-range", "bytes=0-511"),
            cpk_a[0],
            cpk_a[1],
            cpk_a[2],
        ],
        &page_bytes,
    );
    assert_eq!(put_page.status(), 201);
    assert_eq!(
        header_str(&put_page, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );
    assert_eq!(
        emu.send(Method::GET, "/kinds/disk.vhd?comp=pagelist", &[], b"")
            .status(),
        200
    );

    // Append blob with CPK key A.
    let create_append = emu.send(
        Method::PUT,
        "/kinds/log.txt",
        &[
            ("x-ms-blob-type", "AppendBlob"),
            cpk_a[0],
            cpk_a[1],
            cpk_a[2],
        ],
        b"",
    );
    assert_eq!(create_append.status(), 201);
    assert_eq!(
        emu.send(
            Method::PUT,
            "/kinds/log.txt?comp=appendblock",
            &[],
            b"line1\n"
        )
        .status(),
        409
    );
    let append = emu.send(
        Method::PUT,
        "/kinds/log.txt?comp=appendblock",
        &cpk_a,
        b"line1\n",
    );
    assert_eq!(append.status(), 201);
    assert_eq!(
        header_str(&append, "x-ms-encryption-key-sha256"),
        Some(sha_a.as_str())
    );
    let read_log = emu.send(Method::GET, "/kinds/log.txt", &cpk_a, b"");
    assert_eq!(read_log.status(), 200);
    assert_eq!(read_log.text().expect("log"), "line1\n");
}

#[test]
fn encryption_persists_across_restart_and_never_stores_raw_cpk_key_in_sqlite() {
    let dir = tempfile::tempdir().expect("tempdir");
    let raw_key: [u8; 32] = *b"AZUIFER-SUPER-SECRET-CPK-KEY-064";
    let key_b64 = STANDARD.encode(raw_key);
    let sha_b64 = STANDARD.encode(Sha256::digest(raw_key));
    let cpk = [
        ("x-ms-encryption-key", key_b64.as_str()),
        ("x-ms-encryption-key-sha256", sha_b64.as_str()),
        ("x-ms-encryption-algorithm", "AES256"),
    ];

    {
        let emu = Emulator::start(Some(dir.path()));
        assert_eq!(
            emu.send(
                Method::PUT,
                "/persist-scope?restype=container",
                &[
                    ("x-ms-default-encryption-scope", "tenant-persist"),
                    ("x-ms-deny-encryption-scope-override", "true"),
                ],
                b"",
            )
            .status(),
            201
        );
        assert_eq!(
            emu.send(
                Method::PUT,
                "/persist-scope/item.txt",
                &[("x-ms-blob-type", "BlockBlob")],
                b"scoped",
            )
            .status(),
            201
        );
        assert_eq!(
            emu.send(Method::PUT, "/persist-cpk?restype=container", &[], b"")
                .status(),
            201
        );
        assert_eq!(
            emu.send(
                Method::PUT,
                "/persist-cpk/vault.txt",
                &[("x-ms-blob-type", "BlockBlob"), cpk[0], cpk[1], cpk[2]],
                b"vault-bytes",
            )
            .status(),
            201
        );
    }

    // Security invariant: neither raw key bytes nor base64 key appear anywhere in SQLite files.
    let mut found_sha = false;
    for entry in fs::read_dir(dir.path()).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            let bytes = fs::read(&path).expect("read file");
            assert!(
                !bytes.windows(raw_key.len()).any(|w| w == raw_key),
                "raw CPK key leaked into {}",
                path.display()
            );
            assert!(
                !bytes
                    .windows(key_b64.len())
                    .any(|w| w == key_b64.as_bytes()),
                "base64 CPK key leaked into {}",
                path.display()
            );
            if bytes
                .windows(sha_b64.len())
                .any(|w| w == sha_b64.as_bytes())
            {
                found_sha = true;
            }
        }
    }
    assert!(found_sha, "expected CPK SHA-256 digest in SQLite metadata");

    // Restart and confirm container policy, blob scope, and CPK enforcement survive restart.
    let emu = Emulator::start(Some(dir.path()));
    let props = emu.send(Method::GET, "/persist-scope?restype=container", &[], b"");
    assert_eq!(props.status(), 200);
    assert_eq!(
        header_str(&props, "x-ms-default-encryption-scope"),
        Some("tenant-persist")
    );
    assert_eq!(
        header_str(&props, "x-ms-deny-encryption-scope-override"),
        Some("true")
    );
    let denied = emu.send(
        Method::PUT,
        "/persist-scope/blocked.txt",
        &[
            ("x-ms-blob-type", "BlockBlob"),
            ("x-ms-encryption-scope", "other"),
        ],
        b"no",
    );
    assert_eq!(denied.status(), 403);
    let scoped = emu.send(Method::GET, "/persist-scope/item.txt", &[], b"");
    assert_eq!(scoped.status(), 200);
    assert_eq!(
        header_str(&scoped, "x-ms-encryption-scope"),
        Some("tenant-persist")
    );

    assert_eq!(
        emu.send(Method::GET, "/persist-cpk/vault.txt", &[], b"")
            .status(),
        409
    );
    let vault = emu.send(Method::GET, "/persist-cpk/vault.txt", &cpk, b"");
    assert_eq!(vault.status(), 200);
    assert_eq!(vault.text().expect("vault"), "vault-bytes");
}
