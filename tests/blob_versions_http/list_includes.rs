//! List Containers `include=system` and List Blobs `include=deletedwithversions` (ADR-0053).

use super::*;

fn container_names(xml: &str) -> Vec<String> {
    between(xml, "<Container>", "</Container>")
        .into_iter()
        .map(|entry| between(entry, "<Name>", "</Name>")[0].to_owned())
        .collect()
}

fn page_containers(server: &Emulator, query: &str) -> Vec<String> {
    let mut all = Vec::new();
    let mut marker = String::new();
    loop {
        let path = if marker.is_empty() {
            format!("/{ACCOUNT}?comp=list&{query}")
        } else {
            format!("/{ACCOUNT}?comp=list&{query}&marker={}", encode(&marker))
        };
        let res = server.send(Method::GET, &path, &[], b"");
        assert_eq!(res.status(), 200, "list containers {path}");
        let xml = res.text().unwrap();
        all.extend(container_names(&xml));
        marker = between(&xml, "<NextMarker>", "</NextMarker>")
            .first()
            .copied()
            .unwrap_or_default()
            .to_owned();
        if marker.is_empty() {
            break;
        }
    }
    all
}

#[test]
fn list_containers_include_system_filters_logs_with_metadata_deleted_and_paging() {
    let dir = tempfile::tempdir().unwrap();
    let server = Emulator::start(Some(dir.path()), &[]);

    for (name, headers) in [
        ("$root", &[][..]),
        ("$web", &[][..]),
        ("$logs", &[("x-ms-meta-owner", "sys")][..]),
        ("alpha", &[][..]),
        ("beta", &[][..]),
    ] {
        assert_eq!(
            server
                .send(
                    Method::PUT,
                    &format!("/{ACCOUNT}/{name}?restype=container"),
                    headers,
                    b"",
                )
                .status(),
            201
        );
    }

    // Plain List Containers includes $root, $web, and user containers, and omits $logs.
    let plain = server
        .send(Method::GET, &format!("/{ACCOUNT}?comp=list"), &[], b"")
        .text()
        .unwrap();
    assert_eq!(container_names(&plain), ["$root", "$web", "alpha", "beta"]);

    // include=system includes $logs; include=metadata,system returns its metadata too.
    let with_system = server
        .send(
            Method::GET,
            &format!("/{ACCOUNT}?comp=list&include=system"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert_eq!(
        container_names(&with_system),
        ["$logs", "$root", "$web", "alpha", "beta"]
    );

    let with_meta = server
        .send(
            Method::GET,
            &format!("/{ACCOUNT}?comp=list&include=metadata,system&prefix=%24"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert_eq!(container_names(&with_meta), ["$logs", "$root", "$web"]);
    assert!(with_meta.contains("<Metadata><owner>sys</owner></Metadata>"));

    // Paging with maxresults=2 respects include=system cleanly.
    assert_eq!(
        page_containers(&server, "maxresults=2"),
        ["$root", "$web", "alpha", "beta"]
    );
    assert_eq!(
        page_containers(&server, "include=system&maxresults=2"),
        ["$logs", "$root", "$web", "alpha", "beta"]
    );

    // Enable soft delete, delete both $logs and alpha, and check include=deleted vs include=deleted,system.
    let props = b"<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>1</Days></DeleteRetentionPolicy></StorageServiceProperties>";
    assert_eq!(
        server
            .send(
                Method::PUT,
                &format!("/{ACCOUNT}/?restype=service&comp=properties"),
                &[("content-type", "application/xml")],
                props,
            )
            .status(),
        202
    );
    for name in ["$logs", "alpha"] {
        assert_eq!(
            server
                .send(
                    Method::DELETE,
                    &format!("/{ACCOUNT}/{name}?restype=container"),
                    &[],
                    b"",
                )
                .status(),
            202
        );
    }

    let deleted_only = server
        .send(
            Method::GET,
            &format!("/{ACCOUNT}?comp=list&include=deleted"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert_eq!(
        container_names(&deleted_only),
        ["$root", "$web", "alpha", "beta"]
    );
    assert!(deleted_only.contains("<Name>alpha</Name>"));
    assert!(deleted_only.contains("<Deleted>true</Deleted>"));

    let deleted_and_system = server
        .send(
            Method::GET,
            &format!("/{ACCOUNT}?comp=list&include=deleted,system"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert_eq!(
        container_names(&deleted_and_system),
        ["$logs", "$root", "$web", "alpha", "beta"]
    );

    // Survives restart on disk.
    drop(server);
    let restarted = Emulator::start(Some(dir.path()), &[]);
    assert_eq!(
        page_containers(&restarted, "include=deleted,system&maxresults=2"),
        ["$logs", "$root", "$web", "alpha", "beta"]
    );
}

#[test]
fn list_blobs_include_deletedwithversions_surfaces_has_versions_only_with_delimiter_paging_and_restart()
 {
    let dir = tempfile::tempdir().unwrap();
    let server = Emulator::start(Some(dir.path()), &["--versioning-accounts", ACCOUNT]);
    server.create_container();

    // Seed live.txt, gone.txt (v1, v2, then deleted), and dir/nested.txt (nv1, then deleted).
    assert_eq!(server.put("live.txt", &[], b"alive").status(), 201);
    let v1 = header(&server.put("gone.txt", &[], b"g1"), "x-ms-version-id");
    let v2 = header(&server.put("gone.txt", &[], b"g2"), "x-ms-version-id");
    assert_eq!(
        server
            .send(Method::DELETE, &blob("gone.txt"), &[], b"")
            .status(),
        202
    );
    let nv1 = header(&server.put("dir/nested.txt", &[], b"n1"), "x-ms-version-id");
    assert_eq!(
        server
            .send(Method::DELETE, &blob("dir/nested.txt"), &[], b"")
            .status(),
        202
    );

    // 1. Plain List Blobs sees only live.txt.
    let plain = server
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    // A versioned account lists the current version's ID, as live Azure does (B-60).
    let plain_blobs = blobs_of(&plain);
    assert_eq!(plain_blobs.len(), 1);
    assert_eq!(plain_blobs[0].0, "live.txt");
    assert!(plain_blobs[0].1.is_none() && plain_blobs[0].2.is_some());

    // 2. include=deletedwithversions returns dir/nested.txt, gone.txt (HasVersionsOnly=true), and live.txt.
    let dwv = server
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&include=deletedwithversions"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    let items = between(&dwv, "<Blob>", "</Blob>");
    assert_eq!(items.len(), 3, "{dwv}");
    let item_for = |name: &str| {
        items
            .iter()
            .copied()
            .find(|entry| entry.contains(&format!("<Name>{name}</Name>")))
            .unwrap_or_else(|| panic!("missing {name} in {dwv}"))
    };
    for deleted_name in ["dir/nested.txt", "gone.txt"] {
        let entry = item_for(deleted_name);
        assert!(
            entry.contains("<HasVersionsOnly>true</HasVersionsOnly>"),
            "expected HasVersionsOnly on {deleted_name}: {entry}"
        );
        assert!(!entry.contains("<VersionId>"), "{entry}");
        assert!(!entry.contains("<IsCurrentVersion>"), "{entry}");
        assert!(!entry.contains("<Deleted>"), "{entry}");
        assert!(entry.contains("<BlobType>BlockBlob</BlobType>"), "{entry}");
    }
    assert!(!item_for("live.txt").contains("<HasVersionsOnly>"));

    // 3. Delimiter collapses deleted-with-versions blobs under <BlobPrefix>.
    let plain_delim = server
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&delimiter=%2F"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert!(!plain_delim.contains("<BlobPrefix>"));

    let dwv_delim = server
        .send(
            Method::GET,
            &format!(
                "{CONTAINER}?restype=container&comp=list&delimiter=%2F&include=deletedwithversions"
            ),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert!(
        dwv_delim.contains("<BlobPrefix><Name>dir/</Name></BlobPrefix>"),
        "{dwv_delim}"
    );

    let dwv_prefix = server
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&prefix=dir%2F&delimiter=%2F&include=deletedwithversions"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert!(dwv_prefix.contains("<Name>dir/nested.txt</Name>"));
    assert!(dwv_prefix.contains("<HasVersionsOnly>true</HasVersionsOnly>"));

    // 4. Combining versions + deletedwithversions emits historical versions and the HasVersionsOnly root.
    let combined = server
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&prefix=gone.txt&include=versions,deletedwithversions"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    let combined_items = between(&combined, "<Blob>", "</Blob>");
    assert_eq!(combined_items.len(), 3, "{combined}");
    assert!(combined_items[0].contains(&format!("<VersionId>{v1}</VersionId>")));
    assert!(combined_items[1].contains(&format!("<VersionId>{v2}</VersionId>")));
    assert!(combined_items[2].contains("<HasVersionsOnly>true</HasVersionsOnly>"));

    // 5. maxresults=1 pagination survives a full server restart.
    let first = server
        .send(
            Method::GET,
            &format!(
                "{CONTAINER}?restype=container&comp=list&include=deletedwithversions&maxresults=1"
            ),
            &[],
            b"",
        )
        .text()
        .unwrap();
    let mut names = vec![between(&first, "<Name>", "</Name>")[0].to_owned()];
    let mut marker = between(&first, "<NextMarker>", "</NextMarker>")[0].to_owned();
    assert!(!marker.is_empty());

    drop(server);
    let restarted = Emulator::start(Some(dir.path()), &["--versioning-accounts", ACCOUNT]);
    while !marker.is_empty() {
        let page = restarted
            .send(
                Method::GET,
                &format!(
                    "{CONTAINER}?restype=container&comp=list&include=deletedwithversions&maxresults=1&marker={}",
                    encode(&marker)
                ),
                &[],
                b"",
            )
            .text()
            .unwrap();
        names.push(between(&page, "<Name>", "</Name>")[0].to_owned());
        marker = between(&page, "<NextMarker>", "</NextMarker>")
            .first()
            .copied()
            .unwrap_or_default()
            .to_owned();
    }
    assert_eq!(names, ["dir/nested.txt", "gone.txt", "live.txt"]);

    // 6. Recreation clears HasVersionsOnly; a final version purge leaves a listing-only root.
    assert_eq!(restarted.put("gone.txt", &[], b"reborn").status(), 201);
    assert_eq!(
        restarted
            .send(
                Method::DELETE,
                &format!("{}?versionid={}", blob("dir/nested.txt"), encode(&nv1)),
                &[],
                b"",
            )
            .status(),
        202
    );
    let after = restarted
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&include=deletedwithversions"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert_eq!(
        blobs_of(&after),
        [
            ("dir/nested.txt".into(), None, None),
            ("gone.txt".into(), None, None),
            ("live.txt".into(), None, None)
        ]
    );
    assert_eq!(
        after
            .matches("<HasVersionsOnly>true</HasVersionsOnly>")
            .count(),
        1
    );

    // 7. Soft-deleting all active versions on a versioned+soft-delete account hides HasVersionsOnly.
    let vsoft = Emulator::start(None, &["--versioning-accounts", ACCOUNT]);
    vsoft.create_container();
    let props = b"<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>1</Days></DeleteRetentionPolicy></StorageServiceProperties>";
    assert_eq!(
        vsoft
            .send(
                Method::PUT,
                &format!("/{ACCOUNT}/?restype=service&comp=properties"),
                &[("content-type", "application/xml")],
                props,
            )
            .status(),
        202
    );
    let sv1 = header(&vsoft.put("only-soft.txt", &[], b"sv1"), "x-ms-version-id");
    assert_eq!(
        vsoft
            .send(Method::DELETE, &blob("only-soft.txt"), &[], b"")
            .status(),
        202
    );
    let before_vdel = vsoft
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&include=deletedwithversions"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert!(before_vdel.contains("<HasVersionsOnly>true</HasVersionsOnly>"));
    assert_eq!(
        vsoft
            .send(
                Method::DELETE,
                &format!("{}?versionid={}", blob("only-soft.txt"), encode(&sv1)),
                &[],
                b"",
            )
            .status(),
        202
    );
    let after_vdel = vsoft
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&include=deletedwithversions"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert!(blobs_of(&after_vdel).is_empty(), "{after_vdel}");

    // 8. In-memory mode: $logs excluded without include=system, and non-versioned soft-deleted
    // blobs are never reported as HasVersionsOnly.
    let unversioned = Emulator::memory();
    unversioned.create_container();
    assert_eq!(
        unversioned
            .send(
                Method::PUT,
                &format!("/{ACCOUNT}/$logs?restype=container"),
                &[],
                b"",
            )
            .status(),
        201
    );
    let mem_plain = unversioned
        .send(Method::GET, &format!("/{ACCOUNT}?comp=list"), &[], b"")
        .text()
        .unwrap();
    assert!(!container_names(&mem_plain).contains(&"$logs".to_owned()));
    let mem_sys = unversioned
        .send(
            Method::GET,
            &format!("/{ACCOUNT}?comp=list&include=system"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert!(container_names(&mem_sys).contains(&"$logs".to_owned()));
    assert_eq!(
        unversioned
            .send(
                Method::PUT,
                &format!("/{ACCOUNT}/?restype=service&comp=properties"),
                &[("content-type", "application/xml")],
                props,
            )
            .status(),
        202
    );
    assert_eq!(unversioned.put("soft.txt", &[], b"s").status(), 201);
    assert_eq!(
        unversioned
            .send(Method::DELETE, &blob("soft.txt"), &[], b"")
            .status(),
        202
    );
    let no_ver = unversioned
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&include=deletedwithversions"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert!(blobs_of(&no_ver).is_empty(), "{no_ver}");
    let with_del = unversioned
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&include=deleted,deletedwithversions"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    assert!(
        with_del.contains("<Name>soft.txt</Name>") && with_del.contains("<Deleted>true</Deleted>")
    );
    assert!(!with_del.contains("<HasVersionsOnly>"));
}

#[test]
fn purged_version_roots_survive_restart_without_restoring_data_and_expire_on_the_shared_clock() {
    let disk = tempfile::tempdir().unwrap();
    let flags = ["--versioning-accounts", ACCOUNT, "--test-clock"];
    for location in [None, Some(disk.path())] {
        let mut server = Emulator::start(location, &flags);
        server.create_container();
        let purge = |server: &Emulator, bytes: &[u8]| {
            let version = header(&server.put("purged", &[], bytes), "x-ms-version-id");
            for path in [
                blob("purged"),
                format!("{}?versionid={}", blob("purged"), encode(&version)),
            ] {
                assert_eq!(server.send(Method::DELETE, &path, &[], b"").status(), 202);
            }
            version
        };
        let listing = |server: &Emulator| {
            let reply = server.send(
                Method::GET,
                &format!("{CONTAINER}?restype=container&comp=list&include=deletedwithversions,versions,deleted,snapshots"),
                &[],
                b"",
            );
            assert_eq!(reply.status(), 200);
            reply.text().unwrap()
        };
        let version = purge(&server, b"permanently removed");
        if location.is_some() {
            drop(server);
            server = Emulator::start(location, &flags);
        }
        let root = listing(&server);
        assert_eq!(blobs_of(&root), [("purged".into(), None, None)]);
        assert!(
            root.contains("<HasVersionsOnly>true</HasVersionsOnly>"),
            "{root}"
        );
        assert!(
            !root.contains("<Deleted>") && !root.contains("<VersionId>"),
            "{root}"
        );
        for path in [
            blob("purged"),
            format!("{}?versionid={}", blob("purged"), encode(&version)),
        ] {
            assert_eq!(server.send(Method::GET, &path, &[], b"").status(), 404);
        }
        assert_eq!(
            server
                .send(
                    Method::PUT,
                    &format!("{}?comp=undelete", blob("purged")),
                    &[],
                    b""
                )
                .status(),
            404
        );
        // Test time is wall time plus the offset, so check halfway and leave slack for a loaded machine.
        server.advance(30);
        assert!(listing(&server).contains("<HasVersionsOnly>true</HasVersionsOnly>"));
        server.advance(30);
        assert!(blobs_of(&listing(&server)).is_empty());

        purge(&server, b"old root");
        server.advance(30);
        let reborn = header(&server.put("purged", &[], b"reborn"), "x-ms-version-id");
        assert_eq!(
            server
                .send(Method::GET, &blob("purged"), &[], b"")
                .bytes()
                .unwrap(),
            b"reborn".as_slice()
        );
        assert!(!listing(&server).contains("<HasVersionsOnly>"));
        for path in [
            blob("purged"),
            format!("{}?versionid={}", blob("purged"), encode(&reborn)),
        ] {
            assert_eq!(server.send(Method::DELETE, &path, &[], b"").status(), 202);
        }
        server.advance(30);
        assert!(listing(&server).contains("<HasVersionsOnly>true</HasVersionsOnly>"));
        server.advance(30);
        assert!(blobs_of(&listing(&server)).is_empty());
    }
}
