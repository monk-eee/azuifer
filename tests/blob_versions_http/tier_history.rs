//! Set Blob Tier on snapshots and versions, directly and via Submit Batch (ADR-0052).

use super::*;

fn set_tier(server: &Emulator, path: &str, tier: &str, extra: &[(&str, &str)]) -> Response {
    let mut headers = vec![("x-ms-access-tier", tier)];
    headers.extend_from_slice(extra);
    server.send(Method::PUT, path, &headers, b"")
}

#[test]
fn set_blob_tier_on_snapshots_and_versions_persists_and_surfaces_in_head_get_and_list() {
    let dir = tempfile::tempdir().unwrap();
    let server = Emulator::start(Some(dir.path()), &["--versioning-accounts", ACCOUNT]);
    server.create_container();

    // 1. Seed a versioned block blob: v1 (retired) -> v2 (current), plus an explicit snapshot.
    let v1_resp = server.put("hist.txt", &[], b"version-one");
    let v1 = header(&v1_resp, "x-ms-version-id");
    let v1_etag = header(&v1_resp, "etag");

    let snap_resp = server.send(
        Method::PUT,
        &format!("{}?comp=snapshot", blob("hist.txt")),
        &[],
        b"",
    );
    assert_eq!(snap_resp.status(), 201);
    let snap = header(&snap_resp, "x-ms-snapshot");
    let snap_etag = header(&snap_resp, "etag");

    let v2_resp = server.put("hist.txt", &[], b"version-two");
    let v2 = header(&v2_resp, "x-ms-version-id");
    let v2_etag = header(&v2_resp, "etag");
    assert_ne!(v1, v2);

    // 2. Tier the snapshot to Cool: leaves current blob inferred Hot and ETag unchanged.
    let snap_path = format!("{}?comp=tier&snapshot={}", blob("hist.txt"), encode(&snap));
    assert_eq!(set_tier(&server, &snap_path, "Cool", &[]).status(), 200);

    let head_snap = server.send(
        Method::HEAD,
        &format!("{}?snapshot={}", blob("hist.txt"), encode(&snap)),
        &[],
        b"",
    );
    assert_eq!(head_snap.status(), 200);
    assert_eq!(header(&head_snap, "x-ms-access-tier"), "Cool");
    assert!(
        head_snap
            .headers()
            .get("x-ms-access-tier-inferred")
            .is_none()
    );
    assert!(
        head_snap
            .headers()
            .get("x-ms-access-tier-change-time")
            .is_some()
    );
    assert_eq!(header(&head_snap, "etag"), snap_etag);

    let head_base = server.send(Method::HEAD, &blob("hist.txt"), &[], b"");
    assert_eq!(header(&head_base, "x-ms-access-tier"), "Hot");
    assert_eq!(header(&head_base, "x-ms-access-tier-inferred"), "true");
    assert_eq!(header(&head_base, "etag"), v2_etag);

    // 3. Tier retired historical version v1 to Cold, and current version v2 via ?versionid= to Archive -> Cool (202).
    let v1_tier = format!("{}?comp=tier&versionid={}", blob("hist.txt"), encode(&v1));
    assert_eq!(set_tier(&server, &v1_tier, "Cold", &[]).status(), 200);

    let get_v1 = server.send(
        Method::GET,
        &format!("{}?versionid={}", blob("hist.txt"), encode(&v1)),
        &[],
        b"",
    );
    assert_eq!(get_v1.status(), 200);
    assert_eq!(header(&get_v1, "x-ms-access-tier"), "Cold");
    assert!(get_v1.headers().get("x-ms-access-tier-inferred").is_none());
    assert!(
        get_v1
            .headers()
            .get("x-ms-access-tier-change-time")
            .is_some()
    );
    assert_eq!(header(&get_v1, "etag"), v1_etag);
    assert_eq!(get_v1.bytes().unwrap().as_ref(), b"version-one");

    let v2_tier = format!("{}?comp=tier&versionid={}", blob("hist.txt"), encode(&v2));
    assert_eq!(set_tier(&server, &v2_tier, "Archive", &[]).status(), 200);
    assert_eq!(
        set_tier(
            &server,
            &v2_tier,
            "Cool",
            &[("x-ms-rehydrate-priority", "High")]
        )
        .status(),
        202,
        "rehydrating the current version returns 202"
    );

    // 4. List Blobs with include=snapshots,versions surfaces each state's independent tier.
    let listing = server
        .send(
            Method::GET,
            &format!("{CONTAINER}?restype=container&comp=list&include=snapshots,versions"),
            &[],
            b"",
        )
        .text()
        .unwrap();
    let entries = between(&listing, "<Blob>", "</Blob>");
    let entry_for = |needle: &str| {
        entries
            .iter()
            .copied()
            .find(|entry| entry.contains(needle))
            .unwrap_or_else(|| panic!("missing listing entry containing {needle}: {listing}"))
    };
    assert!(
        entry_for(&format!("<Snapshot>{snap}</Snapshot>"))
            .contains("<AccessTier>Cool</AccessTier>")
    );
    assert!(
        entry_for(&format!("<VersionId>{v1}</VersionId>"))
            .contains("<AccessTier>Cold</AccessTier>")
    );
    assert!(
        entry_for(&format!("<VersionId>{v2}</VersionId>"))
            .contains("<AccessTier>Cool</AccessTier>")
    );

    // 5. Archiving a snapshot or non-current version succeeds (200), blocks GET (409 BlobArchived),
    //    allows HEAD, and refuses in-place rehydration to an online tier (409 BlobOperationNotSupported, live Azure B-53).
    assert_eq!(set_tier(&server, &snap_path, "Archive", &[]).status(), 200);
    assert_eq!(set_tier(&server, &snap_path, "Archive", &[]).status(), 200);
    let rehydrate_snap = set_tier(&server, &snap_path, "Hot", &[]);
    assert_eq!(rehydrate_snap.status(), 409);
    assert_eq!(error_code(rehydrate_snap), "BlobOperationNotSupported");
    let get_archived_snap = server.send(
        Method::GET,
        &format!("{}?snapshot={}", blob("hist.txt"), encode(&snap)),
        &[],
        b"",
    );
    assert_eq!(get_archived_snap.status(), 409);
    assert_eq!(error_code(get_archived_snap), "BlobArchived");
    let head_archived_snap = server.send(
        Method::HEAD,
        &format!("{}?snapshot={}", blob("hist.txt"), encode(&snap)),
        &[],
        b"",
    );
    assert_eq!(head_archived_snap.status(), 200);
    assert_eq!(header(&head_archived_snap, "x-ms-access-tier"), "Archive");

    assert_eq!(set_tier(&server, &v1_tier, "Archive", &[]).status(), 200);
    let rehydrate_v1 = set_tier(&server, &v1_tier, "Cool", &[]);
    assert_eq!(rehydrate_v1.status(), 409);
    assert_eq!(error_code(rehydrate_v1), "BlobOperationNotSupported");

    // 6. Restart persistence: archived snapshot, archived v1, and Cool v2 all survive restart.
    drop(server);
    let restarted = Emulator::start(Some(dir.path()), &["--versioning-accounts", ACCOUNT]);
    let head_snap_after = restarted.send(
        Method::HEAD,
        &format!("{}?snapshot={}", blob("hist.txt"), encode(&snap)),
        &[],
        b"",
    );
    assert_eq!(header(&head_snap_after, "x-ms-access-tier"), "Archive");
    let head_v1_after = restarted.send(
        Method::HEAD,
        &format!("{}?versionid={}", blob("hist.txt"), encode(&v1)),
        &[],
        b"",
    );
    assert_eq!(header(&head_v1_after, "x-ms-access-tier"), "Archive");
    let head_v2_after = restarted.send(Method::HEAD, &blob("hist.txt"), &[], b"");
    assert_eq!(header(&head_v2_after, "x-ms-access-tier"), "Cool");
}

#[test]
fn set_blob_tier_on_history_enforces_guards_blob_type_and_works_in_submit_batch() {
    let server = Emulator::start(None, &["--versioning-accounts", ACCOUNT]);
    server.create_container();

    // Create a block blob with v1 (retired) and v2 (current) + snapshot, and tag v1.
    let v1 = header(&server.put("b.txt", &[], b"one"), "x-ms-version-id");
    let tag_v1 = server.send(
        Method::PUT,
        &format!("{}?comp=tags&versionid={}", blob("b.txt"), encode(&v1)),
        &[("content-type", "application/xml")],
        tags_body(&[("env", "old")]).as_bytes(),
    );
    assert_eq!(tag_v1.status(), 204);
    let snap = header(
        &server.send(
            Method::PUT,
            &format!("{}?comp=snapshot", blob("b.txt")),
            &[],
            b"",
        ),
        "x-ms-snapshot",
    );
    let _v2 = header(&server.put("b.txt", &[], b"two"), "x-ms-version-id");

    // Both snapshot and versionid together -> 400 InvalidQueryParameterValue.
    let both = set_tier(
        &server,
        &format!(
            "{}?comp=tier&snapshot={}&versionid={}",
            blob("b.txt"),
            encode(&snap),
            encode(&v1)
        ),
        "Cool",
        &[],
    );
    assert_eq!(both.status(), 400);
    assert_eq!(error_code(both), "InvalidQueryParameterValue");

    // Lease ID on a snapshot or non-current version -> 412 LeaseNotPresentWithBlobOperation.
    let leased_snap = set_tier(
        &server,
        &format!("{}?comp=tier&snapshot={}", blob("b.txt"), encode(&snap)),
        "Cool",
        &[("x-ms-lease-id", "11111111-1111-1111-1111-111111111111")],
    );
    assert_eq!(leased_snap.status(), 412);
    assert_eq!(error_code(leased_snap), "LeaseNotPresentWithBlobOperation");

    let leased_v1 = set_tier(
        &server,
        &format!("{}?comp=tier&versionid={}", blob("b.txt"), encode(&v1)),
        "Cool",
        &[("x-ms-lease-id", "11111111-1111-1111-1111-111111111111")],
    );
    assert_eq!(leased_v1.status(), 412);
    assert_eq!(error_code(leased_v1), "LeaseNotPresentWithBlobOperation");

    // x-ms-if-tags mismatch on historical version -> 412 ConditionNotMet; match -> 200.
    let bad_tag = set_tier(
        &server,
        &format!("{}?comp=tier&versionid={}", blob("b.txt"), encode(&v1)),
        "Cool",
        &[("x-ms-if-tags", "\"env\" = 'nope'")],
    );
    assert_eq!(bad_tag.status(), 412);
    assert_eq!(error_code(bad_tag), "ConditionNotMet");

    // Premium tier on block snapshot -> 400 InvalidHeaderValue.
    let bad_tier = set_tier(
        &server,
        &format!("{}?comp=tier&snapshot={}", blob("b.txt"), encode(&snap)),
        "P10",
        &[],
    );
    assert_eq!(bad_tier.status(), 400);
    assert_eq!(error_code(bad_tier), "InvalidHeaderValue");

    // Page blob and append blob snapshots cannot be tiered -> 409 InvalidBlobType.
    assert_eq!(
        server
            .send(
                Method::PUT,
                &blob("disk.vhd"),
                &[
                    ("x-ms-blob-type", "PageBlob"),
                    ("x-ms-blob-content-length", "512"),
                ],
                b"",
            )
            .status(),
        201
    );
    let page_snap = header(
        &server.send(
            Method::PUT,
            &format!("{}?comp=snapshot", blob("disk.vhd")),
            &[],
            b"",
        ),
        "x-ms-snapshot",
    );
    let page_tier = set_tier(
        &server,
        &format!(
            "{}?comp=tier&snapshot={}",
            blob("disk.vhd"),
            encode(&page_snap)
        ),
        "P10",
        &[],
    );
    assert_eq!(page_tier.status(), 409);
    assert_eq!(error_code(page_tier), "InvalidBlobType");

    assert_eq!(
        server
            .send(
                Method::PUT,
                &blob("log.txt"),
                &[("x-ms-blob-type", "AppendBlob")],
                b"",
            )
            .status(),
        201
    );
    let append_snap = header(
        &server.send(
            Method::PUT,
            &format!("{}?comp=snapshot", blob("log.txt")),
            &[],
            b"",
        ),
        "x-ms-snapshot",
    );
    let append_tier = set_tier(
        &server,
        &format!(
            "{}?comp=tier&snapshot={}",
            blob("log.txt"),
            encode(&append_snap)
        ),
        "Cool",
        &[],
    );
    assert_eq!(append_tier.status(), 409);
    assert_eq!(error_code(append_tier), "InvalidBlobType");

    // Submit Batch Set Blob Tier targeting both a snapshot and a historical version.
    let parts = [
        batch_part(
            0,
            &subrequest(
                Method::PUT,
                &format!("{}?comp=tier&snapshot={}", blob("b.txt"), encode(&snap)),
                &[("x-ms-access-tier", "Cool")],
                true,
            ),
        ),
        batch_part(
            1,
            &subrequest(
                Method::PUT,
                &format!("{}?comp=tier&versionid={}", blob("b.txt"), encode(&v1)),
                &[
                    ("x-ms-access-tier", "Cold"),
                    ("x-ms-if-tags", "\"env\" = 'old'"),
                ],
                true,
            ),
        ),
    ];
    let batched = submit(&server, &format!("/{ACCOUNT}?comp=batch"), &parts);
    assert_eq!(batched.status(), 202);
    let results = batch_results(&batched.text().unwrap());
    assert_eq!(
        results,
        vec![
            ("0".into(), 200, String::new()),
            ("1".into(), 200, String::new()),
        ]
    );
    let head_snap = server.send(
        Method::HEAD,
        &format!("{}?snapshot={}", blob("b.txt"), encode(&snap)),
        &[],
        b"",
    );
    assert_eq!(header(&head_snap, "x-ms-access-tier"), "Cool");
    let head_v1 = server.send(
        Method::HEAD,
        &format!("{}?versionid={}", blob("b.txt"), encode(&v1)),
        &[],
        b"",
    );
    assert_eq!(header(&head_v1, "x-ms-access-tier"), "Cold");
}
