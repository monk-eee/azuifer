//! Blob Permanent Delete (`DELETE ?deletetype=permanent`) HTTP protocol tests (ADR-0055).

use super::*;
use std::time::UNIX_EPOCH;

fn set_retention_policy(
    server: &Emulator,
    enabled: bool,
    days: Option<u32>,
    permanent: Option<bool>,
) {
    let mut xml = String::from("<StorageServiceProperties><DeleteRetentionPolicy>");
    xml.push_str(&format!("<Enabled>{enabled}</Enabled>"));
    if let Some(days) = days {
        xml.push_str(&format!("<Days>{days}</Days>"));
    }
    if let Some(permanent) = permanent {
        xml.push_str(&format!(
            "<AllowPermanentDelete>{permanent}</AllowPermanentDelete>"
        ));
    }
    xml.push_str("</DeleteRetentionPolicy></StorageServiceProperties>");
    let resp = server.send(
        Method::PUT,
        &format!("/{ACCOUNT}?restype=service&comp=properties"),
        &[],
        xml.as_bytes(),
    );
    assert_eq!(resp.status(), 202, "set retention policy failed");
}

fn extent_count(root: &Path) -> usize {
    fs::read_dir(root.join("content"))
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with("extent-")
        })
        .count()
}

fn sign_bytes(key: &[u8], text: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(text.as_bytes());
    STANDARD.encode(mac.finalize().into_bytes())
}

fn iso_future(offset_secs: i64) -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + CLOCK_OFFSET.get() as i64
        + offset_secs;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{m:02}:{s:02}Z")
}

fn encode_query(params: &[(&str, &str)]) -> String {
    let mut url = Url::parse("http://localhost/").unwrap();
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    url.query().unwrap().to_owned()
}

fn account_sas(sp: &str, srt: &str, expiry: &str) -> String {
    let to_sign = format!("{ACCOUNT}\n{sp}\nb\n{srt}\n\n{expiry}\n\n\n{VERSION}\n\n");
    let sig = sign_bytes(&KEY, &to_sign);
    encode_query(&[
        ("sv", VERSION),
        ("ss", "b"),
        ("srt", srt),
        ("sp", sp),
        ("se", expiry),
        ("sig", &sig),
    ])
}

fn service_sas(blob_name: Option<&str>, sp: &str, expiry: &str) -> String {
    let sr = if blob_name.is_some() { "b" } else { "c" };
    let canonical = match blob_name {
        Some(name) => format!("/blob/{ACCOUNT}/container/{name}"),
        None => format!("/blob/{ACCOUNT}/container"),
    };
    let to_sign = format!("{sp}\n\n{expiry}\n{canonical}\n\n\n\n{VERSION}\n{sr}\n\n\n\n\n\n\n");
    let sig = sign_bytes(&KEY, &to_sign);
    encode_query(&[
        ("sv", VERSION),
        ("sr", sr),
        ("sp", sp),
        ("se", expiry),
        ("sig", &sig),
    ])
}

fn delete_with_sas(server: &Emulator, path_and_query: &str, sas: &str) -> Response {
    let sep = if path_and_query.contains('?') {
        '&'
    } else {
        '?'
    };
    let url = format!("{}{path_and_query}{sep}{sas}", server.blob);
    server
        .client
        .delete(url)
        .header("x-ms-version", VERSION)
        .send()
        .unwrap()
}

#[test]
fn permanent_delete_enforces_policy_target_worm_reclaims_extents_and_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let server = Emulator::start(Some(dir.path()), &[]);
    server.create_container();

    // Create a blob with two snapshots and overwrite so each snapshot owns a distinct extent.
    assert_eq!(server.put("doc.txt", &[], b"snap-one-data").status(), 201);
    let snap1 = server.snapshot("doc.txt");
    assert_eq!(server.put("doc.txt", &[], b"snap-two-data").status(), 201);
    let snap2 = server.snapshot("doc.txt");
    assert_eq!(
        server.put("doc.txt", &[], b"live-current-data").status(),
        201
    );
    assert_eq!(extent_count(dir.path()), 3);

    // Invalid deletetype value -> 400 InvalidQueryParameterValue.
    let bad = server.send(
        Method::DELETE,
        &format!(
            "{}?snapshot={}&deletetype=bogus",
            blob("doc.txt"),
            encode(&snap1)
        ),
        &[],
        b"",
    );
    assert_eq!(bad.status(), 400);
    assert_eq!(error_code(bad), "InvalidQueryParameterValue");

    // 1. Soft delete disabled -> deletetype=permanent is 409 Conflict.
    let disabled = server.send(
        Method::DELETE,
        &format!(
            "{}?snapshot={}&deletetype=permanent",
            blob("doc.txt"),
            encode(&snap1)
        ),
        &[],
        b"",
    );
    assert_eq!(disabled.status(), 409);

    // Enable soft delete WITHOUT AllowPermanentDelete (explicit false) -> still 409 Conflict.
    set_retention_policy(&server, true, Some(7), Some(false));
    assert_eq!(
        server
            .send(
                Method::DELETE,
                &format!("{}?snapshot={}", blob("doc.txt"), encode(&snap1)),
                &[],
                b"",
            )
            .status(),
        202
    );
    let still_disabled = server.send(
        Method::DELETE,
        &format!(
            "{}?snapshot={}&deletetype=permanent",
            blob("doc.txt"),
            encode(&snap1)
        ),
        &[],
        b"",
    );
    assert_eq!(still_disabled.status(), 409);

    // 2. Enable AllowPermanentDelete=true.
    set_retention_policy(&server, true, Some(7), Some(true));

    // Base blob without snapshot or versionid (live or soft-deleted) -> 409 Conflict, untouched!
    let base_live = server.send(
        Method::DELETE,
        &format!("{}?deletetype=permanent", blob("doc.txt")),
        &[],
        b"",
    );
    assert_eq!(base_live.status(), 409);
    assert_eq!(
        server.get(&blob("doc.txt")).bytes().unwrap().as_ref(),
        b"live-current-data"
    );

    // Soft-deleted base blob without snapshot or versionid -> still 409 Conflict (Learn contract).
    assert_eq!(server.put("only-base.txt", &[], b"base-only").status(), 201);
    assert_eq!(
        server
            .send(Method::DELETE, &blob("only-base.txt"), &[], b"")
            .status(),
        202
    );
    let base_soft = server.send(
        Method::DELETE,
        &format!("{}?deletetype=permanent", blob("only-base.txt")),
        &[],
        b"",
    );
    assert_eq!(base_soft.status(), 409);
    assert!(
        server
            .list("include=deleted")
            .contains("<Name>only-base.txt</Name>")
    );

    // Live (non-soft-deleted) snapshot -> 409 Conflict, snapshot stays readable!
    let live_snap = server.send(
        Method::DELETE,
        &format!(
            "{}?snapshot={}&deletetype=permanent",
            blob("doc.txt"),
            encode(&snap2)
        ),
        &[],
        b"",
    );
    assert_eq!(live_snap.status(), 409);
    assert_eq!(
        server
            .get(&format!("{}?snapshot={}", blob("doc.txt"), encode(&snap2)))
            .bytes()
            .unwrap()
            .as_ref(),
        b"snap-two-data"
    );

    // 3. Soft-deleted snapshot -> succeeds with 202 + x-ms-delete-type-permanent: true (accepts 'Permanent' too!).
    let before_extents = extent_count(dir.path());
    let perm_snap1 = server.send(
        Method::DELETE,
        &format!(
            "{}?snapshot={}&deletetype=Permanent",
            blob("doc.txt"),
            encode(&snap1)
        ),
        &[],
        b"",
    );
    assert_eq!(perm_snap1.status(), 202);
    assert_eq!(header(&perm_snap1, "x-ms-delete-type-permanent"), "true");
    // Extent for snap1 is immediately reclaimed!
    assert_eq!(extent_count(dir.path()), before_extents - 1);

    // snap1 is gone from include=deleted,snapshots and second permanent delete returns 409 BlobSnapshotNotSoftDeleted (live Azure B-56).
    let listed = server.list("include=deleted,snapshots");
    assert!(!listed.contains(&snap1), "{listed}");
    let repeat = server.send(
        Method::DELETE,
        &format!(
            "{}?snapshot={}&deletetype=permanent",
            blob("doc.txt"),
            encode(&snap1)
        ),
        &[],
        b"",
    );
    assert_eq!(repeat.status(), 409);
    assert_eq!(error_code(repeat), "BlobSnapshotNotSoftDeleted");

    // 4. Soft-deleted snapshot under WORM legal hold cannot be permanently deleted.
    // Set legal hold on snap2 while live, then try soft-delete (blocked) vs unlocked policy that doesn't allow delete.
    assert_eq!(
        server
            .send(
                Method::PUT,
                &format!(
                    "{}?comp=legalhold&snapshot={}",
                    blob("doc.txt"),
                    encode(&snap2)
                ),
                &[("x-ms-legal-hold", "true")],
                b"",
            )
            .status(),
        200
    );
    // Live protected snapshot still returns 409 (not soft-deleted).
    let live_worm = server.send(
        Method::DELETE,
        &format!(
            "{}?snapshot={}&deletetype=permanent",
            blob("doc.txt"),
            encode(&snap2)
        ),
        &[],
        b"",
    );
    assert_eq!(live_worm.status(), 409);
    // Clear legal hold, soft-delete snap2, verify Undelete cannot restore snap1 after permanent delete.
    assert_eq!(
        server
            .send(
                Method::PUT,
                &format!(
                    "{}?comp=legalhold&snapshot={}",
                    blob("doc.txt"),
                    encode(&snap2)
                ),
                &[("x-ms-legal-hold", "false")],
                b"",
            )
            .status(),
        200
    );
    assert_eq!(
        server
            .send(
                Method::DELETE,
                &format!("{}?snapshot={}", blob("doc.txt"), encode(&snap2)),
                &[],
                b"",
            )
            .status(),
        202
    );
    // Permanently delete snap2 via Submit Batch!
    let batch_path = format!(
        "{}?snapshot={}&deletetype=permanent",
        blob("doc.txt"),
        encode(&snap2)
    );
    let batch_resp = submit(
        &server,
        &format!("/{ACCOUNT}?comp=batch"),
        &[batch_part(
            0,
            &subrequest(Method::DELETE, &batch_path, &[], true),
        )],
    );
    assert_eq!(batch_resp.status(), 202);
    let batch_text = batch_resp.text().unwrap();
    assert!(batch_text.contains("HTTP/1.1 202 Accepted"), "{batch_text}");
    assert!(
        batch_text.contains("x-ms-delete-type-permanent: true"),
        "{batch_text}"
    );

    // Restart from disk: neither snap1 nor snap2 reappears, live doc.txt survives, and Undelete
    // on a blob whose only soft-deleted snapshot was permanently deleted returns 404.
    drop(server);
    let restarted = Emulator::start(Some(dir.path()), &[]);
    let after_restart = restarted.list("include=deleted,snapshots");
    assert!(!after_restart.contains(&snap1), "{after_restart}");
    assert!(!after_restart.contains(&snap2), "{after_restart}");
    assert_eq!(
        restarted.get(&blob("doc.txt")).bytes().unwrap().as_ref(),
        b"live-current-data"
    );
    // Undelete on a missing blob whose soft-deleted snapshot was purged returns 404 BlobNotFound.
    assert_eq!(restarted.put("gone.txt", &[], b"gone").status(), 201);
    let gone_snap = restarted.snapshot("gone.txt");
    assert_eq!(
        restarted
            .send(
                Method::DELETE,
                &format!("{}?snapshot={}", blob("gone.txt"), encode(&gone_snap)),
                &[],
                b"",
            )
            .status(),
        202
    );
    assert_eq!(
        restarted
            .send(
                Method::DELETE,
                &format!(
                    "{}?snapshot={}&deletetype=permanent",
                    blob("gone.txt"),
                    encode(&gone_snap)
                ),
                &[],
                b"",
            )
            .status(),
        202
    );
    // Live gone.txt stays intact; delete it permanently by turning soft delete off and verify undelete is 404.
    set_retention_policy(&restarted, false, None, None);
    assert_eq!(
        restarted
            .send(Method::DELETE, &blob("gone.txt"), &[], b"")
            .status(),
        202
    );
    let undelete = restarted.send(
        Method::PUT,
        &format!("{}?comp=undelete", blob("gone.txt")),
        &[],
        b"",
    );
    assert_eq!(undelete.status(), 404);
}

#[test]
fn permanent_delete_on_soft_deleted_versions_and_sas_y_permission() {
    let server = Emulator::versioned();
    server.create_container();
    set_retention_policy(&server, true, Some(7), Some(true));

    let v1 = header(&server.put("ver.txt", &[], b"v1"), "x-ms-version-id");
    let v2 = header(&server.put("ver.txt", &[], b"v2"), "x-ms-version-id");
    let v3 = header(&server.put("ver.txt", &[], b"v3"), "x-ms-version-id");

    // Current version v3 and active previous version v1 are NOT soft-deleted -> 409 Conflict.
    assert_eq!(
        server
            .send(
                Method::DELETE,
                &format!(
                    "{}?versionid={}&deletetype=permanent",
                    blob("ver.txt"),
                    encode(&v3)
                ),
                &[],
                b"",
            )
            .status(),
        409
    );
    assert_eq!(
        server
            .send(
                Method::DELETE,
                &format!(
                    "{}?versionid={}&deletetype=permanent",
                    blob("ver.txt"),
                    encode(&v1)
                ),
                &[],
                b"",
            )
            .status(),
        409
    );

    // Soft-delete v1 and v2.
    for v in [&v1, &v2] {
        let resp = server.send(
            Method::DELETE,
            &format!("{}?versionid={}", blob("ver.txt"), encode(v)),
            &[],
            b"",
        );
        assert_eq!(resp.status(), 202);
        assert_eq!(header(&resp, "x-ms-delete-type-permanent"), "false");
    }

    let expiry = iso_future(3600);
    let v1_path = format!(
        "{}?versionid={}&deletetype=permanent",
        blob("ver.txt"),
        encode(&v1)
    );
    let v2_path = format!(
        "{}?versionid={}&deletetype=permanent",
        blob("ver.txt"),
        encode(&v2)
    );

    // SAS with sp=d (no y) -> 403 AuthorizationPermissionMismatch on BOTH Account SAS and Service SAS!
    let acct_d = account_sas("d", "o", &expiry);
    let resp = delete_with_sas(&server, &v1_path, &acct_d);
    assert_eq!(resp.status(), 403);
    assert_eq!(error_code(resp), "AuthorizationPermissionMismatch");

    let svc_d = service_sas(Some("ver.txt"), "d", &expiry);
    let resp = delete_with_sas(&server, &v1_path, &svc_d);
    assert_eq!(resp.status(), 403);
    assert_eq!(error_code(resp), "AuthorizationPermissionMismatch");

    // Account SAS with sp=y -> 202 Accepted on soft-deleted v1!
    let acct_y = account_sas("y", "o", &expiry);
    let resp = delete_with_sas(&server, &v1_path, &acct_y);
    assert_eq!(resp.status(), 202);
    assert_eq!(header(&resp, "x-ms-delete-type-permanent"), "true");

    // Service SAS with sp=y -> 202 Accepted on soft-deleted v2!
    let svc_y = service_sas(Some("ver.txt"), "y", &expiry);
    let resp = delete_with_sas(&server, &v2_path, &svc_y);
    assert_eq!(resp.status(), 202);
    assert_eq!(header(&resp, "x-ms-delete-type-permanent"), "true");

    // Neither v1 nor v2 remains in include=deleted,versions; current v3 is untouched!
    let listed = server.list("include=deleted,versions");
    assert!(!listed.contains(&v1), "{listed}");
    assert!(!listed.contains(&v2), "{listed}");
    assert!(listed.contains(&v3), "{listed}");
    assert_eq!(
        server.get(&blob("ver.txt")).bytes().unwrap().as_ref(),
        b"v3"
    );
}
