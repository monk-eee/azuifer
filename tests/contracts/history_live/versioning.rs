//! Blob versioning (B-25), history tiering (B-53), and include=deletedwithversions (B-55).

use super::{HistoryCassette, Service, Target, capture_mode, observe_response, pct, xml_tag};
use crate::contracts::cassette::header_text;
use anyhow::{Context as _, Result, ensure};
use reqwest::Method;
use serde_json::json;
use uuid::Uuid;

// ---- B-25: Blob versioning lifecycle (8 exchanges) ----

fn observe_b25(t: &Target) -> Result<HistoryCassette> {
    let c = format!("azfb25{}", &Uuid::new_v4().simple().to_string()[..10]);
    t.create_container(&c)?;
    let blob_url = t.primary.join(&format!("{c}/ver.txt"))?;

    let (r1, h1, _) = observe_response(
        "put_v1",
        t.auth_req(Method::PUT, blob_url.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("version-one")
            .send()?,
        |h, _, checks| {
            checks.insert(
                "has_version_id".into(),
                json!(header_text(h, "x-ms-version-id").is_some()),
            );
        },
    )?;
    let v1 = header_text(&h1, "x-ms-version-id")
        .context("missing v1 x-ms-version-id")?
        .to_owned();

    let (r2, h2, _) = observe_response(
        "overwrite_v2",
        t.auth_req(Method::PUT, blob_url.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("version-two")
            .send()?,
        |h, _, checks| {
            let v2 = header_text(h, "x-ms-version-id");
            checks.insert(
                "new_version_id".into(),
                json!(v2.is_some_and(|id| id != v1)),
            );
        },
    )?;
    let v2 = header_text(&h2, "x-ms-version-id")
        .context("missing v2 x-ms-version-id")?
        .to_owned();

    let (r3, _, _) = observe_response(
        "list_versions",
        t.auth_req(
            Method::GET,
            t.primary
                .join(&format!("{c}?restype=container&comp=list&include=versions"))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert(
                "has_v1".into(),
                json!(body.contains(&format!("<VersionId>{v1}</VersionId>"))),
            );
            checks.insert(
                "has_v2".into(),
                json!(body.contains(&format!("<VersionId>{v2}</VersionId>"))),
            );
            checks.insert(
                "has_current_marker".into(),
                json!(body.contains("<IsCurrentVersion>true</IsCurrentVersion>")),
            );
        },
    )?;

    let (r4, _, _) = observe_response(
        "read_v1",
        t.auth_req(
            Method::GET,
            t.primary
                .join(&format!("{c}/ver.txt?versionid={}", pct(&v1)))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert("bytes_match_v1".into(), json!(body == "version-one"));
        },
    )?;

    let (r5, _, _) = observe_response(
        "delete_base",
        t.auth_req(Method::DELETE, blob_url.clone()).send()?,
        |_, _, _| {},
    )?;

    let (r6, _, _) = observe_response(
        "read_retained_v1",
        t.auth_req(
            Method::GET,
            t.primary
                .join(&format!("{c}/ver.txt?versionid={}", pct(&v1)))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert("bytes_match_v1".into(), json!(body == "version-one"));
        },
    )?;

    let src_url = if t.is_azure {
        let udk = t.get_udk("2023-11-03", None)?;
        let sas = udk.sign_sas(
            &t.account,
            "2023-11-03",
            "bv",
            "r",
            &c,
            "ver.txt",
            &v1,
            "",
            &[],
            &[],
        )?;
        format!("{}?versionid={}&{sas}", blob_url, pct(&v1))
    } else {
        format!("{}?versionid={}", blob_url, pct(&v1))
    };
    let (r7, _, _) = observe_response(
        "restore_by_copy",
        t.auth_req(Method::PUT, blob_url.clone())
            .header("x-ms-copy-source", &src_url)
            .header("content-length", "0")
            .send()?,
        |h, _, checks| {
            checks.insert(
                "copy_success".into(),
                json!(header_text(h, "x-ms-copy-status") == Some("success")),
            );
        },
    )?;

    let (r8, _, _) = observe_response(
        "read_restored_base",
        t.auth_req(Method::GET, blob_url).send()?,
        |_, body, checks| {
            checks.insert("bytes_match_v1".into(), json!(body == "version-one"));
        },
    )?;

    t.delete_container_best_effort(&c);
    Ok(HistoryCassette::new(
        t.source,
        vec![r1, r2, r3, r4, r5, r6, r7, r8],
    ))
}

// ---- B-53: Set Blob Tier on snapshots, versions, archive refusal, Submit Batch tiering (6 exchanges) ----

fn observe_b53(t: &Target) -> Result<HistoryCassette> {
    let c = format!("azfb53{}", &Uuid::new_v4().simple().to_string()[..10]);
    t.create_container(&c)?;
    let blob_url = t.primary.join(&format!("{c}/tier.txt"))?;

    let put1 = t
        .auth_req(Method::PUT, blob_url.clone())
        .header("x-ms-blob-type", "BlockBlob")
        .body("tier-v1")
        .send()?;
    ensure!(put1.status().as_u16() == 201);
    let v1 = header_text(put1.headers(), "x-ms-version-id")
        .context("missing v1")?
        .to_owned();

    let snap_resp = t
        .auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/tier.txt?comp=snapshot"))?,
        )
        .header("content-length", "0")
        .send()?;
    ensure!(snap_resp.status().as_u16() == 201);
    let snap = header_text(snap_resp.headers(), "x-ms-snapshot")
        .context("missing snapshot")?
        .to_owned();

    // Overwrite to retire v1 into history.
    let put2 = t
        .auth_req(Method::PUT, blob_url.clone())
        .header("x-ms-blob-type", "BlockBlob")
        .body("tier-v2")
        .send()?;
    ensure!(put2.status().as_u16() == 201);

    let (r1, _, _) = observe_response(
        "set_tier_cool_snapshot",
        t.auth_req(
            Method::PUT,
            t.primary
                .join(&format!("{c}/tier.txt?comp=tier&snapshot={}", pct(&snap)))?,
        )
        .header("x-ms-access-tier", "Cool")
        .header("content-length", "0")
        .send()?,
        |_, _, _| {},
    )?;

    let (r2, _, _) = observe_response(
        "head_cool_snapshot",
        t.auth_req(
            Method::HEAD,
            t.primary
                .join(&format!("{c}/tier.txt?snapshot={}", pct(&snap)))?,
        )
        .send()?,
        |h, _, checks| {
            checks.insert(
                "tier_cool".into(),
                json!(header_text(h, "x-ms-access-tier") == Some("Cool")),
            );
            checks.insert(
                "has_tier_change_time".into(),
                json!(header_text(h, "x-ms-access-tier-change-time").is_some()),
            );
        },
    )?;

    let (r3, _, _) = observe_response(
        "set_tier_cold_version",
        t.auth_req(
            Method::PUT,
            t.primary
                .join(&format!("{c}/tier.txt?comp=tier&versionid={}", pct(&v1)))?,
        )
        .header("x-ms-access-tier", "Cold")
        .header("content-length", "0")
        .send()?,
        |_, _, _| {},
    )?;

    let (r4, _, _) = observe_response(
        "list_snapshots_and_versions_tiers",
        t.auth_req(
            Method::GET,
            t.primary.join(&format!(
                "{c}?restype=container&comp=list&include=snapshots,versions"
            ))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert(
                "has_cool".into(),
                json!(body.contains("<AccessTier>Cool</AccessTier>")),
            );
            checks.insert(
                "has_cold".into(),
                json!(body.contains("<AccessTier>Cold</AccessTier>")),
            );
            checks.insert(
                "has_hot".into(),
                json!(body.contains("<AccessTier>Hot</AccessTier>")),
            );
        },
    )?;

    // Archive snapshot, then try rehydrating back to Hot (measured as 409 BlobOperationNotSupported on Azure!).
    let arch = t
        .auth_req(
            Method::PUT,
            t.primary
                .join(&format!("{c}/tier.txt?comp=tier&snapshot={}", pct(&snap)))?,
        )
        .header("x-ms-access-tier", "Archive")
        .header("content-length", "0")
        .send()?;
    ensure!(arch.status().as_u16() == 200);
    let (r5, _, _) = observe_response(
        "rehydrate_archived_snapshot_refused",
        t.auth_req(
            Method::PUT,
            t.primary
                .join(&format!("{c}/tier.txt?comp=tier&snapshot={}", pct(&snap)))?,
        )
        .header("x-ms-access-tier", "Hot")
        .header("content-length", "0")
        .send()?,
        |_, _, _| {},
    )?;

    // Submit Batch Set Blob Tier targeting a fresh snapshot + historical v1.
    let snap2_resp = t
        .auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/tier.txt?comp=snapshot"))?,
        )
        .header("content-length", "0")
        .send()?;
    ensure!(snap2_resp.status().as_u16() == 201);
    let snap2 = header_text(snap2_resp.headers(), "x-ms-snapshot")
        .context("missing snap2")?
        .to_owned();
    let boundary = "azuifer-tier-batch";
    let path_prefix = if t.is_azure {
        format!("/{c}/tier.txt")
    } else {
        format!("/{}/{c}/tier.txt", t.account)
    };
    let batch_body = format!(
        "--{boundary}\r\n\
         Content-Type: application/http\r\n\
         Content-Transfer-Encoding: binary\r\n\
         Content-ID: 0\r\n\r\n\
         PUT {path_prefix}?comp=tier&snapshot={} HTTP/1.1\r\n\
         Authorization: Bearer {}\r\n\
         x-ms-access-tier: Cool\r\n\
         Content-Length: 0\r\n\r\n\
         --{boundary}\r\n\
         Content-Type: application/http\r\n\
         Content-Transfer-Encoding: binary\r\n\
         Content-ID: 1\r\n\r\n\
         PUT {path_prefix}?comp=tier&versionid={} HTTP/1.1\r\n\
         Authorization: Bearer {}\r\n\
         x-ms-access-tier: Cool\r\n\
         Content-Length: 0\r\n\r\n\
         --{boundary}--\r\n",
        pct(&snap2),
        t.bearer,
        pct(&v1),
        t.bearer
    );
    let (r6, _, _) = observe_response(
        "batch_set_tier_snapshot_and_version",
        t.auth_req(
            Method::POST,
            t.primary
                .join(&format!("{c}?restype=container&comp=batch"))?,
        )
        .header(
            "content-type",
            format!("multipart/mixed; boundary={boundary}"),
        )
        .body(batch_body)
        .send()?,
        |_, body, checks| {
            let ok_count = body.matches("HTTP/1.1 200").count();
            checks.insert("both_parts_200".into(), json!(ok_count == 2));
        },
    )?;

    t.delete_container_best_effort(&c);
    Ok(HistoryCassette::new(t.source, vec![r1, r2, r3, r4, r5, r6]))
}

// ---- B-55: List Blobs include=deletedwithversions (6 exchanges) ----

fn observe_b55(ver: &Target, nonver: &Target) -> Result<HistoryCassette> {
    let c = format!("azfb55{}", &Uuid::new_v4().simple().to_string()[..10]);
    ver.create_container(&c)?;
    let b_url = ver.primary.join(&format!("{c}/dir/dwv.txt"))?;
    let p1 = ver
        .auth_req(Method::PUT, b_url.clone())
        .header("x-ms-blob-type", "BlockBlob")
        .body("one")
        .send()?;
    ensure!(p1.status().as_u16() == 201);
    let v1 = header_text(p1.headers(), "x-ms-version-id")
        .context("v1")?
        .to_owned();
    let p2 = ver
        .auth_req(Method::PUT, b_url.clone())
        .header("x-ms-blob-type", "BlockBlob")
        .body("two")
        .send()?;
    ensure!(p2.status().as_u16() == 201);
    let v2 = header_text(p2.headers(), "x-ms-version-id")
        .context("v2")?
        .to_owned();
    ensure!(
        ver.auth_req(Method::DELETE, b_url)
            .send()?
            .status()
            .as_u16()
            == 202
    );

    let (r1, _, _) = observe_response(
        "list_plain_omits_deleted_with_versions",
        ver.auth_req(
            Method::GET,
            ver.primary
                .join(&format!("{c}?restype=container&comp=list"))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert("has_blob".into(), json!(body.contains("<Blob>")));
        },
    )?;

    let (r2, _, _) = observe_response(
        "list_include_deletedwithversions",
        ver.auth_req(
            Method::GET,
            ver.primary.join(&format!(
                "{c}?restype=container&comp=list&include=deletedwithversions"
            ))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert(
                "has_versions_only".into(),
                json!(body.contains("<HasVersionsOnly>true</HasVersionsOnly>")),
            );
            checks.insert(
                "name_matches".into(),
                json!(xml_tag(body, "Name").as_deref() == Some("dir/dwv.txt")),
            );
            checks.insert(
                "has_properties".into(),
                json!(body.contains("<Properties>")),
            );
        },
    )?;

    let (r3, _, _) = observe_response(
        "list_deletedwithversions_with_delimiter",
        ver.auth_req(
            Method::GET,
            ver.primary.join(&format!(
                "{c}?restype=container&comp=list&include=deletedwithversions&delimiter=/"
            ))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert(
                "has_prefix_dir".into(),
                json!(body.contains("<BlobPrefix><Name>dir/</Name></BlobPrefix>")),
            );
            checks.insert("no_flat_blob".into(), json!(!body.contains("<Blob>")));
        },
    )?;

    let (r4, _, _) = observe_response(
        "list_versions_and_deletedwithversions",
        ver.auth_req(
            Method::GET,
            ver.primary.join(&format!(
                "{c}?restype=container&comp=list&include=versions,deletedwithversions"
            ))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert("blob_count".into(), json!(body.matches("<Blob>").count()));
            checks.insert(
                "has_v1".into(),
                json!(body.contains(&format!("<VersionId>{v1}</VersionId>"))),
            );
            checks.insert(
                "has_v2".into(),
                json!(body.contains(&format!("<VersionId>{v2}</VersionId>"))),
            );
            checks.insert(
                "has_versions_only".into(),
                json!(body.contains("<HasVersionsOnly>true</HasVersionsOnly>")),
            );
        },
    )?;

    // Delete all remaining versions (and permanently purge them when soft-delete retains versions)
    // so the blob disappears from include=deletedwithversions.
    ver.set_soft_delete(true, true)?;
    if ver.is_azure {
        for _ in 0..8 {
            let probe = ver
                .auth_req(
                    Method::DELETE,
                    ver.primary
                        .join(&format!("{c}/dir/dwv.txt?deletetype=permanent"))?,
                )
                .send()?;
            if header_text(probe.headers(), "x-ms-error-code") != Some("PermanentDeleteIsOff") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
    }
    for v in [&v1, &v2] {
        ensure!(
            ver.auth_req(
                Method::DELETE,
                ver.primary
                    .join(&format!("{c}/dir/dwv.txt?versionid={}", pct(v)))?
            )
            .send()?
            .status()
            .as_u16()
                == 202
        );
        ensure!(
            ver.auth_req(
                Method::DELETE,
                ver.primary.join(&format!(
                    "{c}/dir/dwv.txt?versionid={}&deletetype=permanent",
                    pct(v)
                ))?
            )
            .send()?
            .status()
            .as_u16()
                == 202
        );
    }
    let _ = ver.set_soft_delete(true, false);
    let (r5, _, _) = observe_response(
        "list_after_all_versions_deleted",
        ver.auth_req(
            Method::GET,
            ver.primary.join(&format!(
                "{c}?restype=container&comp=list&include=deletedwithversions"
            ))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert("has_blob".into(), json!(body.contains("<Blob>")));
        },
    )?;

    // Step 6: non-versioned soft-delete container has no HasVersionsOnly entry.
    let c_nv = format!("azfb55nv{}", &Uuid::new_v4().simple().to_string()[..8]);
    nonver.create_container(&c_nv)?;
    if !nonver.is_azure {
        nonver.set_soft_delete(true, false)?;
    }
    let nv_blob = nonver.primary.join(&format!("{c_nv}/sd.txt"))?;
    ensure!(
        nonver
            .auth_req(Method::PUT, nv_blob.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("soft")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    ensure!(
        nonver
            .auth_req(Method::DELETE, nv_blob)
            .send()?
            .status()
            .as_u16()
            == 202
    );
    let (r6, _, _) = observe_response(
        "list_non_versioned_soft_deleted",
        nonver
            .auth_req(
                Method::GET,
                nonver.primary.join(&format!(
                    "{c_nv}?restype=container&comp=list&include=deletedwithversions"
                ))?,
            )
            .send()?,
        |_, body, checks| {
            checks.insert(
                "has_versions_only".into(),
                json!(body.contains("<HasVersionsOnly>")),
            );
            checks.insert("has_blob".into(), json!(body.contains("<Blob>")));
        },
    )?;

    ver.delete_container_best_effort(&c);
    nonver.delete_container_best_effort(&c_nv);
    Ok(HistoryCassette::new(
        ver.source,
        vec![r1, r2, r3, r4, r5, r6],
    ))
}

#[test]
fn replay_versioning_tier_and_dwv_cassettes() -> Result<()> {
    let ver = Target::local(Service::Blob, &["--versioning-accounts", crate::ACCOUNT])?;
    let nonver = Target::local(Service::Blob, &[])?;
    HistoryCassette::load_azure(include_bytes!(
        "../cassettes/blob-versioning-lifecycle.json"
    ))?
    .compare(&observe_b25(&ver)?)?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/blob-history-tiers.json"))?
        .compare(&observe_b53(&ver)?)?;
    // B-55: steps 1-4 and 6 match live Azure; step 5 documents an honest async-GC gap
    // (Azure retains a HasVersionsOnly tombstone after all versions are permanently deleted,
    // whereas Azuifer removes it synchronously once no versions remain).
    let b55_azure = HistoryCassette::load_azure(include_bytes!(
        "../cassettes/blob-list-deletedwithversions.json"
    ))?;
    let b55_local = observe_b55(&ver, &nonver)?;
    assert_eq!(b55_azure.responses.len(), b55_local.responses.len());
    for i in [0, 1, 2, 3, 5] {
        assert_eq!(
            b55_azure.responses[i], b55_local.responses[i],
            "B-55 step {i}"
        );
    }
    assert_eq!(b55_azure.responses[4].checks["has_blob"], json!(true));
    assert_eq!(b55_local.responses[4].checks["has_blob"], json!(false));
    Ok(())
}

#[test]
#[ignore = "live Azure recording on azfhist5f3be566 + azfsoft5f3be566"]
fn capture_live_versioning_tier_and_dwv_cassettes() -> Result<()> {
    ensure!(capture_mode(), "set AZUIFER_CONTRACT_CAPTURE=1 to capture");
    let ver = Target::azure(Service::Blob)?;
    let nonver = Target::azure_soft(Service::Blob)?;
    observe_b25(&ver)?.save_fixture("blob-versioning-lifecycle")?;
    observe_b53(&ver)?.save_fixture("blob-history-tiers")?;
    observe_b55(&ver, &nonver)?.save_fixture("blob-list-deletedwithversions")?;
    Ok(())
}
