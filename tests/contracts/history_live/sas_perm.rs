//! Blob Permanent Delete (B-56) and Blob Snapshot/Version SAS & User-Delegation bindings (B-58).

use super::{
    HistoryCassette, Service, Target, capture_mode, future_http_date, observe_response, pct,
    xml_tag,
};
use crate::contracts::cassette::header_text;
use anyhow::{Context as _, Result, ensure};
use reqwest::Method;
use serde_json::json;
use uuid::Uuid;

// ---- B-56: DELETE ?deletetype=permanent (8 exchanges) ----

fn observe_b56(t: &Target) -> Result<HistoryCassette> {
    let c = format!("azfb56{}", &Uuid::new_v4().simple().to_string()[..10]);
    t.create_container(&c)?;
    // Ensure AllowPermanentDelete is initially false.
    t.set_soft_delete(true, false)?;

    let b = t.primary.join(&format!("{c}/perm.txt"))?;
    let p1 = t
        .auth_req(Method::PUT, b.clone())
        .header("x-ms-blob-type", "BlockBlob")
        .body("perm-v1")
        .send()?;
    ensure!(p1.status().as_u16() == 201);
    let v1 = header_text(p1.headers(), "x-ms-version-id")
        .context("v1")?
        .to_owned();

    let s1_resp = t
        .auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/perm.txt?comp=snapshot"))?,
        )
        .header("content-length", "0")
        .send()?;
    ensure!(s1_resp.status().as_u16() == 201);
    let s1 = header_text(s1_resp.headers(), "x-ms-snapshot")
        .context("s1")?
        .to_owned();

    let s2_resp = t
        .auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/perm.txt?comp=snapshot"))?,
        )
        .header("content-length", "0")
        .send()?;
    ensure!(s2_resp.status().as_u16() == 201);
    let s2 = header_text(s2_resp.headers(), "x-ms-snapshot")
        .context("s2")?
        .to_owned();

    // Overwrite so v1 is a historical version.
    ensure!(
        t.auth_req(Method::PUT, b.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("perm-v2")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    // Soft-delete s1 and v1.
    ensure!(
        t.auth_req(
            Method::DELETE,
            t.primary
                .join(&format!("{c}/perm.txt?snapshot={}", pct(&s1)))?
        )
        .send()?
        .status()
        .as_u16()
            == 202
    );
    ensure!(
        t.auth_req(
            Method::DELETE,
            t.primary
                .join(&format!("{c}/perm.txt?versionid={}", pct(&v1)))?
        )
        .send()?
        .status()
        .as_u16()
            == 202
    );

    // 1. Permanent delete on soft-deleted s1 while AllowPermanentDelete=false -> 409 PermanentDeleteIsOff.
    let (r1, _, _) = observe_response(
        "perm_delete_while_disabled",
        t.auth_req(
            Method::DELETE,
            t.primary.join(&format!(
                "{c}/perm.txt?snapshot={}&deletetype=permanent",
                pct(&s1)
            ))?,
        )
        .send()?,
        |_, _, _| {},
    )?;

    // Enable AllowPermanentDelete=true via data-plane service properties and wait for propagation.
    t.set_soft_delete(true, true)?;
    if t.is_azure {
        for _ in 0..10 {
            let probe = t
                .auth_req(
                    Method::DELETE,
                    t.primary
                        .join(&format!("{c}/perm.txt?deletetype=permanent"))?,
                )
                .send()?;
            if header_text(probe.headers(), "x-ms-error-code") != Some("PermanentDeleteIsOff") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
    }

    // 2. Permanent delete on root blob without snapshot/versionid -> 409 PermanentDeleteNotSupportedOnRootBlob.
    let (r2, _, _) = observe_response(
        "perm_delete_without_selector",
        t.auth_req(
            Method::DELETE,
            t.primary
                .join(&format!("{c}/perm.txt?deletetype=permanent"))?,
        )
        .send()?,
        |_, _, _| {},
    )?;

    // 3. Permanent delete on live (non-soft-deleted) s2 -> 409 BlobSnapshotNotSoftDeleted.
    let (r3, _, _) = observe_response(
        "perm_delete_live_snapshot",
        t.auth_req(
            Method::DELETE,
            t.primary.join(&format!(
                "{c}/perm.txt?snapshot={}&deletetype=permanent",
                pct(&s2)
            ))?,
        )
        .send()?,
        |_, _, _| {},
    )?;

    // 4. User Delegation SAS with sp=d only on soft-deleted s1 -> 403 AuthorizationPermissionMismatch.
    let udk = t.get_udk("2023-11-03", None)?;
    let sas_d = udk.sign_sas(
        &t.account,
        "2023-11-03",
        "bs",
        "d",
        &c,
        "perm.txt",
        &s1,
        "",
        &[],
        &[],
    )?;
    let (r4, _, _) = observe_response(
        "perm_delete_sas_d_denied",
        t.req(
            Method::DELETE,
            t.primary.join(&format!(
                "{c}/perm.txt?snapshot={}&deletetype=permanent&{sas_d}",
                pct(&s1)
            ))?,
        )
        .send()?,
        |_, _, _| {},
    )?;

    // 5. User Delegation SAS with sp=y on soft-deleted s1 -> 202 + x-ms-delete-type-permanent: true.
    let sas_y = udk.sign_sas(
        &t.account,
        "2023-11-03",
        "bs",
        "y",
        &c,
        "perm.txt",
        &s1,
        "",
        &[],
        &[],
    )?;
    let (r5, _, _) = observe_response(
        "perm_delete_sas_y_succeeds",
        t.req(
            Method::DELETE,
            t.primary.join(&format!(
                "{c}/perm.txt?snapshot={}&deletetype=permanent&{sas_y}",
                pct(&s1)
            ))?,
        )
        .send()?,
        |h, _, checks| {
            checks.insert(
                "permanent_header_true".into(),
                json!(header_text(h, "x-ms-delete-type-permanent") == Some("true")),
            );
        },
    )?;

    // 6. List Blobs include=deleted,snapshots confirms s1 is gone while live s2 remains.
    let (r6, _, _) = observe_response(
        "list_confirms_snapshot_purged",
        t.auth_req(
            Method::GET,
            t.primary.join(&format!(
                "{c}?restype=container&comp=list&include=deleted,snapshots"
            ))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert(
                "s1_gone".into(),
                json!(!body.contains(&format!("<Snapshot>{s1}</Snapshot>"))),
            );
            checks.insert(
                "s2_present".into(),
                json!(body.contains(&format!("<Snapshot>{s2}</Snapshot>"))),
            );
        },
    )?;

    // 7. Permanently delete soft-deleted version v1 with mixed-case deletetype=Permanent.
    let (r7, _, _) = observe_response(
        "perm_delete_soft_deleted_version",
        t.auth_req(
            Method::DELETE,
            t.primary.join(&format!(
                "{c}/perm.txt?versionid={}&deletetype=Permanent",
                pct(&v1)
            ))?,
        )
        .send()?,
        |h, _, checks| {
            checks.insert(
                "permanent_header_true".into(),
                json!(header_text(h, "x-ms-delete-type-permanent") == Some("true")),
            );
        },
    )?;

    // 8. Repeat permanent delete on purged v1 -> 409 BlobSnapshotNotSoftDeleted on live Azure!
    let (r8, _, _) = observe_response(
        "perm_delete_repeat_version",
        t.auth_req(
            Method::DELETE,
            t.primary.join(&format!(
                "{c}/perm.txt?versionid={}&deletetype=permanent",
                pct(&v1)
            ))?,
        )
        .send()?,
        |_, _, _| {},
    )?;

    // Always restore AllowPermanentDelete=false after capture.
    let _ = t.set_soft_delete(true, false);
    t.delete_container_best_effort(&c);
    Ok(HistoryCassette::new(
        t.source,
        vec![r1, r2, r3, r4, r5, r6, r7, r8],
    ))
}

// ---- B-58: sr=bs/sr=bv SAS scopes, sp=x version delete, sduoid/skdutid, and srh/srq (8 exchanges) ----

pub(super) fn observe_b58(t: &Target) -> Result<HistoryCassette> {
    let c = format!("azfb58{}", &Uuid::new_v4().simple().to_string()[..10]);
    t.create_container(&c)?;
    let b = t.primary.join(&format!("{c}/sas.txt"))?;
    let p1 = t
        .auth_req(Method::PUT, b.clone())
        .header("x-ms-blob-type", "BlockBlob")
        .body("sas-v1")
        .send()?;
    ensure!(p1.status().as_u16() == 201);
    let v1 = header_text(p1.headers(), "x-ms-version-id")
        .context("v1")?
        .to_owned();
    let s1_resp = t
        .auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/sas.txt?comp=snapshot"))?,
        )
        .header("content-length", "0")
        .send()?;
    ensure!(s1_resp.status().as_u16() == 201);
    let s1 = header_text(s1_resp.headers(), "x-ms-snapshot")
        .context("s1")?
        .to_owned();
    ensure!(
        t.auth_req(Method::PUT, b.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("sas-v2")
            .send()?
            .status()
            .as_u16()
            == 201
    );

    let udk = t.get_udk("2023-11-03", None)?;
    let until = future_http_date(600);

    // 1. sr=bs User Delegation SAS: read snapshot, set immutability policy (sp=i), copy source, reject base blob.
    let bs_sas = udk.sign_sas(
        &t.account,
        "2023-11-03",
        "bs",
        "ri",
        &c,
        "sas.txt",
        &s1,
        "",
        &[],
        &[],
    )?;
    let (mut r1, _, _) = observe_response(
        "sr_bs_read_worm_copy_and_base_refusal",
        t.req(
            Method::GET,
            t.primary
                .join(&format!("{c}/sas.txt?snapshot={}&{bs_sas}", pct(&s1)))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert("snap_bytes_match".into(), json!(body == "sas-v1"));
        },
    )?;
    let worm_set = t
        .req(
            Method::PUT,
            t.primary.join(&format!(
                "{c}/sas.txt?comp=immutabilityPolicies&snapshot={}&{bs_sas}",
                pct(&s1)
            ))?,
        )
        .header("x-ms-immutability-policy-until-date", &until)
        .header("x-ms-immutability-policy-mode", "Unlocked")
        .header("content-length", "0")
        .send()?;
    r1.checks.insert(
        "worm_set_200".into(),
        json!(worm_set.status().as_u16() == 200),
    );
    let _ = t
        .req(
            Method::DELETE,
            t.primary.join(&format!(
                "{c}/sas.txt?comp=immutabilityPolicies&snapshot={}&{bs_sas}",
                pct(&s1)
            ))?,
        )
        .send();
    let copy_src = format!("{}?snapshot={}&{bs_sas}", b, pct(&s1));
    let copied = t
        .auth_req(Method::PUT, t.primary.join(&format!("{c}/copied.txt"))?)
        .header("x-ms-copy-source", &copy_src)
        .header("content-length", "0")
        .send()?;
    r1.checks.insert(
        "copy_source_202".into(),
        json!(copied.status().as_u16() == 202),
    );
    let base_refused = t
        .req(
            Method::GET,
            t.primary.join(&format!("{c}/sas.txt?{bs_sas}"))?,
        )
        .send()?;
    r1.checks.insert(
        "base_blob_403".into(),
        json!(base_refused.status().as_u16() == 403),
    );

    // 2. sr=bv User Delegation SAS: read version, tags (sp=t), delete sp=d refused (403) vs sp=x succeeds (202).
    let bv_rt = udk.sign_sas(
        &t.account,
        "2023-11-03",
        "bv",
        "rt",
        &c,
        "sas.txt",
        &v1,
        "",
        &[],
        &[],
    )?;
    let (mut r2, _, _) = observe_response(
        "sr_bv_read_tags_and_delete_x_vs_d",
        t.req(
            Method::GET,
            t.primary
                .join(&format!("{c}/sas.txt?versionid={}&{bv_rt}", pct(&v1)))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert("version_bytes_match".into(), json!(body == "sas-v1"));
        },
    )?;
    let set_tags = t
        .req(
            Method::PUT,
            t.primary.join(&format!(
                "{c}/sas.txt?comp=tags&versionid={}&{bv_rt}",
                pct(&v1)
            ))?,
        )
        .header("content-type", "application/xml")
        .body("<Tags><TagSet><Tag><Key>k</Key><Value>bv</Value></Tag></TagSet></Tags>")
        .send()?;
    r2.checks.insert(
        "set_tags_204".into(),
        json!(set_tags.status().as_u16() == 204),
    );
    let get_tags = t
        .req(
            Method::GET,
            t.primary.join(&format!(
                "{c}/sas.txt?comp=tags&versionid={}&{bv_rt}",
                pct(&v1)
            ))?,
        )
        .send()?;
    r2.checks.insert(
        "get_tags_ok".into(),
        json!(get_tags.status().as_u16() == 200 && get_tags.text()?.contains("<Value>bv</Value>")),
    );
    let bv_d = udk.sign_sas(
        &t.account,
        "2023-11-03",
        "bv",
        "d",
        &c,
        "sas.txt",
        &v1,
        "",
        &[],
        &[],
    )?;
    let del_d = t
        .req(
            Method::DELETE,
            t.primary
                .join(&format!("{c}/sas.txt?versionid={}&{bv_d}", pct(&v1)))?,
        )
        .send()?;
    r2.checks.insert(
        "delete_sp_d_403".into(),
        json!(del_d.status().as_u16() == 403),
    );
    let bv_x = udk.sign_sas(
        &t.account,
        "2023-11-03",
        "bv",
        "x",
        &c,
        "sas.txt",
        &v1,
        "",
        &[],
        &[],
    )?;
    let del_x = t
        .req(
            Method::DELETE,
            t.primary
                .join(&format!("{c}/sas.txt?versionid={}&{bv_x}", pct(&v1)))?,
        )
        .send()?;
    r2.checks.insert(
        "delete_sp_x_202".into(),
        json!(del_x.status().as_u16() == 202),
    );

    // 3. Get User Delegation Key with <DelegatedUserTid> (x-ms-version: 2025-07-05).
    let udk_body = format!(
        "<KeyInfo><Start>{}</Start><Expiry>{}</Expiry><DelegatedUserTid>{}</DelegatedUserTid></KeyInfo>",
        crate::contracts::iso(-120),
        crate::contracts::iso(3600),
        t.caller_tid
    );
    let (r3, _, udk_xml) = observe_response(
        "get_udk_with_delegated_user_tid",
        t.req_ver(
            Method::POST,
            t.primary.join("?restype=service&comp=userdelegationkey")?,
            "2025-07-05",
        )
        .bearer_auth(&t.bearer)
        .header("content-type", "application/xml")
        .body(udk_body)
        .send()?,
        |_, body, checks| {
            checks.insert(
                "echoes_signed_delegated_user_tid".into(),
                json!(
                    xml_tag(body, "SignedDelegatedUserTid").as_deref()
                        == Some(t.caller_tid.as_str())
                ),
            );
        },
    )?;
    let bound_udk = super::Udk::parse(&udk_xml)?;

    // 4. sv=2025-07-05 sduoid + skdutid: without Bearer -> 403, with matching Bearer -> 200.
    let bound_sas = bound_udk.sign_sas(
        &t.account,
        "2025-07-05",
        "b",
        "r",
        &c,
        "sas.txt",
        "",
        &t.caller_oid,
        &[],
        &[],
    )?;
    let bound_url = t.primary.join(&format!("{c}/sas.txt?{bound_sas}"))?;
    let no_bearer = t
        .req_ver(Method::GET, bound_url.clone(), "2025-07-05")
        .send()?;
    let (mut r4, _, _) = observe_response(
        "user_bound_sduoid_with_matching_bearer",
        t.req_ver(Method::GET, bound_url, "2025-07-05")
            .bearer_auth(&t.bearer)
            .send()?,
        |_, body, checks| {
            checks.insert("bytes_match".into(), json!(body == "sas-v2"));
        },
    )?;
    r4.checks.insert(
        "without_bearer_403".into(),
        json!(no_bearer.status().as_u16() == 403),
    );

    // 5. sv=2026-04-06 srh + srq (colon format matching Python/Go/.NET/Rust SDKs) -> 200.
    let dyn_sas = udk.sign_sas(
        &t.account,
        "2026-04-06",
        "b",
        "r",
        &c,
        "sas.txt",
        "",
        "",
        &[("foo", "123"), ("bar", "456")],
        &[("operation", "update"), ("identifier", "abcd")],
    )?;
    let dyn_url = t.primary.join(&format!(
        "{c}/sas.txt?operation=update&identifier=abcd&{dyn_sas}"
    ))?;
    let (r5, _, _) = observe_response(
        "srh_srq_colon_succeeds",
        t.req(Method::GET, dyn_url.clone())
            .header("foo", "123")
            .header("bar", "456")
            .send()?,
        |_, body, checks| {
            checks.insert("bytes_match".into(), json!(body == "sas-v2"));
        },
    )?;

    // 6. Tampered signed header in srh -> 403 AuthenticationFailed.
    let (r6, _, _) = observe_response(
        "srh_tampered_header_refused",
        t.req(Method::GET, dyn_url)
            .header("foo", "123")
            .header("bar", "999")
            .send()?,
        |_, _, _| {},
    )?;

    // 7. sr=bs targeting a disallowed base-blob operation (PUT with snapshot=) -> rejected.
    let (r7, _, _) = observe_response(
        "sr_bs_disallowed_put_blob",
        t.req(
            Method::PUT,
            t.primary
                .join(&format!("{c}/sas.txt?snapshot={}&{bs_sas}", pct(&s1)))?,
        )
        .header("x-ms-blob-type", "BlockBlob")
        .body("nope")
        .send()?,
        |_, _, _| {},
    )?;

    // 8. sr=bs over User Delegation SAS on sv=2023-11-03 (HEAD snapshot) -> 200.
    let (r8, _, _) = observe_response(
        "sr_bs_head_on_2023_11_03",
        t.req(
            Method::HEAD,
            t.primary
                .join(&format!("{c}/sas.txt?snapshot={}&{bs_sas}", pct(&s1)))?,
        )
        .send()?,
        |h, _, checks| {
            checks.insert(
                "content_length_6".into(),
                json!(header_text(h, "content-length") == Some("6")),
            );
        },
    )?;

    t.delete_container_best_effort(&c);
    Ok(HistoryCassette::new(
        t.source,
        vec![r1, r2, r3, r4, r5, r6, r7, r8],
    ))
}

#[test]
fn replay_perm_delete_and_sas_cassettes() -> Result<()> {
    let ver = Target::local(Service::Blob, &["--versioning-accounts", crate::ACCOUNT])?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/blob-permanent-delete.json"))?
        .compare(&observe_b56(&ver)?)?;
    // B-58 steps 3-4 use x-ms-version 2025-07-05 for <DelegatedUserTid> + sduoid.
    let ver_new = Target::local(
        Service::Blob,
        &[
            "--versioning-accounts",
            crate::ACCOUNT,
            "--skip-api-version-check",
        ],
    )?;
    let b58_azure = HistoryCassette::load_azure(include_bytes!(
        "../cassettes/blob-sas-scopes-and-delegation.json"
    ))?;
    let b58_local = observe_b58(&ver_new)?;
    b58_azure.compare(&b58_local)?;
    Ok(())
}

#[test]
#[ignore = "live Azure recording on azfhist5f3be566"]
fn capture_live_perm_delete_and_sas_cassettes() -> Result<()> {
    ensure!(capture_mode(), "set AZUIFER_CONTRACT_CAPTURE=1 to capture");
    let target = Target::azure(Service::Blob)?;
    observe_b56(&target)?.save_fixture("blob-permanent-delete")?;
    observe_b58(&target)?.save_fixture("blob-sas-scopes-and-delegation")?;
    Ok(())
}
