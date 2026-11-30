//! Blob immutability policies and legal holds: basic (B-30), per-version & per-snapshot (B-49),
//! and creation-time WORM headers (B-50).

use super::{
    HistoryCassette, Service, Target, capture_mode, future_http_date, observe_response, pct,
};
use crate::contracts::cassette::header_text;
use anyhow::{Context as _, Result, ensure};
use reqwest::Method;
use serde_json::json;
use uuid::Uuid;

// ---- B-30: Set/Delete Immutability Policy unlocked + Set Blob Legal Hold (7 exchanges) ----

fn observe_b30(t: &Target) -> Result<HistoryCassette> {
    let c = format!("azfb30{}", &Uuid::new_v4().simple().to_string()[..10]);
    t.create_container(&c)?;
    let b = t.primary.join(&format!("{c}/worm.txt"))?;
    ensure!(
        t.auth_req(Method::PUT, b.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("worm-basic")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    let until = future_http_date(600);

    let (r1, _, _) = observe_response(
        "set_immutability_policy_unlocked",
        t.auth_req(
            Method::PUT,
            t.primary
                .join(&format!("{c}/worm.txt?comp=immutabilityPolicies"))?,
        )
        .header("x-ms-immutability-policy-until-date", &until)
        .header("x-ms-immutability-policy-mode", "Unlocked")
        .header("content-length", "0")
        .send()?,
        |h, _, checks| {
            checks.insert(
                "mode_unlocked".into(),
                json!(header_text(h, "x-ms-immutability-policy-mode") == Some("unlocked")),
            );
        },
    )?;

    // Prohibited delete while policy is active (works identically on versioned and non-versioned accounts!).
    let (r2, _, _) = observe_response(
        "reject_delete_while_policy_active",
        t.auth_req(Method::DELETE, b.clone()).send()?,
        |_, _, _| {},
    )?;

    let (r3, _, _) = observe_response(
        "delete_immutability_policy",
        t.auth_req(
            Method::DELETE,
            t.primary
                .join(&format!("{c}/worm.txt?comp=immutabilityPolicies"))?,
        )
        .send()?,
        |_, _, _| {},
    )?;

    let (r4, _, _) = observe_response(
        "set_legal_hold_on",
        t.auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/worm.txt?comp=legalhold"))?,
        )
        .header("x-ms-legal-hold", "true")
        .header("content-length", "0")
        .send()?,
        |h, _, checks| {
            checks.insert(
                "legal_hold_true".into(),
                json!(header_text(h, "x-ms-legal-hold") == Some("true")),
            );
        },
    )?;

    let (r5, _, _) = observe_response(
        "reject_delete_while_held",
        t.auth_req(Method::DELETE, b.clone()).send()?,
        |_, _, _| {},
    )?;

    let (r6, _, _) = observe_response(
        "unset_legal_hold",
        t.auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/worm.txt?comp=legalhold"))?,
        )
        .header("x-ms-legal-hold", "false")
        .header("content-length", "0")
        .send()?,
        |h, _, checks| {
            checks.insert(
                "legal_hold_false".into(),
                json!(header_text(h, "x-ms-legal-hold") == Some("false")),
            );
        },
    )?;

    let (r7, _, _) = observe_response(
        "delete_disposable_blob",
        t.auth_req(Method::DELETE, b).send()?,
        |_, _, _| {},
    )?;

    t.delete_container_best_effort(&c);
    Ok(HistoryCassette::new(
        t.source,
        vec![r1, r2, r3, r4, r5, r6, r7],
    ))
}

// ---- B-49: Per-version and per-snapshot immutability policies and legal holds (16 exchanges) ----

fn observe_b49(t: &Target) -> Result<HistoryCassette> {
    let c = format!("azfb49{}", &Uuid::new_v4().simple().to_string()[..10]);
    t.create_container(&c)?;
    let b = t.primary.join(&format!("{c}/vh.txt"))?;
    let p1 = t
        .auth_req(Method::PUT, b.clone())
        .header("x-ms-blob-type", "BlockBlob")
        .body("v1")
        .send()?;
    ensure!(p1.status().as_u16() == 201);
    let v1 = header_text(p1.headers(), "x-ms-version-id")
        .context("v1")?
        .to_owned();
    let until = future_http_date(600);
    let mut out = Vec::with_capacity(16);

    // 1. Set unlocked policy on v1.
    out.push(
        observe_response(
            "set_policy_on_v1",
            t.auth_req(
                Method::PUT,
                t.primary.join(&format!(
                    "{c}/vh.txt?comp=immutabilityPolicies&versionid={}",
                    pct(&v1)
                ))?,
            )
            .header("x-ms-immutability-policy-until-date", &until)
            .header("x-ms-immutability-policy-mode", "Unlocked")
            .header("content-length", "0")
            .send()?,
            |h, _, checks| {
                checks.insert(
                    "mode_unlocked".into(),
                    json!(header_text(h, "x-ms-immutability-policy-mode") == Some("unlocked")),
                );
            },
        )?
        .0,
    );

    // 2. Set legal hold on v1.
    out.push(
        observe_response(
            "set_hold_on_v1",
            t.auth_req(
                Method::PUT,
                t.primary
                    .join(&format!("{c}/vh.txt?comp=legalhold&versionid={}", pct(&v1)))?,
            )
            .header("x-ms-legal-hold", "true")
            .header("content-length", "0")
            .send()?,
            |h, _, checks| {
                checks.insert(
                    "legal_hold_true".into(),
                    json!(header_text(h, "x-ms-legal-hold") == Some("true")),
                );
            },
        )?
        .0,
    );

    // 3. Overwrite to retire v1 into history.
    let (r3, _, _) = observe_response(
        "overwrite_to_retire_v1",
        t.auth_req(Method::PUT, b.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("v2")
            .send()?,
        |h, _, checks| {
            checks.insert(
                "new_version".into(),
                json!(header_text(h, "x-ms-version-id").is_some_and(|id| id != v1)),
            );
        },
    )?;
    out.push(r3);

    // 4. HEAD new current version: starts unprotected.
    out.push(
        observe_response(
            "head_current_unprotected",
            t.auth_req(Method::HEAD, b.clone()).send()?,
            |h, _, checks| {
                checks.insert(
                    "no_policy".into(),
                    json!(header_text(h, "x-ms-immutability-policy-mode").is_none()),
                );
                checks.insert(
                    "no_hold".into(),
                    json!(header_text(h, "x-ms-legal-hold") != Some("true")),
                );
            },
        )?
        .0,
    );

    // 5. HEAD retired v1: policy and legal hold survived retirement.
    out.push(
        observe_response(
            "head_retired_v1_protected",
            t.auth_req(
                Method::HEAD,
                t.primary
                    .join(&format!("{c}/vh.txt?versionid={}", pct(&v1)))?,
            )
            .send()?,
            |h, _, checks| {
                checks.insert(
                    "mode_unlocked".into(),
                    json!(header_text(h, "x-ms-immutability-policy-mode") == Some("unlocked")),
                );
                checks.insert(
                    "legal_hold_true".into(),
                    json!(header_text(h, "x-ms-legal-hold") == Some("true")),
                );
            },
        )?
        .0,
    );

    // 6. List Blobs include=versions,immutabilitypolicy,legalhold.
    out.push(
        observe_response(
            "list_versions_with_worm",
            t.auth_req(
                Method::GET,
                t.primary.join(&format!(
                    "{c}?restype=container&comp=list&include=versions,immutabilitypolicy,legalhold"
                ))?,
            )
            .send()?,
            |_, body, checks| {
                checks.insert(
                    "has_policy_mode".into(),
                    json!(
                        body.contains("<ImmutabilityPolicyMode>unlocked</ImmutabilityPolicyMode>")
                    ),
                );
                checks.insert(
                    "has_legal_hold_true".into(),
                    json!(body.contains("<LegalHold>true</LegalHold>")),
                );
            },
        )?
        .0,
    );

    // 7. Try Delete v1 while legal hold active.
    out.push(
        observe_response(
            "delete_v1_blocked_by_hold",
            t.auth_req(
                Method::DELETE,
                t.primary
                    .join(&format!("{c}/vh.txt?versionid={}", pct(&v1)))?,
            )
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 8. Clear legal hold on v1.
    out.push(
        observe_response(
            "clear_hold_on_v1",
            t.auth_req(
                Method::PUT,
                t.primary
                    .join(&format!("{c}/vh.txt?comp=legalhold&versionid={}", pct(&v1)))?,
            )
            .header("x-ms-legal-hold", "false")
            .header("content-length", "0")
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 9. Try Delete v1 while unlocked policy still active.
    out.push(
        observe_response(
            "delete_v1_blocked_by_policy",
            t.auth_req(
                Method::DELETE,
                t.primary
                    .join(&format!("{c}/vh.txt?versionid={}", pct(&v1)))?,
            )
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 10. Delete unlocked policy on v1.
    out.push(
        observe_response(
            "delete_policy_on_v1",
            t.auth_req(
                Method::DELETE,
                t.primary.join(&format!(
                    "{c}/vh.txt?comp=immutabilityPolicies&versionid={}",
                    pct(&v1)
                ))?,
            )
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 11. Delete unprotected historical v1.
    out.push(
        observe_response(
            "delete_unprotected_v1",
            t.auth_req(
                Method::DELETE,
                t.primary
                    .join(&format!("{c}/vh.txt?versionid={}", pct(&v1)))?,
            )
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // Seed snapshot on a separate blob for steps 12-16.
    let sb = t.primary.join(&format!("{c}/sh.txt"))?;
    ensure!(
        t.auth_req(Method::PUT, sb.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("snap-base")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    let snap_resp = t
        .auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/sh.txt?comp=snapshot"))?,
        )
        .header("content-length", "0")
        .send()?;
    ensure!(snap_resp.status().as_u16() == 201);
    let snap = header_text(snap_resp.headers(), "x-ms-snapshot")
        .context("snap")?
        .to_owned();

    // 12. Set unlocked policy on snapshot.
    out.push(
        observe_response(
            "set_policy_on_snapshot",
            t.auth_req(
                Method::PUT,
                t.primary.join(&format!(
                    "{c}/sh.txt?comp=immutabilityPolicies&snapshot={}",
                    pct(&snap)
                ))?,
            )
            .header("x-ms-immutability-policy-until-date", &until)
            .header("x-ms-immutability-policy-mode", "Unlocked")
            .header("content-length", "0")
            .send()?,
            |h, _, checks| {
                checks.insert(
                    "mode_unlocked".into(),
                    json!(header_text(h, "x-ms-immutability-policy-mode") == Some("unlocked")),
                );
            },
        )?
        .0,
    );

    // 13. HEAD snapshot verifies independent policy.
    out.push(
        observe_response(
            "head_snapshot_policy",
            t.auth_req(
                Method::HEAD,
                t.primary
                    .join(&format!("{c}/sh.txt?snapshot={}", pct(&snap)))?,
            )
            .send()?,
            |h, _, checks| {
                checks.insert(
                    "mode_unlocked".into(),
                    json!(header_text(h, "x-ms-immutability-policy-mode") == Some("unlocked")),
                );
            },
        )?
        .0,
    );

    // 14. Delete Blob with x-ms-delete-snapshots: include blocked by protected snapshot.
    out.push(
        observe_response(
            "delete_with_snapshots_blocked",
            t.auth_req(Method::DELETE, sb.clone())
                .header("x-ms-delete-snapshots", "include")
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 15. Delete snapshot policy.
    out.push(
        observe_response(
            "delete_snapshot_policy",
            t.auth_req(
                Method::DELETE,
                t.primary.join(&format!(
                    "{c}/sh.txt?comp=immutabilityPolicies&snapshot={}",
                    pct(&snap)
                ))?,
            )
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 16. Delete blob with x-ms-delete-snapshots: include now succeeds.
    out.push(
        observe_response(
            "delete_with_snapshots_succeeds",
            t.auth_req(Method::DELETE, sb)
                .header("x-ms-delete-snapshots", "include")
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    t.delete_container_best_effort(&c);
    Ok(HistoryCassette::new(t.source, out))
}

#[test]
fn replay_worm_cassettes() -> Result<()> {
    let ver = Target::local(Service::Blob, &["--versioning-accounts", crate::ACCOUNT])?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/blob-immutability-basic.json"))?
        .compare(&observe_b30(&ver)?)?;
    HistoryCassette::load_azure(include_bytes!(
        "../cassettes/blob-version-snapshot-worm.json"
    ))?
    .compare(&observe_b49(&ver)?)?;
    // B-50: 14 of 16 steps match live Azure; steps 11-12 document an honest strict-mode gap
    // (Azure returns 201 and silently ignores x-ms-legal-hold on Append Block and Put Page,
    // while Azuifer strict mode refuses unsupported headers with 501 NotImplemented).
    let b50_azure = HistoryCassette::load_azure(include_bytes!(
        "../cassettes/blob-creation-immutability.json"
    ))?;
    let b50_local = super::worm_create::observe_b50(&ver)?;
    assert_eq!(b50_azure.responses.len(), b50_local.responses.len());
    for i in (0..16).filter(|i| !matches!(i, 10 | 11)) {
        assert_eq!(
            b50_azure.responses[i], b50_local.responses[i],
            "B-50 step {i}"
        );
    }
    for i in [10, 11] {
        assert_eq!(b50_azure.responses[i].status, 201);
        assert_eq!(b50_azure.responses[i].checks["hold_applied"], json!(false));
        assert_eq!(b50_local.responses[i].status, 501);
        assert_eq!(
            b50_local.responses[i].error_code.as_deref(),
            Some("NotImplemented")
        );
    }
    Ok(())
}

#[test]
#[ignore = "live Azure recording on azfhist5f3be566"]
fn capture_live_worm_cassettes() -> Result<()> {
    ensure!(capture_mode(), "set AZUIFER_CONTRACT_CAPTURE=1 to capture");
    let target = Target::azure(Service::Blob)?;
    observe_b30(&target)?.save_fixture("blob-immutability-basic")?;
    observe_b49(&target)?.save_fixture("blob-version-snapshot-worm")?;
    super::worm_create::observe_b50(&target)?.save_fixture("blob-creation-immutability")?;
    Ok(())
}
