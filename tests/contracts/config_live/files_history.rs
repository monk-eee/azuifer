//! FileREST share snapshots and soft-delete live contract cassette (F-11).
//!
//! At API version `2023-11-03` Azure restricts all FileREST share-management
//! endpoints (`Snapshot Share`, `List Shares`, `Delete Share`, `Restore Share`)
//! to Storage Resource Provider (ARM) when using Bearer tokens, returning
//! `409 FileOAuthManagementApiRestrictedToSrp`, while data-plane Bearer file
//! reads with `sharesnapshot=` and post-restore file reads succeed. Azuifer
//! serves share management over Bearer directly, so F-11 is tracked as an
//! honest gap cassette whose 3 data-plane steps match live Azure and whose
//! 6 share-management steps assert the documented gap.

use super::{ConfigCassette, Target, is_capture_mode, observe_response, pct, xml_tag};
use crate::contracts::{Service, cassette::header_text};
use anyhow::{Context as _, Result, ensure};
use reqwest::Method;
use serde_json::json;
use std::{thread, time::Duration};
use uuid::Uuid;

fn arm_create_share(t: &Target, arm_tok: &str, share: &str) -> Result<()> {
    let r = t
        .client
        .put(t.arm_share_url(share, "")?)
        .header("authorization", format!("Bearer {arm_tok}"))
        .header("content-type", "application/json")
        .body(r#"{"properties":{}}"#)
        .send()?;
    ensure!(
        matches!(r.status().as_u16(), 200 | 201),
        "ARM create share {share}: {}",
        r.status()
    );
    Ok(())
}

fn arm_snapshot_share(t: &Target, arm_tok: &str, share: &str) -> Result<String> {
    let r = t
        .client
        .put(t.arm_share_url(share, "$expand=snapshots")?)
        .header("authorization", format!("Bearer {arm_tok}"))
        .header("content-type", "application/json")
        .body(r#"{"properties":{}}"#)
        .send()?;
    let st = r.status().as_u16();
    let txt = r.text()?;
    ensure!(
        matches!(st, 200 | 201),
        "ARM snapshot share {share}: {st} {txt}"
    );
    let val: serde_json::Value = serde_json::from_str(&txt)?;
    val.pointer("/properties/snapshotTime")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .context("missing snapshotTime from ARM snapshot")
}

fn arm_delete_share_with_snapshots(t: &Target, arm_tok: &str, share: &str) -> Result<()> {
    let r = t
        .client
        .delete(t.arm_share_url(share, "$include=snapshots")?)
        .header("authorization", format!("Bearer {arm_tok}"))
        .send()?;
    ensure!(
        matches!(r.status().as_u16(), 200 | 202 | 204),
        "ARM delete share {share}: {}",
        r.status()
    );
    Ok(())
}

fn arm_restore_deleted_share(t: &Target, arm_tok: &str, share: &str) -> Result<()> {
    let mut version = None;
    for _ in 0..10 {
        let r = t
            .client
            .get(t.arm_shares_list_url("$expand=deleted")?)
            .header("authorization", format!("Bearer {arm_tok}"))
            .send()?;
        let val: serde_json::Value = serde_json::from_str(&r.text()?)?;
        if let Some(arr) = val.get("value").and_then(|v| v.as_array()) {
            for item in arr {
                if item.get("name").and_then(|v| v.as_str()) == Some(share)
                    && item
                        .pointer("/properties/deleted")
                        .and_then(|v| v.as_bool())
                        == Some(true)
                {
                    version = item
                        .pointer("/properties/version")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned);
                    break;
                }
            }
        }
        if version.is_some() {
            break;
        }
        thread::sleep(Duration::from_secs(2));
    }
    let version = version.context("soft-deleted share version not found via ARM")?;
    let restore_url = reqwest::Url::parse(&format!(
        "https://management.azure.com/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Storage/storageAccounts/{}/fileServices/default/shares/{share}/restore?api-version=2023-05-01",
        t.subscription, t.resource_group, t.account
    ))?;
    let body = json!({
        "deletedShareName": share,
        "deletedShareVersion": version,
    })
    .to_string();
    for _ in 0..20 {
        let r = t
            .client
            .post(restore_url.clone())
            .header("authorization", format!("Bearer {arm_tok}"))
            .header("content-type", "application/json")
            .body(body.clone())
            .send()?;
        if r.status().as_u16() == 200 {
            return Ok(());
        }
        ensure!(
            r.status().as_u16() == 409,
            "ARM restore share {share}: {}",
            r.status()
        );
        thread::sleep(Duration::from_secs(3));
    }
    Err(anyhow::anyhow!("timed out restoring share {share} via ARM"))
}

fn observe_f11_share_history(t: &Target) -> Result<ConfigCassette> {
    let share = format!("azuifer-f11-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let arm_tok = if t.is_azure {
        let tok = t.arm_token()?;
        arm_create_share(t, &tok, &share)?;
        Some(tok)
    } else {
        let cr = t
            .file_req(
                Method::PUT,
                t.primary.join(&format!("{share}?restype=share"))?,
            )
            .body("")
            .send()?;
        ensure!(cr.status().as_u16() == 201, "create share: {}", cr.status());
        None
    };

    // Seed doc.txt with "v1".
    let file_url = t.primary.join(&format!("{share}/doc.txt"))?;
    let range_url = t.primary.join(&format!("{share}/doc.txt?comp=range"))?;
    let cf = t
        .file_req(Method::PUT, file_url.clone())
        .header("x-ms-type", "file")
        .header("x-ms-content-length", "2")
        .body("")
        .send()?;
    ensure!(cf.status().as_u16() == 201, "create file: {}", cf.status());
    let wr = t
        .file_req(Method::PUT, range_url.clone())
        .header("x-ms-write", "update")
        .header("x-ms-range", "bytes=0-1")
        .body("v1")
        .send()?;
    ensure!(wr.status().as_u16() == 201, "seed v1: {}", wr.status());

    let mut out = Vec::new();

    // 1. Snapshot Share via Bearer.
    let (r1, h1, _) = observe_response(
        "snapshot_share",
        t.file_req(
            Method::PUT,
            t.primary
                .join(&format!("{share}?restype=share&comp=snapshot"))?,
        )
        .body("")
        .send()?,
        |_, _, _| {},
    )?;
    out.push(r1);
    let snap = if let Some(tok) = arm_tok.as_deref() {
        arm_snapshot_share(t, tok, &share)?
    } else {
        header_text(&h1, "x-ms-snapshot")
            .context("missing x-ms-snapshot on Azuifer")?
            .to_owned()
    };

    // 2. Overwrite primary file to "v2".
    out.push(
        observe_response(
            "overwrite_primary_file",
            t.file_req(Method::PUT, range_url)
                .header("x-ms-write", "update")
                .header("x-ms-range", "bytes=0-1")
                .body("v2")
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 3. Read snapshot contents via Bearer (must still be "v1").
    out.push(
        observe_response(
            "read_snapshot_file",
            t.file_req(
                Method::GET,
                t.primary
                    .join(&format!("{share}/doc.txt?sharesnapshot={}", pct(&snap)))?,
            )
            .send()?,
            |_, body, checks| {
                checks.insert("body_is_v1".into(), json!(body == b"v1"));
            },
        )?
        .0,
    );

    // 4. List shares including snapshots via Bearer.
    out.push(
        observe_response(
            "list_share_snapshots",
            t.file_req(Method::GET, t.primary.join("?comp=list&include=snapshots")?)
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 5. Delete share with x-ms-delete-snapshots: include via Bearer.
    out.push(
        observe_response(
            "delete_share_with_snapshots",
            t.file_req(
                Method::DELETE,
                t.primary.join(&format!("{share}?restype=share"))?,
            )
            .header("x-ms-delete-snapshots", "include")
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );
    if let Some(tok) = arm_tok.as_deref() {
        arm_delete_share_with_snapshots(t, tok, &share)?;
    }

    // 6. List soft-deleted shares via Bearer.
    let (r6, _, b6) = observe_response(
        "list_deleted_shares",
        t.file_req(Method::GET, t.primary.join("?comp=list&include=deleted")?)
            .send()?,
        |_, _, _| {},
    )?;
    out.push(r6);
    let local_version = if !t.is_azure {
        let text = String::from_utf8_lossy(&b6);
        xml_tag(&text, "Version")
            .context("missing Version in Azuifer deleted share list")?
            .to_owned()
    } else {
        "01D0000000000001".to_owned()
    };

    // 7. Restore Share via Bearer.
    out.push(
        observe_response(
            "restore_share",
            t.file_req(
                Method::PUT,
                t.primary
                    .join(&format!("{share}?restype=share&comp=undelete"))?,
            )
            .header("x-ms-deleted-share-name", &share)
            .header("x-ms-deleted-share-version", &local_version)
            .body("")
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );
    if let Some(tok) = arm_tok.as_deref() {
        arm_restore_deleted_share(t, tok, &share)?;
    }

    // 8. Read restored file via Bearer (must still be "v2").
    out.push(
        observe_response(
            "read_restored_file",
            t.file_req(Method::GET, file_url).send()?,
            |_, body, checks| {
                checks.insert("body_is_v2".into(), json!(body == b"v2"));
            },
        )?
        .0,
    );

    // 9. Reject wrong restore generation via Bearer.
    out.push(
        observe_response(
            "restore_wrong_generation",
            t.file_req(
                Method::PUT,
                t.primary
                    .join(&format!("{share}-missing?restype=share&comp=undelete"))?,
            )
            .header("x-ms-deleted-share-name", &format!("{share}-missing"))
            .header("x-ms-deleted-share-version", "01D0000000000000")
            .body("")
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    if let Some(tok) = arm_tok.as_deref() {
        let _ = arm_delete_share_with_snapshots(t, tok, &share);
    }

    Ok(ConfigCassette::new(t.source, out))
}

#[test]
#[ignore = "live Azure recording on azfcfg5f3be566"]
fn capture_live_files_history_cassette() -> Result<()> {
    ensure!(is_capture_mode(), "set AZUIFER_CONTRACT_CAPTURE=1");
    let files = Target::live(Service::File)?;
    observe_f11_share_history(&files)?.save_fixture("files-share-snapshots-and-soft-delete")?;
    Ok(())
}

#[test]
fn replay_config_files_history_gap_cassette() -> Result<()> {
    let expected = ConfigCassette::load_azure(include_bytes!(
        "../cassettes/files-share-snapshots-and-soft-delete.json"
    ))?;
    let local = Target::local(Service::File, &["--share-retention-days", "7"])?;
    let actual = observe_f11_share_history(&local)?;
    ensure!(
        expected.responses.len() == actual.responses.len() && actual.responses.len() == 9,
        "unexpected F-11 exchange count"
    );

    // The 3 data-plane steps must match live Azure identically.
    for idx in [1usize, 2, 7] {
        ensure!(
            expected.responses[idx] == actual.responses[idx],
            "F-11 data-plane step {} drifted:\n  azure:   {}\n  azuifer: {}",
            expected.responses[idx].step,
            serde_json::to_string(&expected.responses[idx])?,
            serde_json::to_string(&actual.responses[idx])?,
        );
    }

    // The 6 Bearer share-management steps are the documented SRP gap (WD-042):
    // Azure returns 409 FileOAuthManagementApiRestrictedToSrp; Azuifer serves them.
    let expected_local = [
        (0usize, 201u16),
        (3, 200),
        (4, 202),
        (5, 200),
        (6, 201),
        (8, 404),
    ];
    for (idx, local_status) in expected_local {
        ensure!(
            expected.responses[idx].status == 409
                && expected.responses[idx].error_code.as_deref()
                    == Some("FileOAuthManagementApiRestrictedToSrp"),
            "Azure baseline at {} should remain 409 FileOAuthManagementApiRestrictedToSrp",
            expected.responses[idx].step
        );
        ensure!(
            actual.responses[idx].status == local_status,
            "Azuifer gap status at {} changed: expected {local_status}, got {}",
            actual.responses[idx].step,
            actual.responses[idx].status
        );
    }
    Ok(())
}
