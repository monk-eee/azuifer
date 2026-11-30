//! Non-versioned Blob soft delete & Undelete (B-26) and Container soft delete & Restore (B-27).

use super::{HistoryCassette, Service, Target, capture_mode, observe_response, pct, xml_tag};
use crate::contracts::cassette::header_text;
use anyhow::{Context as _, Result, ensure};
use reqwest::Method;
use serde_json::json;
use std::{thread, time::Duration};
use uuid::Uuid;

// ---- B-26: Blob soft delete with snapshots, list deleted, Undelete Blob, delete snapshots only (8 exchanges) ----

fn observe_b26(t: &Target) -> Result<HistoryCassette> {
    if !t.is_azure {
        t.set_soft_delete(true, false)?;
    }
    let c = format!("azfb26{}", &Uuid::new_v4().simple().to_string()[..10]);
    t.create_container(&c)?;
    let blob_url = t.primary.join(&format!("{c}/sd.txt"))?;

    ensure!(
        t.auth_req(Method::PUT, blob_url.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("snap-body")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    let snap_resp = t
        .auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/sd.txt?comp=snapshot"))?,
        )
        .header("content-length", "0")
        .send()?;
    ensure!(snap_resp.status().as_u16() == 201);
    let snap = header_text(snap_resp.headers(), "x-ms-snapshot")
        .context("missing snapshot")?
        .to_owned();
    ensure!(
        t.auth_req(Method::PUT, blob_url.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("current-body")
            .send()?
            .status()
            .as_u16()
            == 201
    );

    let (r1, _, _) = observe_response(
        "delete_blob_with_snapshots_include",
        t.auth_req(Method::DELETE, blob_url.clone())
            .header("x-ms-delete-snapshots", "include")
            .send()?,
        |_, _, _| {},
    )?;

    let (r2, _, _) = observe_response(
        "list_deleted_blobs",
        t.auth_req(
            Method::GET,
            t.primary.join(&format!(
                "{c}?restype=container&comp=list&include=deleted,snapshots"
            ))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert(
                "has_deleted_flag".into(),
                json!(body.contains("<Deleted>true</Deleted>")),
            );
            checks.insert(
                "has_snapshot".into(),
                json!(body.contains(&format!("<Snapshot>{snap}</Snapshot>"))),
            );
        },
    )?;

    let (r3, _, _) = observe_response(
        "read_missing_soft_deleted",
        t.auth_req(Method::GET, blob_url.clone()).send()?,
        |_, _, _| {},
    )?;

    let (r4, _, _) = observe_response(
        "undelete_blob",
        t.auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/sd.txt?comp=undelete"))?,
        )
        .header("content-length", "0")
        .send()?,
        |_, _, _| {},
    )?;

    let (r5, _, _) = observe_response(
        "read_restored_current",
        t.auth_req(Method::GET, blob_url.clone()).send()?,
        |_, body, checks| {
            checks.insert("bytes_match".into(), json!(body == "current-body"));
        },
    )?;

    let (r6, _, _) = observe_response(
        "read_restored_snapshot",
        t.auth_req(
            Method::GET,
            t.primary
                .join(&format!("{c}/sd.txt?snapshot={}", pct(&snap)))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert("bytes_match".into(), json!(body == "snap-body"));
        },
    )?;

    let (r7, _, _) = observe_response(
        "delete_snapshots_only",
        t.auth_req(Method::DELETE, blob_url.clone())
            .header("x-ms-delete-snapshots", "only")
            .send()?,
        |_, _, _| {},
    )?;

    let (r8, _, _) = observe_response(
        "confirm_base_survives",
        t.auth_req(Method::GET, blob_url).send()?,
        |_, body, checks| {
            checks.insert("bytes_match".into(), json!(body == "current-body"));
        },
    )?;

    t.delete_container_best_effort(&c);
    Ok(HistoryCassette::new(
        t.source,
        vec![r1, r2, r3, r4, r5, r6, r7, r8],
    ))
}

// ---- B-27: Container soft delete, list retained, Restore Container, properties, read blob, stale restore (6 exchanges) ----

fn observe_b27(t: &Target) -> Result<HistoryCassette> {
    if !t.is_azure {
        let body = "<StorageServiceProperties><ContainerDeleteRetentionPolicy>\
                    <Enabled>true</Enabled><Days>7</Days>\
                    </ContainerDeleteRetentionPolicy></StorageServiceProperties>";
        ensure!(
            t.auth_req(
                Method::PUT,
                t.primary.join("?restype=service&comp=properties")?
            )
            .header("content-type", "application/xml")
            .body(body)
            .send()?
            .status()
            .as_u16()
                == 202
        );
    }
    let c = format!("azfb27{}", &Uuid::new_v4().simple().to_string()[..10]);
    let c_url = t.primary.join(&format!("{c}?restype=container"))?;
    ensure!(
        t.auth_req(Method::PUT, c_url.clone())
            .header("x-ms-meta-purpose", "restore")
            .header("content-length", "0")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    let blob_url = t.primary.join(&format!("{c}/keep.txt"))?;
    ensure!(
        t.auth_req(Method::PUT, blob_url.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("restored-blob-bytes")
            .send()?
            .status()
            .as_u16()
            == 201
    );

    let (r1, _, _) = observe_response(
        "soft_delete_container",
        t.auth_req(Method::DELETE, c_url.clone()).send()?,
        |_, _, _| {},
    )?;

    if t.is_azure {
        thread::sleep(Duration::from_secs(3));
    }
    let (r2, _, list_body) = observe_response(
        "list_retained_containers",
        t.auth_req(
            Method::GET,
            t.primary
                .join(&format!("?comp=list&prefix={c}&include=deleted"))?,
        )
        .send()?,
        |_, body, checks| {
            checks.insert(
                "has_deleted_true".into(),
                json!(body.contains("<Deleted>true</Deleted>")),
            );
            checks.insert(
                "has_version".into(),
                json!(xml_tag(body, "Version").is_some()),
            );
        },
    )?;
    let version = xml_tag(&list_body, "Version").context("missing deleted container <Version>")?;

    let restore_url = t
        .primary
        .join(&format!("{c}?restype=container&comp=undelete"))?;
    let mut restore_resp = t
        .auth_req(Method::PUT, restore_url.clone())
        .header("x-ms-deleted-container-name", &c)
        .header("x-ms-deleted-container-version", &version)
        .header("content-length", "0")
        .send()?;
    if t.is_azure {
        // Azure may briefly return 409 ContainerBeingDeleted right after soft delete.
        for _ in 0..12 {
            if restore_resp.status().as_u16() != 409 {
                break;
            }
            thread::sleep(Duration::from_secs(3));
            restore_resp = t
                .auth_req(Method::PUT, restore_url.clone())
                .header("x-ms-deleted-container-name", &c)
                .header("x-ms-deleted-container-version", &version)
                .header("content-length", "0")
                .send()?;
        }
    }
    let (r3, _, _) = observe_response("restore_container", restore_resp, |_, _, _| {})?;

    let (r4, _, _) = observe_response(
        "verify_restored_properties",
        t.auth_req(Method::HEAD, c_url).send()?,
        |h, _, checks| {
            checks.insert(
                "meta_preserved".into(),
                json!(header_text(h, "x-ms-meta-purpose") == Some("restore")),
            );
        },
    )?;

    let (r5, _, _) = observe_response(
        "read_original_blob",
        t.auth_req(Method::GET, blob_url).send()?,
        |_, body, checks| {
            checks.insert("bytes_match".into(), json!(body == "restored-blob-bytes"));
        },
    )?;

    let (r6, _, _) = observe_response(
        "reject_stale_restore",
        t.auth_req(Method::PUT, restore_url)
            .header("x-ms-deleted-container-name", &c)
            .header("x-ms-deleted-container-version", &version)
            .header("content-length", "0")
            .send()?,
        |_, _, _| {},
    )?;

    t.delete_container_best_effort(&c);
    Ok(HistoryCassette::new(t.source, vec![r1, r2, r3, r4, r5, r6]))
}

#[test]
fn replay_soft_delete_cassettes() -> Result<()> {
    let soft = Target::local(Service::Blob, &[])?;
    HistoryCassette::load_azure(include_bytes!(
        "../cassettes/blob-soft-delete-undelete.json"
    ))?
    .compare(&observe_b26(&soft)?)?;
    HistoryCassette::load_azure(include_bytes!(
        "../cassettes/blob-container-soft-delete.json"
    ))?
    .compare(&observe_b27(&soft)?)?;
    Ok(())
}

#[test]
#[ignore = "live Azure recording on azfsoft5f3be566"]
fn capture_live_soft_delete_cassettes() -> Result<()> {
    ensure!(capture_mode(), "set AZUIFER_CONTRACT_CAPTURE=1 to capture");
    let soft = Target::azure_soft(Service::Blob)?;
    observe_b26(&soft)?.save_fixture("blob-soft-delete-undelete")?;
    observe_b27(&soft)?.save_fixture("blob-container-soft-delete")?;
    Ok(())
}
