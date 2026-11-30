//! Creation-time WORM headers across writers (B-50).

use super::{HistoryCassette, Target, future_http_date, observe_response, past_http_date, pct};
use crate::contracts::cassette::header_text;
use anyhow::{Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Method;
use serde_json::json;
use uuid::Uuid;

// ---- B-50: Creation-time WORM headers across writers (16 exchanges) ----

pub(super) fn observe_b50(t: &Target) -> Result<HistoryCassette> {
    let c = format!("azfb50{}", &Uuid::new_v4().simple().to_string()[..10]);
    t.create_container(&c)?;
    let until = future_http_date(600);
    let past = past_http_date(600);
    let mut out = Vec::with_capacity(16);

    // 1. Put Blob with policy + legal hold.
    let b1 = t.primary.join(&format!("{c}/c1.txt"))?;
    out.push(
        observe_response(
            "put_blob_with_worm",
            t.auth_req(Method::PUT, b1.clone())
                .header("x-ms-blob-type", "BlockBlob")
                .header("x-ms-immutability-policy-until-date", &until)
                .header("x-ms-immutability-policy-mode", "Unlocked")
                .header("x-ms-legal-hold", "true")
                .body("created-protected")
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 2. HEAD verify policy and hold headers.
    out.push(
        observe_response(
            "head_created_blob",
            t.auth_req(Method::HEAD, b1.clone()).send()?,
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

    // 3. Put Blob with until-date only (default mode = unlocked).
    let b2 = t.primary.join(&format!("{c}/c2.txt"))?;
    out.push(
        observe_response(
            "put_blob_until_only",
            t.auth_req(Method::PUT, b2.clone())
                .header("x-ms-blob-type", "BlockBlob")
                .header("x-ms-immutability-policy-until-date", &until)
                .body("default-mode")
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );
    let _ = t
        .auth_req(
            Method::DELETE,
            t.primary
                .join(&format!("{c}/c2.txt?comp=immutabilityPolicies"))?,
        )
        .send();

    // 4. Put Blob with mode only -> 400 ImmutableStorageWithVersioningHeaderConflict.
    out.push(
        observe_response(
            "put_blob_mode_only_refused",
            t.auth_req(Method::PUT, t.primary.join(&format!("{c}/badmode.txt"))?)
                .header("x-ms-blob-type", "BlockBlob")
                .header("x-ms-immutability-policy-mode", "Locked")
                .body("nope")
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 5. Put Blob with past until-date -> 400 InvalidHeaderValue + confirm no blob created.
    let bad_past = t.primary.join(&format!("{c}/badpast.txt"))?;
    let (mut r5, _, _) = observe_response(
        "put_blob_past_until_refused",
        t.auth_req(Method::PUT, bad_past.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .header("x-ms-immutability-policy-until-date", &past)
            .header("x-ms-immutability-policy-mode", "Unlocked")
            .body("nope")
            .send()?,
        |_, _, _| {},
    )?;
    let check_absent = t.auth_req(Method::HEAD, bad_past).send()?;
    r5.checks.insert(
        "absent_after_failure".into(),
        json!(check_absent.status().as_u16() == 404),
    );
    out.push(r5);

    // 6. Put Block List with policy + legal hold.
    let blk_id = STANDARD.encode("0001");
    ensure!(
        t.auth_req(
            Method::PUT,
            t.primary
                .join(&format!("{c}/bl.txt?comp=block&blockid={}", pct(&blk_id)))?
        )
        .body("chunk")
        .send()?
        .status()
        .as_u16()
            == 201
    );
    let bl_xml = format!("<BlockList><Latest>{blk_id}</Latest></BlockList>");
    out.push(
        observe_response(
            "put_block_list_with_worm",
            t.auth_req(
                Method::PUT,
                t.primary.join(&format!("{c}/bl.txt?comp=blocklist"))?,
            )
            .header("content-type", "application/xml")
            .header("x-ms-immutability-policy-until-date", &until)
            .header("x-ms-immutability-policy-mode", "Unlocked")
            .header("x-ms-legal-hold", "true")
            .body(bl_xml)
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 7-9. Copy Blob with policy + legal hold, HEAD dest, HEAD source (unprotected).
    let src = t.primary.join(&format!("{c}/src.txt"))?;
    ensure!(
        t.auth_req(Method::PUT, src.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .body("copy-src")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    let copy_source = if t.is_azure {
        let udk = t.get_udk("2023-11-03", None)?;
        let sas = udk.sign_sas(
            &t.account,
            "2023-11-03",
            "b",
            "r",
            &c,
            "src.txt",
            "",
            "",
            &[],
            &[],
        )?;
        format!("{src}?{sas}")
    } else {
        src.to_string()
    };
    let dst = t.primary.join(&format!("{c}/dst.txt"))?;
    out.push(
        observe_response(
            "copy_blob_with_worm",
            t.auth_req(Method::PUT, dst.clone())
                .header("x-ms-copy-source", &copy_source)
                .header("x-ms-immutability-policy-until-date", &until)
                .header("x-ms-immutability-policy-mode", "Unlocked")
                .header("x-ms-legal-hold", "true")
                .header("content-length", "0")
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );
    out.push(
        observe_response(
            "head_copy_dest_protected",
            t.auth_req(Method::HEAD, dst).send()?,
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
    out.push(
        observe_response(
            "head_copy_source_unprotected",
            t.auth_req(Method::HEAD, src).send()?,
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

    // 10. Put Blob From URL with x-ms-legal-hold: true.
    let from_url = t.primary.join(&format!("{c}/fromurl.txt"))?;
    let (mut r10, _, _) = observe_response(
        "put_blob_from_url_with_legal_hold",
        t.auth_req(Method::PUT, from_url.clone())
            .header("x-ms-blob-type", "BlockBlob")
            .header("x-ms-copy-source", &copy_source)
            .header("x-ms-legal-hold", "true")
            .header("content-length", "0")
            .send()?,
        |_, _, _| {},
    )?;
    if r10.status == 201 {
        let hd = t.auth_req(Method::HEAD, from_url).send()?;
        r10.checks.insert(
            "hold_applied".into(),
            json!(header_text(hd.headers(), "x-ms-legal-hold") == Some("true")),
        );
    }
    out.push(r10);

    // 11. Append Block with x-ms-legal-hold: true (Azure silently ignores; Azuifer strict mode refuses 501).
    let app = t.primary.join(&format!("{c}/app.log"))?;
    ensure!(
        t.auth_req(Method::PUT, app.clone())
            .header("x-ms-blob-type", "AppendBlob")
            .header("content-length", "0")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    let (mut r11, _, _) = observe_response(
        "append_block_with_legal_hold",
        t.auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/app.log?comp=appendblock"))?,
        )
        .header("x-ms-legal-hold", "true")
        .body("x")
        .send()?,
        |_, _, _| {},
    )?;
    if r11.status == 201 {
        let hd = t.auth_req(Method::HEAD, app).send()?;
        r11.checks.insert(
            "hold_applied".into(),
            json!(header_text(hd.headers(), "x-ms-legal-hold") == Some("true")),
        );
    }
    out.push(r11);

    // 12. Put Page with x-ms-legal-hold: true (Azure silently ignores; Azuifer strict mode refuses 501).
    let pg = t.primary.join(&format!("{c}/pg.bin"))?;
    ensure!(
        t.auth_req(Method::PUT, pg.clone())
            .header("x-ms-blob-type", "PageBlob")
            .header("x-ms-blob-content-length", "512")
            .header("content-length", "0")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    let (mut r12, _, _) = observe_response(
        "put_page_with_legal_hold",
        t.auth_req(
            Method::PUT,
            t.primary.join(&format!("{c}/pg.bin?comp=page"))?,
        )
        .header("x-ms-page-write", "update")
        .header("x-ms-range", "bytes=0-511")
        .header("x-ms-legal-hold", "true")
        .body(vec![0u8; 512])
        .send()?,
        |_, _, _| {},
    )?;
    if r12.status == 201 {
        let hd = t.auth_req(Method::HEAD, pg).send()?;
        r12.checks.insert(
            "hold_applied".into(),
            json!(header_text(hd.headers(), "x-ms-legal-hold") == Some("true")),
        );
    }
    out.push(r12);

    // 13-16. Try delete c1 while held, clear hold, delete policy, delete c1.
    out.push(
        observe_response(
            "delete_c1_blocked_by_hold",
            t.auth_req(Method::DELETE, b1.clone()).send()?,
            |_, _, _| {},
        )?
        .0,
    );
    out.push(
        observe_response(
            "clear_c1_hold",
            t.auth_req(
                Method::PUT,
                t.primary.join(&format!("{c}/c1.txt?comp=legalhold"))?,
            )
            .header("x-ms-legal-hold", "false")
            .header("content-length", "0")
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );
    out.push(
        observe_response(
            "delete_c1_policy",
            t.auth_req(
                Method::DELETE,
                t.primary
                    .join(&format!("{c}/c1.txt?comp=immutabilityPolicies"))?,
            )
            .send()?,
            |_, _, _| {},
        )?
        .0,
    );
    out.push(
        observe_response(
            "delete_c1_succeeds",
            t.auth_req(Method::DELETE, b1).send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // Clean up holds/policies on helper blobs before container delete.
    for name in ["bl.txt", "dst.txt", "fromurl.txt"] {
        let _ = t
            .auth_req(
                Method::PUT,
                t.primary.join(&format!("{c}/{name}?comp=legalhold"))?,
            )
            .header("x-ms-legal-hold", "false")
            .header("content-length", "0")
            .send();
        let _ = t
            .auth_req(
                Method::DELETE,
                t.primary
                    .join(&format!("{c}/{name}?comp=immutabilityPolicies"))?,
            )
            .send();
    }
    t.delete_container_best_effort(&c);
    Ok(HistoryCassette::new(t.source, out))
}
