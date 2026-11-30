//! Blob configuration contract cassettes: `$root`/`$logs` (B-36),
//! Static Website (B-37), and `List Containers` `include=system` (B-54).

use super::{ConfigCassette, Target, is_capture_mode, observe_response, xml_tag, xml_tags};
use crate::contracts::{Service, cassette::header_text};
use anyhow::{Result, ensure};
use reqwest::Method;
use serde_json::json;
use std::{thread, time::Duration};
use uuid::Uuid;

fn ensure_container_ready(t: &Target, name: &str) -> Result<()> {
    let r = t
        .auth_req(
            Method::PUT,
            t.primary.join(&format!("{name}?restype=container"))?,
        )
        .body("")
        .send()?;
    ensure!(
        matches!(r.status().as_u16(), 201 | 409),
        "setup container {name}: {}",
        r.status()
    );
    Ok(())
}

fn enable_local_static_website(t: &Target) -> Result<()> {
    if t.is_azure {
        return Ok(());
    }
    let xml = r#"<StorageServiceProperties><StaticWebsite><Enabled>true</Enabled><IndexDocument>index.html</IndexDocument><ErrorDocument404Path>404.html</ErrorDocument404Path></StaticWebsite></StorageServiceProperties>"#;
    let r = t
        .auth_req(
            Method::PUT,
            t.primary.join("?restype=service&comp=properties")?,
        )
        .header("content-type", "application/xml")
        .body(xml)
        .send()?;
    ensure!(
        r.status().as_u16() == 202,
        "enable static website: {}",
        r.status()
    );
    ensure_container_ready(t, "$web")?;
    Ok(())
}

// ---- B-36: $root singleton path and $logs explicit listing (5 exchanges) ----

fn observe_b36_root_and_logs(t: &Target) -> Result<ConfigCassette> {
    if !t.is_azure {
        ensure_container_ready(t, "$logs")?;
    } else {
        // Ensure $root does not already exist so step 1 observes 201 Created.
        let del = t
            .auth_req(Method::DELETE, t.primary.join("$root?restype=container")?)
            .send()?;
        if del.status().as_u16() == 202 {
            // Wait for container deletion to settle before recreating $root.
            for _ in 0..25 {
                let probe = t
                    .auth_req(Method::HEAD, t.primary.join("$root?restype=container")?)
                    .send()?;
                if probe.status().as_u16() == 404 {
                    break;
                }
                thread::sleep(Duration::from_secs(2));
            }
        }
    }

    let mut out = Vec::new();

    // 1. Create $root container (poll past ContainerBeingDeleted on Azure if needed).
    let mut create_resp = t
        .auth_req(Method::PUT, t.primary.join("$root?restype=container")?)
        .body("")
        .send()?;
    if t.is_azure {
        for _ in 0..20 {
            if create_resp.status().as_u16() != 409 {
                break;
            }
            let txt = create_resp.text().unwrap_or_default();
            if !txt.contains("ContainerBeingDeleted") {
                return Err(anyhow::anyhow!("unexpected 409 creating $root: {txt}"));
            }
            thread::sleep(Duration::from_secs(3));
            create_resp = t
                .auth_req(Method::PUT, t.primary.join("$root?restype=container")?)
                .body("")
                .send()?;
        }
    }
    out.push(observe_response("create_root_container", create_resp, |_, _, _| {})?.0);

    // 2. Put a root blob via singleton path (without "$root/" in the URI).
    out.push(
        observe_response(
            "put_singleton_root_blob",
            t.auth_req(Method::PUT, t.primary.join("hello-root.txt")?)
                .header("x-ms-blob-type", "BlockBlob")
                .header("content-type", "text/plain")
                .body("root-data")
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 3. Read back via the explicit /$root/hello-root.txt path.
    out.push(
        observe_response(
            "get_root_blob_explicit",
            t.auth_req(Method::GET, t.primary.join("$root/hello-root.txt")?)
                .send()?,
            |_, body, checks| {
                checks.insert("body_matches".into(), json!(body == b"root-data"));
            },
        )?
        .0,
    );

    // 4. List $root container and verify the singleton blob appears.
    out.push(
        observe_response(
            "list_root_container",
            t.auth_req(
                Method::GET,
                t.primary.join("$root?restype=container&comp=list")?,
            )
            .send()?,
            |_, body, checks| {
                let text = String::from_utf8_lossy(body);
                checks.insert(
                    "has_hello_root".into(),
                    json!(xml_tags(&text, "Name").contains(&"hello-root.txt")),
                );
            },
        )?
        .0,
    );

    // 5. List $logs container by explicit name.
    out.push(
        observe_response(
            "list_logs_container",
            t.auth_req(
                Method::GET,
                t.primary.join("$logs?restype=container&comp=list")?,
            )
            .send()?,
            |_, body, checks| {
                let text = String::from_utf8_lossy(body);
                checks.insert(
                    "container_is_logs".into(),
                    json!(text.contains(r#"ContainerName="$logs""#)),
                );
            },
        )?
        .0,
    );

    Ok(ConfigCassette::new(t.source, out))
}

// ---- B-37: Static website endpoint (4 exchanges) ----

fn observe_b37_static_website(t: &Target) -> Result<ConfigCassette> {
    enable_local_static_website(t)?;
    for (name, ct, body) in [
        ("index.html", "text/html", "<h1>home</h1>"),
        ("404.html", "text/html", "<h1>not-found</h1>"),
        ("nested/asset.txt", "text/plain", "nested-ok"),
    ] {
        let r = t
            .auth_req(Method::PUT, t.primary.join(&format!("$web/{name}"))?)
            .header("x-ms-blob-type", "BlockBlob")
            .header("content-type", ct)
            .body(body)
            .send()?;
        ensure!(
            r.status().as_u16() == 201,
            "seed $web/{name}: {}",
            r.status()
        );
    }

    let mut out = Vec::new();

    // 1. Index document at root.
    out.push(
        observe_response(
            "web_get_index",
            t.web_req(Method::GET, "/")?.send()?,
            |h, body, checks| {
                checks.insert(
                    "content_type".into(),
                    json!(header_text(h, "content-type") == Some("text/html")),
                );
                checks.insert(
                    "etag_present".into(),
                    json!(header_text(h, "etag").is_some()),
                );
                checks.insert("body_matches".into(), json!(body == b"<h1>home</h1>"));
            },
        )?
        .0,
    );

    // 2. Configured 404 error document.
    out.push(
        observe_response(
            "web_get_custom_404",
            t.web_req(Method::GET, "/missing/page")?.send()?,
            |h, body, checks| {
                checks.insert(
                    "content_type".into(),
                    json!(header_text(h, "content-type") == Some("text/html")),
                );
                checks.insert(
                    "etag_present".into(),
                    json!(header_text(h, "etag").is_some()),
                );
                checks.insert("body_matches".into(), json!(body == b"<h1>not-found</h1>"));
            },
        )?
        .0,
    );

    // 3. Nested asset.
    out.push(
        observe_response(
            "web_get_nested_asset",
            t.web_req(Method::GET, "/nested/asset.txt")?.send()?,
            |h, body, checks| {
                checks.insert(
                    "content_type".into(),
                    json!(header_text(h, "content-type") == Some("text/plain")),
                );
                checks.insert(
                    "etag_present".into(),
                    json!(header_text(h, "etag").is_some()),
                );
                checks.insert("body_matches".into(), json!(body == b"nested-ok"));
            },
        )?
        .0,
    );

    // 4. Unsupported HTTP method (POST).
    out.push(
        observe_response(
            "web_post_unsupported_verb",
            t.web_req(Method::POST, "/")?.body("").send()?,
            |h, body, checks| {
                let allow = header_text(h, "allow").map(|v| v.replace(' ', ""));
                checks.insert(
                    "allow_get_head".into(),
                    json!(allow.as_deref() == Some("GET,HEAD")),
                );
                checks.insert(
                    "content_type".into(),
                    json!(header_text(h, "content-type") == Some("text/html")),
                );
                let text = String::from_utf8_lossy(body);
                checks.insert(
                    "html_error".into(),
                    json!(text.contains("UnsupportedHttpVerb")),
                );
            },
        )?
        .0,
    );

    Ok(ConfigCassette::new(t.source, out))
}

// ---- B-54: List Containers include=system (4 exchanges) ----

fn container_block<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let marker = format!("<Container><Name>{name}</Name>");
    let start = xml.find(&marker)?;
    let end = start + xml[start..].find("</Container>")?;
    Some(&xml[start..end])
}

fn observe_b54_list_include_system(t: &Target) -> Result<ConfigCassette> {
    if !t.is_azure {
        ensure_container_ready(t, "$logs")?;
        ensure_container_ready(t, "$root")?;
        ensure_container_ready(t, "$web")?;
        let policy = r#"<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>7</Days></DeleteRetentionPolicy></StorageServiceProperties>"#;
        let r = t
            .auth_req(
                Method::PUT,
                t.primary.join("?restype=service&comp=properties")?,
            )
            .header("content-type", "application/xml")
            .body(policy)
            .send()?;
        ensure!(
            r.status().as_u16() == 202,
            "enable soft delete: {}",
            r.status()
        );
    } else {
        ensure_container_ready(t, "$root")?;
        ensure_container_ready(t, "$web")?;
    }

    // Create and soft-delete a disposable container so include=deleted,system observes both.
    let gone = format!("azuifer-sys-{}", &Uuid::new_v4().simple().to_string()[..8]);
    let cr = t
        .auth_req(
            Method::PUT,
            t.primary.join(&format!("{gone}?restype=container"))?,
        )
        .body("")
        .send()?;
    ensure!(
        cr.status().as_u16() == 201,
        "create {gone}: {}",
        cr.status()
    );
    let dl = t
        .auth_req(
            Method::DELETE,
            t.primary.join(&format!("{gone}?restype=container"))?,
        )
        .send()?;
    ensure!(
        dl.status().as_u16() == 202,
        "delete {gone}: {}",
        dl.status()
    );
    if t.is_azure {
        for _ in 0..10 {
            let check = t
                .auth_req(Method::GET, t.primary.join("?comp=list&include=deleted")?)
                .send()?
                .text()?;
            if check.contains(&format!("<Name>{gone}</Name>"))
                && check.contains("<Deleted>true</Deleted>")
            {
                break;
            }
            thread::sleep(Duration::from_secs(2));
        }
    }

    let mut out = Vec::new();

    // 1. Plain List Containers omits $logs while showing $root and $web.
    out.push(
        observe_response(
            "list_without_system",
            t.auth_req(Method::GET, t.primary.join("?comp=list")?)
                .send()?,
            |_, body, checks| {
                let text = String::from_utf8_lossy(body);
                let names = xml_tags(&text, "Name");
                checks.insert("has_logs".into(), json!(names.contains(&"$logs")));
                checks.insert("has_root".into(), json!(names.contains(&"$root")));
                checks.insert("has_web".into(), json!(names.contains(&"$web")));
            },
        )?
        .0,
    );

    // 2. List Containers with include=system includes $logs alongside $root and $web.
    out.push(
        observe_response(
            "list_include_system",
            t.auth_req(Method::GET, t.primary.join("?comp=list&include=system")?)
                .send()?,
            |_, body, checks| {
                let text = String::from_utf8_lossy(body);
                let names = xml_tags(&text, "Name");
                checks.insert("has_logs".into(), json!(names.contains(&"$logs")));
                checks.insert("has_root".into(), json!(names.contains(&"$root")));
                checks.insert("has_web".into(), json!(names.contains(&"$web")));
            },
        )?
        .0,
    );

    // 3. List Containers with include=metadata,system returns $logs with a Metadata element.
    out.push(
        observe_response(
            "list_include_metadata_system",
            t.auth_req(
                Method::GET,
                t.primary.join("?comp=list&include=metadata,system")?,
            )
            .send()?,
            |_, body, checks| {
                let text = String::from_utf8_lossy(body);
                let logs = container_block(&text, "$logs");
                checks.insert("has_logs".into(), json!(logs.is_some()));
                checks.insert(
                    "logs_has_metadata_element".into(),
                    json!(logs.is_some_and(|b| b.contains("<Metadata"))),
                );
            },
        )?
        .0,
    );

    // 4. List Containers with include=deleted,system returns both $logs and the soft-deleted container.
    out.push(
        observe_response(
            "list_include_deleted_system",
            t.auth_req(
                Method::GET,
                t.primary.join("?comp=list&include=deleted,system")?,
            )
            .send()?,
            |_, body, checks| {
                let text = String::from_utf8_lossy(body);
                let names = xml_tags(&text, "Name");
                let deleted_block = container_block(&text, &gone);
                checks.insert("has_logs".into(), json!(names.contains(&"$logs")));
                checks.insert(
                    "has_soft_deleted_container".into(),
                    json!(deleted_block.is_some_and(|b| xml_tag(b, "Deleted") == Some("true"))),
                );
            },
        )?
        .0,
    );

    Ok(ConfigCassette::new(t.source, out))
}

#[test]
#[ignore = "live Azure recording on azfcfg5f3be566"]
fn capture_live_blob_config_cassettes() -> Result<()> {
    ensure!(is_capture_mode(), "set AZUIFER_CONTRACT_CAPTURE=1");
    let blob = Target::live(Service::Blob)?;
    observe_b36_root_and_logs(&blob)?.save_fixture("blob-root-and-logs")?;
    observe_b37_static_website(&blob)?.save_fixture("blob-static-website")?;
    observe_b54_list_include_system(&blob)?.save_fixture("blob-list-containers-system")?;
    Ok(())
}

#[test]
fn replay_config_blob_cassettes() -> Result<()> {
    let b36 = Target::local(Service::Blob, &[])?;
    ConfigCassette::load_azure(include_bytes!("../cassettes/blob-root-and-logs.json"))?
        .compare(&observe_b36_root_and_logs(&b36)?)?;

    let b37 = Target::local(Service::Blob, &[])?;
    ConfigCassette::load_azure(include_bytes!("../cassettes/blob-static-website.json"))?
        .compare(&observe_b37_static_website(&b37)?)?;

    let b54 = Target::local(Service::Blob, &[])?;
    ConfigCassette::load_azure(include_bytes!(
        "../cassettes/blob-list-containers-system.json"
    ))?
    .compare(&observe_b54_list_include_system(&b54)?)?;

    Ok(())
}
