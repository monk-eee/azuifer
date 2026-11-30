//! CORS configuration and preflight contract cassettes across Blob (B-34),
//! Queue (Q-06), and Table (T-08).

use super::{ConfigCassette, Target, is_capture_mode, observe_response, xml_tags};
use crate::contracts::{Service, cassette::header_text};
use anyhow::{Result, ensure};
use reqwest::Method;
use serde_json::json;
use std::{thread, time::Duration};

const ALLOWED_ORIGIN: &str = "https://azuifer-cors.example.test";
const DENIED_ORIGIN: &str = "https://evil-cors.example.test";

const CORS_RULE_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?><StorageServiceProperties><Cors><CorsRule><AllowedOrigins>https://azuifer-cors.example.test</AllowedOrigins><AllowedMethods>GET,HEAD</AllowedMethods><MaxAgeInSeconds>60</MaxAgeInSeconds><ExposedHeaders>x-ms-meta-*</ExposedHeaders><AllowedHeaders>x-ms-version,x-custom</AllowedHeaders></CorsRule></Cors></StorageServiceProperties>"#;
const EMPTY_CORS_XML: &str = r#"<?xml version="1.0" encoding="utf-8"?><StorageServiceProperties><Cors /></StorageServiceProperties>"#;

fn preflight_req(
    t: &Target,
    service: Service,
    origin: &str,
    method: &str,
    req_headers: Option<&str>,
) -> Result<reqwest::blocking::Response> {
    let path = match service {
        Service::Table => "Tables",
        _ => "cors-probe",
    };
    let mut b = t
        .req(Method::OPTIONS, t.primary.join(path)?)
        .header("origin", origin)
        .header("access-control-request-method", method);
    if let Some(h) = req_headers {
        b = b.header("access-control-request-headers", h);
    }
    if matches!(service, Service::Table) {
        b = b.header("accept", "application/xml");
    }
    Ok(b.send()?)
}

fn wait_for_cors_propagation(t: &Target, service: Service) -> Result<reqwest::blocking::Response> {
    let attempts = if t.is_azure { 12 } else { 1 };
    let mut last = preflight_req(t, service, ALLOWED_ORIGIN, "GET", Some("x-custom"))?;
    for _ in 1..attempts {
        if last.status().as_u16() == 200 {
            return Ok(last);
        }
        thread::sleep(Duration::from_secs(2));
        last = preflight_req(t, service, ALLOWED_ORIGIN, "GET", Some("x-custom"))?;
    }
    Ok(last)
}

fn check_allowed_preflight(
    h: &reqwest::header::HeaderMap,
    checks: &mut std::collections::BTreeMap<String, serde_json::Value>,
) {
    checks.insert(
        "allow_origin".into(),
        json!(header_text(h, "access-control-allow-origin") == Some(ALLOWED_ORIGIN)),
    );
    checks.insert(
        "allow_methods_get".into(),
        json!(header_text(h, "access-control-allow-methods") == Some("GET")),
    );
    checks.insert(
        "allow_headers_custom".into(),
        json!(header_text(h, "access-control-allow-headers") == Some("x-custom")),
    );
    checks.insert(
        "max_age_60".into(),
        json!(header_text(h, "access-control-max-age") == Some("60")),
    );
}

fn observe_blob_cors_b34(t: &Target) -> Result<ConfigCassette> {
    let props_url = t.primary.join("?restype=service&comp=properties")?;
    let mut out = Vec::new();

    // 1. Set isolated CORS rule via Bearer.
    out.push(
        observe_response(
            "set_blob_cors_rule",
            t.auth_req(Method::PUT, props_url.clone())
                .header("content-type", "application/xml")
                .body(CORS_RULE_XML)
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 2. Preflight allowed (Anonymous OPTIONS).
    let allowed = wait_for_cors_propagation(t, Service::Blob)?;
    out.push(
        observe_response("preflight_allowed", allowed, |h, _, checks| {
            check_allowed_preflight(h, checks);
        })?
        .0,
    );

    // 3. Preflight denied origin.
    out.push(
        observe_response(
            "preflight_denied_origin",
            preflight_req(t, Service::Blob, DENIED_ORIGIN, "GET", None)?,
            |h, _, checks| {
                checks.insert(
                    "allow_origin_absent".into(),
                    json!(header_text(h, "access-control-allow-origin").is_none()),
                );
            },
        )?
        .0,
    );

    // 4. Preflight denied method.
    out.push(
        observe_response(
            "preflight_denied_method",
            preflight_req(t, Service::Blob, ALLOWED_ORIGIN, "DELETE", None)?,
            |h, _, checks| {
                checks.insert(
                    "allow_origin_absent".into(),
                    json!(header_text(h, "access-control-allow-origin").is_none()),
                );
            },
        )?
        .0,
    );

    // 5. Restore original empty CORS properties.
    out.push(
        observe_response(
            "restore_blob_service_properties",
            t.auth_req(Method::PUT, props_url.clone())
                .header("content-type", "application/xml")
                .body(EMPTY_CORS_XML)
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 6. Verify restored properties have zero CORS rules.
    out.push(
        observe_response(
            "verify_blob_properties_restored",
            t.auth_req(Method::GET, props_url).send()?,
            |_, body, checks| {
                let text = String::from_utf8_lossy(body);
                checks.insert(
                    "cors_rule_count".into(),
                    json!(xml_tags(&text, "CorsRule").len()),
                );
            },
        )?
        .0,
    );

    Ok(ConfigCassette::new(t.source, out))
}

fn observe_queue_or_table_cors(t: &Target, service: Service) -> Result<ConfigCassette> {
    let props_url = t.primary.join("?restype=service&comp=properties")?;
    let mut out = Vec::new();
    let get_props = || -> Result<reqwest::blocking::Response> {
        let mut req = t.auth_req(Method::GET, props_url.clone());
        if matches!(service, Service::Table) {
            req = req.header("accept", "application/xml");
        }
        Ok(req.send()?)
    };

    // 1. Read original service properties (0 CORS rules).
    out.push(
        observe_response(
            "read_original_properties",
            get_props()?,
            |_, body, checks| {
                let text = String::from_utf8_lossy(body);
                checks.insert(
                    "cors_rule_count".into(),
                    json!(xml_tags(&text, "CorsRule").len()),
                );
            },
        )?
        .0,
    );

    // 2. Set isolated CORS rule via Bearer.
    out.push(
        observe_response(
            "set_cors_rule",
            t.auth_req(Method::PUT, props_url.clone())
                .header("content-type", "application/xml")
                .body(CORS_RULE_XML)
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 3. Allow configured origin (Anonymous OPTIONS).
    let allowed = wait_for_cors_propagation(t, service)?;
    out.push(
        observe_response("preflight_allowed", allowed, |h, _, checks| {
            check_allowed_preflight(h, checks);
        })?
        .0,
    );

    // 4. Deny mismatched origin while rules are enabled.
    out.push(
        observe_response(
            "preflight_denied_origin",
            preflight_req(t, service, DENIED_ORIGIN, "GET", None)?,
            |h, _, checks| {
                checks.insert(
                    "allow_origin_absent".into(),
                    json!(header_text(h, "access-control-allow-origin").is_none()),
                );
            },
        )?
        .0,
    );

    // 5. Restore empty CORS properties.
    out.push(
        observe_response(
            "restore_service_properties",
            t.auth_req(Method::PUT, props_url.clone())
                .header("content-type", "application/xml")
                .body(EMPTY_CORS_XML)
                .send()?,
            |_, _, _| {},
        )?
        .0,
    );

    // 6. Verify restored properties have zero CORS rules (poll on Azure for cache settle).
    let mut verified = get_props()?;
    let mut verified_body = super::read_bounded(verified)?;
    if t.is_azure {
        for _ in 0..10 {
            let text = String::from_utf8_lossy(&verified_body);
            if xml_tags(&text, "CorsRule").is_empty() {
                break;
            }
            thread::sleep(Duration::from_secs(2));
            verified = get_props()?;
            verified_body = super::read_bounded(verified)?;
        }
        // Re-read cleanly via observe_response once settled.
        verified = get_props()?;
    } else {
        verified = get_props()?;
    }
    out.push(
        observe_response("verify_restored_properties", verified, |_, body, checks| {
            let text = String::from_utf8_lossy(body);
            checks.insert(
                "cors_rule_count".into(),
                json!(xml_tags(&text, "CorsRule").len()),
            );
        })?
        .0,
    );

    Ok(ConfigCassette::new(t.source, out))
}

#[test]
#[ignore = "live Azure recording on azfcfg5f3be566"]
fn capture_live_cors_cassettes() -> Result<()> {
    ensure!(is_capture_mode(), "set AZUIFER_CONTRACT_CAPTURE=1");
    let blob = Target::live(Service::Blob)?;
    observe_blob_cors_b34(&blob)?.save_fixture("blob-cors-preflight")?;
    let queue = Target::live(Service::Queue)?;
    observe_queue_or_table_cors(&queue, Service::Queue)?.save_fixture("queue-cors-preflight")?;
    let table = Target::live(Service::Table)?;
    observe_queue_or_table_cors(&table, Service::Table)?.save_fixture("table-cors-preflight")?;
    Ok(())
}

#[test]
fn replay_config_cors_cassettes() -> Result<()> {
    let blob = Target::local(Service::Blob, &[])?;
    ConfigCassette::load_azure(include_bytes!("../cassettes/blob-cors-preflight.json"))?
        .compare(&observe_blob_cors_b34(&blob)?)?;

    let queue = Target::local(Service::Queue, &[])?;
    ConfigCassette::load_azure(include_bytes!("../cassettes/queue-cors-preflight.json"))?
        .compare(&observe_queue_or_table_cors(&queue, Service::Queue)?)?;

    let table = Target::local(Service::Table, &[])?;
    ConfigCassette::load_azure(include_bytes!("../cassettes/table-cors-preflight.json"))?
        .compare(&observe_queue_or_table_cors(&table, Service::Table)?)?;

    Ok(())
}
