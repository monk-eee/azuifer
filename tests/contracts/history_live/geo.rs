//! RA-GRS secondary endpoints (B-38, B-52, Q-07, Q-11, T-09, T-17) and Table $batch limits (T-15).

use super::{HistoryCassette, Service, Target, capture_mode, observe_response, pct, xml_tag};
use anyhow::{Context as _, Result, ensure};
use reqwest::Method;
use serde_json::json;
use uuid::Uuid;

// ---- B-38: Get Blob Service Stats on readable secondary (1 exchange) ----

fn observe_b38(t: &Target) -> Result<HistoryCassette> {
    let url = t.secondary.join("?restype=service&comp=stats")?;
    let (rec, _, _) = observe_response(
        "blob_secondary_stats",
        t.auth_req(Method::GET, url).send()?,
        |_, body, c| {
            c.insert(
                "status_live".into(),
                json!(xml_tag(body, "Status").as_deref() == Some("live")),
            );
            c.insert(
                "has_last_sync_time".into(),
                json!(xml_tag(body, "LastSyncTime").is_some()),
            );
        },
    )?;
    Ok(HistoryCassette::new(t.source, vec![rec]))
}

// ---- B-52: Blob secondary read, secondary PUT refusal, primary stats refusal (3 exchanges) ----

fn observe_b52(t: &Target) -> Result<HistoryCassette> {
    let (container, blob) = if t.is_azure {
        // Pre-seeded and geo-replicated on azfhist5f3be566 before recording.
        ("geoseed".to_owned(), "hello.txt")
    } else {
        let c = format!("geolocal{}", Uuid::new_v4().simple());
        t.create_container(&c)?;
        let put = t
            .auth_req(Method::PUT, t.primary.join(&format!("{c}/hello.txt"))?)
            .header("x-ms-blob-type", "BlockBlob")
            .header("content-type", "text/plain")
            .body("geo-secondary-bytes\n")
            .send()?;
        ensure!(put.status().as_u16() == 201);
        (c, "hello.txt")
    };

    let (r1, _, _) = observe_response(
        "secondary_get_blob",
        t.auth_req(
            Method::GET,
            t.secondary.join(&format!("{container}/{blob}"))?,
        )
        .send()?,
        |_, body, c| {
            c.insert("bytes_match".into(), json!(body == "geo-secondary-bytes\n"));
        },
    )?;
    let (r2, _, _) = observe_response(
        "secondary_put_blob_refused",
        t.auth_req(
            Method::PUT,
            t.secondary.join(&format!("{container}/blocked.txt"))?,
        )
        .header("x-ms-blob-type", "BlockBlob")
        .body("blocked")
        .send()?,
        |_, _, _| {},
    )?;
    let (r3, _, _) = observe_response(
        "primary_service_stats_refused",
        t.auth_req(Method::GET, t.primary.join("?restype=service&comp=stats")?)
            .send()?,
        |_, body, c| {
            c.insert(
                "param_comp".into(),
                json!(xml_tag(body, "QueryParameterName").as_deref() == Some("comp")),
            );
            c.insert(
                "value_stats".into(),
                json!(xml_tag(body, "QueryParameterValue").as_deref() == Some("stats")),
            );
        },
    )?;

    if !t.is_azure {
        t.delete_container_best_effort(&container);
    }
    Ok(HistoryCassette::new(t.source, vec![r1, r2, r3]))
}

// ---- Q-07: Get Queue Service Stats on readable secondary (1 exchange) ----

fn observe_q07(t: &Target) -> Result<HistoryCassette> {
    let url = t.secondary.join("?restype=service&comp=stats")?;
    let (rec, _, _) = observe_response(
        "queue_secondary_stats",
        t.auth_req(Method::GET, url).send()?,
        |_, body, c| {
            c.insert(
                "status_live".into(),
                json!(xml_tag(body, "Status").as_deref() == Some("live")),
            );
            c.insert(
                "has_last_sync_time".into(),
                json!(xml_tag(body, "LastSyncTime").is_some()),
            );
        },
    )?;
    Ok(HistoryCassette::new(t.source, vec![rec]))
}

// ---- Q-11: Queue secondary peek/get/put, primary stats refusal, Update Message past TTL (5 exchanges) ----

fn observe_q11(t: &Target) -> Result<HistoryCassette> {
    let peek_q = if t.is_azure {
        "geoseedq".to_owned()
    } else {
        let q = format!("geolocalq{}", &Uuid::new_v4().simple().to_string()[..8]);
        ensure!(
            t.auth_req(Method::PUT, t.primary.join(&q)?)
                .header("content-length", "0")
                .send()?
                .status()
                .as_u16()
                == 201
        );
        ensure!(
            t.auth_req(Method::POST, t.primary.join(&format!("{q}/messages"))?)
                .header("content-type", "application/xml")
                .body("<QueueMessage><MessageText>Z2VvLXBlZWs=</MessageText></QueueMessage>")
                .send()?
                .status()
                .as_u16()
                == 201
        );
        q
    };

    let (r1, _, _) = observe_response(
        "secondary_peek_messages",
        t.auth_req(
            Method::GET,
            t.secondary
                .join(&format!("{peek_q}/messages?peekonly=true"))?,
        )
        .send()?,
        |_, body, c| {
            c.insert(
                "message_matches".into(),
                json!(xml_tag(body, "MessageText").as_deref() == Some("Z2VvLXBlZWs=")),
            );
        },
    )?;
    let (r2, _, _) = observe_response(
        "secondary_get_messages_refused",
        t.auth_req(
            Method::GET,
            t.secondary.join(&format!("{peek_q}/messages"))?,
        )
        .send()?,
        |_, _, _| {},
    )?;
    let (r3, _, _) = observe_response(
        "secondary_put_message_refused",
        t.auth_req(
            Method::POST,
            t.secondary.join(&format!("{peek_q}/messages"))?,
        )
        .header("content-type", "application/xml")
        .body("<QueueMessage><MessageText>eA==</MessageText></QueueMessage>")
        .send()?,
        |_, _, _| {},
    )?;
    let (r4, _, _) = observe_response(
        "primary_queue_stats_refused",
        t.auth_req(Method::GET, t.primary.join("?restype=service&comp=stats")?)
            .send()?,
        |_, body, c| {
            c.insert(
                "param_comp".into(),
                json!(xml_tag(body, "QueryParameterName").as_deref() == Some("comp")),
            );
            c.insert(
                "value_stats".into(),
                json!(xml_tag(body, "QueryParameterValue").as_deref() == Some("stats")),
            );
        },
    )?;

    // Fresh primary queue for Update Message past finite ExpirationTime.
    let tmp_q = format!("azfq{}", &Uuid::new_v4().simple().to_string()[..10]);
    ensure!(
        t.auth_req(Method::PUT, t.primary.join(&tmp_q)?)
            .header("content-length", "0")
            .send()?
            .status()
            .as_u16()
            == 201
    );
    let put_resp = t
        .auth_req(
            Method::POST,
            t.primary.join(&format!("{tmp_q}/messages?messagettl=20"))?,
        )
        .header("content-type", "application/xml")
        .body("<QueueMessage><MessageText>aGVsbG8=</MessageText></QueueMessage>")
        .send()?;
    ensure!(put_resp.status().as_u16() == 201);
    let get_resp = t
        .auth_req(
            Method::GET,
            t.primary.join(&format!(
                "{tmp_q}/messages?numofmessages=1&visibilitytimeout=5"
            ))?,
        )
        .send()?;
    ensure!(get_resp.status().as_u16() == 200);
    let get_body = get_resp.text()?;
    let msg_id = xml_tag(&get_body, "MessageId").context("missing MessageId")?;
    let pop = xml_tag(&get_body, "PopReceipt").context("missing PopReceipt")?;
    let expiry = httpdate::parse_http_date(
        &xml_tag(&get_body, "ExpirationTime").context("missing ExpirationTime")?,
    )?;

    let upd_url = t.primary.join(&format!(
        "{tmp_q}/messages/{msg_id}?popreceipt={}&visibilitytimeout=60",
        pct(&pop)
    ))?;
    let (r5, _, _) = observe_response(
        "update_message_past_finite_expiry",
        t.auth_req(Method::PUT, upd_url)
            .header("content-type", "application/xml")
            .body("<QueueMessage><MessageText>dXBk</MessageText></QueueMessage>")
            .send()?,
        |hdrs, _, c| {
            let next_vis = hdrs
                .get("x-ms-time-next-visible")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| httpdate::parse_http_date(s).ok());
            c.insert(
                "has_popreceipt".into(),
                json!(hdrs.contains_key("x-ms-popreceipt")),
            );
            c.insert(
                "next_visible_past_expiry".into(),
                json!(next_vis.is_some_and(|v| v > expiry)),
            );
        },
    )?;

    let _ = t.auth_req(Method::DELETE, t.primary.join(&tmp_q)?).send();
    if !t.is_azure {
        let _ = t.auth_req(Method::DELETE, t.primary.join(&peek_q)?).send();
    }
    Ok(HistoryCassette::new(t.source, vec![r1, r2, r3, r4, r5]))
}

// ---- T-09: Get Table Service Stats on readable secondary (1 exchange) ----

fn observe_t09(t: &Target) -> Result<HistoryCassette> {
    let url = t.secondary.join("?restype=service&comp=stats")?;
    let (rec, _, _) = observe_response(
        "table_secondary_stats",
        t.auth_req(Method::GET, url)
            .header("accept", "application/xml")
            .send()?,
        |_, body, c| {
            c.insert(
                "status_live".into(),
                json!(xml_tag(body, "Status").as_deref() == Some("live")),
            );
            c.insert(
                "has_last_sync_time".into(),
                json!(xml_tag(body, "LastSyncTime").is_some()),
            );
        },
    )?;
    Ok(HistoryCassette::new(t.source, vec![rec]))
}

// ---- T-17: Table primary stats refusal + secondary OPTIONS CORS preflight (2 exchanges) ----

fn observe_t17(t: &Target) -> Result<HistoryCassette> {
    let (r1, _, _) = observe_response(
        "primary_table_stats_refused",
        t.auth_req(Method::GET, t.primary.join("?restype=service&comp=stats")?)
            .header("accept", "application/xml")
            .send()?,
        |_, _, _| {},
    )?;
    let (r2, _, _) = observe_response(
        "secondary_options_preflight",
        t.req(Method::OPTIONS, t.secondary.join("Tables")?)
            .header("origin", "https://azuifer-contract.invalid")
            .header("access-control-request-method", "GET")
            .send()?,
        |_, _, _| {},
    )?;
    Ok(HistoryCassette::new(t.source, vec![r1, r2]))
}

// ---- T-15: Table $batch > 4 MiB + Content-ID on malformed sub-request (2 exchanges) ----

fn observe_t15(t: &Target) -> Result<HistoryCassette> {
    let tname = format!("azft{}", &Uuid::new_v4().simple().to_string()[..10]);
    let created = t
        .auth_req(Method::POST, t.primary.join("Tables")?)
        .header("accept", "application/json;odata=nometadata")
        .header("content-type", "application/json")
        .body(format!(r#"{{"TableName":"{tname}"}}"#))
        .send()?;
    ensure!(created.status().as_u16() == 201);

    let big_pad = "A".repeat(4 * 1024 * 1024 + 4096);
    let entity_url = t.primary.join(&tname)?;
    let big_body = format!(
        "--batch_b\r\nContent-Type: multipart/mixed; boundary=changeset_c\r\n\r\n\
         --changeset_c\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\n\
         POST {entity_url} HTTP/1.1\r\nContent-Type: application/json\r\nAccept: application/json;odata=nometadata\r\n\r\n\
         {{\"PartitionKey\":\"p\",\"RowKey\":\"r\",\"Big\":\"{big_pad}\"}}\r\n\
         --changeset_c--\r\n--batch_b--\r\n"
    );
    let (r1, _, _) = observe_response(
        "batch_exceeds_4mib",
        t.auth_req(Method::POST, t.primary.join("$batch")?)
            .header("content-type", "multipart/mixed; boundary=batch_b")
            .header("accept", "application/json;odata=nometadata")
            .body(big_body)
            .send()?,
        |_, _, _| {},
    )?;

    let cid_body = format!(
        "--batch_b\r\nContent-Type: multipart/mixed; boundary=changeset_c\r\n\r\n\
         --changeset_c\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n\r\n\
         POST {entity_url} HTTP/1.1\r\nContent-ID: 42\r\nContent-Type: application/json\r\nAccept: application/json;odata=nometadata\r\n\r\n\
         {{\"PartitionKey\":\"p\"}}\r\n\
         --changeset_c--\r\n--batch_b--\r\n"
    );
    let (r2, _, _) = observe_response(
        "batch_content_id_malformed_subrequest",
        t.auth_req(Method::POST, t.primary.join("$batch")?)
            .header("content-type", "multipart/mixed; boundary=batch_b")
            .header("accept", "application/json;odata=nometadata")
            .body(cid_body)
            .send()?,
        |_, body, c| {
            let lower = body.to_ascii_lowercase();
            c.insert("embedded_400".into(), json!(body.contains("HTTP/1.1 400")));
            c.insert(
                "echoes_content_id_42".into(),
                json!(lower.contains("content-id: 42")),
            );
            c.insert(
                "properties_need_value".into(),
                json!(body.contains("PropertiesNeedValue")),
            );
        },
    )?;

    let _ = t
        .auth_req(
            Method::DELETE,
            t.primary.join(&format!("Tables('{tname}')"))?,
        )
        .header("accept", "application/json;odata=nometadata")
        .send();
    Ok(HistoryCassette::new(t.source, vec![r1, r2]))
}

#[test]
fn replay_geo_and_table_batch_cassettes() -> Result<()> {
    let blob = Target::local(Service::Blob, &[])?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/blob-geo-service-stats.json"))?
        .compare(&observe_b38(&blob)?)?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/blob-geo-secondary-ops.json"))?
        .compare(&observe_b52(&blob)?)?;

    let queue = Target::local(Service::Queue, &[])?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/queue-geo-service-stats.json"))?
        .compare(&observe_q07(&queue)?)?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/queue-geo-secondary-ops.json"))?
        .compare(&observe_q11(&queue)?)?;

    let table = Target::local(Service::Table, &[])?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/table-geo-service-stats.json"))?
        .compare(&observe_t09(&table)?)?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/table-geo-secondary-ops.json"))?
        .compare(&observe_t17(&table)?)?;
    HistoryCassette::load_azure(include_bytes!("../cassettes/table-batch-limits.json"))?
        .compare(&observe_t15(&table)?)?;
    Ok(())
}

#[test]
#[ignore = "live Azure recording on azfhist5f3be566"]
fn capture_live_geo_and_table_batch_cassettes() -> Result<()> {
    ensure!(capture_mode(), "set AZUIFER_CONTRACT_CAPTURE=1 to capture");
    let blob = Target::azure(Service::Blob)?;
    observe_b38(&blob)?.save_fixture("blob-geo-service-stats")?;
    observe_b52(&blob)?.save_fixture("blob-geo-secondary-ops")?;

    let queue = Target::azure(Service::Queue)?;
    observe_q07(&queue)?.save_fixture("queue-geo-service-stats")?;
    observe_q11(&queue)?.save_fixture("queue-geo-secondary-ops")?;

    let table = Target::azure(Service::Table)?;
    observe_t09(&table)?.save_fixture("table-geo-service-stats")?;
    observe_t17(&table)?.save_fixture("table-geo-secondary-ops")?;
    observe_t15(&table)?.save_fixture("table-batch-limits")?;
    Ok(())
}
