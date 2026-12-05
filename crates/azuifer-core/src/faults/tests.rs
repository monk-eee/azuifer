use super::*;
use axum::body::to_bytes as body_bytes;

fn test_faults() -> Faults {
    Faults::new(
        Clock::new(),
        HeaderValue::from_static("2023-11-03"),
        CancellationToken::new(),
    )
}

fn rule_input(json: &str) -> NewRule {
    serde_json::from_str(json).expect("valid test rule JSON")
}

#[test]
fn fifo_matching_and_remaining_countdown_auto_expire() {
    let faults = test_faults();
    let first = faults
        .add(rule_input(
            r#"{"service":"blob","method":"put","path_prefix":"/devstoreaccount1/c/","remaining":2,"status":503,"retry_after_secs":1}"#,
        ))
        .unwrap();
    let second = faults
        .add(rule_input(r#"{"service":"blob","status":500}"#))
        .unwrap();
    assert_eq!(first.id, "1");
    assert_eq!(first.method.as_deref(), Some("PUT"));
    assert_eq!(first.error_code.as_deref(), Some("ServerBusy"));
    assert_eq!(second.id, "2");

    // Non-matching method skips rule 1 and hits rule 2.
    let hit = faults
        .take_match(Service::Blob, &Method::GET, "/devstoreaccount1/c/a")
        .unwrap();
    assert_eq!(hit.rule_id, 2);
    assert_eq!(hit.fault.unwrap().status, StatusCode::INTERNAL_SERVER_ERROR);

    // Matching PUT hits rule 1 twice and auto-expires it.
    for _ in 0..2 {
        let hit = faults
            .take_match(Service::Blob, &Method::PUT, "/devstoreaccount1/c/a")
            .unwrap();
        assert_eq!(hit.rule_id, 1);
        assert_eq!(
            hit.fault.as_ref().unwrap().status,
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(hit.fault.as_ref().unwrap().retry_after_secs, Some(1));
    }
    // Rule 1 is gone; only rule 2 remains and now matches the third PUT.
    assert_eq!(faults.list().len(), 1);
    assert_eq!(faults.list()[0].id, "2");
    let third = faults
        .take_match(Service::Blob, &Method::PUT, "/devstoreaccount1/c/a")
        .unwrap();
    assert_eq!(third.rule_id, 2);

    // Wrong service does not match.
    assert!(
        faults
            .take_match(Service::Queue, &Method::PUT, "/devstoreaccount1/c/a")
            .is_none()
    );
}

#[test]
fn validation_enforces_bounds_and_capacity() {
    let faults = test_faults();
    for invalid in [
        r#"{}"#,
        r#"{"delay_ms":30001}"#,
        r#"{"status":200}"#,
        r#"{"status":503,"remaining":0}"#,
        r#"{"service":"nosuch","status":503}"#,
        r#"{"path_prefix":"no-slash","status":503}"#,
        r#"{"status":503,"error_code":"Bad<Code>"}"#,
        r#"{"delay_ms":50,"retry_after_secs":1}"#,
    ] {
        assert!(
            matches!(faults.add(rule_input(invalid)), Err(AddError::Invalid(_))),
            "expected invalid: {invalid}"
        );
    }

    for _ in 0..MAX_RULES {
        faults.add(rule_input(r#"{"status":503}"#)).unwrap();
    }
    assert_eq!(
        faults.add(rule_input(r#"{"status":503}"#)),
        Err(AddError::Capacity)
    );
    assert!(faults.remove(1));
    assert!(!faults.remove(1));
    faults.add(rule_input(r#"{"status":429}"#)).unwrap();
    faults.clear();
    assert!(faults.list().is_empty());
}

#[tokio::test]
async fn renders_native_xml_and_json_error_shapes_per_service() {
    let faults = test_faults();
    let spec = FaultSpec {
        status: StatusCode::SERVICE_UNAVAILABLE,
        code: "ServerBusy".to_owned(),
        message: "The server is busy.".to_owned(),
        retry_after_secs: Some(2),
    };
    let client_id = HeaderValue::from_static("client-trace-42");

    for service in [Service::Blob, Service::Queue, Service::File] {
        let response = faults.render(service, false, Some(&client_id), &spec);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()["x-ms-error-code"], "ServerBusy");
        assert_eq!(response.headers()["retry-after"], "2");
        assert_eq!(
            response.headers()["x-ms-client-request-id"],
            "client-trace-42"
        );
        assert_eq!(
            response.headers()["content-type"],
            "application/xml; charset=utf-8"
        );
        let body = body_bytes(response.into_body(), 8192).await.unwrap();
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("<Code>ServerBusy</Code>"));
        assert!(text.contains("RequestId:"));
    }

    let dfs = faults.render(Service::Dfs, false, Some(&client_id), &spec);
    assert_eq!(dfs.headers()["x-ms-error-code"], "ServerBusy");
    assert_eq!(dfs.headers()["content-type"], DFS_JSON);
    let dfs_json: serde_json::Value =
        serde_json::from_slice(&body_bytes(dfs.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(dfs_json["error"]["code"], "ServerBusy");
    assert!(
        dfs_json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("RequestId:")
    );

    let table = faults.render(Service::Table, false, Some(&client_id), &spec);
    assert_eq!(table.headers()["x-ms-error-code"], "ServerBusy");
    assert_eq!(table.headers()["content-type"], TABLE_JSON);
    let table_json: serde_json::Value =
        serde_json::from_slice(&body_bytes(table.into_body(), 8192).await.unwrap()).unwrap();
    assert_eq!(table_json["odata.error"]["code"], "ServerBusy");
    assert_eq!(table_json["odata.error"]["message"]["lang"], "en-US");

    // HEAD suppresses body while preserving headers.
    let head = faults.render(Service::Blob, true, None, &spec);
    assert_eq!(head.headers()["x-ms-error-code"], "ServerBusy");
    assert!(body_bytes(head.into_body(), 8192).await.unwrap().is_empty());
}

#[tokio::test]
async fn delay_cancels_promptly_on_shutdown() {
    let stop = CancellationToken::new();
    let faults = Faults::new(
        Clock::new(),
        HeaderValue::from_static("2023-11-03"),
        stop.clone(),
    );
    let cancel = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        cancel.cancel();
    });

    let started = std::time::Instant::now();
    assert!(faults.wait_delay(MAX_DELAY_MS).await);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!faults.wait_delay(0).await);
}

/// Serves the admin API and a one-line Blob data path behind the fault middleware.
async fn serve(faults: &Faults) -> String {
    let data = Router::new().fallback(|| async { "data" });
    let app = router(faults.clone()).merge(faults.attach(data, Service::Blob));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{address}")
}

async fn post_rule(
    client: &reqwest::Client,
    base: &str,
    body: impl Into<reqwest::Body>,
) -> (u16, String) {
    let reply = client
        .post(format!("{base}/_admin/faults"))
        .body(body)
        .send()
        .await
        .unwrap();
    (reply.status().as_u16(), reply.text().await.unwrap())
}

#[tokio::test]
async fn the_admin_api_refuses_a_bad_rule_with_a_json_reason() {
    let faults = test_faults();
    let base = serve(&faults).await;
    let client = reqwest::Client::new();
    let oversized = format!(r#"{{"status":503,"message":"{}"}}"#, "x".repeat(70_000));
    let long_message = format!(r#"{{"status":503,"message":"{}"}}"#, "x".repeat(513));
    for (body, status, reason) in [
        ("{".to_owned(), 400, "invalid fault rule JSON"),
        (
            r#"{"status":503,"colour":"red"}"#.to_owned(),
            400,
            "unknown field",
        ),
        (oversized, 413, "exceeds size limit"),
        (
            r#"{"status":503,"method":"NOT A METHOD"}"#.to_owned(),
            400,
            "invalid HTTP method",
        ),
        (
            r#"{"status":503,"method":"  "}"#.to_owned(),
            400,
            "method must not be empty",
        ),
        (r#"{"status":99}"#.to_owned(), 400, "between 400 and 599"),
        (
            r#"{"status":503,"error_code":""}"#.to_owned(),
            400,
            "error_code",
        ),
        (
            r#"{"status":503,"message":""}"#.to_owned(),
            400,
            "message must be",
        ),
        (long_message, 400, "message must be"),
        (
            r#"{"status":503,"retry_after_secs":86401}"#.to_owned(),
            400,
            "retry_after_secs",
        ),
    ] {
        let (code, text) = post_rule(&client, &base, body.clone()).await;
        assert_eq!(code, status, "{}: {text}", &body[..body.len().min(60)]);
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        let message = json["error"].as_str().unwrap();
        assert!(message.contains(reason), "{message} lacks {reason}");
    }
    assert!(faults.list().is_empty(), "no rejected rule may be kept");

    for _ in 0..MAX_RULES {
        assert_eq!(post_rule(&client, &base, r#"{"status":503}"#).await.0, 201);
    }
    let (code, text) = post_rule(&client, &base, r#"{"status":503}"#).await;
    assert_eq!(code, 409, "{text}");
    assert!(text.contains("at most 64"), "{text}");

    for id in ["abc", "-1", "9999"] {
        let reply = client
            .delete(format!("{base}/_admin/faults/{id}"))
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), 404, "{id}");
    }
    let listed = client
        .get(format!("{base}/_admin/faults"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let listed: serde_json::Value = serde_json::from_str(&listed).unwrap();
    assert_eq!(listed["rules"].as_array().unwrap().len(), MAX_RULES);
    let cleared = client
        .delete(format!("{base}/_admin/faults"))
        .send()
        .await
        .unwrap();
    assert_eq!(cleared.status(), 204);
    assert!(faults.list().is_empty());
}

#[tokio::test]
async fn a_head_fault_has_headers_but_no_body_and_expires() {
    let faults = test_faults();
    let base = serve(&faults).await;
    let client = reqwest::Client::new();
    let (code, _) = post_rule(&client, &base, r#"{"method":"head","status":500}"#).await;
    assert_eq!(code, 201);

    let hit = client
        .head(format!("{base}/acct/box/blob"))
        .send()
        .await
        .unwrap();
    assert_eq!(hit.status(), 500);
    assert_eq!(hit.headers()["x-ms-error-code"], "InternalError");
    assert!(hit.bytes().await.unwrap().is_empty());
    // The default `remaining` is unbounded, so a GET is untouched and a second HEAD still fails.
    let get = client
        .get(format!("{base}/acct/box/blob"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        (get.status().as_u16(), get.text().await.unwrap().as_str()),
        (200, "data")
    );
    let again = client
        .head(format!("{base}/acct/box/blob"))
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), 500);
}

#[tokio::test]
async fn a_delay_only_rule_serves_the_request_after_waiting_and_the_test_clock_path_is_exempt() {
    let faults = test_faults();
    let base = serve(&faults).await;
    let client = reqwest::Client::new();
    let (code, _) = post_rule(&client, &base, r#"{"delay_ms":60,"remaining":1}"#).await;
    assert_eq!(code, 201);

    let exempt = client
        .get(format!("{base}/_azuifer/clock"))
        .send()
        .await
        .unwrap();
    assert_eq!(exempt.status(), 200);
    assert_eq!(
        faults.list().len(),
        1,
        "the exempt path must not use up a rule"
    );

    let started = std::time::Instant::now();
    let reply = client
        .get(format!("{base}/acct/box/blob"))
        .send()
        .await
        .unwrap();
    assert_eq!(
        (
            reply.status().as_u16(),
            reply.text().await.unwrap().as_str()
        ),
        (200, "data")
    );
    assert!(started.elapsed() >= Duration::from_millis(60));
    assert!(faults.list().is_empty());
}

#[tokio::test]
async fn a_request_id_that_is_too_long_is_not_echoed_and_shutdown_interrupts_a_delay() {
    let stop = CancellationToken::new();
    let faults = Faults::new(
        Clock::new(),
        HeaderValue::from_static("2023-11-03"),
        stop.clone(),
    );
    let base = serve(&faults).await;
    let client = reqwest::Client::new();
    post_rule(&client, &base, r#"{"status":429,"remaining":1}"#).await;
    let long = reqwest::Client::new()
        .get(format!("{base}/acct/box/blob"))
        .header("x-ms-client-request-id", "r".repeat(1025))
        .send()
        .await
        .unwrap();
    assert_eq!(long.status(), 429);
    assert_eq!(long.headers()["x-ms-error-code"], "ServerBusy");
    assert!(!long.headers().contains_key("x-ms-client-request-id"));

    post_rule(
        &client,
        &base,
        r#"{"delay_ms":30000,"status":500,"remaining":1}"#,
    )
    .await;
    let cancel = stop.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        cancel.cancel();
    });
    let started = std::time::Instant::now();
    let reply = client
        .get(format!("{base}/acct/box/blob"))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 503);
    assert_eq!(reply.headers()["x-ms-error-code"], "ServerBusy");
    assert!(reply.text().await.unwrap().contains("shutting down"));
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn an_unnamed_fault_takes_the_code_azure_uses_for_its_status() {
    for (status, code) in [
        (408, "OperationTimedOut"),
        (504, "OperationTimedOut"),
        (429, "ServerBusy"),
        (503, "ServerBusy"),
        (500, "InternalError"),
        (418, "InjectedFault"),
    ] {
        let faults = test_faults();
        let rule = faults
            .add(rule_input(&format!(r#"{{"status":{status}}}"#)))
            .unwrap();
        assert_eq!(rule.error_code.as_deref(), Some(code), "{status}");
        assert!(rule.message.is_some_and(|message| !message.is_empty()));
    }
}

#[test]
fn a_checkpoint_keeps_its_shape_and_a_corrupt_one_leaves_the_rules_untouched() {
    let faults = test_faults();
    faults
        .add(rule_input(r#"{"service":"Queue","status":503}"#))
        .unwrap();
    faults
        .add(rule_input(r#"{"delay_ms":5,"remaining":2}"#))
        .unwrap();
    assert!(faults.remove(1));
    let saved = faults.snapshot();
    assert_eq!(
        serde_json::to_value(&saved).unwrap(),
        serde_json::json!({
            "next_id": 2,
            "rules": [{ "id": "2", "remaining": 2, "delay_ms": 5 }],
        })
    );

    let restored = test_faults();
    restored.restore(&saved).unwrap();
    assert_eq!(restored.list(), faults.list());
    assert_eq!(
        restored.add(rule_input(r#"{"status":500}"#)).unwrap().id,
        "3"
    );

    let corrupt: SavedRules = serde_json::from_value(serde_json::json!({
        "next_id": 1,
        "rules": [{ "id": "2", "status": 503 }],
    }))
    .unwrap();
    let error = restored.restore(&corrupt).unwrap_err();
    assert_eq!(error.to_string(), "invalid saved fault rule ID");
    assert_eq!(restored.list().len(), 2);
}
