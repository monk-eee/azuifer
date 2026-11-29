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
