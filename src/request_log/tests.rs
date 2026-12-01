use super::*;

fn seen(service: Service, status: u16, path: &str) -> Seen<'_> {
    Seen {
        service,
        operation: "GET",
        method: "GET",
        path,
        query: "",
        request_id: "id",
        client_request_id: "",
        status,
        error_code: "",
        elapsed: Duration::from_micros(1500),
    }
}

fn all(log: &RequestLog) -> Report {
    log.read(&Filter::parse(None, log.capacity).unwrap())
}

#[test]
fn the_oldest_entries_are_evicted_and_sequences_keep_counting() {
    let log = RequestLog::new(3);
    for n in 0..8 {
        log.record(&seen(Service::Blob, 200, &format!("/p{n}")));
    }
    let report = all(&log);
    assert_eq!(
        (report.recorded, report.evicted, report.returned),
        (8, 5, 3)
    );
    let kept: Vec<_> = report
        .requests
        .iter()
        .map(|entry| (entry.sequence, entry.path.as_str()))
        .collect();
    assert_eq!(kept, [(8, "/p7"), (7, "/p6"), (6, "/p5")]);
}

#[test]
fn filters_combine_and_limit_applies_after_filtering() {
    let log = RequestLog::new(10);
    for (service, status) in [
        (Service::Blob, 200),
        (Service::Queue, 404),
        (Service::Blob, 404),
        (Service::Blob, 503),
        (Service::Table, 404),
    ] {
        log.record(&seen(service, status, "/x"));
    }
    let read = |raw| log.read(&Filter::parse(Some(raw), 10).unwrap());
    let sequences = |raw| -> Vec<u64> { read(raw).requests.iter().map(|e| e.sequence).collect() };
    assert_eq!(sequences("service=blob"), [4, 3, 1]);
    assert_eq!(sequences("service=BLOB,queue&status=404"), [3, 2]);
    assert_eq!(sequences("status=4xx"), [5, 3, 2]);
    assert_eq!(sequences("status=503,200"), [4, 1]);
    assert_eq!(sequences("status=4xx&limit=2"), [5, 3]);
    assert_eq!(read("status=4xx&limit=2").returned, 2);
}

#[test]
fn invalid_parameters_are_refused_with_a_reason() {
    for (raw, needle) in [
        ("service=bogus", "unknown service"),
        ("service=", "unknown service"),
        ("status=6xx", "invalid status"),
        ("status=99", "invalid status"),
        ("status=0404", "invalid status"),
        ("limit=0", "invalid `limit`"),
        ("limit=11", "invalid `limit`"),
        ("limit=x", "invalid `limit`"),
        ("limit=1&limit=2", "twice"),
        ("since=1", "unknown query parameter"),
        ("limit=%FF", "UTF-8"),
    ] {
        let error = Filter::parse(Some(raw), 10).unwrap_err();
        assert!(error.contains(needle), "{raw}: {error}");
    }
    assert_eq!(Filter::parse(None, 10).unwrap().limit, 10);
    assert_eq!(Filter::parse(None, 500).unwrap().limit, DEFAULT_LIMIT);
}

#[test]
fn long_text_is_clipped_and_optional_fields_are_omitted() {
    let log = RequestLog::new(2);
    let long = "a".repeat(5000);
    log.record(&Seen {
        query: &long,
        client_request_id: &long,
        error_code: "BlobNotFound",
        ..seen(Service::File, 404, "/é")
    });
    log.record(&seen(Service::Dfs, 200, "/ok"));
    let report = all(&log);
    let clipped = &report.requests[1];
    assert_eq!(clipped.query.chars().count(), MAX_TEXT + 3);
    assert!(clipped.query.ends_with("..."));
    assert_eq!(clipped.error_code.as_deref(), Some("BlobNotFound"));
    let json = serde_json::to_value(&report.requests[0]).unwrap();
    assert!(json.get("query").is_none() && json.get("client_request_id").is_none());
    assert_eq!(json["error_code"], serde_json::Value::Null);
    assert_eq!(json["duration_ms"], 1.5);
}

#[test]
fn timestamps_carry_milliseconds() {
    let time = UNIX_EPOCH + Duration::from_millis(1_700_000_000_042);
    assert_eq!(timestamp(time), "2023-11-14T22:13:20.042Z");
}
