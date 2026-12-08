use super::*;
use crate::config::Service;
use azuniverse_trace::{Redactor, Report};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn seen(service: Service, status: u16, path: &str) -> Seen<'_> {
    Seen {
        service: service.name(),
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

fn log(capacity: usize) -> RequestLog {
    RequestLog::new(capacity, Redactor::default()).unwrap()
}

fn record(log: &RequestLog, seen: &Seen<'_>) {
    log.record_redacted(seen, SystemTime::now()).unwrap();
}

fn all(log: &RequestLog) -> Report {
    log.read(&parse(None, log.capacity()).unwrap()).unwrap()
}

#[test]
fn the_oldest_entries_are_evicted_and_sequences_keep_counting() {
    let log = log(3);
    for n in 0..8 {
        record(&log, &seen(Service::Blob, 200, &format!("/p{n}")));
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
    let log = log(10);
    for (service, status) in [
        (Service::Blob, 200),
        (Service::Queue, 404),
        (Service::Blob, 404),
        (Service::Blob, 503),
        (Service::Table, 404),
    ] {
        record(&log, &seen(service, status, "/x"));
    }
    let read = |raw| log.read(&parse(Some(raw), 10).unwrap()).unwrap();
    let sequences = |raw| -> Vec<u64> { read(raw).requests.iter().map(|e| e.sequence).collect() };
    assert_eq!(sequences("service=blob"), [4, 3, 1]);
    assert_eq!(sequences("service=BLOB,queue&status=404"), [3, 2]);
    assert_eq!(sequences("status=4xx"), [5, 3, 2]);
    assert_eq!(sequences("status=503,200"), [4, 1]);
    assert_eq!(sequences("status=4xx&limit=2"), [5, 3]);
    assert_eq!(read("status=4xx&limit=2").returned, 2);
}

#[test]
fn every_service_can_be_filtered() {
    for service in Service::ALL {
        assert!(SERVICES.contains(&service.name()), "{}", service.name());
    }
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
        let error = parse(Some(raw), 10).unwrap_err();
        assert!(error.contains(needle), "{raw}: {error}");
    }
    for (raw, message) in [
        (
            "service=bogus",
            "unknown service `bogus`; expected one of blob, dfs, queue, table, file",
        ),
        (
            "status=6xx",
            "invalid status `6xx`; expected a code such as 404 or a class 2xx to 5xx",
        ),
        (
            "limit=11",
            "invalid `limit` value `11`; expected a number from 1 to 10",
        ),
        ("limit=%FF", "query parameter `%FF` must be valid UTF-8"),
        ("limit=1&limit=2", "query parameter `limit` was given twice"),
        (
            "since=1",
            "unknown query parameter `since`; expected service, status or limit",
        ),
    ] {
        assert_eq!(parse(Some(raw), 10).unwrap_err(), message);
    }
    assert_eq!(parse(None, 10).unwrap().limit, 10);
    assert_eq!(parse(None, 500).unwrap().limit, 100);
}

#[test]
fn long_text_is_clipped_and_optional_fields_are_omitted() {
    let log = log(2);
    let long = "a".repeat(5000);
    record(
        &log,
        &Seen {
            query: &long,
            client_request_id: &long,
            error_code: "BlobNotFound",
            ..seen(Service::File, 404, "/é")
        },
    );
    record(&log, &seen(Service::Dfs, 200, "/ok"));
    let report = all(&log);
    let clipped = &report.requests[1];
    assert_eq!(
        clipped.query.chars().count(),
        azuniverse_trace::MAX_TEXT + 3
    );
    assert!(clipped.query.ends_with("..."));
    assert_eq!(clipped.error_code.as_deref(), Some("BlobNotFound"));
    let json = serde_json::to_value(&report.requests[0]).unwrap();
    assert!(json.get("query").is_none() && json.get("client_request_id").is_none());
    assert_eq!(json["error_code"], serde_json::Value::Null);
    assert_eq!(json["duration_ms"], 1.5);
}

/// Text the telemetry layer has already redacted is stored as it is (ADR-0083 Track K).
#[test]
fn redacted_text_is_stored_unchanged() {
    let log = log(1);
    let redacted = "key=REDACTED  acctBearer\t";
    record(
        &log,
        &Seen {
            query: redacted,
            ..seen(Service::Blob, 200, redacted)
        },
    );
    let entry = &all(&log).requests[0];
    assert_eq!(
        (entry.path.as_str(), entry.query.as_str()),
        (redacted, redacted)
    );
}

#[test]
fn timestamps_carry_milliseconds() {
    let log = log(1);
    let time = UNIX_EPOCH + Duration::from_millis(1_700_000_000_042);
    log.record_redacted(&seen(Service::Blob, 200, "/"), time)
        .unwrap();
    assert_eq!(all(&log).requests[0].timestamp, "2023-11-14T22:13:20.042Z");
}
