//! Opt-in ring buffer of recent requests, read at `GET /_admin/requests` (ADR-0070).
//!
//! Disabled unless `--request-log-size N` (`AZUIFER_REQUEST_LOG_SIZE`, TOML `request_log_size`)
//! is above zero. `telemetry::observe` records one [`Entry`] per service request, after the
//! same credential redaction it applies to span attributes; no body and no header other than
//! the two request IDs and `x-ms-error-code` is ever read.

use crate::config::Service;
use axum::{
    Json, Router,
    extract::{RawQuery, State},
    http::StatusCode,
    response::{IntoResponse as _, Response},
    routing::get,
};
use azuifer_core::sas;
use percent_encoding::percent_decode_str;
use serde::Serialize;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The largest `--request-log-size`.
pub(crate) const MAX_ENTRIES: usize = 10_000;
const DEFAULT_LIMIT: usize = 100;
/// Longest text kept for a path, query or ID; a longer value ends with `...`.
const MAX_TEXT: usize = 1024;

/// One recorded request. Every text field is already redacted.
#[derive(Clone, Debug, Serialize)]
pub(crate) struct Entry {
    sequence: u64,
    timestamp: String,
    request_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    client_request_id: String,
    service: &'static str,
    operation: String,
    method: String,
    path: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    query: String,
    status: u16,
    error_code: Option<String>,
    duration_ms: f64,
}

/// What the request middleware knows once the response is ready.
pub(crate) struct Seen<'a> {
    pub(crate) service: Service,
    pub(crate) operation: &'a str,
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) query: &'a str,
    pub(crate) request_id: &'a str,
    pub(crate) client_request_id: &'a str,
    pub(crate) status: u16,
    pub(crate) error_code: &'a str,
    pub(crate) elapsed: Duration,
}

struct Inner {
    recorded: u64,
    entries: VecDeque<Entry>,
}

pub(crate) struct RequestLog {
    capacity: usize,
    inner: Mutex<Inner>,
}

fn clip(text: &str) -> String {
    match text.char_indices().nth(MAX_TEXT) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

/// `YYYY-MM-DDThh:mm:ss.mmmZ`.
fn timestamp(time: SystemTime) -> String {
    let millis = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_millis());
    let seconds = sas::format_time(time);
    format!("{}.{millis:03}Z", seconds.trim_end_matches('Z'))
}

impl RequestLog {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            inner: Mutex::new(Inner {
                recorded: 0,
                entries: VecDeque::with_capacity(capacity.min(1024)),
            }),
        }
    }

    /// Appends a request, evicting the oldest when the buffer is full. The entry is built
    /// before the lock is taken.
    pub(crate) fn record(&self, seen: &Seen<'_>) {
        let mut entry = Entry {
            sequence: 0,
            timestamp: timestamp(SystemTime::now()),
            request_id: clip(seen.request_id),
            client_request_id: clip(seen.client_request_id),
            service: seen.service.name(),
            operation: clip(seen.operation),
            method: clip(seen.method),
            path: clip(seen.path),
            query: clip(seen.query),
            status: seen.status,
            error_code: (!seen.error_code.is_empty()).then(|| clip(seen.error_code)),
            duration_ms: seen.elapsed.as_secs_f64() * 1000.0,
        };
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        inner.recorded += 1;
        entry.sequence = inner.recorded;
        if inner.entries.len() >= self.capacity {
            inner.entries.pop_front();
        }
        inner.entries.push_back(entry);
    }

    /// The matching entries, newest first, at most `filter.limit`.
    fn read(&self, filter: &Filter) -> Report {
        let inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let requests: Vec<Entry> = inner
            .entries
            .iter()
            .rev()
            .filter(|entry| filter.accepts(entry))
            .take(filter.limit)
            .cloned()
            .collect();
        Report {
            capacity: self.capacity,
            recorded: inner.recorded,
            evicted: inner.recorded - inner.entries.len() as u64,
            returned: requests.len(),
            requests,
        }
    }
}

#[derive(Serialize)]
struct Report {
    capacity: usize,
    recorded: u64,
    evicted: u64,
    returned: usize,
    requests: Vec<Entry>,
}

#[derive(Debug, Eq, PartialEq)]
enum StatusMatch {
    Exact(u16),
    Class(u16),
}

#[derive(Debug, Eq, PartialEq)]
struct Filter {
    services: Vec<&'static str>,
    statuses: Vec<StatusMatch>,
    limit: usize,
}

impl Filter {
    fn accepts(&self, entry: &Entry) -> bool {
        (self.services.is_empty() || self.services.contains(&entry.service))
            && (self.statuses.is_empty()
                || self.statuses.iter().any(|wanted| match wanted {
                    StatusMatch::Exact(code) => entry.status == *code,
                    StatusMatch::Class(class) => entry.status / 100 == *class,
                }))
    }

    fn parse(raw: Option<&str>, capacity: usize) -> Result<Self, String> {
        let mut filter = Self {
            services: Vec::new(),
            statuses: Vec::new(),
            limit: DEFAULT_LIMIT.min(capacity),
        };
        let mut seen = Vec::new();
        for pair in raw.unwrap_or_default().split('&').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            let decode = |text: &str| {
                percent_decode_str(text)
                    .decode_utf8()
                    .map(|text| text.into_owned())
                    .map_err(|_| format!("query parameter `{text}` must be valid UTF-8"))
            };
            let (name, value) = (decode(name)?, decode(value)?);
            if seen.contains(&name) {
                return Err(format!("query parameter `{name}` was given twice"));
            }
            match name.as_str() {
                "service" => filter.services = parse_services(&value)?,
                "status" => filter.statuses = parse_statuses(&value)?,
                "limit" => filter.limit = parse_limit(&value, capacity)?,
                _ => {
                    return Err(format!(
                        "unknown query parameter `{name}`; expected service, status or limit"
                    ));
                }
            }
            seen.push(name);
        }
        Ok(filter)
    }
}

fn parse_services(value: &str) -> Result<Vec<&'static str>, String> {
    value
        .split(',')
        .map(|token| {
            let name = token.trim();
            Service::ALL
                .into_iter()
                .find(|service| service.name().eq_ignore_ascii_case(name))
                .map(Service::name)
                .ok_or_else(|| {
                    format!(
                        "unknown service `{name}`; expected one of blob, dfs, queue, table, file"
                    )
                })
        })
        .collect()
}

fn parse_statuses(value: &str) -> Result<Vec<StatusMatch>, String> {
    value
        .split(',')
        .map(|token| {
            let token = token.trim();
            let invalid = || {
                format!(
                    "invalid status `{token}`; expected a code such as 404 or a class 2xx to 5xx"
                )
            };
            let bytes = token.as_bytes();
            if bytes.len() == 3 && bytes[1..].eq_ignore_ascii_case(b"xx") {
                return match bytes[0] {
                    b'1'..=b'5' => Ok(StatusMatch::Class(u16::from(bytes[0] - b'0'))),
                    _ => Err(invalid()),
                };
            }
            match token.parse::<u16>() {
                Ok(code) if bytes.len() == 3 && (100..=599).contains(&code) => {
                    Ok(StatusMatch::Exact(code))
                }
                _ => Err(invalid()),
            }
        })
        .collect()
}

fn parse_limit(value: &str, capacity: usize) -> Result<usize, String> {
    match value.parse::<usize>() {
        Ok(limit) if (1..=capacity).contains(&limit) => Ok(limit),
        _ => Err(format!(
            "invalid `limit` value `{value}`; expected a number from 1 to {capacity}"
        )),
    }
}

fn json_error(message: String) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": message })),
    )
        .into_response()
}

async fn requests(State(log): State<Arc<RequestLog>>, RawQuery(raw): RawQuery) -> Response {
    match Filter::parse(raw.as_deref(), log.capacity) {
        Ok(filter) => Json(log.read(&filter)).into_response(),
        Err(message) => json_error(message),
    }
}

/// The admin route; mounted only when the log is enabled.
pub(crate) fn router(log: Arc<RequestLog>) -> Router {
    Router::new()
        .route("/_admin/requests", get(requests))
        .with_state(log)
}

/// Parses an arbitrary query string and checks what a successful parse promises (ADR-0069).
#[cfg(test)]
pub(crate) fn fuzz_filter(raw: &str, capacity: usize) {
    if let Ok(filter) = Filter::parse(Some(raw), capacity) {
        assert!((1..=capacity.max(1)).contains(&filter.limit));
        assert!(filter.services.len() <= raw.len() && filter.statuses.len() <= raw.len());
    }
}

#[cfg(test)]
mod tests;
