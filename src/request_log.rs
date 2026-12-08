//! Opt-in ring buffer of recent requests, read at `GET /_admin/requests` (ADR-0070).
//!
//! Disabled unless `--request-log-size N` (`AZUIFER_REQUEST_LOG_SIZE`, TOML `request_log_size`)
//! is above zero. `telemetry::observe` records one entry per service request, after the
//! same credential redaction it applies to span attributes; no body and no header other than
//! the two request IDs and `x-ms-error-code` is ever read.
//!
//! The buffer, entry shape and filter are `azuniverse_trace`'s (ADR-0083 Track K). Entries are
//! stored with `RequestLog::record_redacted`, which only clips each text field to `MAX_TEXT`
//! characters, so the log never redacts Azuifer's already-redacted text a second time.

use axum::{
    Json, Router,
    extract::{RawQuery, State},
    http::StatusCode,
    response::{IntoResponse as _, Response},
    routing::get,
};
use azuniverse_trace::{Filter, FilterQueryError};
use std::sync::Arc;

pub(crate) use azuniverse_trace::{MAX_ENTRIES, RequestLog, Seen};

/// The `service` filter values, in the order the refusal lists them.
const SERVICES: [&str; 5] = ["blob", "dfs", "queue", "table", "file"];

/// Parses the `service`, `status` and `limit` filters, keeping Azuifer's refusal wording.
fn parse(raw: Option<&str>, capacity: usize) -> Result<Filter<'static>, String> {
    Filter::parse_query(raw, capacity, Some(&SERVICES)).map_err(|error| match error {
        FilterQueryError::InvalidStatus(token) => {
            format!("invalid status `{token}`; expected a code such as 404 or a class 2xx to 5xx")
        }
        other => other.to_string(),
    })
}

fn json_error(status: StatusCode, message: String) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

async fn requests(State(log): State<Arc<RequestLog>>, RawQuery(raw): RawQuery) -> Response {
    let filter = match parse(raw.as_deref(), log.capacity()) {
        Ok(filter) => filter,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };
    match log.read(&filter) {
        Ok(report) => Json(report).into_response(),
        Err(error) => json_error(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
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
    if let Ok(filter) = parse(Some(raw), capacity) {
        assert!((1..=capacity.max(1)).contains(&filter.limit));
        assert!(filter.services.len() <= raw.len() && filter.statuses.len() <= raw.len());
    }
}

#[cfg(test)]
mod tests;
