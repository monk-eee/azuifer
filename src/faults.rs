//! Opt-in deterministic fault injection on the admin listener (ADR-0042).
//!
//! Disabled by default. When `--fault-injection` is enabled (loopback only),
//! `/_admin/faults` manages bounded FIFO rules and one shared edge middleware
//! injects Azure-shaped errors and/or bounded latency across all five storage
//! surfaces.

use crate::{
    clock::Clock,
    config::Service,
    wire::{Xml, correlated_error_message, json_error_body, json_response},
};
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{delete, get},
};
use serde::{Deserialize, Serialize};
use std::{
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Hard cap on simultaneously active fault rules to keep memory and matching bounded.
pub(crate) const MAX_RULES: usize = 64;
/// Hard cap on artificial delay per request (30 seconds).
pub(crate) const MAX_DELAY_MS: u64 = 30_000;
/// Hard cap on `Retry-After` header seconds (24 hours).
const MAX_RETRY_AFTER_SECS: u64 = 86_400;
/// Maximum JSON request body accepted by `POST /_admin/faults`.
const MAX_ADMIN_BODY_BYTES: usize = 64 * 1024;
const MAX_PATH_PREFIX_BYTES: usize = 1024;
const MAX_ERROR_CODE_BYTES: usize = 64;
const MAX_MESSAGE_BYTES: usize = 512;

const ADMIN_JSON: &str = "application/json";
const DFS_JSON: &str = "application/json;charset=utf-8";
const TABLE_JSON: &str = "application/json;odata=minimalmetadata;streaming=true;charset=utf-8";

/// Shared fault-injection state wired into the admin router and storage routers.
#[derive(Clone)]
pub(crate) struct Faults {
    inner: Arc<Inner>,
}

struct Inner {
    state: Mutex<StateData>,
    clock: Clock,
    version: HeaderValue,
    stop: CancellationToken,
}

#[derive(Default)]
struct StateData {
    next_id: u64,
    rules: Vec<Rule>,
}

#[derive(Clone, Debug)]
struct Rule {
    id: u64,
    service: Option<Service>,
    method: Option<Method>,
    path_prefix: Option<String>,
    remaining: Option<u32>,
    delay_ms: u64,
    fault: Option<FaultSpec>,
}

#[derive(Clone, Debug)]
struct FaultSpec {
    status: StatusCode,
    code: String,
    message: String,
    retry_after_secs: Option<u64>,
}

#[derive(Clone, Debug)]
struct MatchedAction {
    rule_id: u64,
    delay_ms: u64,
    fault: Option<FaultSpec>,
}

/// Request payload for `POST /_admin/faults`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRule {
    service: Option<String>,
    method: Option<String>,
    path_prefix: Option<String>,
    remaining: Option<u32>,
    status: Option<u16>,
    error_code: Option<String>,
    message: Option<String>,
    retry_after_secs: Option<u64>,
    delay_ms: Option<u64>,
}

/// Serialized rule returned by `POST /_admin/faults` and `GET /_admin/faults`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct RuleView {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remaining: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_secs: Option<u64>,
    #[serde(skip_serializing_if = "is_zero")]
    delay_ms: u64,
}

#[derive(Debug, Serialize)]
struct ListRules {
    rules: Vec<RuleView>,
}

#[derive(Debug, Eq, PartialEq)]
enum AddError {
    Invalid(String),
    Capacity,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl Rule {
    fn matches(&self, service: Service, method: &Method, path: &str) -> bool {
        if let Some(target) = self.service
            && target != service
        {
            return false;
        }
        if let Some(target) = &self.method
            && target != method
        {
            return false;
        }
        if let Some(prefix) = &self.path_prefix
            && !path.starts_with(prefix)
        {
            return false;
        }
        true
    }

    fn view(&self) -> RuleView {
        RuleView {
            id: self.id.to_string(),
            service: self.service.map(|service| service.name().to_owned()),
            method: self
                .method
                .as_ref()
                .map(|method| method.as_str().to_owned()),
            path_prefix: self.path_prefix.clone(),
            remaining: self.remaining,
            status: self.fault.as_ref().map(|fault| fault.status.as_u16()),
            error_code: self.fault.as_ref().map(|fault| fault.code.clone()),
            message: self.fault.as_ref().map(|fault| fault.message.clone()),
            retry_after_secs: self.fault.as_ref().and_then(|fault| fault.retry_after_secs),
            delay_ms: self.delay_ms,
        }
    }
}

impl FaultSpec {
    fn shutdown() -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            code: "ServerBusy".to_owned(),
            message: "The server is shutting down.".to_owned(),
            retry_after_secs: None,
        }
    }
}

impl Faults {
    pub(crate) fn new(clock: Clock, version: HeaderValue, stop: CancellationToken) -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Mutex::new(StateData::default()),
                clock,
                version,
                stop,
            }),
        }
    }

    /// Wraps one storage service router with the shared fault-injection middleware.
    pub(crate) fn attach(&self, router: Router, service: Service) -> Router {
        router.layer(middleware::from_fn_with_state(
            (self.clone(), service),
            inject,
        ))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, StateData> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn add(&self, input: NewRule) -> Result<RuleView, AddError> {
        let mut rule = validate_rule(input).map_err(AddError::Invalid)?;
        let mut state = self.lock();
        if state.rules.len() >= MAX_RULES {
            return Err(AddError::Capacity);
        }
        state.next_id = state.next_id.saturating_add(1);
        rule.id = state.next_id;
        let view = rule.view();
        state.rules.push(rule);
        Ok(view)
    }

    fn list(&self) -> Vec<RuleView> {
        self.lock().rules.iter().map(Rule::view).collect()
    }

    fn remove(&self, id: u64) -> bool {
        let mut state = self.lock();
        let Some(index) = state.rules.iter().position(|rule| rule.id == id) else {
            return false;
        };
        state.rules.remove(index);
        true
    }

    fn clear(&self) {
        self.lock().rules.clear();
    }

    /// Finds the first matching rule in FIFO order and decrements/expires it atomically.
    fn take_match(&self, service: Service, method: &Method, path: &str) -> Option<MatchedAction> {
        let mut state = self.lock();
        let index = state
            .rules
            .iter()
            .position(|rule| rule.matches(service, method, path))?;
        let action = MatchedAction {
            rule_id: state.rules[index].id,
            delay_ms: state.rules[index].delay_ms,
            fault: state.rules[index].fault.clone(),
        };
        if let Some(remaining) = &mut state.rules[index].remaining {
            *remaining = remaining.saturating_sub(1);
            if *remaining == 0 {
                state.rules.remove(index);
            }
        }
        Some(action)
    }

    /// Sleeps for `delay_ms`, returning `true` if server shutdown interrupted the wait.
    async fn wait_delay(&self, delay_ms: u64) -> bool {
        if delay_ms == 0 {
            return false;
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(delay_ms)) => false,
            () = self.inner.stop.cancelled() => true,
        }
    }

    fn render(
        &self,
        service: Service,
        head: bool,
        client_request_id: Option<&HeaderValue>,
        fault: &FaultSpec,
    ) -> Response {
        let now = self.inner.clock.now();
        let request_id = if service == Service::Table {
            Uuid::new_v4().to_string()
        } else {
            Uuid::new_v4().simple().to_string()
        };
        let detail = correlated_error_message(&fault.message, &request_id, now);
        let mut response = match service {
            Service::Blob | Service::Queue | Service::File => {
                let mut xml = Xml::root("Error", &[]);
                xml.element("Code", &fault.code);
                xml.element("Message", &detail);
                xml.finish("Error", fault.status)
            }
            Service::Dfs => json_response(
                fault.status,
                serde_json::json!({ "error": { "code": fault.code, "message": detail } }),
                DFS_JSON,
            ),
            Service::Table => {
                let mut response = Response::new(Body::from(json_error_body(&fault.code, &detail)));
                *response.status_mut() = fault.status;
                response
                    .headers_mut()
                    .insert("content-type", HeaderValue::from_static(TABLE_JSON));
                response
            }
        };
        let headers = response.headers_mut();
        insert_str(headers, "x-ms-error-code", &fault.code);
        insert_str(headers, "x-ms-request-id", &request_id);
        headers.insert("x-ms-version", self.inner.version.clone());
        insert_str(headers, "date", &httpdate::fmt_http_date(now));
        if let Some(seconds) = fault.retry_after_secs {
            insert_str(headers, "retry-after", &seconds.to_string());
        }
        if let Some(id) = client_request_id {
            headers.insert("x-ms-client-request-id", id.clone());
        }
        if head {
            *response.body_mut() = Body::empty();
        }
        response
    }
}

/// The fault-injection admin endpoints mounted at `/_admin/faults` when enabled.
pub(crate) fn router(faults: Faults) -> Router {
    Router::new()
        .route(
            "/_admin/faults",
            get(list_rules).post(add_rule).delete(clear_rules),
        )
        .route("/_admin/faults/{id}", delete(delete_rule))
        .with_state(faults)
}

async fn list_rules(State(faults): State<Faults>) -> Response {
    let body = serde_json::to_value(ListRules {
        rules: faults.list(),
    })
    .unwrap_or_else(|_| serde_json::json!({ "rules": [] }));
    json_response(StatusCode::OK, body, ADMIN_JSON)
}

async fn add_rule(State(faults): State<Faults>, request: Request) -> Response {
    let bytes = match to_bytes(request.into_body(), MAX_ADMIN_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return admin_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "fault rule payload exceeds size limit",
            );
        }
    };
    let input: NewRule = match serde_json::from_slice(&bytes) {
        Ok(input) => input,
        Err(error) => {
            return admin_error(
                StatusCode::BAD_REQUEST,
                &format!("invalid fault rule JSON: {error}"),
            );
        }
    };
    match faults.add(input) {
        Ok(rule) => {
            let body = serde_json::to_value(rule)
                .unwrap_or_else(|_| serde_json::json!({ "error": "serialization failed" }));
            json_response(StatusCode::CREATED, body, ADMIN_JSON)
        }
        Err(AddError::Invalid(reason)) => admin_error(StatusCode::BAD_REQUEST, &reason),
        Err(AddError::Capacity) => admin_error(
            StatusCode::CONFLICT,
            &format!("at most {MAX_RULES} active fault rules are allowed"),
        ),
    }
}

async fn delete_rule(State(faults): State<Faults>, Path(id): Path<String>) -> Response {
    let Ok(parsed) = id.parse::<u64>() else {
        return admin_error(StatusCode::NOT_FOUND, "fault rule not found");
    };
    if faults.remove(parsed) {
        crate::wire::empty(StatusCode::NO_CONTENT)
    } else {
        admin_error(StatusCode::NOT_FOUND, "fault rule not found")
    }
}

async fn clear_rules(State(faults): State<Faults>) -> Response {
    faults.clear();
    crate::wire::empty(StatusCode::NO_CONTENT)
}

async fn inject(
    State((faults, service)): State<(Faults, Service)>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path();
    // Never fault the opt-in test-clock endpoint on the Blob listener.
    if path.starts_with("/_azuifer/") {
        return next.run(request).await;
    }
    let Some(action) = faults.take_match(service, request.method(), path) else {
        return next.run(request).await;
    };
    let head = *request.method() == Method::HEAD;
    let client_request_id = request
        .headers()
        .get("x-ms-client-request-id")
        .filter(|value| value.as_bytes().len() <= 1024)
        .cloned();
    if faults.wait_delay(action.delay_ms).await {
        return faults.render(
            service,
            head,
            client_request_id.as_ref(),
            &FaultSpec::shutdown(),
        );
    }
    if let Some(fault) = &action.fault {
        tracing::warn!(
            service = service.name(),
            rule_id = action.rule_id,
            status = fault.status.as_u16(),
            code = %fault.code,
            delay_ms = action.delay_ms,
            "injected fault"
        );
        return faults.render(service, head, client_request_id.as_ref(), fault);
    }
    tracing::info!(
        service = service.name(),
        rule_id = action.rule_id,
        delay_ms = action.delay_ms,
        "injected delay"
    );
    next.run(request).await
}

fn admin_error(status: StatusCode, message: &str) -> Response {
    json_response(status, serde_json::json!({ "error": message }), ADMIN_JSON)
}

fn insert_str(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name, value);
    }
}

fn parse_service(name: &str) -> Option<Service> {
    let lower = name.trim().to_ascii_lowercase();
    Service::ALL
        .into_iter()
        .find(|service| service.name() == lower)
}

fn default_code_and_message(status: StatusCode) -> (&'static str, &'static str) {
    match status.as_u16() {
        408 | 504 => (
            "OperationTimedOut",
            "The operation could not be completed within the permitted time.",
        ),
        429 | 503 => ("ServerBusy", "The server is busy."),
        500 => (
            "InternalError",
            "The server encountered an internal error. Please retry the request.",
        ),
        _ => (
            "InjectedFault",
            "A configured test fault was injected for this request.",
        ),
    }
}

fn validate_rule(input: NewRule) -> Result<Rule, String> {
    let service = match input.service {
        Some(raw) => Some(parse_service(&raw).ok_or_else(|| {
            format!("unknown service `{raw}`; expected one of blob, dfs, file, queue, table")
        })?),
        None => None,
    };
    let method = match input.method {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err("method must not be empty".to_owned());
            }
            let normalized = trimmed.to_ascii_uppercase();
            let parsed = Method::from_bytes(normalized.as_bytes())
                .map_err(|_| format!("invalid HTTP method `{raw}`"))?;
            Some(parsed)
        }
        None => None,
    };
    let path_prefix = match input.path_prefix {
        Some(prefix) => {
            if !prefix.starts_with('/') || prefix.len() > MAX_PATH_PREFIX_BYTES {
                return Err(format!(
                    "path_prefix must start with '/' and be at most {MAX_PATH_PREFIX_BYTES} bytes"
                ));
            }
            Some(prefix)
        }
        None => None,
    };
    if let Some(remaining) = input.remaining
        && remaining == 0
    {
        return Err("remaining must be at least 1".to_owned());
    }
    let delay_ms = input.delay_ms.unwrap_or(0);
    if delay_ms > MAX_DELAY_MS {
        return Err(format!("delay_ms must be at most {MAX_DELAY_MS}"));
    }
    let fault = match input.status {
        Some(raw_status) => {
            if !(400..=599).contains(&raw_status) {
                return Err("status must be an HTTP error code between 400 and 599".to_owned());
            }
            let status = StatusCode::from_u16(raw_status)
                .map_err(|_| format!("invalid HTTP status `{raw_status}`"))?;
            let (default_code, default_message) = default_code_and_message(status);
            let code = match input.error_code {
                Some(raw_code) => {
                    if raw_code.is_empty()
                        || raw_code.len() > MAX_ERROR_CODE_BYTES
                        || !raw_code.bytes().all(|byte| byte.is_ascii_alphanumeric())
                    {
                        return Err(format!(
                            "error_code must be 1..={MAX_ERROR_CODE_BYTES} ASCII alphanumeric characters"
                        ));
                    }
                    raw_code
                }
                None => default_code.to_owned(),
            };
            let message = match input.message {
                Some(raw_message) => {
                    if raw_message.is_empty() || raw_message.len() > MAX_MESSAGE_BYTES {
                        return Err(format!(
                            "message must be non-empty and at most {MAX_MESSAGE_BYTES} bytes"
                        ));
                    }
                    raw_message
                }
                None => default_message.to_owned(),
            };
            if let Some(seconds) = input.retry_after_secs
                && seconds > MAX_RETRY_AFTER_SECS
            {
                return Err(format!(
                    "retry_after_secs must be at most {MAX_RETRY_AFTER_SECS}"
                ));
            }
            Some(FaultSpec {
                status,
                code,
                message,
                retry_after_secs: input.retry_after_secs,
            })
        }
        None => {
            if input.error_code.is_some()
                || input.message.is_some()
                || input.retry_after_secs.is_some()
            {
                return Err(
                    "error_code, message, and retry_after_secs require status to be set".to_owned(),
                );
            }
            None
        }
    };
    if fault.is_none() && delay_ms == 0 {
        return Err("rule must set status and/or a positive delay_ms".to_owned());
    }
    Ok(Rule {
        id: 0,
        service,
        method,
        path_prefix,
        remaining: input.remaining,
        delay_ms,
        fault,
    })
}

#[cfg(test)]
mod tests {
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
}
