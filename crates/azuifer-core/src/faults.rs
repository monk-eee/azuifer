//! Opt-in deterministic fault injection on the admin listener (ADR-0042).
//!
//! Disabled by default. When `--fault-injection` is enabled (loopback only),
//! `/_admin/faults` manages bounded FIFO rules and one shared edge middleware
//! injects Azure-shaped errors and/or bounded latency across all five storage
//! surfaces.
//!
//! Rule storage, FIFO matching, hit-count expiry and checkpoint validation run on the
//! `azuniverse-faults` engine (ADR-0083). This module is the seam that keeps Azuifer's admin
//! contract: the five-service allowlist, HTTP-method parsing, error wording, resolved default
//! error codes, and the checkpoint shape. The engine's `percent` and `reset` options are not
//! exposed.

use crate::{
    clock::Clock,
    service::Service,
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
use azuniverse_faults::{self as engine, FaultsError, Outcome, RuleError, RuleSpec};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

/// Hard cap on artificial delay per request (30 seconds).
pub use azuniverse_faults::MAX_DELAY_MS;
/// Hard cap on simultaneously active fault rules to keep memory and matching bounded.
pub use azuniverse_faults::MAX_RULES;
/// Maximum JSON request body accepted by `POST /_admin/faults`.
const MAX_ADMIN_BODY_BYTES: usize = 64 * 1024;
const MAX_MESSAGE_BYTES: usize = 512;
/// Seed for the engine's probabilistic rules. Azuifer never sets `percent`, so no draw is made.
const ENGINE_SEED: u64 = 0;

const ADMIN_JSON: &str = "application/json";
const DFS_JSON: &str = "application/json;charset=utf-8";
const TABLE_JSON: &str = "application/json;odata=minimalmetadata;streaming=true;charset=utf-8";

/// Shared fault-injection state wired into the admin router and storage routers.
#[derive(Clone)]
pub struct Faults {
    inner: Arc<Inner>,
}

struct Inner {
    engine: engine::Faults,
    clock: Clock,
    version: HeaderValue,
    stop: CancellationToken,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct SavedRules {
    next_id: u64,
    rules: Vec<RuleView>,
}

#[derive(Clone, Debug)]
pub struct FaultSpec {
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
    #[serde(default, skip_serializing_if = "is_zero")]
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
    Engine(FaultsError),
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

fn view(saved: &engine::SavedRule) -> RuleView {
    let rule = &saved.rule;
    RuleView {
        id: saved.id.to_string(),
        service: rule.service.clone(),
        method: rule.method.clone(),
        path_prefix: rule.path_prefix.clone(),
        remaining: rule.remaining,
        status: rule.status,
        error_code: rule.error_code.clone(),
        message: rule.message.clone(),
        retry_after_secs: rule.retry_after_secs,
        delay_ms: rule.delay_ms,
    }
}

impl FaultSpec {
    pub fn new(status: StatusCode, code: &str, message: &str) -> Self {
        Self {
            status,
            code: code.to_owned(),
            message: message.to_owned(),
            retry_after_secs: None,
        }
    }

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
    pub fn snapshot(&self) -> SavedRules {
        let saved = self.saved();
        SavedRules {
            next_id: saved.next_id,
            rules: saved.rules.iter().map(view).collect(),
        }
    }

    pub fn restore(&self, saved: &SavedRules) -> anyhow::Result<()> {
        anyhow::ensure!(saved.rules.len() <= MAX_RULES, "too many saved fault rules");
        let mut rules = Vec::with_capacity(saved.rules.len());
        for r in &saved.rules {
            let rule = rule_spec(NewRule {
                service: r.service.clone(),
                method: r.method.clone(),
                path_prefix: r.path_prefix.clone(),
                remaining: r.remaining,
                status: r.status,
                error_code: r.error_code.clone(),
                message: r.message.clone(),
                retry_after_secs: r.retry_after_secs,
                delay_ms: Some(r.delay_ms),
            })
            .map_err(anyhow::Error::msg)?;
            rules.push(engine::SavedRule {
                id: r.id.parse()?,
                rule,
            });
        }
        self.inner
            .engine
            .restore(engine::SavedRules {
                next_id: saved.next_id,
                rng_state: ENGINE_SEED,
                rules,
            })
            .map_err(|error| match error {
                FaultsError::InvalidRule(rule) => anyhow::Error::msg(rule_message(rule)),
                FaultsError::InvalidSavedRuleId => anyhow::anyhow!("invalid saved fault rule ID"),
                other => anyhow::Error::new(other),
            })
    }

    pub fn new(clock: Clock, version: HeaderValue, stop: CancellationToken) -> Self {
        Self {
            inner: Arc::new(Inner {
                engine: engine::Faults::new(ENGINE_SEED),
                clock,
                version,
                stop,
            }),
        }
    }

    /// Wraps one storage service router with the shared fault-injection middleware.
    pub fn attach(&self, router: Router, service: Service) -> Router {
        router.layer(middleware::from_fn_with_state(
            (self.clone(), service),
            inject,
        ))
    }

    /// The engine's state. Its lock is poisoned only by a panic inside the engine, which has no
    /// panicking paths, so a poisoned engine reads as empty rather than failing the caller.
    fn saved(&self) -> engine::SavedRules {
        self.inner
            .engine
            .snapshot()
            .unwrap_or_else(|_| engine::SavedRules {
                next_id: 0,
                rng_state: ENGINE_SEED,
                rules: Vec::new(),
            })
    }

    fn add(&self, input: NewRule) -> Result<RuleView, AddError> {
        let rule = rule_spec(input).map_err(AddError::Invalid)?;
        let id = self
            .inner
            .engine
            .add(rule.clone())
            .map_err(|error| match error {
                FaultsError::InvalidRule(rule) => AddError::Invalid(rule_message(rule)),
                FaultsError::CapacityExceeded => AddError::Capacity,
                other => AddError::Engine(other),
            })?;
        Ok(view(&engine::SavedRule { id, rule }))
    }

    fn list(&self) -> Vec<RuleView> {
        self.saved().rules.iter().map(view).collect()
    }

    fn remove(&self, id: u64) -> bool {
        self.inner.engine.remove(id).unwrap_or(false)
    }

    pub fn clear(&self) {
        // Only a poisoned engine fails to clear; see `saved`.
        let _ = self.inner.engine.clear();
    }

    /// Finds the first matching rule in FIFO order and decrements/expires it atomically.
    fn take_match(&self, service: Service, method: &Method, path: &str) -> Option<MatchedAction> {
        let matched = self
            .inner
            .engine
            .take_match(service.name(), method.as_str(), path)
            .ok()??;
        let fault = match matched.action.outcome {
            Outcome::Respond(spec) => Some(FaultSpec {
                status: StatusCode::from_u16(spec.status)
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                code: spec.error_code,
                message: spec.message,
                retry_after_secs: spec.retry_after_secs,
            }),
            // Azuifer never sets `reset`, so only a delay-only rule reaches here.
            Outcome::Continue | Outcome::ResetConnection => None,
        };
        Some(MatchedAction {
            rule_id: matched.rule_id,
            delay_ms: matched.action.delay_ms,
            fault,
        })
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
        error_response(
            service,
            head,
            client_request_id,
            (&self.inner.version, self.inner.clock.now()),
            fault,
        )
    }
}

/// An Azure-shaped error for `service`: XML for Blob, Queue and Files, JSON for Data Lake
/// and Table, with the headers Azure sends. `stamp` is the response's API version and time.
pub fn error_response(
    service: Service,
    head: bool,
    client_request_id: Option<&HeaderValue>,
    stamp: (&HeaderValue, std::time::SystemTime),
    fault: &FaultSpec,
) -> Response {
    let (version, now) = stamp;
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
    headers.insert("x-ms-version", version.clone());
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

/// The fault-injection admin endpoints mounted at `/_admin/faults` when enabled.
pub fn router(faults: Faults) -> Router {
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
        Err(AddError::Engine(error)) => {
            admin_error(StatusCode::INTERNAL_SERVER_ERROR, &error.to_string())
        }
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
        crate::observability::record(crate::observability::FaultInjectedEvent {
            service: service.name(),
            rule_id: action.rule_id,
            status: u64::from(fault.status.as_u16()),
            code: fault.code.as_str(),
            delay_ms: action.delay_ms,
        });
        return faults.render(service, head, client_request_id.as_ref(), fault);
    }
    crate::observability::record(crate::observability::FaultDelayEvent {
        service: service.name(),
        rule_id: action.rule_id,
        delay_ms: action.delay_ms,
    });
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

/// The code and message Azure uses for an unnamed fault with this status.
fn default_code_and_message(status: u16) -> (&'static str, &'static str) {
    match status {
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

/// Maps an admin rule onto the engine's rule. Azuifer restricts `service` to its five
/// services, parses `method` as an HTTP method, and resolves the default code and message
/// so listings and checkpoints show them; the engine validates every remaining bound.
fn rule_spec(input: NewRule) -> Result<RuleSpec, String> {
    let service = match input.service {
        Some(raw) => Some(
            parse_service(&raw)
                .ok_or_else(|| {
                    format!(
                        "unknown service `{raw}`; expected one of blob, dfs, file, queue, table"
                    )
                })?
                .name()
                .to_owned(),
        ),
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
            Some(parsed.as_str().to_owned())
        }
        None => None,
    };
    let (error_code, message) = match input.status {
        Some(status) => {
            let (code, message) = default_code_and_message(status);
            (
                Some(input.error_code.unwrap_or_else(|| code.to_owned())),
                Some(input.message.unwrap_or_else(|| message.to_owned())),
            )
        }
        None => (input.error_code, input.message),
    };
    Ok(RuleSpec {
        service,
        method,
        path_prefix: input.path_prefix,
        remaining: input.remaining,
        percent: None,
        status: input.status,
        error_code,
        message,
        retry_after_secs: input.retry_after_secs,
        delay_ms: input.delay_ms.unwrap_or(0),
        reset: false,
    })
}

/// Azuifer's admin wording for an engine validation error.
fn rule_message(error: RuleError) -> String {
    match error {
        RuleError::InvalidStatus => {
            "status must be an HTTP error code between 400 and 599".to_owned()
        }
        RuleError::InvalidMessage => {
            format!("message must be non-empty and at most {MAX_MESSAGE_BYTES} bytes")
        }
        RuleError::ResponseFieldsRequireStatus => {
            "error_code, message, and retry_after_secs require status to be set".to_owned()
        }
        RuleError::MissingAction => "rule must set status and/or a positive delay_ms".to_owned(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests;
