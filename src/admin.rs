//! The admin listener: health, readiness, instance status, and optional Prometheus metrics.

use crate::{config::Config, health::HealthRegistry, telemetry::Telemetry};
use axum::{
    Json, Router,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::get,
};
use azuifer_blob::store::{ContainerImmutabilityPolicy, ContainerPolicyError, Store};
use azuifer_core::compat;
use azuifer_core::{
    domain::{AccountName, ContainerKey, ContainerName},
    metrics::Metrics,
};
use ohno::IntoAppError as _;
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Instant};

const PROMETHEUS_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct ServiceStatus {
    pub(crate) name: String,
    pub(crate) url: String,
}

/// What one configured account is, never its keys (ADR-0043).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct AccountStatus {
    pub(crate) name: String,
    pub(crate) hns: bool,
    pub(crate) versioning: bool,
    /// The running services that answer for the account.
    pub(crate) services: Vec<String>,
}

/// The JSON served at `GET /status` and read by `azuifer status`.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct Status {
    pub(crate) version: String,
    pub(crate) uptime_seconds: u64,
    /// `in-memory` or `persistent`.
    pub(crate) storage: String,
    pub(crate) location: Option<String>,
    pub(crate) services: Vec<ServiceStatus>,
    pub(crate) admin_url: String,
    pub(crate) prometheus: bool,
    pub(crate) otlp: bool,
    /// Whether opt-in admin fault injection is enabled (ADR-0042).
    #[serde(default)]
    pub(crate) fault_injection: bool,
    /// Whether opt-in live state reset (`POST /_admin/reset`) is enabled (ADR-0063).
    #[serde(default)]
    pub(crate) admin_reset: bool,
    #[serde(default)]
    pub(crate) admin_checkpoints: bool,
    #[serde(default)]
    pub(crate) max_checkpoints: usize,
    /// How many recent requests `GET /_admin/requests` keeps; 0 when it is off (ADR-0070).
    #[serde(default)]
    pub(crate) request_log_size: usize,
    /// The compatibility mode and the names it ignores (ADR-0038). Absent from an instance
    /// that predates the mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) compatibility: Option<compat::Report>,
    /// The configured accounts and what each enables, by name. Absent from an older instance.
    #[serde(default)]
    pub(crate) accounts: Vec<AccountStatus>,
}

#[derive(Clone)]
pub(crate) struct Admin {
    pub(crate) started: Instant,
    pub(crate) status: Arc<Status>,
    pub(crate) metrics: Option<Arc<Metrics>>,
    pub(crate) health: HealthRegistry,
}

impl Admin {
    pub(crate) fn new(
        config: &Config,
        services: Vec<ServiceStatus>,
        admin_url: String,
        telemetry: &Telemetry,
    ) -> crate::error::Result<Self> {
        let health = HealthRegistry::new();
        health.register_bound("admin");
        for service in &config.services {
            health.register_bound(service.name());
        }
        let location = config
            .location
            .as_ref()
            .map(std::path::absolute)
            .transpose()
            .into_app_err("could not resolve the data directory for admin status")?;
        Ok(Self {
            started: Instant::now(),
            status: Arc::new(Status {
                version: env!("CARGO_PKG_VERSION").to_owned(),
                uptime_seconds: 0,
                storage: if config.location.is_some() {
                    "persistent"
                } else {
                    "in-memory"
                }
                .to_owned(),
                location: location.map(|path| path.display().to_string()),
                services,
                admin_url,
                prometheus: config.telemetry.prometheus,
                otlp: telemetry.otlp_enabled(),
                fault_injection: config.fault_injection,
                admin_reset: config.admin_reset,
                admin_checkpoints: config.admin_checkpoints,
                max_checkpoints: config.max_checkpoints,
                request_log_size: config.request_log_size,
                compatibility: Some(config.compat.report()),
                accounts: account_statuses(config),
            }),
            metrics: telemetry.prometheus(),
            health,
        })
    }
}

fn account_statuses(config: &Config) -> Vec<AccountStatus> {
    let mut accounts: Vec<AccountStatus> = config
        .accounts
        .keys()
        .map(|account| AccountStatus {
            name: account.as_str().to_owned(),
            hns: config.hns_accounts.contains(account),
            versioning: config.versioning_accounts.contains(account),
            services: config
                .account_capabilities(account)
                .into_iter()
                .map(|service| service.name().to_owned())
                .collect(),
        })
        .collect();
    accounts.sort_by(|a, b| a.name.cmp(&b.name));
    accounts
}

pub(crate) fn router(admin: Admin) -> Router {
    let router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/status", get(status));
    let router = if admin.metrics.is_some() {
        router.route("/metrics", get(metrics))
    } else {
        router
    };
    router.with_state(admin)
}

async fn healthz(State(admin): State<Admin>) -> Response {
    if admin.health.liveness().status.is_serving() {
        (StatusCode::OK, "ok\n").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unhealthy\n").into_response()
    }
}

async fn readyz(State(admin): State<Admin>) -> Response {
    if admin.health.readiness().status.is_serving() {
        (StatusCode::OK, "ready\n").into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "not ready\n").into_response()
    }
}

async fn status(State(admin): State<Admin>) -> Json<Status> {
    Json(Status {
        uptime_seconds: admin.started.elapsed().as_secs(),
        ..(*admin.status).clone()
    })
}

async fn metrics(State(admin): State<Admin>) -> Response {
    let uptime = admin.started.elapsed();
    // Rendering samples the stores, which can wait for their metadata locks.
    let body = match admin.metrics.clone() {
        Some(metrics) => azuifer_core::exec::spawn_blocking(move || metrics.render(uptime))
            .await
            .unwrap_or_default(),
        None => String::new(),
    };
    (
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static(PROMETHEUS_TYPE),
        )],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct ContainerPolicyPayload {
    retention_days: u32,
    #[serde(default)]
    locked: bool,
}

/// Loopback-only control-plane endpoints for container-level time-based immutability policies (ADR-0060).
pub(crate) fn immutability_router(store: Store) -> Router {
    Router::new()
        .route(
            "/_admin/containers/{account}/{container}/immutability-policy",
            get(get_immutability_policy)
                .put(put_immutability_policy)
                .delete(delete_immutability_policy),
        )
        .with_state(store)
}

fn parse_container_key(
    account: &str,
    container: &str,
) -> std::result::Result<ContainerKey, (StatusCode, &'static str)> {
    let account = AccountName::parse(account)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid account name"))?;
    let name = ContainerName::parse(container)
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid container name"))?;
    Ok(ContainerKey { account, name })
}

fn if_match_header(
    headers: &HeaderMap,
) -> std::result::Result<Option<String>, (StatusCode, &'static str)> {
    let Some(value) = headers.get(header::IF_MATCH) else {
        return Ok(None);
    };
    let text = value
        .to_str()
        .map_err(|_| (StatusCode::BAD_REQUEST, "invalid If-Match header"))?;
    Ok(Some(text.trim().to_owned()))
}

/// A refused request body in the endpoint's own JSON error shape, not axum's plain text.
fn body_error(rejection: &JsonRejection) -> (StatusCode, &'static str) {
    let message = match rejection {
        JsonRejection::MissingJsonContentType(_) => "request body must be application/json",
        JsonRejection::JsonSyntaxError(_) => "request body is not valid JSON",
        JsonRejection::JsonDataError(_) => {
            "request body must be a JSON object with retention_days and an optional locked"
        }
        _ => "request body could not be read",
    };
    (rejection.status(), message)
}

fn json_error((status, message): (StatusCode, &'static str)) -> Response {
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

fn policy_response(policy: ContainerImmutabilityPolicy) -> Response {
    let mut response = (StatusCode::OK, Json(&policy)).into_response();
    if let Ok(etag) = HeaderValue::from_str(&policy.etag) {
        response.headers_mut().insert(header::ETAG, etag);
    }
    response
}

fn policy_error(error: ContainerPolicyError) -> Response {
    let (status, message) = match error {
        ContainerPolicyError::NotFound => (
            StatusCode::NOT_FOUND,
            "container or immutability policy not found",
        ),
        ContainerPolicyError::InvalidRetentionDays => (
            StatusCode::BAD_REQUEST,
            "retention_days must be between 1 and 146000",
        ),
        ContainerPolicyError::Locked => (
            StatusCode::CONFLICT,
            "locked container immutability policy cannot be shortened, unlocked, or deleted",
        ),
        ContainerPolicyError::PreconditionFailed => (
            StatusCode::PRECONDITION_FAILED,
            "If-Match ETag did not match the current immutability policy",
        ),
        ContainerPolicyError::Storage(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update container immutability policy",
        ),
    };
    (status, Json(serde_json::json!({ "error": message }))).into_response()
}

async fn get_immutability_policy(
    State(store): State<Store>,
    Path((account, container)): Path<(String, String)>,
) -> Response {
    let key = match parse_container_key(&account, &container) {
        Ok(key) => key,
        Err(error) => return json_error(error),
    };
    match store.get_container_immutability_policy(key).await {
        Ok(policy) => policy_response(policy),
        Err(error) => policy_error(error),
    }
}

async fn put_immutability_policy(
    State(store): State<Store>,
    Path((account, container)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<ContainerPolicyPayload>, JsonRejection>,
) -> Response {
    let Json(payload) = match payload {
        Ok(payload) => payload,
        Err(rejection) => return json_error(body_error(&rejection)),
    };
    let key = match parse_container_key(&account, &container) {
        Ok(key) => key,
        Err(error) => return json_error(error),
    };
    let if_match = match if_match_header(&headers) {
        Ok(value) => value,
        Err(error) => return json_error(error),
    };
    match store
        .set_container_immutability_policy(key, payload.retention_days, payload.locked, if_match)
        .await
    {
        Ok(policy) => policy_response(policy),
        Err(error) => policy_error(error),
    }
}

async fn delete_immutability_policy(
    State(store): State<Store>,
    Path((account, container)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let key = match parse_container_key(&account, &container) {
        Ok(key) => key,
        Err(error) => return json_error(error),
    };
    let if_match = match if_match_header(&headers) {
        Ok(value) => value,
        Err(error) => return json_error(error),
    };
    match store
        .delete_container_immutability_policy(key, if_match)
        .await
    {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({ "deleted": true }))).into_response(),
        Err(error) => policy_error(error),
    }
}
