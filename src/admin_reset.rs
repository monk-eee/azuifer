//! Opt-in live state reset on the admin listener (`POST /_admin/reset`, ADR-0063).
//!
//! Disabled by default. When `--admin-reset` (`AZUIFER_ADMIN_RESET=true` or TOML
//! `admin_reset = true`) is set, `POST /_admin/reset` clears all running storage
//! services (or a selected subset via `?service=...`) without restarting Azuifer.

use crate::{
    config::{Config, Service},
    seed,
};
use axum::{
    Json, Router,
    extract::{RawQuery, State},
    http::StatusCode,
    response::{IntoResponse as _, Response},
    routing::post,
};
use azuifer_blob::store::{NamespaceReset, Store as NamespaceStore};
use azuifer_core::{clock::Clock, faults::Faults};
use azuifer_files::{self as files, FilesReset};
use azuifer_queue::{self as queue, QueueReset};
use azuifer_table::{self as table, TableReset};
use percent_encoding::percent_decode_str;
use serde::Serialize;
use std::{collections::BTreeSet, sync::Arc};

/// Handles to every running storage engine and opt-in test control.
#[derive(Clone)]
pub(crate) struct ResetHandles {
    pub(crate) config: Arc<Config>,
    pub(crate) running: BTreeSet<Service>,
    pub(crate) namespace: Option<NamespaceStore>,
    pub(crate) queue: Option<queue::Store>,
    pub(crate) table: Option<table::Store>,
    pub(crate) files: Option<files::Store>,
    pub(crate) faults: Option<Faults>,
    pub(crate) clock: Clock,
}

#[derive(Debug, Default, Serialize)]
struct ClearedCounts {
    #[serde(skip_serializing_if = "Option::is_none")]
    blob_dfs: Option<NamespaceReset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    queue: Option<QueueReset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    table: Option<TableReset>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<FilesReset>,
}

#[derive(Debug, Serialize)]
struct ResetResponse {
    status: &'static str,
    services: Vec<&'static str>,
    cleared: ClearedCounts,
    reseeded: bool,
    faults_cleared: bool,
    clock_reset: bool,
}

#[derive(Debug, Eq, PartialEq)]
struct ResetRequest {
    services: BTreeSet<Service>,
    reseed: bool,
    faults: bool,
    clock: bool,
}

/// Admin router exposing `POST /_admin/reset`. Mounted only when `config.admin_reset` is true.
pub(crate) fn router(handles: ResetHandles) -> Router {
    Router::new()
        .route("/_admin/reset", post(handle_reset))
        .with_state(handles)
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "error": message.into() }))).into_response()
}

fn parse_bool_param(name: &str, value: &str) -> Result<bool, String> {
    if value.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if value.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(format!(
            "invalid `{name}` value `{value}`; expected `true` or `false`"
        ))
    }
}

fn parse_service_name(name: &str) -> Result<Service, String> {
    Service::ALL
        .into_iter()
        .find(|service| service.name().eq_ignore_ascii_case(name))
        .ok_or_else(|| {
            format!("unknown service `{name}`; expected one of blob, dfs, queue, table, file")
        })
}

fn parse_query(
    raw: Option<&str>,
    running: &BTreeSet<Service>,
    faults_enabled: bool,
    clock_enabled: bool,
) -> Result<ResetRequest, String> {
    let mut selected = BTreeSet::new();
    let mut service_param_seen = false;
    let mut reseed: Option<bool> = None;
    let mut faults: Option<bool> = None;
    let mut clock: Option<bool> = None;

    if let Some(query) = raw
        && !query.is_empty()
    {
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode_str(raw_key)
                .decode_utf8()
                .map_err(|_| "query parameter name must be valid UTF-8".to_owned())?;
            let val = percent_decode_str(raw_val)
                .decode_utf8()
                .map_err(|_| format!("query parameter `{key}` must be valid UTF-8"))?;
            match key.as_ref() {
                "service" => {
                    service_param_seen = true;
                    let trimmed = val.trim();
                    if trimmed.is_empty() {
                        return Err(
                            "`service` query parameter must name at least one service".to_owned()
                        );
                    }
                    for token in trimmed.split(',') {
                        let name = token.trim();
                        if name.is_empty() {
                            return Err("`service` query parameter contains an empty service name"
                                .to_owned());
                        }
                        let service = parse_service_name(name)?;
                        if !running.contains(&service) {
                            return Err(format!(
                                "service `{}` is not running on this instance",
                                service.name()
                            ));
                        }
                        selected.insert(service);
                    }
                }
                "reseed" => {
                    if reseed.is_some() {
                        return Err("duplicate `reseed` query parameter".to_owned());
                    }
                    reseed = Some(parse_bool_param("reseed", val.trim())?);
                }
                "faults" => {
                    if faults.is_some() {
                        return Err("duplicate `faults` query parameter".to_owned());
                    }
                    faults = Some(parse_bool_param("faults", val.trim())?);
                }
                "clock" => {
                    if clock.is_some() {
                        return Err("duplicate `clock` query parameter".to_owned());
                    }
                    clock = Some(parse_bool_param("clock", val.trim())?);
                }
                other => {
                    return Err(format!(
                        "unknown query parameter `{other}`; expected `service`, `reseed`, `faults`, or `clock`"
                    ));
                }
            }
        }
    }

    let reset_faults = faults.unwrap_or(false);
    let reset_clock = clock.unwrap_or(false);
    if reset_faults && !faults_enabled {
        return Err("fault injection is not enabled on this instance".to_owned());
    }
    if reset_clock && !clock_enabled {
        return Err("test clock is not enabled on this instance".to_owned());
    }

    let mut services = if service_param_seen {
        selected
    } else {
        running.clone()
    };
    // Blob and DFS share one object identity and SQLite store (ADR-0003), so resetting
    // either resets both whenever both listeners are active.
    if services.contains(&Service::Blob) || services.contains(&Service::Dfs) {
        if running.contains(&Service::Blob) {
            services.insert(Service::Blob);
        }
        if running.contains(&Service::Dfs) {
            services.insert(Service::Dfs);
        }
    }

    Ok(ResetRequest {
        services,
        reseed: reseed.unwrap_or(false),
        faults: reset_faults,
        clock: reset_clock,
    })
}

async fn handle_reset(State(handles): State<ResetHandles>, RawQuery(raw): RawQuery) -> Response {
    let request = match parse_query(
        raw.as_deref(),
        &handles.running,
        handles.faults.is_some(),
        handles.config.test_clock,
    ) {
        Ok(request) => request,
        Err(message) => return json_error(StatusCode::BAD_REQUEST, message),
    };

    let mut cleared = ClearedCounts::default();

    // Fixture message visibility and expiry are relative to the clock after a reset.
    if request.clock && request.reseed {
        handles.clock.reset();
    }

    if request.services.contains(&Service::Blob) || request.services.contains(&Service::Dfs) {
        let Some(store) = &handles.namespace else {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "shared Blob/DFS store is not initialized",
            );
        };
        match store.reset().await {
            Ok(counts) => cleared.blob_dfs = Some(counts),
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to reset Blob/DFS store",
                );
            }
        }
        if request.reseed
            && let Err(error) = seed::seed_containers(store, &handles.config).await
        {
            azuifer_core::observability::record(
                azuifer_core::observability::AdminResetReseedFailedEvent {
                    service: "blob",
                    error: error.to_string(),
                },
            );
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to reseed Blob/DFS containers: {error}"),
            );
        }
    }

    if request.services.contains(&Service::Queue) {
        let Some(store) = &handles.queue else {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Queue store is not initialized",
            );
        };
        match store.reset().await {
            Ok(counts) => cleared.queue = Some(counts),
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to reset Queue store",
                );
            }
        }
        if request.reseed
            && let Err(error) = crate::seed::seed_queues(store, &handles.config).await
        {
            azuifer_core::observability::record(
                azuifer_core::observability::AdminResetReseedFailedEvent {
                    service: "queue",
                    error: error.to_string(),
                },
            );
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to reseed Queue store",
            );
        }
    }

    if request.services.contains(&Service::Table) {
        let Some(store) = &handles.table else {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Table store is not initialized",
            );
        };
        match store.reset().await {
            Ok(counts) => cleared.table = Some(counts),
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to reset Table store",
                );
            }
        }
        if request.reseed
            && let Err(error) =
                crate::seed::seed_tables(store, &handles.config, handles.clock.now()).await
        {
            azuifer_core::observability::record(
                azuifer_core::observability::AdminResetReseedFailedEvent {
                    service: "table",
                    error: error.to_string(),
                },
            );
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to reseed Table store",
            );
        }
    }

    if request.services.contains(&Service::File) {
        let Some(store) = &handles.files else {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "FileREST store is not initialized",
            );
        };
        match store.reset().await {
            Ok(counts) => cleared.file = Some(counts),
            Err(_) => {
                return json_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "failed to reset FileREST store",
                );
            }
        }
        if request.reseed
            && let Err(error) = crate::seed::seed_shares(store, &handles.config).await
        {
            azuifer_core::observability::record(
                azuifer_core::observability::AdminResetReseedFailedEvent {
                    service: "file",
                    error: error.to_string(),
                },
            );
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to reseed FileREST store: {error}"),
            );
        }
    }

    if request.faults
        && let Some(faults) = &handles.faults
    {
        faults.clear();
    }
    if request.clock && !request.reseed {
        handles.clock.reset();
    }
    let services: Vec<&'static str> = Service::ALL
        .into_iter()
        .filter(|service| request.services.contains(service))
        .map(Service::name)
        .collect();
    azuifer_core::observability::record(azuifer_core::observability::AdminResetCompletedEvent {
        services: services.join(","),
        reseeded: request.reseed,
        faults_cleared: request.faults,
        clock_reset: request.clock,
    });
    (
        StatusCode::OK,
        Json(ResetResponse {
            status: "ok",
            services,
            cleared,
            reseeded: request.reseed,
            faults_cleared: request.faults,
            clock_reset: request.clock,
        }),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_services() -> BTreeSet<Service> {
        Service::ALL.into_iter().collect()
    }

    #[test]
    fn parse_query_defaults_to_all_running_services() {
        let req = parse_query(None, &all_services(), false, false).unwrap();
        assert_eq!(req.services, all_services());
        assert!(!req.reseed);
        assert!(!req.faults);
        assert!(!req.clock);
    }

    #[test]
    fn parse_query_expands_shared_blob_dfs_namespace_and_supports_comma_and_repeated_params() {
        let req = parse_query(Some("service=blob"), &all_services(), false, false).unwrap();
        assert_eq!(req.services, BTreeSet::from([Service::Blob, Service::Dfs]));

        let req = parse_query(
            Some("service=queue,table&reseed=true&faults=true&clock=true"),
            &all_services(),
            true,
            true,
        )
        .unwrap();
        assert_eq!(
            req.services,
            BTreeSet::from([Service::Queue, Service::Table])
        );
        assert!(req.reseed);
        assert!(req.faults);
        assert!(req.clock);

        let blob_only = BTreeSet::from([Service::Blob]);
        let req = parse_query(Some("service=blob"), &blob_only, false, false).unwrap();
        assert_eq!(req.services, BTreeSet::from([Service::Blob]));
    }

    #[test]
    fn parse_query_rejects_unknown_unconfigured_or_malformed_parameters() {
        let all = all_services();
        for (query, faults, clock, expected) in [
            ("service=bogus", false, false, "unknown service"),
            ("service=", false, false, "at least one service"),
            ("service=blob,", false, false, "empty service name"),
            ("bogus=1", false, false, "unknown query parameter"),
            ("reseed=yes", false, false, "expected `true` or `false`"),
            (
                "reseed=true&reseed=false",
                false,
                false,
                "duplicate `reseed`",
            ),
            ("faults=maybe", true, false, "expected `true` or `false`"),
            ("clock=1", false, true, "expected `true` or `false`"),
            (
                "faults=true",
                false,
                false,
                "fault injection is not enabled",
            ),
            ("clock=true", false, false, "test clock is not enabled"),
            (
                "faults=true&faults=false",
                true,
                false,
                "duplicate `faults`",
            ),
            ("clock=true&clock=false", false, true, "duplicate `clock`"),
        ] {
            let err = parse_query(Some(query), &all, faults, clock).unwrap_err();
            assert!(err.contains(expected), "{query}: {err}");
        }

        let blob_only = BTreeSet::from([Service::Blob]);
        let err = parse_query(Some("service=queue"), &blob_only, false, false).unwrap_err();
        assert!(err.contains("not running"), "{err}");
    }

    #[tokio::test]
    async fn a_running_service_without_its_store_answers_500_naming_the_store() {
        let config = Config::load_without_env_accounts(crate::config::Options::default()).unwrap();
        let handles = ResetHandles {
            config: Arc::new(config),
            running: all_services(),
            namespace: None,
            queue: None,
            table: None,
            files: None,
            faults: None,
            clock: Clock::new(),
        };
        for (service, message) in [
            ("blob", "shared Blob/DFS store is not initialized"),
            ("dfs", "shared Blob/DFS store is not initialized"),
            ("queue", "Queue store is not initialized"),
            ("table", "Table store is not initialized"),
            ("file", "FileREST store is not initialized"),
        ] {
            let response = handle_reset(
                State(handles.clone()),
                RawQuery(Some(format!("service={service}"))),
            )
            .await;
            assert_eq!(
                response.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{service}"
            );
            let body = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["error"], message, "{service}");
        }
        let response =
            handle_reset(State(handles), RawQuery(Some("reseed=maybe".to_owned()))).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}
