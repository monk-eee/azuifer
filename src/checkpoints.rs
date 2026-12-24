//! Instance-wide local test checkpoints (ADR-0072).

mod catalog;
pub(crate) mod image;

use crate::{admin_reset::ResetHandles, config::Config};
use axum::{
    Json, Router,
    extract::{Path, Query, Request, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use catalog::Catalog;
pub(crate) use catalog::owned_directory;

/// The newest schema each service store reads, for the checks that inspect store directories.
pub(crate) fn schema_versions() -> crate::store_guard::SchemaVersions {
    crate::store_guard::SchemaVersions {
        files: azuifer_files::SCHEMA_VERSION,
        queue: azuifer_queue::SCHEMA_VERSION,
        table: azuifer_table::SCHEMA_VERSION,
    }
}
use serde::{Deserialize, Serialize};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::sync::RwLock;

/// Read admission for normal requests; an exclusive owner performs one checkpoint operation.
#[derive(Clone)]
pub(crate) struct Gate(Arc<RwLock<bool>>);

impl Gate {
    pub(crate) fn attach(&self, router: Router) -> Router {
        router.layer(middleware::from_fn_with_state(self.clone(), admit))
    }
}

async fn admit(State(gate): State<Gate>, req: Request, next: Next) -> Response {
    let guard = gate.0.read_owned().await;
    if !*guard {
        return ApiError::Offline.into_response();
    }
    // Dropping the request future cannot cancel a spawn_blocking database transaction.
    // Keep ownership of admission through the end of the actual handler instead.
    match azuifer_core::exec::spawn(async move {
        let _admission = guard;
        next.run(req).await
    })
    .await
    {
        Ok(response) => response,
        Err(e) => ApiError::Internal(e.into()).into_response(),
    }
}

pub(crate) struct Setup {
    pub gate: Gate,
    catalog: Catalog,
}

impl Setup {
    pub(crate) async fn open(config: &Config) -> crate::error::Result<Option<Self>> {
        let enabled = config.admin_checkpoints;
        let max = config.max_checkpoints;
        let location = config.location.clone();
        if !enabled && location.is_none() {
            return Ok(None);
        }
        let catalog = azuifer_core::exec::spawn_blocking(move || {
            Catalog::open(location.as_deref(), enabled, max)
        })
        .await??;
        Ok(enabled.then(|| Self {
            gate: Gate(Arc::new(RwLock::new(true))),
            catalog,
        }))
    }

    pub(crate) fn router(self, handles: ResetHandles) -> Router {
        Router::new()
            .route("/_admin/checkpoints", get(list))
            .route("/_admin/checkpoints/{name}", post(create).delete(delete))
            .route("/_admin/checkpoints/{name}/restore", post(restore))
            .with_state(Admin {
                gate: self.gate,
                catalog: Arc::new(Mutex::new(self.catalog)),
                handles,
            })
    }
}

#[derive(Clone)]
struct Admin {
    gate: Gate,
    catalog: Arc<Mutex<Catalog>>,
    handles: ResetHandles,
}

enum ApiError {
    Invalid(&'static str),
    Conflict(&'static str),
    Missing,
    Offline,
    Internal(ohno::AppError),
}

impl From<ohno::AppError> for ApiError {
    fn from(error: ohno::AppError) -> Self {
        Self::Internal(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (code, message) = match self {
            Self::Invalid(m) => (StatusCode::BAD_REQUEST, m),
            Self::Missing => (StatusCode::NOT_FOUND, "checkpoint not found"),
            Self::Conflict(m) => (StatusCode::CONFLICT, m),
            Self::Offline => (
                StatusCode::SERVICE_UNAVAILABLE,
                "checkpoint recovery required; restart the instance",
            ),
            Self::Internal(error) => {
                azuifer_core::observability::record(
                    azuifer_core::observability::CheckpointFailedEvent {
                        error: format!("{error:#}"),
                    },
                );
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "checkpoint operation failed",
                )
            }
        };
        (code, Json(serde_json::json!({"error":message}))).into_response()
    }
}

fn valid_name(name: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=64).contains(&name.len())
        && name.bytes().next().is_some_and(allowed)
        && name.bytes().all(|b| allowed(b) || matches!(b, b'-' | b'_'))
}

fn name(value: String) -> Result<String, ApiError> {
    if valid_name(&value) {
        Ok(value)
    } else {
        Err(ApiError::Invalid("invalid checkpoint name"))
    }
}

#[cfg(test)]
pub(crate) fn fuzz_name(value: &str) -> bool {
    name(value.to_owned()).is_ok()
}

#[cfg(test)]
pub(crate) fn fuzz_manifest(input: &[u8], root: &std::path::Path) -> bool {
    std::fs::write(root.join("state.json"), input).expect("write synthetic checkpoint manifest");
    image::Image::open(root.to_owned()).is_ok()
}

impl Admin {
    async fn run<T: Send + 'static>(
        self,
        op: impl FnOnce(&mut Catalog, &ResetHandles, &mut bool) -> Result<T, ApiError> + Send + 'static,
    ) -> Result<T, ApiError> {
        let mut guard = self.gate.0.write_owned().await;
        if !*guard {
            return Err(ApiError::Offline);
        }
        // All of it here, because nobody waits for the result once the client has gone.
        azuifer_core::exec::spawn_blocking(move || {
            let mut catalog = self.catalog.lock().unwrap_or_else(PoisonError::into_inner);
            let result = catch_unwind(AssertUnwindSafe(|| {
                op(&mut catalog, &self.handles, &mut guard)
            }));
            *guard &= catalog.synced();
            result.unwrap_or_else(|_| {
                if !*guard {
                    // Every request would be refused from here on.
                    azuifer_core::recover::stop(
                        "a checkpoint operation panicked halfway, so the stored data can't be trusted"
                            .to_owned(),
                    );
                }
                Err(ohno::app_err!("the checkpoint operation panicked").into())
            })
        })
        .await
        .map_err(|e| ApiError::Internal(e.into()))?
    }
}

#[derive(Serialize)]
struct Entry {
    name: String,
    #[serde(flatten)]
    summary: image::Summary,
    restorable: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct CreateOptions {
    overwrite: bool,
}

async fn list(State(admin): State<Admin>) -> Result<Json<serde_json::Value>, ApiError> {
    admin
        .run(|catalog, _, _| {
            let entries: Vec<_> = catalog
                .list()
                .map(|(n, s, restorable)| Entry {
                    name: n.to_owned(),
                    summary: s.clone(),
                    restorable,
                })
                .collect();
            Ok(Json(serde_json::json!({"checkpoints":entries})))
        })
        .await
}

async fn create(
    State(admin): State<Admin>,
    Path(n): Path<String>,
    options: Result<Query<CreateOptions>, axum::extract::rejection::QueryRejection>,
) -> Result<(StatusCode, Json<Entry>), ApiError> {
    let name = name(n)?;
    let Query(options) = options
        .map_err(|_| ApiError::Invalid("expected only overwrite=true or overwrite=false"))?;
    admin
        .run(move |catalog, h, _| {
            let summary = catalog.create(h, name.clone(), options.overwrite)?;
            let entry = Entry {
                name,
                summary,
                restorable: true,
            };
            Ok((StatusCode::CREATED, Json(entry)))
        })
        .await
}

async fn restore(
    State(admin): State<Admin>,
    Path(n): Path<String>,
) -> Result<StatusCode, ApiError> {
    let name = name(n)?;
    admin
        .run(move |catalog, h, healthy| {
            catalog.restore(h, &name, healthy)?;
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

async fn delete(State(admin): State<Admin>, Path(n): Path<String>) -> Result<StatusCode, ApiError> {
    let name = name(n)?;
    admin
        .run(move |catalog, _, _| {
            catalog.delete(&name)?;
            Ok(StatusCode::NO_CONTENT)
        })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Options;

    fn admin() -> Admin {
        let config = Config::load_without_env_accounts(Options::default()).unwrap();
        Admin {
            gate: Gate(Arc::new(RwLock::new(true))),
            catalog: Arc::new(Mutex::new(Catalog::open(None, true, 4).unwrap())),
            handles: ResetHandles {
                config: Arc::new(config),
                running: Default::default(),
                namespace: None,
                queue: None,
                table: None,
                files: None,
                faults: None,
                clock: azuifer_core::clock::Clock::new(),
            },
        }
    }

    #[test]
    fn a_panic_that_changed_nothing_leaves_checkpoints_working() {
        let listed = crate::boot::block_on(false, || async {
            let admin = admin();
            let failed = admin.clone().run::<()>(|_, _, _| panic!("harmless")).await;
            assert!(matches!(failed, Err(ApiError::Internal(_))));
            let listed = admin.run(|catalog, _, _| Ok(catalog.list().count())).await;
            listed.ok()
        });
        assert_eq!(listed.unwrap(), Some(0));
    }

    #[test]
    fn a_panic_halfway_through_a_restore_stops_the_process() {
        let outcome = crate::boot::block_on(false, || async {
            let failed = admin()
                .run::<()>(|_, _, healthy| {
                    *healthy = false;
                    panic!("halfway")
                })
                .await;
            assert!(matches!(failed, Err(ApiError::Internal(_))));
            std::future::pending::<()>().await;
        });
        // `run` prints this error and exits with a failure.
        let error = format!("{:#}", crate::error::to_anyhow(outcome.unwrap_err()));
        assert!(error.contains("the runtime stopped"), "{error}");
    }

    #[test]
    fn that_also_happens_when_the_client_has_gone() {
        let outcome = crate::boot::block_on(false, || async {
            let (started, running) = tokio::sync::oneshot::channel();
            let (release, released) = std::sync::mpsc::channel::<()>();
            let restore = admin().run::<()>(move |_, _, healthy| {
                *healthy = false;
                let _ = started.send(());
                let _ = released.recv();
                panic!("halfway")
            });
            tokio::select! {
                _ = restore => panic!("the restore ended early"),
                started = running => started.unwrap(),
            }
            // The request is dropped now, as when its connection closes.
            release.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        let error = format!("{:#}", crate::error::to_anyhow(outcome.unwrap_err()));
        assert!(error.contains("the runtime stopped"), "{error}");
    }

    #[test]
    fn a_store_that_cannot_be_rolled_back_stops_the_process() {
        use azuifer_core::{recover::Guarded, runtime_metrics};

        struct Broken;
        impl Guarded for Broken {
            fn roll_back(&self) -> rusqlite::Result<()> {
                Err(rusqlite::Error::InvalidQuery)
            }
        }
        let store = Arc::new(Mutex::new(Broken));
        let used = store.clone();
        let outcome = crate::boot::block_on(false, move || async move {
            let lock = |store: Arc<Mutex<Broken>>, panics: bool| {
                azuifer_core::exec::spawn_blocking(move || {
                    let _guard = runtime_metrics::lock(
                        runtime_metrics::Store::Queue,
                        &store,
                        runtime_metrics::Access::Read,
                    );
                    assert!(!panics, "in the middle of an operation");
                })
            };
            assert!(lock(store.clone(), true).await.is_err());
            // Nobody may use the connection again.
            assert!(lock(store, false).await.is_err());
            std::future::pending::<()>().await;
        });
        assert!(used.is_poisoned());
        let error = format!("{:#}", crate::error::to_anyhow(outcome.unwrap_err()));
        assert!(error.contains("the runtime stopped"), "{error}");
    }
}
