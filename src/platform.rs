//! The shared services every listener is built from, wired with `fundle` (ADR-0078): the
//! configuration, the shared clock, the stop signal, the fault controller and the Blob/DFS
//! namespace store. `fundle` checks at compile time that each is built after what it needs and
//! that none is missing, instead of the order living in a long function body.

use crate::{
    config::{Config, Service},
    error::{AppError, FromAnyhow as _, Result},
};
use axum::http::HeaderValue;
use azuifer_blob::Store;
use azuifer_core::{
    clock::Clock,
    exec::{self, Semaphore},
    faults::Faults,
};
use ohno::IntoAppError as _;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// A failure while building the platform; `fundle`'s fallible setters need a `std::error::Error`.
#[ohno::error]
struct StartupError;

fn startup(error: AppError) -> StartupError {
    StartupError::caused_by(error.into_std_error())
}

/// How many Blob or DFS requests the namespace serves at once.
const ACTIVE_REQUESTS: usize = 16;

/// The Blob and DFS namespace store and its request permits; empty when neither service runs.
pub struct Namespace(pub(crate) Option<(Store, Arc<Semaphore>)>);

#[fundle::bundle]
pub(crate) struct Platform {
    config: Arc<Config>,
    clock: Clock,
    stop: CancellationToken,
    faults: Option<Faults>,
    namespace: Namespace,
}

impl Platform {
    /// Builds the platform: the store is opened, versioning applied and seed containers created.
    pub(crate) async fn start(config: Arc<Config>) -> Result<Self> {
        Ok(Self::builder()
            .config(|_| config.clone())
            .clock(|_| Clock::new())
            .stop(|_| CancellationToken::new())
            .faults_try(|x| faults(x.config(), x.clock(), x.stop()).map_err(startup))?
            .namespace_try_async(async move |x| {
                namespace(x.config().clone(), x.clock().clone())
                    .await
                    .map_err(startup)
            })
            .await?
            .build())
    }
}

fn faults(config: &Config, clock: &Clock, stop: &CancellationToken) -> Result<Option<Faults>> {
    if !config.fault_injection {
        return Ok(None);
    }
    let version = HeaderValue::from_str(config.api_version.as_str())
        .into_app_err("invalid API version header for fault injection")?;
    Ok(Some(Faults::new(clock.clone(), version, stop.clone())))
}

async fn namespace(config: Arc<Config>, clock: Clock) -> Result<Namespace> {
    if !config.services.contains(&Service::Blob) && !config.services.contains(&Service::Dfs) {
        return Ok(Namespace(None));
    }
    let location = config.location.clone();
    let memory_limit = config.memory_limit;
    let hns_accounts = config.hns_accounts.clone();
    let store = exec::spawn_blocking(move || {
        Store::open(location.as_deref(), memory_limit, clock, hns_accounts)
    })
    .await
    .into_app_err("storage initialization did not complete")?
    .app()?;
    store
        .enable_versioning(
            config
                .versioning_accounts
                .iter()
                .map(|account| account.as_str().to_owned())
                .collect(),
        )
        .await
        .map_err(|_| ohno::app_err!("could not apply the versioning settings"))?;
    crate::seed::seed_containers(&store, &config).await?;
    Ok(Namespace(Some((
        store,
        Arc::new(Semaphore::new(ACTIVE_REQUESTS)),
    ))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Options;

    fn config(services: &str, fault_injection: bool) -> Arc<Config> {
        let mut options = Options::default();
        options.services = Some(services.into());
        options.in_memory = Some(true);
        let mut config = Config::load_without_env_accounts(options).unwrap();
        config.fault_injection = fault_injection;
        Arc::new(config)
    }

    #[tokio::test]
    async fn the_namespace_store_exists_only_when_blob_or_dfs_runs() {
        let queue = Platform::start(config("queue", false)).await.unwrap();
        let none: &Namespace = queue.as_ref();
        assert!(none.0.is_none());
        let none: &Option<Faults> = queue.as_ref();
        assert!(none.is_none(), "fault injection is opt-in");

        let blob = Platform::start(config("blob", false)).await.unwrap();
        let some: &Namespace = blob.as_ref();
        assert!(some.0.is_some());
    }

    #[tokio::test]
    async fn fault_injection_shares_the_platform_clock_and_stop_signal() {
        let platform = Platform::start(config("queue", true)).await.unwrap();
        let faults: &Option<Faults> = platform.as_ref();
        assert!(faults.is_some());
        let stop: &CancellationToken = platform.as_ref();
        assert!(!stop.is_cancelled());
    }
}
