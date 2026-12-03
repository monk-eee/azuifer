use crate::{
    account_guard,
    config::{Config, Service},
};
use crate::{
    admin::{self, Admin, ServiceStatus},
    admin_reset::{self, ResetHandles},
    telemetry::{self, Telemetry},
};
use anyhow::Context as _;
use axum::{Router, http::HeaderValue};
use azuifer_blob::{App, Store, blob, dfs};
use azuifer_core::{
    clock::{self, Clock},
    faults::{self, Faults},
    oauth,
    tls::{self, TlsListener},
};
use azuifer_files as files;
use azuifer_queue as queue;
use azuifer_table as table;
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_util::sync::CancellationToken;
pub async fn serve(config: Config, shutdown_on_stdin_eof: bool) -> anyhow::Result<()> {
    serve_until(
        config,
        wait_for_shutdown(shutdown_on_stdin_eof),
        |name, value| println!("{name}={value}"),
    )
    .await
}

/// Runs the configured services until `shutdown` completes, reporting each listener and the
/// generated certificate through `announce` as `(name, value)`.
pub(crate) async fn serve_until(
    config: Config,
    shutdown: impl std::future::Future<Output = std::io::Result<()>>,
    announce: impl Fn(&str, &str),
) -> anyhow::Result<()> {
    let config = Arc::new(config);
    // Recover an interrupted persistent restore before opening, sweeping or seeding any store.
    let checkpoints = crate::checkpoints::Setup::open(&config).await?;
    if checkpoints.is_some() && !config.admin.ip().is_loopback() {
        tracing::warn!(admin = %config.admin, "admin checkpoints enabled on a non-loopback listener; publish the admin port on loopback only");
    }
    let telemetry = Telemetry::start(&config)?;
    if config.dev_key_on_non_loopback {
        tracing::warn!(
            account = "devstoreaccount1",
            "serving the well-known public development Shared Key on a non-loopback interface; use only inside an isolated container or private development network"
        );
    }
    if config.admin_reset && !config.admin.ip().is_loopback() {
        tracing::warn!(
            admin = %config.admin,
            "opt-in POST /_admin/reset is enabled on a non-loopback admin listener; publish the admin port on 127.0.0.1 only"
        );
    }
    if config.request_log_size > 0 && !config.admin.ip().is_loopback() {
        tracing::warn!(
            admin = %config.admin,
            "the request inspector at GET /_admin/requests is enabled on a non-loopback admin listener; it shows request paths and client IDs, so publish the admin port on 127.0.0.1 only"
        );
    }
    config
        .oauth
        .load_keys()
        .await
        .context("could not load the JWKS for --oauth jwks")?;
    // Held until shutdown: an in-memory run keeps its generated certificate in a temporary directory.
    let tls = match &config.tls {
        Some(settings) => Some(tls::prepare(settings, config.location.as_deref()).await?),
        None => None,
    };
    if let Some(certificate) = tls.as_ref().and_then(|tls| tls.generated.as_ref()) {
        tracing::info!(certificate = %certificate.display(), "using the generated development certificate");
        announce("tls_cert", &certificate.display().to_string());
    }
    let admin = TcpListener::bind(config.admin)
        .await
        .context("could not bind the admin listener")?;
    let admin_address = admin.local_addr()?;
    if config.external_copy_sources.is_enabled() {
        tracing::info!("copies from allowlisted external hosts are enabled");
    }
    let clock = Clock::new();
    let namespace =
        if config.services.contains(&Service::Blob) || config.services.contains(&Service::Dfs) {
            let location = config.location.clone();
            let memory_limit = config.memory_limit;
            let store_clock = clock.clone();
            let hns_accounts = config.hns_accounts.clone();
            let store = azuifer_core::exec::spawn_blocking(move || {
                Store::open(location.as_deref(), memory_limit, store_clock, hns_accounts)
            })
            .await
            .context("storage initialization did not complete")??;
            store
                .enable_versioning(
                    config
                        .versioning_accounts
                        .iter()
                        .map(|account| account.as_str().to_owned())
                        .collect(),
                )
                .await
                .map_err(|_| anyhow::anyhow!("could not apply the versioning settings"))?;
            crate::seed::seed_containers(&store, &config).await?;
            Some((store, Arc::new(Semaphore::new(16))))
        } else {
            None
        };
    let stop = CancellationToken::new();
    let faults = if config.fault_injection {
        let version = HeaderValue::from_str(config.api_version.as_str())
            .context("invalid API version header for fault injection")?;
        Some(Faults::new(clock.clone(), version, stop.clone()))
    } else {
        None
    };
    let mut services = Vec::new();
    let mut bound = Vec::new();
    let mut queue_store = None;
    let mut table_store = None;
    let mut files_store = None;
    for service in Service::ALL {
        if !config.services.contains(&service) {
            continue;
        }
        let requested = match service {
            Service::Blob => config.blob,
            Service::Queue => config.queue,
            Service::Table => config.table,
            Service::Dfs => config.dfs,
            Service::File => config.file,
        };
        let listener = TcpListener::bind(requested)
            .await
            .with_context(|| format!("could not bind the {} listener", service.name()))?;
        let address = listener.local_addr()?;
        let router = match service {
            Service::Blob | Service::Dfs => {
                let (store, permits) = namespace
                    .as_ref()
                    .context("shared namespace store was not started")?;
                if service == Service::Blob {
                    blob_router(
                        config.clone(),
                        address,
                        store.clone(),
                        permits.clone(),
                        clock.clone(),
                    )?
                } else {
                    let blob = App::new(
                        config.blob_config(),
                        address,
                        store.clone(),
                        permits.clone(),
                        clock.clone(),
                    )?;
                    dfs::router(
                        config.blob_config(),
                        store.clone(),
                        permits.clone(),
                        clock.clone(),
                        blob,
                    )?
                }
            }
            Service::Queue => {
                let store = queue::open_store(config.location.clone(), clock.clone()).await?;
                crate::seed::seed_queues(&store, &config).await?;
                queue_store = Some(store.clone());
                queue::router_with_store(config.service_runtime(), address, clock.clone(), store)?
            }
            Service::Table => {
                let store = table::open_store(config.location.clone()).await?;
                crate::seed::seed_tables(&store, &config, clock.now()).await?;
                table_store = Some(store.clone());
                table::router_with_store(config.service_runtime(), address, clock.clone(), store)
            }
            Service::File => {
                let store = files::open_store(
                    config.location.clone(),
                    config.memory_limit,
                    config.share_retention_days,
                    clock.clone(),
                )
                .await?;
                crate::seed::seed_shares(&store, &config).await?;
                files_store = Some(store.clone());
                files::router_with_store(config.service_runtime(), address, clock.clone(), store)?
            }
        };
        let router = match &faults {
            Some(faults) => faults.attach(router, service),
            None => router,
        };
        let router = account_guard::attach(&config, router, service);
        let router = router.layer(axum::middleware::from_fn(
            azuifer_core::wire::drain_unread_body,
        ));
        let router = telemetry::instrument(router, &telemetry, service);
        tracing::info!(service = service.name(), %address, "listening");
        announce(
            &format!("{}_url", service.name()),
            &format!("{}://{address}", config.scheme()),
        );
        bound.push(ServiceStatus {
            name: service.name().to_owned(),
            url: format!("{}://{address}", config.scheme()),
        });
        let acceptor = tls.as_ref().map(|tls| tls.acceptor.clone());
        let router = router.layer(axum::middleware::map_response(oauth::add_challenge));
        let router = if let Some(cp) = &checkpoints {
            cp.gate.attach(router)
        } else {
            router
        };
        services.push((listener, router, acceptor));
    }
    let request_log = telemetry.request_log();
    let mut admin_router = admin::router(Admin::new(
        &config,
        bound,
        format!("http://{admin_address}"),
        &telemetry,
    )?);
    if config.test_clock {
        admin_router = admin_router.merge(clock::router(clock.clone()));
    }
    if let Some(faults) = faults.clone() {
        admin_router = admin_router.merge(faults::router(faults));
    }
    if let Some((store, _)) = &namespace {
        admin_router = admin_router.merge(admin::immutability_router(store.clone()));
    }
    if let Some(log) = request_log {
        admin_router = admin_router.merge(crate::request_log::router(log));
    }
    if config.admin_reset || checkpoints.is_some() {
        let handles = ResetHandles {
            config: config.clone(),
            running: config.services.clone(),
            namespace: namespace.as_ref().map(|(store, _)| store.clone()),
            queue: queue_store,
            table: table_store,
            files: files_store,
            faults,
            clock: clock.clone(),
        };
        if config.admin_reset {
            admin_router = admin_router.merge(admin_reset::router(handles.clone()));
        }
        if let Some(cp) = checkpoints {
            admin_router = cp.gate.attach(admin_router).merge(cp.router(handles));
        }
    }
    tracing::info!(admin = %admin_address, "listening");
    announce("admin_url", &format!("http://{admin_address}"));
    services.push((admin, admin_router, None));
    azuifer_core::exec::spawn({
        let config = config.clone();
        let stop = stop.clone();
        async move { azuifer_core::oauth::refresh_keys(&config.oauth, stop).await }
    });
    let tasks = futures_util::future::try_join_all(services.into_iter().map(
        |(listener, router, acceptor)| {
            let stop = stop.clone();
            async move {
                let shutdown = stop.cancelled_owned();
                match acceptor {
                    Some(acceptor) => {
                        axum::serve(
                            TlsListener::new(listener, acceptor)?,
                            router.into_make_service_with_connect_info::<azuifer_core::sas::Peer>(),
                        )
                        .with_graceful_shutdown(shutdown)
                        .await
                    }
                    None => {
                        axum::serve(
                            listener,
                            router.into_make_service_with_connect_info::<azuifer_core::sas::Peer>(),
                        )
                        .with_graceful_shutdown(shutdown)
                        .await
                    }
                }
            }
        },
    ));
    let signal = async {
        shutdown.await?;
        stop.cancel();
        Ok(())
    };
    let served = tokio::try_join!(tasks, signal);
    telemetry.shutdown().await;
    served.context("HTTP server exited unexpectedly")?;
    Ok(())
}

fn blob_router(
    config: Arc<Config>,
    address: SocketAddr,
    store: Store,
    permits: Arc<Semaphore>,
    clock: Clock,
) -> anyhow::Result<Router> {
    let app = App::new(config.blob_config(), address, store, permits, clock)?;
    Ok(Router::new().fallback(blob::app::dispatch).with_state(app))
}

async fn wait_for_shutdown(shutdown_on_stdin_eof: bool) -> std::io::Result<()> {
    if !shutdown_on_stdin_eof {
        return wait_for_signal().await;
    }
    let (sender, eof) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("stdin-shutdown".into())
        .spawn(move || {
            let result =
                std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink()).map(|_| ());
            let _ = sender.send(result);
        })?;
    tokio::select! {
        result = wait_for_signal() => result,
        result = eof => result.map_err(std::io::Error::other)?,
    }
}

async fn wait_for_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}
