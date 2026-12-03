use crate::error::FromAnyhow as _;
use crate::{
    account_guard,
    config::{Config, Service},
};
use crate::{
    admin::{self, Admin, ServiceStatus},
    admin_reset::{self, ResetHandles},
    platform::{Namespace, Platform},
    telemetry::{self, Telemetry},
};
use axum::Router;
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
use ohno::IntoAppError as _;
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_util::sync::CancellationToken;
pub async fn serve(config: Config, shutdown_on_stdin_eof: bool) -> crate::error::Result<()> {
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
) -> crate::error::Result<()> {
    let config = Arc::new(config);
    // Recover an interrupted persistent restore before opening, sweeping or seeding any store.
    let checkpoints = crate::checkpoints::Setup::open(&config).await?;
    if checkpoints.is_some() && !config.admin.ip().is_loopback() {
        azuifer_core::observability::record(azuifer_core::observability::AdminNonLoopbackEvent {
            control: "admin_checkpoints",
            admin: config.admin.to_string(),
        });
    }
    let telemetry = Telemetry::start(&config).app()?;
    if config.dev_key_on_non_loopback {
        azuifer_core::observability::record(azuifer_core::observability::DevKeyNonLoopbackEvent {
            account: "devstoreaccount1",
        });
    }
    if config.admin_reset && !config.admin.ip().is_loopback() {
        azuifer_core::observability::record(azuifer_core::observability::AdminNonLoopbackEvent {
            control: "admin_reset",
            admin: config.admin.to_string(),
        });
    }
    if config.request_log_size > 0 && !config.admin.ip().is_loopback() {
        azuifer_core::observability::record(azuifer_core::observability::AdminNonLoopbackEvent {
            control: "request_log",
            admin: config.admin.to_string(),
        });
    }
    config
        .oauth
        .load_keys()
        .await
        .app()
        .into_app_err("could not load the JWKS for --oauth jwks")?;
    // Held until shutdown: an in-memory run keeps its generated certificate in a temporary directory.
    let tls = match &config.tls {
        Some(settings) => Some(
            tls::prepare(settings, config.location.as_deref())
                .await
                .app()?,
        ),
        None => None,
    };
    if let Some(certificate) = tls.as_ref().and_then(|tls| tls.generated.as_ref()) {
        azuifer_core::observability::record(
            azuifer_core::observability::GeneratedCertificateEvent {
                certificate: certificate.display().to_string(),
            },
        );
        announce("tls_cert", &certificate.display().to_string());
    }
    let admin = TcpListener::bind(config.admin)
        .await
        .into_app_err("could not bind the admin listener")?;
    let admin_address = admin.local_addr()?;
    if config.external_copy_sources.is_enabled() {
        azuifer_core::observability::record(azuifer_core::observability::ExternalCopyEnabledEvent);
    }
    let platform = Platform::start(config.clone()).await?;
    let clock: &Clock = platform.as_ref();
    let clock = clock.clone();
    let stop: &CancellationToken = platform.as_ref();
    let stop = stop.clone();
    let faults: &Option<Faults> = platform.as_ref();
    let faults = faults.clone();
    let namespace: &Namespace = platform.as_ref();
    let namespace = namespace.0.clone();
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
            .into_app_err_with(|| format!("could not bind the {} listener", service.name()))?;
        let address = listener.local_addr()?;
        let router = match service {
            Service::Blob | Service::Dfs => {
                let (store, permits) = namespace
                    .as_ref()
                    .into_app_err("shared namespace store was not started")?;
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
                    )
                    .app()?;
                    dfs::router(
                        config.blob_config(),
                        store.clone(),
                        permits.clone(),
                        clock.clone(),
                        blob,
                    )
                    .app()?
                }
            }
            Service::Queue => {
                let store = queue::open_store(config.location.clone(), clock.clone())
                    .await
                    .app()?;
                crate::seed::seed_queues(&store, &config).await?;
                queue_store = Some(store.clone());
                queue::router_with_store(config.service_runtime(), address, clock.clone(), store)
                    .app()?
            }
            Service::Table => {
                let store = table::open_store(config.location.clone()).await.app()?;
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
                .await
                .app()?;
                crate::seed::seed_shares(&store, &config).await?;
                files_store = Some(store.clone());
                files::router_with_store(config.service_runtime(), address, clock.clone(), store)
                    .app()?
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
        azuifer_core::observability::record(azuifer_core::observability::ListeningEvent {
            service: service.name(),
            address: address.to_string(),
        });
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
    azuifer_core::observability::record(azuifer_core::observability::ListeningEvent {
        service: "admin",
        address: admin_address.to_string(),
    });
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
    served.into_app_err("HTTP server exited unexpectedly")?;
    Ok(())
}

fn blob_router(
    config: Arc<Config>,
    address: SocketAddr,
    store: Store,
    permits: Arc<Semaphore>,
    clock: Clock,
) -> crate::error::Result<Router> {
    let app = App::new(config.blob_config(), address, store, permits, clock).app()?;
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
