use crate::error::FromAnyhow as _;
use crate::{
    account_guard,
    config::{Config, Service},
    host_guard,
};
use crate::{
    admin::{self, Admin, ServiceStatus},
    admin_reset::{self, ResetHandles},
    platform::{Namespace, Platform},
    telemetry::{self, Telemetry},
};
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
use azuniverse_runtime::{AdminTokenSource, Shutdown, prepare_data_dir};
use ohno::IntoAppError as _;
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
pub async fn serve(config: Config, shutdown_on_stdin_eof: bool) -> crate::error::Result<()> {
    serve_until(
        config,
        azuniverse_runtime::shutdown_on_signal(Shutdown::new(), shutdown_on_stdin_eof),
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
    // The log file may be in the data folder.
    if config
        .location
        .as_ref()
        .is_some_and(|location| !location.exists())
    {
        prepare_location(&config).await?;
    }
    let telemetry = Telemetry::start(&config).app()?;
    let result = async {
        // Again, so that a warning about the folder reaches the log.
        prepare_location(&config).await?;
        if let Some(location) = config.location.clone() {
            azuifer_core::exec::spawn_blocking(move || tls::protect_generated(&location)).await?;
        }
        // Recover an interrupted persistent restore before opening, sweeping or seeding any store.
        let checkpoints = crate::checkpoints::Setup::open(&config).await?;
        if checkpoints.is_some() && !config.admin.ip().is_loopback() {
            azuifer_core::observability::record(
                azuifer_core::observability::AdminNonLoopbackEvent {
                    control: "admin_checkpoints",
                    admin: config.admin.to_string(),
                },
            );
        }
        run_services(config, checkpoints, &telemetry, shutdown, announce).await
    }
    .await;
    // Also after a failed start: the last lines may say why.
    telemetry.shutdown().await;
    result
}

async fn prepare_location(config: &Config) -> crate::error::Result<()> {
    let Some(location) = config.location.clone() else {
        return Ok(());
    };
    azuifer_core::exec::spawn_blocking(move || prepare_data_dir(&location))
        .await?
        .into_app_err("could not prepare the data folder")
}

async fn run_services(
    config: Arc<Config>,
    checkpoints: Option<crate::checkpoints::Setup>,
    telemetry: &Telemetry,
    shutdown: impl std::future::Future<Output = std::io::Result<()>>,
    announce: impl Fn(&str, &str),
) -> crate::error::Result<()> {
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
    config.admin_runtime.log_admin_address(admin_address);
    let admin_auth = azuifer_core::exec::spawn_blocking({
        let config = config.clone();
        move || config.admin_runtime.load_admin_token()
    })
    .await?
    .into_app_err_with(|| {
        if config.admin_runtime.location.is_none()
            && matches!(config.admin_runtime.admin_token, AdminTokenSource::Generated)
        {
            "could not generate a temporary admin token; mount a token file and set AZUIFER_ADMIN_TOKEN_FILE, or provide a writable temporary directory"
        } else {
            "could not load the admin token"
        }
    })?;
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
    let admin_access = config.admin_access.clone().for_listener(admin_address);
    let mut services = Vec::new();
    let mut bound = Vec::new();
    let mut bound_endpoints = Vec::new();
    let mut queue_store = None;
    let mut table_store = None;
    let mut files_store = None;
    let events =
        if config.services.contains(&Service::Blob) || config.services.contains(&Service::Dfs) {
            azuifer_blob::events::Events::start(config.events.clone(), clock.clone()).app()?
        } else {
            None
        };
    for service in Service::ALL {
        if !config.services.contains(&service) {
            continue;
        }
        let requested = config.address(service);
        let listener = TcpListener::bind(requested)
            .await
            .into_app_err_with(|| format!("could not bind the {} listener", service.name()))?;
        let address = listener.local_addr()?;
        let router = match service {
            Service::Blob | Service::Dfs => {
                let store = namespace
                    .as_ref()
                    .into_app_err("shared namespace store was not started")?;
                if service == Service::Blob {
                    blob_router(
                        config.blob_config(events.clone()),
                        address,
                        store.clone(),
                        clock.clone(),
                    )?
                } else {
                    let blob_config = config.blob_config(events.clone());
                    let blob = App::new(blob_config.clone(), address, store.clone(), clock.clone())
                        .app()?;
                    dfs::router(blob_config, store.clone(), clock.clone(), blob).app()?
                }
            }
            Service::Queue => {
                let store = queue::open_store(
                    config.location.clone(),
                    config.memory.clone(),
                    clock.clone(),
                )
                .await
                .app()?;
                crate::seed::seed_queues(&store, &config).await?;
                queue_store = Some(store.clone());
                queue::router_with_store(config.service_runtime(), address, clock.clone(), store)
                    .app()?
            }
            Service::Table => {
                let store = table::open_store(config.location.clone(), config.memory.clone())
                    .await
                    .app()?;
                crate::seed::seed_tables(&store, &config, clock.now()).await?;
                table_store = Some(store.clone());
                table::router_with_store(config.service_runtime(), address, clock.clone(), store)
            }
            Service::File => {
                let store = files::open_store(
                    config.location.clone(),
                    config.memory.clone(),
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
        // The data-plane challenge must not replace the admin clock's bearer challenge.
        let router = router.layer(axum::middleware::map_response(oauth::add_challenge));
        let version = HeaderValue::from_str(config.api_version.as_str())
            .into_app_err("the API version is not a header value")?;
        let router = host_guard::attach(
            router,
            service,
            version,
            &config,
            &admin_access,
            &admin_auth,
        );
        let router = telemetry::instrument(router, telemetry, service);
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
        bound_endpoints.push((service, address));
        let acceptor = tls.as_ref().map(|tls| tls.acceptor.clone());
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
        telemetry,
    )?);
    admin_router = admin_router.merge(clock::shared_router(
        &clock,
        config.test_clock,
        admin_access.clone(),
        admin_auth.clone(),
    ));
    if config.test_clock {
        admin_router = admin_router.merge(clock::router(clock.clone()));
    }
    if let Some(faults) = faults.clone() {
        admin_router = admin_router.merge(faults::router(faults));
    }
    if let Some(store) = &namespace {
        admin_router = admin_router.merge(admin::immutability_router(store.clone()));
    }
    if let Some(log) = request_log {
        admin_router = admin_router.merge(crate::request_log::router(log));
    }
    if config.admin_reset || checkpoints.is_some() {
        let handles = ResetHandles {
            config: config.clone(),
            running: config.services.clone(),
            namespace: namespace.clone(),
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
    services.push((
        admin,
        host_guard::protect_admin(admin_router, admin_access, admin_auth.clone()),
        None,
    ));
    let mut bound_listeners = Vec::with_capacity(services.len());
    for (listener, router, acceptor) in services {
        let listener = match acceptor {
            Some(acceptor) => BoundListener::Tls(
                TlsListener::new(listener, acceptor)
                    .into_app_err("could not initialize TLS listener")?,
            ),
            None => BoundListener::Plain(listener),
        };
        bound_listeners.push((listener, router));
    }
    azuifer_core::exec::spawn({
        let config = config.clone();
        let stop = stop.clone();
        async move { azuifer_core::oauth::refresh_keys(&config.oauth, stop).await }
    });
    // The platform's token stops background work; `draining` stops the accept loops.
    let draining = Shutdown::new();
    let mut handles = Vec::with_capacity(bound_listeners.len());
    for (listener, router) in bound_listeners {
        let draining = draining.clone();
        handles.push(azuifer_core::exec::spawn(async move {
            match listener {
                BoundListener::Plain(listener) => {
                    let listener = crate::serve_arty::at_once(listener);
                    crate::serve_arty::serve(listener, router, draining).await;
                }
                BoundListener::Tls(listener) => {
                    crate::serve_arty::serve(listener, router, draining).await;
                }
            }
        }));
    }
    let host_reg = match &config.host_admin {
        Some(host) => {
            crate::host_reg::HostRegistration::register(
                host,
                admin_address,
                &bound_endpoints,
                &config,
                admin_auth.token(),
            )
            .await
        }
        None => None,
    };
    azuifer_core::observability::record(azuifer_core::observability::ListeningEvent {
        service: "admin",
        address: admin_address.to_string(),
    });
    announce("admin_url", &format!("http://{admin_address}"));
    let shutdown_result = shutdown.await;
    if let Some(reg) = &host_reg {
        reg.deregister().await;
    }
    stop.cancel();
    draining.trigger();
    let closed = async {
        for handle in handles {
            let _ = handle.await;
        }
    };
    if azuifer_core::exec::timeout(SHUTDOWN_GRACE, closed)
        .await
        .is_err()
    {
        // Returning stops the runtime, which closes the connections. A commit that is already
        // running finishes first, and a success is only ever answered after its commit.
        tracing::warn!("closing the connections that are still open after the shutdown signal");
    }
    shutdown_result.into_app_err("HTTP server exited unexpectedly")?;
    Ok(())
}

/// How long requests may go on after the shutdown signal. `docker stop` kills a container after 10
/// seconds by default, so this leaves time to stop the runtime and close the databases before that.
/// Without it one slow upload would keep the server up for as long as its bytes trickle in.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

enum BoundListener {
    Plain(TcpListener),
    Tls(TlsListener),
}

fn blob_router(
    config: Arc<azuifer_blob::BlobConfig>,
    address: SocketAddr,
    store: Store,
    clock: Clock,
) -> crate::error::Result<Router> {
    let app = App::new(config, address, store, clock).app()?;
    Ok(Router::new().fallback(blob::app::dispatch).with_state(app))
}
