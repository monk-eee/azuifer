use crate::blob;
use crate::{
    account_guard,
    blob::auth::Authorization,
    blob::exec::Context,
    blob::sas::Connection,
    config::{Config, PERMIT_WAIT, Service},
    dfs, files, protocol,
    respond::{self, error_response},
    store::Store,
};
use crate::{
    admin::{self, Admin, ServiceStatus},
    admin_reset::{self, ResetHandles},
    telemetry::{self, Telemetry},
};
use anyhow::Context as _;
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, request::Parts},
    response::Response,
};
use azuifer_core::{
    address,
    domain::{AccountName, Error, Result},
};
use azuifer_core::{
    clock::{self, Clock},
    cors,
    faults::{self, Faults},
    oauth,
    tls::{self, TlsListener},
};
use azuifer_queue as queue;
use azuifer_table as table;
use futures_util::StreamExt as _;
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;
use uuid::Uuid;

pub(crate) struct App {
    pub(crate) config: Arc<Config>,
    pub(crate) version: HeaderValue,
    pub(crate) store: Store,
    pub(crate) address: SocketAddr,
    pub(crate) permits: Arc<Semaphore>,
    pub(crate) clock: Clock,
}

pub(crate) async fn serve(config: Config, shutdown_on_stdin_eof: bool) -> anyhow::Result<()> {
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
        println!("tls_cert={}", certificate.display());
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
            let store = tokio::task::spawn_blocking(move || {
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
                    let blob = blob_app(
                        config.clone(),
                        address,
                        store.clone(),
                        permits.clone(),
                        clock.clone(),
                    )?;
                    dfs::router(
                        config.clone(),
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
                let store = files::open_store(&config, clock.clone()).await?;
                files_store = Some(store.clone());
                files::router_with_store(config.clone(), address, clock.clone(), store)?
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
        println!("{}_url={}://{address}", service.name(), config.scheme());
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
    println!("admin_url=http://{admin_address}");
    services.push((admin, admin_router, None));
    tokio::spawn({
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
        wait_for_shutdown(shutdown_on_stdin_eof).await?;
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
    let app = blob_app(config, address, store, permits, clock)?;
    Ok(Router::new().fallback(dispatch).with_state(app))
}

/// The Blob service state, which the DFS listener also serves for `{account}.blob.{domain}`
/// hosts: the Data Lake SDKs derive that host from the DFS URL for their Blob calls.
fn blob_app(
    config: Arc<Config>,
    address: SocketAddr,
    store: Store,
    permits: Arc<Semaphore>,
    clock: Clock,
) -> anyhow::Result<Arc<App>> {
    let version = HeaderValue::from_str(config.api_version.as_str())
        .context("invalid HTTP version in the protocol manifest")?;
    Ok(Arc::new(App {
        config,
        version,
        store,
        address,
        permits,
        clock,
    }))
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

pub(crate) async fn dispatch(State(app): State<Arc<App>>, request: Request) -> Response {
    let request_id = Uuid::new_v4().simple().to_string();
    let (parts, body) = request.into_parts();
    let head = parts.method == Method::HEAD;
    let client_request_id = parts.headers.get("x-ms-client-request-id").cloned();
    let mut decorate = false;
    let mut response = if app.config.test_clock && parts.uri.path().starts_with("/_azuifer/") {
        clock::endpoint(&app.clock, &parts)
    } else if parts.method == Method::OPTIONS {
        preflight(&app, &parts).await
    } else {
        let response = match tokio::time::timeout(PERMIT_WAIT, app.permits.clone().acquire_owned())
            .await
        {
            Ok(Ok(permit)) => match handle(&app, &parts, body, &request_id).await {
                Ok(mut response) => {
                    if parts.method == Method::GET
                        && response.headers().contains_key("x-ms-blob-type")
                    {
                        let body = std::mem::replace(response.body_mut(), Body::empty());
                        *response.body_mut() =
                            Body::from_stream(body.into_data_stream().map(move |item| {
                                let _permit = &permit;
                                item
                            }));
                    }
                    response
                }
                Err(
                    error
                    @ Error::Ext(crate::blob::lifecycle::LifecycleError::ImmutableDueToPolicy),
                ) => respond::correlated_error_response(error, &request_id, app.clock.now()),
                Err(error) => respond::request_error_response(
                    error,
                    &parts.headers,
                    &request_id,
                    app.clock.now(),
                ),
            },
            _ => error_response(Error::Busy),
        };
        decorate = true;
        response
    };
    if response
        .extensions()
        .get::<respond::OmitApiVersion>()
        .is_none()
    {
        response
            .headers_mut()
            .insert("x-ms-version", app.version.clone());
    }
    if let Some(id) = client_request_id {
        response.headers_mut().insert("x-ms-client-request-id", id);
    }
    if azuifer_core::wire::request_headers(response.headers_mut(), &request_id, app.clock.now())
        .is_err()
    {
        return error_response(Error::Internal);
    }
    // After the standard headers, so an exposed `x-ms-*` pattern covers them.
    if decorate {
        add_cors(&app, &parts, &mut response).await;
    }
    if head {
        *response.body_mut() = Body::empty();
        if response.status().is_client_error() || response.status().is_server_error() {
            response.headers_mut().remove("content-type");
        }
    }
    tracing::info!(%request_id, status = response.status().as_u16(), "blob request");
    response
}

/// Authenticates, authorizes, and runs one request.
async fn handle(app: &App, parts: &Parts, body: Body, request_id: &str) -> Result<Response> {
    if !app.config.disable_product_style_url
        && let Some(account) = crate::blob::web::account_of(parts)
    {
        return telemetry::storage(
            crate::blob::web::serve(app, parts, account, request_id),
            None,
        )
        .await;
    }
    let now = app.clock.now();
    let connection = Connection {
        now,
        client_ip: azuifer_core::sas::peer_ip(parts),
        https: app.config.tls.is_some(),
    };
    let parsed = async {
        let parsed = protocol::parse(parts, &app.config, now, request_id).await?;
        blob::auth::authorize(
            &app.store,
            Authorization {
                credentials: &parsed.credentials,
                target: &parsed.target,
                need: &parsed.need,
                connection: &connection,
            },
        )
        .await?;
        Ok::<_, Error>(parsed)
    }
    .instrument(telemetry::authenticate_span())
    .await?;
    let context = Context {
        host: protocol::host(parts),
        account: parsed.target.account(),
        credentials: &parsed.credentials,
        connection: &connection,
        request_id,
        secondary: parsed.secondary,
    };
    let copy = blob::exec::copy_trace(app, &parsed.operation, &context);
    telemetry::storage(
        blob::exec::execute(app, parsed.operation, body, &context),
        copy,
    )
    .await
}

/// The account a request addresses, for CORS lookups made before parsing succeeds.
fn account_of(config: &Config, parts: &Parts) -> Option<AccountName> {
    address::account_of_or_secondary_with_host("blob", parts, !config.disable_product_style_url)
}

async fn cors_rules(
    app: &App,
    parts: &Parts,
) -> Option<Vec<azuifer_core::service_props::CorsRule>> {
    let account = account_of(&app.config, parts)?;
    let properties = app.store.service_properties(account).await.ok()?;
    properties.cors
}

/// Answers a browser preflight from the account's stored CORS rules.
async fn preflight(app: &App, parts: &Parts) -> Response {
    let rules = cors_rules(app, parts).await.unwrap_or_default();
    match cors::respond(&parts.headers, &rules) {
        Ok(response) => response,
        Err(cors::Refusal::Malformed(_)) => error_response(Error::CorsHeaderMissing),
        Err(cors::Refusal::NoRule) => error_response(Error::CorsPreflight),
    }
}

/// Adds `Access-Control-*` headers when a rule allows the request's origin.
async fn add_cors(app: &App, parts: &Parts, response: &mut Response) {
    if !parts.headers.contains_key("origin") {
        return;
    }
    if let Some(rules) = cors_rules(app, parts).await {
        cors::decorate(
            &rules,
            &parts.headers,
            parts.method.as_str(),
            response.headers_mut(),
        );
    }
}
