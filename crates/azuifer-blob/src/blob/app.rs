//! The Blob HTTP service: shared state and the request dispatcher that the DFS listener reuses
//! for `{account}.blob.{domain}` hosts.

use crate::{
    blob::{self, auth::Authorization, exec::Context, sas::Connection},
    config::BlobConfig as Config,
    protocol,
    respond::{self, error_response},
    store::Store,
};
use anyhow::Context as _;
use axum::{
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, request::Parts},
    response::Response,
};
use azuifer_core::exec::Semaphore;
use azuifer_core::{
    address,
    clock::{self, Clock},
    cors,
    domain::{AccountName, Error, Result},
    runtime::PERMIT_WAIT,
    trace as telemetry,
};
use futures_util::StreamExt as _;
use std::{net::SocketAddr, sync::Arc};
use tracing::Instrument as _;
use uuid::Uuid;
pub struct App {
    pub(crate) config: Arc<Config>,
    pub(crate) version: HeaderValue,
    pub(crate) store: Store,
    pub(crate) address: SocketAddr,
    pub(crate) permits: Arc<Semaphore>,
    pub(crate) clock: Clock,
}

impl App {
    /// Builds the Blob service state, which the DFS listener also serves for
    /// `{account}.blob.{domain}` hosts: the Data Lake SDKs derive that host from the DFS URL for
    /// their Blob calls.
    pub fn new(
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
}

pub async fn dispatch(State(app): State<Arc<App>>, request: Request) -> Response {
    let request_id = Uuid::new_v4().simple().to_string();
    let (parts, body) = request.into_parts();
    let head = parts.method == Method::HEAD;
    let client_request_id = parts.headers.get("x-ms-client-request-id").cloned();
    let mut decorate = false;
    let mut response = if app.config.test_clock && parts.uri.path().starts_with("/_azuifer/") {
        clock::endpoint(&app.clock, &parts)
    } else if parts.method == Method::OPTIONS {
        preflight(&app, &parts, &request_id).await
    } else {
        let response =
            match azuifer_core::exec::timeout(PERMIT_WAIT, app.permits.clone().acquire_owned())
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
                        error @ Error::Ext(
                            crate::blob::lifecycle::LifecycleError::ImmutableDueToPolicy,
                        ),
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
        https: app.config.https,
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
async fn preflight(app: &App, parts: &Parts, request_id: &str) -> Response {
    let rules = cors_rules(app, parts).await.unwrap_or_default();
    match cors::respond(&parts.headers, &rules) {
        Ok(response) => response,
        Err(cors::Refusal::Malformed(_)) => error_response(Error::CorsHeaderMissing),
        Err(cors::Refusal::NoRule) => respond::request_error_response(
            Error::CorsPreflight,
            &parts.headers,
            request_id,
            app.clock.now(),
        ),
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
