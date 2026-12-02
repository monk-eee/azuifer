//! Azure Table Storage data plane: tables, entities, entity group transactions (ADR-0014).

mod auth;
mod batch;
mod codec;
mod cors;
mod datetime;
mod edm;
mod error;
mod filter;
mod handlers;
mod model;
pub(crate) use model::TableName;
mod protocol;
mod service;
mod store;
pub(crate) use store::{SCHEMA_VERSION, Store, TableReset};

use crate::{
    config::{Config, Service},
    telemetry,
};
use anyhow::Context as _;
use axum::{
    Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{HeaderValue, header::HOST, request::Parts},
    response::Response,
};
use azuifer_core::domain::ApiVersion;
use azuifer_core::{auth::header, clock::Clock};
use error::{Kind, Result, TableError};
use std::{net::SocketAddr, sync::Arc, time::SystemTime};
use tracing::Instrument as _;
use uuid::Uuid;

/// A batch may carry 4 MiB of operations; the rest is multipart framing.
const MAX_BODY_BYTES: usize = 5 * 1024 * 1024;

struct App {
    config: Arc<Config>,
    clock: Clock,
    store: Store,
    address: SocketAddr,
}

#[derive(Clone, Copy)]
struct NoDataServiceVersion;

pub(crate) async fn open_store(config: &Config, clock: &Clock) -> anyhow::Result<Store> {
    let location = config.location.clone();
    let store = tokio::task::spawn_blocking(move || Store::open(location.as_deref()))
        .await
        .context("Table storage initialization did not complete")??;
    seed_tables(&store, config, clock.now()).await?;
    Ok(store)
}

pub(crate) fn router_with_store(
    config: Arc<Config>,
    address: SocketAddr,
    clock: Clock,
    store: Store,
) -> Router {
    let app = Arc::new(App {
        config,
        clock,
        store,
        address,
    });
    Router::new().fallback(dispatch).with_state(app)
}

#[derive(Clone)]
pub(crate) struct SeedEntity(store::WriteOp);

impl SeedEntity {
    pub(crate) fn parse(bytes: &[u8]) -> anyhow::Result<Self> {
        let op = protocol::insert_entity(bytes)
            .map_err(|error| anyhow::anyhow!("invalid fixture entity: {}", error.code()))?;
        model::check_entity_limits(&op.key, &op.properties)
            .map_err(|error| anyhow::anyhow!("invalid fixture entity: {}", error.code()))?;
        Ok(Self(op))
    }

    pub(crate) fn keys(&self) -> (&str, &str) {
        (self.0.key.partition.as_str(), self.0.key.row.as_str())
    }
}

pub(crate) async fn seed_tables(
    store: &Store,
    config: &Config,
    now: SystemTime,
) -> anyhow::Result<()> {
    for (account, seeds) in config.seeds.accounts() {
        if seeds.tables.is_empty() || !config.serves(Service::Table, account) {
            continue;
        }
        for seed in &seeds.tables {
            let name = &seed.name;
            match store.create_table(account.clone(), name.clone()).await {
                Ok(()) => tracing::info!(
                    account = account.as_str(),
                    table = name.as_str(),
                    "seeded table"
                ),
                Err(error) if error.kind() == Kind::TableAlreadyExists => tracing::debug!(
                    account = account.as_str(),
                    table = name.as_str(),
                    "seeded table already exists; preserving state"
                ),
                Err(error) => {
                    return Err(anyhow::anyhow!("{}", error.code())).with_context(|| {
                        format!(
                            "failed to seed table `{}` for account `{}`",
                            name.as_str(),
                            account.as_str()
                        )
                    });
                }
            }
            for entity in &seed.entities {
                if let Err(failure) = store
                    .apply(
                        account.clone(),
                        name.clone(),
                        vec![entity.0.clone()],
                        datetime::Ticks::from_system(now),
                    )
                    .await
                    && failure.error.kind() != Kind::EntityAlreadyExists
                {
                    anyhow::bail!(
                        "failed to seed entity in table `{}`: {}",
                        name.as_str(),
                        failure.error.code()
                    );
                }
            }
        }
    }
    Ok(())
}

/// The version echoed in `x-ms-version`: the requested one when supported, else the baseline.
fn effective_version(parts: &Parts, config: &Config) -> Result<String> {
    // A preflight is anonymous and answered from the rules alone, whatever version it names.
    let preflight = parts.method == axum::http::Method::OPTIONS;
    let requested = header(&parts.headers, "x-ms-version")?.filter(|_| !preflight);
    let Some(requested) = requested else {
        return Ok(config.versions.baseline(Service::Table).as_str().to_owned());
    };
    let requested = ApiVersion::parse(requested)?;
    config
        .versions
        .admit(Service::Table, &requested)
        .map(str::to_owned)
        .ok_or_else(|| TableError::new(Kind::InvalidHeaderValue))
}

async fn dispatch(State(app): State<Arc<App>>, request: Request) -> Response {
    let request_id = Uuid::new_v4().to_string();
    let now = app.clock.now();
    let (parts, body) = request.into_parts();
    let version = effective_version(&parts, &app.config);
    let outcome = match &version {
        Ok(_) if parts.method == axum::http::Method::OPTIONS => {
            Ok(cors::preflight(&app, &parts, &request_id, now).await)
        }
        Ok(version) => handle(&app, &parts, body, &request_id, version, now).await,
        Err(error) => Err(error.clone()),
    };
    let mut response =
        outcome.unwrap_or_else(|error| handlers::request_error_response(&error, &request_id, now));
    let legacy_odata = response
        .extensions()
        .get::<NoDataServiceVersion>()
        .is_none();
    let version = version.unwrap_or_else(|_| {
        app.config
            .versions
            .baseline(Service::Table)
            .as_str()
            .to_owned()
    });
    let client_request_id = parts
        .headers
        .get("x-ms-client-request-id")
        .filter(|value| value.len() <= 1024)
        .cloned();
    let headers = response.headers_mut();
    if legacy_odata {
        headers.insert("dataserviceversion", HeaderValue::from_static("3.0;"));
    }
    if let Some(value) = client_request_id {
        headers.insert("x-ms-client-request-id", value);
    }
    if azuifer_core::wire::set(headers, "x-ms-version", &version)
        .and_then(|()| azuifer_core::wire::request_headers(headers, &request_id, now))
        .is_err()
    {
        return handlers::request_error_response(
            &TableError::new(Kind::Internal),
            &request_id,
            now,
        );
    }
    // After the standard headers, so exposed headers such as x-ms-request-id are present.
    if parts.method != axum::http::Method::OPTIONS {
        cors::decorate(&app, &parts, &mut response).await;
    }
    tracing::info!(%request_id, status = response.status().as_u16(), "table request");
    response
}

async fn read_body(app: &App, parts: &Parts, body: Body) -> Result<Bytes> {
    let too_large = || TableError::new(Kind::RequestBodyTooLarge);
    let declared =
        header(&parts.headers, "content-length")?.and_then(|value| value.parse::<u64>().ok());
    if declared.is_some_and(|length| length > MAX_BODY_BYTES as u64) {
        return Err(too_large());
    }
    tokio::time::timeout(app.config.upload_timeout, to_bytes(body, MAX_BODY_BYTES))
        .await
        .map_err(|_| TableError::new(Kind::Internal))?
        .map_err(|_| too_large())
}

async fn handle(
    app: &App,
    parts: &Parts,
    body: Body,
    request_id: &str,
    version: &str,
    now: SystemTime,
) -> Result<Response> {
    let headers = &parts.headers;
    let query = protocol::parse_query(parts.uri.query())?;
    let (path, host_style) = protocol::logical_path(parts, !app.config.disable_product_style_url);
    let (account, secondary, target) = protocol::parse_path(&path)?;
    let keys = app
        .config
        .accounts
        .get(&account)
        .ok_or_else(|| TableError::new(Kind::AuthenticationFailed))?;
    let presented = auth::Presented {
        account: &account,
        keys,
        oauth: &app.config.oauth,
        delegation: &app.config.delegation,
        method: &parts.method,
        raw_path: parts.uri.path(),
        query: &query,
        headers,
        table: target.table(),
        batch: matches!(target, protocol::Target::Batch),
        now,
        https: app.config.tls.is_some(),
        client_ip: azuifer_core::sas::peer_ip(parts),
    };
    let authenticate = telemetry::authenticate_span();
    let credential = async {
        match auth::bearer(&app.config.oauth, &presented).await? {
            Some(credential) => Ok(credential),
            None => auth::authenticate(&app.store, &presented).await,
        }
    }
    .instrument(authenticate.clone())
    .await?;
    let bytes = read_body(app, parts, body).await?;
    let method = protocol::effective_method(&parts.method, headers)?;
    if secondary && method != axum::http::Method::GET {
        return Err(TableError::new(Kind::MethodNotAllowed));
    }
    let relax = azuifer_core::compat::Relax::new(&app.config.compat, "table", request_id);
    let request = match target {
        protocol::Target::Batch => {
            if method != axum::http::Method::POST {
                return Err(TableError::new(Kind::MethodNotAllowed));
            }
            match protocol::build_batch(&query, headers, &bytes, account.as_str(), &relax) {
                Ok(request) => request,
                Err(failure) => return handlers::batch_failure(failure, request_id, now).await,
            }
        }
        target => protocol::build(&method, target, &query, headers, &bytes, true, &relax)?,
    };
    authenticate.in_scope(|| {
        request
            .operation
            .check_access(&mut |access, table, key| credential.authorize(access, table, key))
    })?;
    drop(authenticate);
    let host = headers
        .get(HOST)
        .and_then(|value| value.to_str().ok())
        .map_or_else(|| app.address.to_string(), str::to_owned);
    let ctx = handlers::Context {
        app,
        account: &account,
        urls: edm::Urls {
            account: account.as_str().to_owned(),
            base: if host_style {
                format!("{}://{host}", app.config.scheme())
            } else {
                format!("{}://{host}/{}", app.config.scheme(), account.as_str())
            },
        },
        credential: &credential,
        request_id,
        version,
        now,
        secondary,
    };
    let catalog = matches!(
        &request.operation,
        protocol::Operation::CreateTable(_)
            | protocol::Operation::DeleteTable(_)
            | protocol::Operation::GetTable(_)
            | protocol::Operation::QueryTables(_)
    );
    let service_xml = matches!(
        &request.operation,
        protocol::Operation::GetServiceProperties
            | protocol::Operation::GetUserDelegationKey(_)
            | protocol::Operation::GetAcl(_)
    );
    let entity = matches!(
        &request.operation,
        protocol::Operation::QueryEntities(..)
            | protocol::Operation::GetEntity(..)
            | protocol::Operation::Write(..)
    );
    let mut format = request.format;
    if !matches!(
        &request.operation,
        protocol::Operation::Write(_, write) if !matches!(&write.kind, store::WriteKind::Delete)
    ) {
        format.return_content = true;
    }
    let result = telemetry::storage(handlers::execute(&ctx, request), None).await;
    let mut response = if catalog {
        result.unwrap_or_else(|error| {
            handlers::catalog_error_response(error, format.level, request_id, now)
        })
    } else if entity {
        result.unwrap_or_else(|error| {
            handlers::entity_error_response(&error, None, format, request_id, now)
        })
    } else {
        result?
    };
    if catalog || service_xml || entity {
        response.extensions_mut().insert(NoDataServiceVersion);
    }
    Ok(response)
}

/// Test-only entry points for Bolero fuzzing of Table OData, entity, and batch parsers (ADR-0069).
#[cfg(test)]
pub(crate) fn fuzz_odata_filter(text: &str) {
    if let Ok(expr) = filter::parse(text) {
        let _ = expr.key_bounds();
        let pk = model::Value::String("p1".to_owned());
        let rk = model::Value::String("r1".to_owned());
        let flag = model::Value::Boolean(true);
        let num = model::Value::Int64(42);
        let _ = expr.matches(&|name| match name {
            "PartitionKey" => Some(std::borrow::Cow::Borrowed(&pk)),
            "RowKey" => Some(std::borrow::Cow::Borrowed(&rk)),
            "Active" => Some(std::borrow::Cow::Borrowed(&flag)),
            "Count" => Some(std::borrow::Cow::Borrowed(&num)),
            _ => None,
        });
    }
}

#[cfg(test)]
pub(crate) fn fuzz_table_batch(content_type: &str, body: &[u8]) -> bool {
    let policy = azuifer_core::compat::Policy::default();
    let relax = azuifer_core::compat::Relax::new(&policy, "table", "fuzz");
    match batch::parse(content_type, body, "testaccount", &relax) {
        Ok(batch) => {
            assert!(!batch.requests.is_empty());
            assert!(batch.requests.len() <= batch::MAX_OPERATIONS);
            assert!(batch.transaction || batch.requests.len() == 1);
            true
        }
        Err(_) => false,
    }
}

#[cfg(test)]
pub(crate) fn fuzz_table_entity(body: &[u8]) {
    let _ = edm::parse_entity(body);
}
