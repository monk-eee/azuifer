//! Azure Files (FileREST) service: its own namespace, store, leases, and handles (ADR-0016).

mod auth;
mod cors;
mod error;
mod lease;
mod model;
pub(crate) use model::Protocol;
mod name;
pub(crate) use name::{EntryPath, ShareName};
mod ops;
mod request;
mod response;
mod sd;
mod service;
mod store;
pub(crate) use store::{FilesReset, SCHEMA_VERSION, Store};
#[cfg(test)]
mod tests;
mod time;
mod xml;

use crate::{
    config::{Config, PERMIT_WAIT},
    telemetry::{self, CopyTrace},
};
use anyhow::Context as _;
use auth::{Credentials, Signed};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, request::Parts},
    response::Response,
};
use azuifer_core::service::Service;
use azuifer_core::{address, domain::ApiVersion};
use azuifer_core::{
    clock::Clock,
    versions::{Feature, feature_enabled},
};
use error::{Error, Result};
use futures_util::StreamExt as _;
use model::RootSquash;
use request::{Headers, Operation, Query, RawTarget, Target};
use response::{correlated_error_response, error_response, set};
use std::{net::SocketAddr, sync::Arc};
use store::{ShareOptions, ShareRef};
use tokio::sync::Semaphore;
use tracing::Instrument as _;
use uuid::Uuid;

const MAX_HEADER_COUNT: usize = 100;
const MAX_HEADER_BYTES: usize = 32 * 1024;

pub(super) struct App {
    config: Arc<Config>,
    store: Store,
    clock: Clock,
    address: SocketAddr,
    version: HeaderValue,
    permits: Arc<Semaphore>,
}

pub(crate) async fn open_store(config: &Config, clock: Clock) -> anyhow::Result<Store> {
    let (location, limit) = (config.location.clone(), config.memory_limit);
    let store = tokio::task::spawn_blocking(move || Store::open(location.as_deref(), limit, clock))
        .await
        .context("file storage initialization did not complete")??;
    store.set_share_retention_days(config.share_retention_days);
    seed_shares(&store, config).await?;
    Ok(store)
}

pub(crate) fn router_with_store(
    config: Arc<Config>,
    address: SocketAddr,
    clock: Clock,
    store: Store,
) -> anyhow::Result<Router> {
    let version = HeaderValue::from_str(config.versions.baseline(Service::File).as_str())
        .context("invalid HTTP version in the version manifest")?;
    let app = Arc::new(App {
        config,
        store,
        clock,
        address,
        version,
        permits: Arc::new(Semaphore::new(16)),
    });
    Ok(Router::new().fallback(dispatch).with_state(app))
}

pub(crate) async fn seed_shares(store: &Store, config: &Config) -> anyhow::Result<()> {
    for (account, seeds) in config.seeds.accounts() {
        if seeds.shares.is_empty() || !config.serves(Service::File, account) {
            continue;
        }
        for seed in &seeds.shares {
            let options = ShareOptions {
                protocol: seed.protocol,
                root_squash: (seed.protocol == Protocol::Nfs).then_some(RootSquash::default()),
                snapshot_virtual_directory_access: true,
            };
            let target = ShareRef {
                account: account.clone(),
                share: seed.name.clone(),
                snapshot: None,
            };
            match store
                .create_share(
                    target.clone(),
                    seed.quota_gib,
                    None,
                    seed.metadata.clone(),
                    options,
                )
                .await
            {
                Ok(_) => tracing::info!(
                    account = account.as_str(),
                    share = seed.name.as_str(),
                    protocol = seed.protocol.as_str(),
                    "seeded share"
                ),
                Err(Error::ShareAlreadyExists) => tracing::debug!(
                    account = account.as_str(),
                    share = seed.name.as_str(),
                    "seeded share already exists; preserving state"
                ),
                Err(error) => {
                    return Err(anyhow::anyhow!("{error:?}")).with_context(|| {
                        format!(
                            "failed to seed share `{}` for account `{}`",
                            seed.name.as_str(),
                            account.as_str()
                        )
                    });
                }
            }
            for file in &seed.files {
                seed_file(store, &target, file.as_seed_file())
                    .await
                    .map_err(|error| {
                        anyhow::anyhow!(
                            "failed to seed file `{}` in share `{}`: {error:?}",
                            file.path.joined(),
                            seed.name.as_str()
                        )
                    })?;
            }
        }
    }

    Ok(())
}

/// A file the fixtures place in a seeded share.
pub(crate) struct SeedFile<'a> {
    pub(crate) path: &'a EntryPath,
    pub(crate) bytes: &'a [u8],
    pub(crate) content_type: Option<&'a str>,
    pub(crate) metadata: &'a azuifer_core::domain::Metadata,
}

async fn seed_file(store: &Store, share: &ShareRef, file: SeedFile<'_>) -> Result<()> {
    for parent in file.path.parents() {
        match store
            .create_directory(
                share.clone(),
                parent,
                model::SmbProperties::for_create(),
                Default::default(),
                Default::default(),
            )
            .await
        {
            Ok(_) | Err(Error::ResourceAlreadyExists) => (),
            Err(error) => return Err(error),
        }
    }
    let length = file.bytes.len() as u64;
    let mut upload = store.begin_upload(length).await?;
    upload.append(file.bytes).await?;
    let new = store::NewFile {
        length,
        http: model::HttpProperties {
            content_type: file.content_type.map(str::to_owned),
            ..Default::default()
        },
        smb: model::SmbProperties::for_create(),
        posix: Default::default(),
        metadata: file.metadata.clone(),
    };
    store
        .ensure_file(
            share.clone(),
            file.path.clone(),
            new,
            upload.finish(None).await?,
        )
        .await
}

async fn dispatch(State(app): State<Arc<App>>, request: Request) -> Response {
    let request_id = Uuid::new_v4().simple().to_string();
    let (parts, body) = request.into_parts();
    let head = parts.method == Method::HEAD;
    let preflight = parts.method == Method::OPTIONS;
    let mut response = if preflight {
        cors::preflight(&app, &parts, &request_id).await
    } else {
        match handle(&app, &parts, body, &request_id).await {
            Ok(response) => response,
            Err(error) => {
                correlated_error_response(error, &request_id, app.clock.now(), &parts.headers)
            }
        }
    };
    let headers = response.headers_mut();
    headers.insert("x-ms-version", app.version.clone());
    let stamped = set(headers, "x-ms-request-id", &request_id)
        .and_then(|()| set(headers, "date", &time::http_date(app.clock.now_millis())));
    if stamped.is_err() {
        return error_response(Error::Internal);
    }
    if let Some(client_id) = parts.headers.get("x-ms-client-request-id") {
        headers.insert("x-ms-client-request-id", client_id.clone());
    }
    // After the standard headers, so an exposed `x-ms-*` pattern covers them.
    if !preflight {
        cors::decorate(&app, &parts, &mut response).await;
    }
    if head {
        // Azure sends no Content-Length on a failed HEAD; an unknown-length empty body keeps the
        // server from adding `content-length: 0`.
        *response.body_mut() = if response.status().as_u16() >= 400
            && !response.headers().contains_key("content-length")
        {
            Body::from_stream(futures_util::stream::empty::<
                std::result::Result<axum::body::Bytes, std::io::Error>,
            >())
        } else {
            Body::empty()
        };
    }
    tracing::info!(%request_id, status = response.status().as_u16(), "file request");
    response
}

async fn handle(app: &Arc<App>, parts: &Parts, body: Body, request_id: &str) -> Result<Response> {
    let permit = tokio::time::timeout(PERMIT_WAIT, app.permits.clone().acquire_owned())
        .await
        .map_err(|_| Error::ServerBusy)?
        .map_err(|_| Error::ServerBusy)?;
    if parts.headers.len() > MAX_HEADER_COUNT
        || parts
            .headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.len())
            .sum::<usize>()
            > MAX_HEADER_BYTES
    {
        return Err(Error::InvalidHeaderValue);
    }
    let query = Query::parse(parts.uri.query())?;
    let headers = Headers(&parts.headers);
    let (path, host) = address::resolve("file", parts);
    let allow_trailing_dot = headers.flag("x-ms-allow-trailing-dot")?;
    let raw = RawTarget::parse(&path)?;
    let client_ip = azuifer_core::sas::peer_ip(parts);
    let version = headers
        .get("x-ms-version")?
        .or_else(|| query.get("sv"))
        .unwrap_or(app.config.versions.baseline(Service::File).as_str())
        .to_owned();
    let (operation, overrides, is_sas, bearer, principal) = async {
        let keys = app
            .config
            .accounts
            .get(&raw.account)
            .ok_or(Error::AuthenticationFailed)?;
        let credentials = auth::credentials(&parts.headers, &query)?;
        let is_sas = matches!(credentials, Credentials::Sas { .. });
        check_version(app, &headers, is_sas)?;
        let operation = request::route(&parts.method, &raw, &query, &headers)?;
        tracing::info!(operation = operation.name(), "file operation");
        let base_signed = Signed {
            account: &raw.account,
            keys,
            delegation: &app.config.delegation,
            method: &parts.method,
            raw_path: parts.uri.path(),
            query: &query,
            headers: &parts.headers,
            now: app.clock.now(),
            https: app.config.tls.is_some(),
            principal: None,
            share: raw.share.as_ref().map(name::ShareName::as_str),
            path: &raw.decoded,
            client_ip,
        };
        let bearer = matches!(credentials, Credentials::Bearer(_));
        if operation == Operation::GetUserDelegationKey {
            let Credentials::Bearer(token) = &credentials else {
                return Err(Error::AuthenticationFailed);
            };
            if !feature_enabled(Feature::RequestIntent, &version) {
                return Err(Error::AuthenticationFailed);
            }
            let principal =
                auth::authenticate_bearer(&app.config.oauth, token, &base_signed).await?;
            if !principal.permits_delegation(Service::File) {
                return Err(Error::AuthorizationPermissionMismatch);
            }
            return Ok::<_, Error>((
                operation,
                auth::Overrides::default(),
                false,
                true,
                Some(principal),
            ));
        }
        let (overrides, principal) = match &credentials {
            Credentials::Sas { bearer: sas_bearer } => {
                let bound = match sas_bearer {
                    Some(token) => Some(
                        auth::authenticate_bearer(&app.config.oauth, token, &base_signed)
                            .await
                            .map_err(|_| Error::AuthenticationFailed)?,
                    ),
                    None => None,
                };
                let signed = Signed {
                    principal: bound.as_ref(),
                    ..base_signed
                };
                let policy = stored_policy(app, &raw, &query).await?;
                let grant = auth::verify_sas(&signed, policy.as_ref())?;
                grant.authorize(&operation.needs())?;
                (grant.overrides, bound)
            }
            Credentials::Bearer(token) => {
                // OAuth is accepted from 2022-11-02; before that Azure rejects the token.
                if !feature_enabled(Feature::RequestIntent, &version) {
                    return Err(Error::AuthenticationFailed);
                }
                let principal = auth::verify_bearer(&app.config.oauth, token, &base_signed).await?;
                if operation.is_share_management()
                    && !feature_enabled(Feature::BearerShareManagement, &version)
                {
                    return Err(Error::OAuthManagementRestricted);
                }
                (auth::Overrides::default(), Some(principal))
            }
            header => {
                auth::verify_header(header, &base_signed)?;
                (auth::Overrides::default(), None)
            }
        };
        Ok::<_, Error>((operation, overrides, is_sas, bearer, principal))
    }
    .instrument(telemetry::authenticate_span())
    .await?;
    // A token on share or service management (and Get User Delegation Key) takes no intent:
    // Azure answers 200 without it and with a bogus one (live, F-37). Shared Key ignores the
    // header altogether (live, F-35). SAS was not recorded, so it keeps the check.
    let shared_key = !bearer && !is_sas;
    if !(shared_key
        || bearer
            && (operation.is_share_management() || operation == Operation::GetUserDelegationKey))
    {
        headers.check_request_intent(&version, bearer)?;
    }
    let relax = azuifer_core::compat::Relax::new(&app.config.compat, "file", request_id);
    operation.check(&query, &parts.headers, is_sas, &relax)?;
    let target = resolve_target(app, raw, &query, allow_trailing_dot).await?;
    let context = ops::Context {
        app,
        version,
        operation,
        target,
        host: host.map(str::to_owned),
        query,
        headers,
        overrides,
        is_sas,
        principal,
        request_id,
        client_ip,
    };
    let copy = match operation {
        Operation::CopyFile | Operation::PutRangeFromUrl => {
            Some(CopyTrace::Local(operation.name()))
        }
        _ => None,
    };
    let mut response = telemetry::storage(ops::execute(context, body), copy).await?;
    if parts.method == Method::GET && response.headers().contains_key("x-ms-type") {
        let stream = std::mem::replace(response.body_mut(), Body::empty()).into_data_stream();
        *response.body_mut() = Body::from_stream(stream.map(move |item| {
            let _permit = &permit;
            item
        }));
    }
    Ok(response)
}

/// Resolves a `RawTarget`'s entry path according to the addressed share's protocol: NFS
/// shares always preserve trailing dots (ignoring `x-ms-allow-trailing-dot` /
/// `x-ms-source-allow-trailing-dot`), whereas SMB shares trim trailing dots unless the
/// caller's header allowed them.
async fn resolve_target(
    app: &App,
    raw: RawTarget,
    query: &Query,
    allow_trailing_dot: bool,
) -> Result<Target> {
    let keep = if allow_trailing_dot || !raw.has_trailing_dot() {
        allow_trailing_dot
    } else if let Some(share) = raw.share.clone() {
        let share_ref = ShareRef {
            account: raw.account.clone(),
            share,
            snapshot: query.snapshot("sharesnapshot").ok().flatten(),
        };
        matches!(
            app.store.share_protocol(share_ref).await?,
            Some(Protocol::Nfs)
        )
    } else {
        false
    };
    raw.into_target(keep)
}

/// A service SAS may name a stored access policy of its share with `si`.
async fn stored_policy(
    app: &App,
    target: &RawTarget,
    query: &Query,
) -> Result<Option<model::AccessPolicy>> {
    let (Some(id), Some(share)) = (query.get("si"), target.share.clone()) else {
        return Ok(None);
    };
    let live = ShareRef {
        account: target.account.clone(),
        share,
        snapshot: None,
    };
    let (_, policies) = app
        .store
        .share_acl(live)
        .await
        .map_err(|_| Error::AuthenticationFailed)?;
    Ok(policies.into_iter().find(|policy| policy.id == id))
}

/// `x-ms-version` is required except on SAS requests. Older versions get baseline
/// behavior; newer ones need `--skip-api-version-check`.
fn check_version(app: &App, headers: &Headers<'_>, sas: bool) -> Result<()> {
    let Some(value) = headers.get("x-ms-version")? else {
        return if sas {
            Ok(())
        } else {
            Err(Error::MissingRequiredHeader)
        };
    };
    let requested = ApiVersion::parse(value).map_err(|_| Error::InvalidHeaderValue)?;
    if app
        .config
        .versions
        .admit(Service::File, &requested)
        .is_none()
    {
        return Err(Error::InvalidHeaderValue);
    }
    Ok(())
}

/// Test-only entry point for Bolero fuzzing of FileREST security descriptors (ADR-0069).
#[cfg(test)]
pub(crate) fn fuzz_security_descriptor(input: &[u8]) {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let encoded = STANDARD.encode(input);
    if let Ok(sddl) = sd::sddl_from_binary(&encoded) {
        let re_encoded = sd::binary_from_sddl(&sddl)
            .expect("valid binary security descriptor must convert back from SDDL");
        assert_eq!(
            sd::sddl_from_binary(&re_encoded).as_deref(),
            Ok(sddl.as_str())
        );
    }
    if let Ok(text) = std::str::from_utf8(input) {
        let _ = sd::sddl_from_binary(text);
        if let Ok(bin) = sd::binary_from_sddl(text) {
            assert!(
                sd::sddl_from_binary(&bin).is_ok(),
                "valid SDDL must decode back from binary: {text:?}"
            );
        }
    }
}
