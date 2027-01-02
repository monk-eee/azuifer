//! Azure Data Lake Storage Gen2 (DFS) on the shared Blob/DFS namespace (ADR-0003, ADR-0020).
//!
//! Authentication reuses the Blob credential checks and the shared clock. Requests parse into typed operations (`request`), run against the
//! store, and map to DFS JSON responses (`respond`, `error`).

mod auth;
mod error;
mod headers;
mod params;
mod request;
mod respond;
mod token;

use crate::blob;
use crate::{
    blob::auth::{Authorization, Credentials},
    blob::encryption::{EncryptionRequest, write_response_headers},
    blob::sas::Connection,
    config::{Config, Service},
    domain::ContainerCreate,
    store::{Append, Caller, PathError, Store},
};
use anyhow::Context as _;
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, request::Parts},
    response::Response,
};
use azuifer_core::domain::{Error, Metadata, PublicAccess, Result};
use azuifer_core::{
    checksum::Hasher,
    clock::Clock,
    cors, trace as telemetry,
    wire::{self, empty, entity_response, set},
};
use error::{DfsError, error_response};
use request::{DELETE_BATCH, Operation, View};
use std::{convert::Infallible, sync::Arc};
use token::Continuation;
use tracing::Instrument as _;
use uuid::Uuid;

struct App {
    config: Arc<Config>,
    store: Store,
    clock: Clock,
    version: HeaderValue,
    /// Serves requests addressed to the account's `blob` host on this listener.
    blob: Arc<crate::blob::app::App>,
}

pub fn router(
    config: Arc<Config>,
    store: Store,
    clock: Clock,
    blob: Arc<crate::blob::app::App>,
) -> anyhow::Result<Router> {
    let version = HeaderValue::from_str(config.versions.baseline(Service::Dfs).as_str())
        .context("invalid HTTP version in the protocol manifest")?;
    let app = App {
        config,
        store,
        clock,
        version,
        blob,
    };
    Ok(Router::new().fallback(dispatch).with_state(Arc::new(app)))
}

/// Whether the request addresses `{account}.blob.{domain}`, which the Data Lake SDKs use
/// for their Blob calls (properties, metadata, downloads) against a DFS URL.
fn is_blob_host(request: &Request) -> bool {
    let host = request
        .uri()
        .authority()
        .map(axum::http::uri::Authority::as_str)
        .or_else(|| {
            request
                .headers()
                .get("host")
                .and_then(|value| value.to_str().ok())
        });
    azuifer_core::address::host_account("blob", host).is_some()
}

/// Proxy ordinary Blob calls for SDKs that cannot derive a Blob host from an IP endpoint.
/// Deleted-path operations are host-specific (D-21), including encoded selector names/values.
fn is_blob_query(request: &Request) -> bool {
    let Ok(query) = crate::protocol::parse_query(request.uri().query()) else {
        return false; // The DFS parser will report the invalid query rather than forwarding it.
    };
    let comp = query.get("comp").map(String::as_str);
    let restype = query.get("restype").map(String::as_str);
    match (request.method(), restype, comp) {
        (&Method::PUT, None, Some("undelete")) => false,
        (&Method::GET, Some("container"), Some("list")) if query.contains_key("showonly") => false,
        _ => restype.is_some() || comp.is_some(),
    }
}

/// Rewrites a host-style `{account}.{from}.{domain}` Host header to `{account}.{to}.{domain}`.
fn rewrite_host(request: &mut Request, from: &str, to: &str) {
    let Some(host) = request
        .headers()
        .get("host")
        .and_then(|value| value.to_str().ok())
    else {
        return;
    };
    if azuifer_core::address::host_account(from, Some(host)).is_none() {
        return;
    }
    let mut labels = host.splitn(3, '.');
    let (Some(account), Some(_), Some(rest)) = (labels.next(), labels.next(), labels.next()) else {
        return;
    };
    if let Ok(value) = HeaderValue::from_str(&format!("{account}.{to}.{rest}")) {
        request.headers_mut().insert("host", value);
    }
}

async fn dispatch(State(app): State<Arc<App>>, mut request: Request) -> Response {
    if is_blob_host(&request) {
        return crate::blob::app::dispatch(State(app.blob.clone()), request).await;
    }
    if is_blob_query(&request) {
        // The JS Data Lake SDK sends Blob calls to the `dfs` host; the Blob service
        // resolves the account from a `blob` host.
        rewrite_host(&mut request, "dfs", "blob");
        return crate::blob::app::dispatch(State(app.blob.clone()), request).await;
    }
    let request_id = Uuid::new_v4().to_string();
    let now = app.clock.now();
    let (parts, body) = request.into_parts();
    let head = parts.method == Method::HEAD;
    let client_request_id = parts.headers.get("x-ms-client-request-id").cloned();
    let preflight = parts.method == Method::OPTIONS;
    let mut reports_version = true;
    let mut response = if preflight {
        cors_preflight(&app, &parts, &request_id, now).await
    } else {
        match handle(&app, &parts, body, &request_id).await {
            Ok(response) => response,
            Err(error) => {
                reports_version = !matches!(
                    error,
                    DfsError::SharedKeyLite
                        | DfsError::NoAuthenticationInformation
                        | DfsError::UnsupportedSas
                );
                error_response(error, &request_id, now)
            }
        }
    };
    let headers = response.headers_mut();
    if reports_version {
        headers.insert("x-ms-version", app.version.clone());
    }
    if let Some(id) = client_request_id {
        headers.insert("x-ms-client-request-id", id);
    }
    if wire::request_headers(headers, &request_id, app.clock.now()).is_err() {
        return error_response(Error::Internal.into(), &request_id, now);
    }
    // After the standard headers, so an exposed `x-ms-*` pattern covers them.
    if !preflight {
        add_cors(&app, &parts, &mut response).await;
    }
    if head {
        if response.status().is_client_error() || response.status().is_server_error() {
            response.headers_mut().remove("content-type");
            response.headers_mut().remove("content-length");
            // An unknown-length empty body keeps Axum from adding Content-Length: 0.
            *response.body_mut() = Body::from_stream(futures_util::stream::empty::<
                std::result::Result<Bytes, Infallible>,
            >());
        } else {
            *response.body_mut() = Body::empty();
        }
    }
    tracing::info!(%request_id, status = response.status().as_u16(), "dfs request");
    response
}

/// The CORS rules of the account's Blob service, which the Data Lake endpoint reads: it
/// has no rules of its own (ADR-0048). Empty when the account has none.
async fn cors_rules(app: &App, parts: &Parts) -> Vec<azuifer_core::service_props::CorsRule> {
    let Some(account) = cors::account_of("dfs", parts) else {
        return Vec::new();
    };
    match app.store.service_properties(account).await {
        Ok(properties) => properties.cors.unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

/// Answers a browser preflight, anonymously, from the account's Blob CORS rules.
async fn cors_preflight(
    app: &App,
    parts: &Parts,
    request_id: &str,
    now: std::time::SystemTime,
) -> Response {
    let rules = cors_rules(app, parts).await;
    match cors::respond(&parts.headers, &rules) {
        Ok(response) => response,
        Err(cors::Refusal::Malformed(_)) => {
            error_response(Error::CorsHeaderMissing.into(), request_id, now)
        }
        Err(cors::Refusal::NoRule) => error_response(Error::CorsPreflight.into(), request_id, now),
    }
}

/// Adds `Access-Control-*` headers when a rule allows the request's origin and method.
async fn add_cors(app: &App, parts: &Parts, response: &mut Response) {
    if parts.headers.contains_key("origin") {
        let rules = cors_rules(app, parts).await;
        cors::decorate(&rules, &parts.headers, parts.method.as_str(), response);
    }
}

/// Authenticates, authorizes and runs one request.
async fn handle(
    app: &App,
    parts: &Parts,
    body: Body,
    request_id: &str,
) -> std::result::Result<Response, DfsError> {
    let now = app.clock.now();
    let (operation, caller) = async {
        let signing_time = azuifer_core::auth::signing_time(&app.clock, &parts.headers);
        let authenticated = auth::authenticate(parts, &app.config, now, signing_time).await?;
        if matches!(authenticated.credentials, Credentials::Anonymous) {
            return Err(DfsError::NoAuthenticationInformation);
        }
        let caller = authenticated
            .credentials
            .dfs_caller(azuifer_core::oauth::is_write(&parts.method));
        let parsed = request::parse(parts, &authenticated, &app.config, &caller, request_id)?;
        if let Credentials::Sas(token) = &authenticated.credentials
            && match token.kind {
                blob::sas::Kind::Service { .. } => parsed.sas.service.is_none(),
                blob::sas::Kind::Account => parsed.sas.account.is_none(),
            }
        {
            return Err(DfsError::UnsupportedSas);
        }
        let connection = Connection {
            now,
            client_ip: azuifer_core::sas::peer_ip(parts),
            https: app.config.https,
        };
        blob::auth::authorize(
            &app.store,
            Authorization {
                credentials: &authenticated.credentials,
                target: &authenticated.target,
                need: &parsed.sas,
                connection: &connection,
            },
        )
        .await?;
        for check in parsed.access {
            app.store
                .authorize_path(caller.clone(), check.key, check.path, check.need)
                .await?;
        }
        Ok::<_, DfsError>((parsed.operation, caller))
    }
    .instrument(telemetry::authenticate_span())
    .await?;
    let ids = Ids {
        request: request_id,
        client: crate::blob::exec::client_request_id(parts),
    };
    telemetry::storage(execute(app, operation, body, caller, &ids), None).await
}

/// The request IDs an event reports back.
struct Ids<'a> {
    request: &'a str,
    client: Option<&'a str>,
}

/// Reports a `FlushWithClose` on a hierarchical-namespace account to the event subscriptions
/// (ADR-0090). Reading the file's content type fails only the report, never the flush.
async fn report_flush(
    app: &App,
    ids: &Ids<'_>,
    key: azuifer_core::domain::BlobKey,
    entity: azuifer_core::domain::Entity,
    length: u64,
) {
    let Some(events) = &app.config.events else {
        return;
    };
    if !app.config.hns_accounts.contains(&key.container.account) {
        return;
    }
    let Ok(Some((content_type, kind, _))) = app.store.blob_summary(key.clone()).await else {
        return;
    };
    let endpoint = crate::blob::exec::storage_endpoint(&app.blob, key.container.account.as_str());
    events.emit(crate::events::Change {
        event_type: crate::events::EventType::BlobCreated,
        api: "FlushWithClose",
        url: crate::events::event_url(&endpoint, &key),
        key,
        request_id: ids.request.to_owned(),
        client_request_id: ids.client.map(str::to_owned),
        etag: Some(entity.tag.simple().to_string()),
        content_type,
        content_length: Some(length),
        blob_type: kind.name(),
        content_offset: Some(length),
    });
}

async fn execute(
    app: &App,
    operation: Operation,
    body: Body,
    caller: Caller,
    ids: &Ids<'_>,
) -> std::result::Result<Response, DfsError> {
    let store = &app.store;
    Ok(match operation {
        Operation::ListFilesystems(account, page) => {
            let page = store.list_containers(account, page).await?;
            respond::list_filesystems(page)?
        }
        Operation::CreateFilesystem(key, metadata, encryption) => {
            let created = ContainerCreate {
                metadata,
                public_access: PublicAccess::default(),
                encryption: encryption.clone(),
            };
            let entity = store.create_container(key, created).await?;
            respond::filesystem(StatusCode::CREATED, entity, None, &encryption)?
        }
        Operation::SetFilesystemProperties(key, metadata, guard) => {
            let entity = store.set_container_metadata(key, metadata, guard).await?;
            respond::filesystem_updated(entity)?
        }
        Operation::FilesystemProperties(key) => {
            respond::filesystem_properties(store.container(key, None).await?)?
        }
        Operation::DeleteFilesystem(key, guard) => {
            store.delete_filesystem(key, guard).await?;
            empty(StatusCode::ACCEPTED)
        }
        Operation::ListPaths(list) => {
            let (entity, page) = store
                .list_paths(list.key, list.directory, list.recursive, list.page)
                .await?;
            respond::list_paths(entity, page)?
        }
        Operation::CreatePath(request) => {
            // A scope the filesystem policy refuses is an unsupported header on Create Path, not a
            // policy violation; a customer key keeps the policy error (live, D-20).
            let scoped = matches!(request.encryption, EncryptionRequest::Scope(_));
            let created = store
                .create_path(*request)
                .await
                .map_err(|error| match error {
                    PathError::Shared(Error::EncryptionPolicyForbidden) if scoped => {
                        DfsError::UnsupportedHeader
                    }
                    other => DfsError::from(other),
                })?;
            let mut response = entity_response(StatusCode::CREATED, created.entity)?;
            let headers = response.headers_mut();
            headers.insert("content-length", HeaderValue::from_static("0"));
            write_response_headers(headers, &created.encryption);
            if let Some(lease) = created.lease {
                set(headers, "x-ms-lease-id", &lease.text())?;
            }
            response
        }
        Operation::RenamePath(request) => {
            let (entity, encryption) = store.rename_path(*request).await?;
            let mut response = entity_response(StatusCode::CREATED, entity)?;
            write_response_headers(response.headers_mut(), &encryption);
            response
        }
        Operation::Append(request) => {
            let request::AppendRequest {
                key,
                position,
                upload: options,
                guard,
                lease,
                flush,
                encryption,
            } = *request;
            let digests = Hasher::declared(options.checksum);
            let upload = store
                .receive(body, &options, digests, app.config.upload_idle)
                .await?;
            let (name, value) = upload.checksums.response(options.checksum);
            let appended = store
                .append_path(Append {
                    key,
                    position,
                    upload,
                    guard,
                    lease,
                    limit: app.config.max_assembled_blob_bytes,
                    flush,
                    encryption,
                })
                .await?;
            // Still `202`: verified against live Azure (WD-041), with both ETag and Last-Modified.
            let mut response = match appended.flushed {
                Some(entity) => entity_response(StatusCode::ACCEPTED, entity)?,
                None => empty(StatusCode::ACCEPTED),
            };
            let reported = appended.lease;
            let headers = response.headers_mut();
            set(headers, name, &value)?;
            write_response_headers(headers, &appended.encryption);
            if let Some(lease) = reported {
                set(headers, "x-ms-lease-id", &lease.text())?;
            }
            response
        }
        Operation::Flush(request, close) => {
            let key = request.key.clone();
            let (entity, length, encryption) = store.flush_path(*request).await?;
            if close {
                report_flush(app, ids, key, entity, length).await;
            }
            let mut response = entity_response(StatusCode::OK, entity)?;
            let headers = response.headers_mut();
            set(headers, "content-length", "0")?;
            set(headers, "x-ms-content-length", &length.to_string())?;
            write_response_headers(headers, &encryption);
            response
        }
        Operation::SetProperties(key, guard, update, encryption) => {
            let (entity, effective) = store
                .set_path_properties(key, guard, update, encryption)
                .await?;
            let mut response = entity_response(StatusCode::OK, entity)?;
            write_response_headers(response.headers_mut(), &effective);
            response
        }
        Operation::SetAccess(key, path, update, guard) => {
            let entity = store.set_access(key, path, update, guard, caller).await?;
            entity_response(StatusCode::OK, entity)?
        }
        Operation::SetAccessRecursive(request) => {
            let outcome = store.change_access_recursive(*request).await?;
            recursive_response(outcome)?
        }
        Operation::ReadPath(key, options) => {
            let view = store.read_path_view(key, options, true).await?;
            if matches!(view.read, crate::store::PathRead::Directory(..)) {
                return Err(Error::PathConflict.into());
            }
            respond::path_view(view, true, View::Properties)?
        }
        Operation::PathProperties(key, Some(path), guard, view, customer_key) => {
            let options = crate::domain::BlobRead {
                guard,
                range: None,
                with_body: false,
                range_checksum: None,
                customer_key,
            };
            let found = store
                .read_path_view(
                    azuifer_core::domain::BlobKey {
                        container: key,
                        path,
                    },
                    options,
                    view != View::AccessControl,
                )
                .await?;
            respond::path_view(found, false, view)?
        }
        Operation::PathProperties(key, None, _, _, _) => {
            let (entity, attributes) = store.access_of(key).await?;
            let view = crate::store::PathView {
                read: crate::store::PathRead::Directory(
                    entity,
                    Metadata::new(),
                    Default::default(),
                ),
                attributes,
                directory_properties: Metadata::new(),
                directory_encryption: Default::default(),
            };
            respond::path_view(view, false, View::AccessControl)?
        }
        Operation::DeletePath {
            key,
            guard,
            recursive,
            continuation,
        } => {
            if continuation
                .as_ref()
                .is_some_and(|token| token.path() != key.path.as_str())
            {
                return Err(Error::InvalidQuery.into());
            }
            let parent_deletion_id = continuation.and_then(Continuation::into_deletion_id);
            let outcome = store
                .delete_tree(key, guard, DELETE_BATCH, recursive, parent_deletion_id)
                .await?;
            let mut response = empty(StatusCode::OK);
            if let Some(path) = outcome.continuation {
                set(
                    response.headers_mut(),
                    "x-ms-continuation",
                    &Continuation::delete(&path, outcome.deletion_id).render(),
                )?;
            } else if let Some(deletion_id) = outcome.deletion_id {
                set(response.headers_mut(), "x-ms-deletion-id", &deletion_id)?;
            }
            response
        }
        Operation::LeasePath(key, action, conditions) => {
            let result = store.lease_path(key, action, conditions).await?;
            lease_response(action, result)?
        }
    })
}

fn lease_response(
    action: azuifer_core::lease::LeaseAction,
    result: crate::store::LeaseResult,
) -> Result<Response> {
    use azuifer_core::lease::LeaseAction;
    let status = match action {
        LeaseAction::Acquire { .. } => StatusCode::CREATED,
        LeaseAction::Break { .. } => StatusCode::ACCEPTED,
        _ => StatusCode::OK,
    };
    let mut response = entity_response(status, result.entity)?;
    match (action, result.id, result.break_seconds) {
        (LeaseAction::Break { .. }, _, Some(seconds)) => {
            set(
                response.headers_mut(),
                "x-ms-lease-time",
                &seconds.to_string(),
            )?;
        }
        (LeaseAction::Release(_), _, _) => (),
        (_, Some(id), _) => set(response.headers_mut(), "x-ms-lease-id", &id.text())?,
        _ => (),
    }
    Ok(response)
}

fn recursive_response(outcome: crate::store::RecursiveOutcome) -> Result<Response> {
    let failed: Vec<_> = outcome
        .failures
        .iter()
        .map(|failure| {
            serde_json::json!({
                "name": failure.name,
                "type": if failure.kind == azuifer_core::posix::PathKind::Directory { "DIRECTORY" } else { "FILE" },
                "errorMessage": "This request is not authorized to perform this operation using this permission.",
            })
        })
        .collect();
    let body = serde_json::json!({
        "directoriesSuccessful": outcome.directories,
        "filesSuccessful": outcome.files,
        "failureCount": failed.len(),
        "failedEntries": failed,
    });
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert("x-ms-namespace-enabled", HeaderValue::from_static("true"));
    if let Some(path) = outcome.next {
        set(
            headers,
            "x-ms-continuation",
            &Continuation::after(&path).render(),
        )?;
    }
    Ok(response)
}

/// Test-only entry point for Bolero fuzzing of DFS continuation tokens, `x-ms-rename-source`,
/// and `x-ms-undelete-source` (ADR-0067, ADR-0069).
#[cfg(any(test, feature = "test-util"))]
pub fn fuzz_params_and_continuation(input: &[u8]) {
    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    if let Ok(token) = Continuation::parse(text) {
        assert_eq!(
            Continuation::parse(&token.render()),
            Ok(token),
            "valid DFS continuation token must round-trip"
        );
    }
    let container = azuifer_core::domain::ContainerKey {
        account: azuifer_core::domain::AccountName::parse("testaccount").expect("valid account"),
        name: azuifer_core::domain::ContainerName::parse("lake").expect("valid container"),
    };
    let target = azuifer_core::domain::BlobKey {
        container: container.clone(),
        path: azuifer_core::domain::BlobPath::parse("dir/file.txt".to_owned()).expect("valid path"),
    };
    if let Ok(value) = HeaderValue::from_str(text) {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-ms-rename-source", value.clone());
        headers.insert("x-ms-undelete-source", value);
        let _ = params::rename_source(&headers, &container);
        let _ = crate::blob::hns::undelete_source(&headers, &target);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(host: &str, target: &str) -> Request {
        axum::http::Request::builder()
            .uri(target)
            .header("host", host)
            .body(Body::empty())
            .unwrap()
    }

    #[test]
    fn blob_calls_on_the_dfs_host_are_moved_to_the_blob_host() {
        let mut blob = request("acct1.dfs.localhost:10003", "/fs?restype=container");
        assert!(is_blob_query(&blob));
        rewrite_host(&mut blob, "dfs", "blob");
        assert_eq!(blob.headers()["host"], "acct1.blob.localhost:10003");
        assert!(is_blob_host(&blob));

        let mut path_style = request("127.0.0.1:10003", "/acct1/fs?restype=container");
        rewrite_host(&mut path_style, "dfs", "blob");
        assert_eq!(path_style.headers()["host"], "127.0.0.1:10003");
    }

    #[test]
    fn dfs_requests_are_not_mistaken_for_blob_calls() {
        assert!(!is_blob_query(&request(
            "h",
            "/fs/p?action=append&position=0"
        )));
        assert!(!is_blob_query(&request(
            "h",
            "/fs?resource=filesystem&recursive=true"
        )));
        let list_blob = request("h", "/fs?comp=list&restype=container");
        assert!(is_blob_query(&list_blob));

        let show_deleted = request("h", "/fs?restype=container&comp=list&showonly=deleted");
        assert!(!is_blob_query(&show_deleted));

        let undelete_path = axum::http::Request::builder()
            .method(Method::PUT)
            .uri("/fs/dir/file?comp=undelete")
            .header("host", "h")
            .body(Body::empty())
            .unwrap();
        assert!(!is_blob_query(&undelete_path));

        let restore_container = axum::http::Request::builder()
            .method(Method::PUT)
            .uri("/fs?restype=container&comp=undelete")
            .header("host", "h")
            .body(Body::empty())
            .unwrap();
        assert!(is_blob_query(&restore_container));
    }
}
