//! Azure Data Lake Storage Gen2 (DFS) on the shared Blob/DFS namespace (ADR-0003, ADR-0020).
//!
//! Authentication reuses the Blob credential checks, the shared clock and the Blob
//! request-slot limit. Requests parse into typed operations (`request`), run against the
//! store, and map to DFS JSON responses (`respond`, `error`).

mod auth;
mod error;
mod headers;
mod params;
mod request;
mod respond;
mod token;

use crate::{
    blob_auth::{self, Authorization, Credentials},
    blob_encryption::write_response_headers,
    blob_sas::Connection,
    clock::Clock,
    config::{Config, PERMIT_WAIT, Service},
    cors,
    domain::{ContainerCreate, Error, Metadata, PublicAccess, Result},
    store::{Append, Caller, Store},
    telemetry,
    wire::{self, empty, entity_response, set},
};
use anyhow::Context as _;
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, request::Parts},
    response::Response,
};
use error::{DfsError, error_response};
use futures_util::StreamExt as _;
use request::{DELETE_BATCH, DeletedListFormat, Operation, View};
use std::sync::Arc;
use token::Continuation;
use tokio::sync::Semaphore;
use tracing::Instrument as _;
use uuid::Uuid;

struct App {
    config: Arc<Config>,
    store: Store,
    permits: Arc<Semaphore>,
    clock: Clock,
    version: HeaderValue,
    /// Serves requests addressed to the account's `blob` host on this listener.
    blob: Arc<crate::server::App>,
}

pub(crate) fn router(
    config: Arc<Config>,
    store: Store,
    permits: Arc<Semaphore>,
    clock: Clock,
    blob: Arc<crate::server::App>,
) -> anyhow::Result<Router> {
    let version = HeaderValue::from_str(config.versions.baseline(Service::Dfs).as_str())
        .context("invalid HTTP version in the protocol manifest")?;
    let app = App {
        config,
        store,
        permits,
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
    crate::address::host_account("blob", host).is_some()
}

/// Whether a path-style request uses a Blob-only query parameter. The Data Lake clients
/// cannot derive a `blob` host from an IP endpoint, so AzCopy lists a filesystem through
/// the Blob API on the DFS URL itself; DFS operations never use `restype` or `comp`,
/// except the Azure Data Lake SDK soft-delete wire forms (`showonly=deleted` listing and
/// `PUT ?comp=undelete` path restore, ADR-0067).
fn is_blob_query(request: &Request) -> bool {
    request.uri().query().is_some_and(|query| {
        query.split('&').any(|pair| {
            let name = pair.split('=').next().unwrap_or_default();
            name.eq_ignore_ascii_case("restype") || name.eq_ignore_ascii_case("comp")
        })
    })
}

/// Whether the request uses one of the Azure Data Lake SDK soft-delete wire forms
/// (`GET ?restype=container&comp=list&showonly=...` or `PUT ?comp=undelete` without `restype`),
/// which must stay on the DFS listener rather than forwarding to Blob (ADR-0067).
fn is_dfs_soft_delete_query(request: &Request) -> bool {
    let Some(query) = request.uri().query() else {
        return false;
    };
    let mut restype = None;
    let mut comp = None;
    let mut has_showonly = false;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name.eq_ignore_ascii_case("restype") {
            restype = Some(value);
        } else if name.eq_ignore_ascii_case("comp") {
            comp = Some(value);
        } else if name.eq_ignore_ascii_case("showonly") {
            has_showonly = true;
        }
    }
    match *request.method() {
        Method::GET => has_showonly && restype == Some("container") && comp == Some("list"),
        Method::PUT => restype.is_none() && comp == Some("undelete"),
        _ => false,
    }
}

/// Whether a request on a `blob` host is really a Data Lake SDK soft-delete call: the
/// deleted-path listing, or `PUT ?comp=undelete` with `x-ms-undelete-source`, which Blob's own
/// Undelete Blob never sends.
fn is_sdk_soft_delete_call(request: &Request) -> bool {
    is_dfs_soft_delete_query(request)
        && (request.method() == Method::GET
            || request.headers().contains_key("x-ms-undelete-source"))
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
    if crate::address::host_account(from, Some(host)).is_none() {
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
    if is_sdk_soft_delete_call(&request) {
        // The Data Lake SDKs send `list_deleted_paths` and `_undelete_path` to
        // `{account}.blob.{domain}` on this port; the DFS handler resolves the account from
        // a `dfs` host (ADR-0067).
        rewrite_host(&mut request, "blob", "dfs");
    } else if is_blob_host(&request) {
        return crate::server::dispatch(State(app.blob.clone()), request).await;
    }
    if is_blob_query(&request) && !is_dfs_soft_delete_query(&request) {
        // The JS Data Lake SDK sends Blob calls to the `dfs` host; the Blob service
        // resolves the account from a `blob` host.
        rewrite_host(&mut request, "dfs", "blob");
        return crate::server::dispatch(State(app.blob.clone()), request).await;
    }
    let request_id = Uuid::new_v4().to_string();
    let now = app.clock.now();
    let (parts, body) = request.into_parts();
    let head = parts.method == Method::HEAD;
    let client_request_id = parts.headers.get("x-ms-client-request-id").cloned();
    let preflight = parts.method == Method::OPTIONS;
    let mut response = if preflight {
        cors_preflight(&app, &parts, &request_id, now).await
    } else {
        match tokio::time::timeout(PERMIT_WAIT, app.permits.clone().acquire_owned()).await {
            Ok(Ok(permit)) => match handle(&app, &parts, body, &request_id).await {
                Ok(mut response) => {
                    if parts.method == Method::GET {
                        wire::retain_download_permit(&mut response, permit);
                    }
                    response
                }
                Err(error) => error_response(error, &request_id, now),
            },
            _ => error_response(Error::Busy.into(), &request_id, now),
        }
    };
    let headers = response.headers_mut();
    headers.insert("x-ms-version", app.version.clone());
    if let Some(id) = client_request_id {
        headers.insert("x-ms-client-request-id", id);
    }
    if set(headers, "x-ms-request-id", &request_id)
        .and_then(|()| set(headers, "date", &httpdate::fmt_http_date(app.clock.now())))
        .is_err()
    {
        return error_response(Error::Internal.into(), &request_id, now);
    }
    // After the standard headers, so an exposed `x-ms-*` pattern covers them.
    if !preflight {
        add_cors(&app, &parts, &mut response).await;
    }
    if head {
        *response.body_mut() = Body::empty();
        if response.status().is_client_error() || response.status().is_server_error() {
            response.headers_mut().remove("content-type");
        }
    }
    tracing::info!(%request_id, status = response.status().as_u16(), "dfs request");
    response
}

/// The CORS rules of the account's Blob service, which the Data Lake endpoint reads: it
/// has no rules of its own (ADR-0048). Empty when the account has none.
async fn cors_rules(app: &App, parts: &Parts) -> Vec<crate::service_props::CorsRule> {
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
    match cors::answer(&parts.headers, &rules) {
        Ok(headers) => {
            let mut response = empty(StatusCode::OK);
            response.headers_mut().extend(headers);
            response
        }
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
        cors::decorate(
            &rules,
            &parts.headers,
            parts.method.as_str(),
            response.headers_mut(),
        );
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
        let authenticated = auth::authenticate(parts, &app.config, now)?;
        if matches!(authenticated.credentials, Credentials::Anonymous) {
            return Err(DfsError::AuthorizationFailure);
        }
        let caller = authenticated.credentials.dfs_caller();
        let parsed = request::parse(parts, &authenticated, &app.config, &caller, request_id)?;
        let connection = Connection {
            now,
            client_ip: crate::sas::peer_ip(parts),
            https: app.config.tls.is_some(),
        };
        blob_auth::authorize(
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
    telemetry::storage(execute(app, operation, body, caller), None).await
}

async fn receive(app: &App, body: Body, upload: &mut crate::store::Upload) -> Result<()> {
    let receive = async {
        let mut data = body.into_data_stream();
        while let Some(chunk) = data.next().await {
            let chunk = chunk.map_err(|_| Error::InvalidLength)?;
            upload.append(&chunk).await?;
        }
        Ok(())
    };
    tokio::time::timeout(app.config.upload_timeout, receive)
        .await
        .map_err(|_| Error::Timeout)?
}

async fn execute(
    app: &App,
    operation: Operation,
    body: Body,
    caller: Caller,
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
        Operation::ListDeletedPaths(list) => {
            let (_, page) = store
                .list_deleted_paths(
                    list.key.clone(),
                    list.prefix.clone(),
                    list.recursive,
                    list.after,
                    list.limit,
                )
                .await?;
            match list.format {
                DeletedListFormat::Json => respond::list_deleted_paths_json(page)?,
                DeletedListFormat::Xml {
                    marker,
                    limit_given,
                } => {
                    let endpoint =
                        crate::blob_exec::storage_endpoint(&app.blob, list.key.account.as_str());
                    respond::list_deleted_paths_xml(
                        respond::DeletedXmlMeta {
                            endpoint: &endpoint,
                            container: list.key.name.as_str(),
                            prefix: &list.prefix,
                            marker: marker.as_deref(),
                            limit: limit_given.then_some(list.limit),
                        },
                        page,
                    )?
                }
            }
        }
        Operation::CreatePath(request) => {
            let created = store.create_path(*request).await?;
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
            let mut upload = store.begin_upload(options.length).await?;
            receive(app, body, &mut upload).await?;
            let upload = upload.finish(options.checksum).await?;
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
        Operation::Flush(request) => {
            let (entity, length, encryption) = store.flush_path(*request).await?;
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
                    crate::domain::BlobKey {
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
        Operation::UndeletePath(key, deletion_id) => {
            respond::undeleted(store.undelete_path(key, deletion_id).await?)?
        }
        Operation::LeasePath(key, action, conditions) => {
            let result = store.lease_path(key, action, conditions).await?;
            lease_response(action, result)?
        }
    })
}

fn lease_response(
    action: crate::lease::LeaseAction,
    result: crate::store::LeaseResult,
) -> Result<Response> {
    use crate::lease::LeaseAction;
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
                "type": if failure.kind == crate::posix::PathKind::Directory { "DIRECTORY" } else { "FILE" },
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
#[cfg(test)]
pub(crate) fn fuzz_params_and_continuation(input: &[u8]) {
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
    let container = crate::domain::ContainerKey {
        account: crate::domain::AccountName::parse("testaccount").expect("valid account"),
        name: crate::domain::ContainerName::parse("lake").expect("valid container"),
    };
    let target = crate::domain::BlobKey {
        container: container.clone(),
        path: crate::domain::BlobPath::parse("dir/file.txt".to_owned()).expect("valid path"),
    };
    if let Ok(value) = HeaderValue::from_str(text) {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("x-ms-rename-source", value.clone());
        headers.insert("x-ms-undelete-source", value);
        let _ = params::rename_source(&headers, &container);
        let _ = params::undelete_source(&headers, &target);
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
        assert!(!is_dfs_soft_delete_query(&list_blob));

        let show_deleted = request("h", "/fs?restype=container&comp=list&showonly=deleted");
        assert!(is_blob_query(&show_deleted));
        assert!(is_dfs_soft_delete_query(&show_deleted));

        let undelete_path = axum::http::Request::builder()
            .method(Method::PUT)
            .uri("/fs/dir/file?comp=undelete")
            .header("host", "h")
            .body(Body::empty())
            .unwrap();
        assert!(is_dfs_soft_delete_query(&undelete_path));

        let restore_container = axum::http::Request::builder()
            .method(Method::PUT)
            .uri("/fs?restype=container&comp=undelete")
            .header("host", "h")
            .body(Body::empty())
            .unwrap();
        assert!(!is_dfs_soft_delete_query(&restore_container));
    }
}
