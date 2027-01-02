//! Runs a parsed, authorized Blob operation against the store and maps the
//! outcome to its Azure response.

use crate::blob;
use crate::{
    acl,
    blob::app::App,
    blob::auth::Credentials,
    blob::lifecycle::LifecycleOperation,
    blob::page::{BlobKind, PageOperation},
    blob::sas::Connection,
    domain::{BlobInfo, BlobWrite},
    events::{Change, EventType, event_url},
    protocol::{self, ContainerView, Operation, SourceRequest, UploadOptions},
    respond::{self, empty, entity_response, set, write_response},
    store::{LeaseResult, PathRead, SourceBytes, body_error},
};
use axum::{body::Body, http::StatusCode, response::Response};
use azuifer_core::{
    checksum::{Checksums, Hasher},
    conditions::Conditions,
    delegation,
    domain::{AccountName, BlobKey, BlockList, ByteRange, CopyRecord, Entity, Error, Result},
    lease::LeaseAction,
    receive::Incoming,
    service_props::ServiceProperties,
    trace::CopyTrace,
    wire::Xml,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use uuid::Uuid;

mod lifecycle;
mod page;

/// Facts about the request that operations need beyond their typed arguments.
pub(crate) struct Context<'a> {
    pub(crate) host: Option<&'a str>,
    pub(crate) account: &'a AccountName,
    pub(crate) credentials: &'a Credentials,
    pub(crate) connection: &'a Connection,
    pub(crate) request_id: &'a str,
    /// The `x-ms-client-request-id` the client sent, which an event reports back.
    pub(crate) client_request_id: Option<&'a str>,
    pub(crate) secondary: bool,
}

/// The `x-ms-client-request-id` header, when it is text.
pub(crate) fn client_request_id(parts: &axum::http::request::Parts) -> Option<&str> {
    parts
        .headers
        .get("x-ms-client-request-id")
        .and_then(|value| value.to_str().ok())
}

/// What an event reports about a blob a request created or deleted.
pub(crate) struct Written<'a> {
    /// The blob's new entity; a deletion has none.
    pub(crate) entity: Option<&'a Entity>,
    pub(crate) content_type: String,
    /// A deletion has none.
    pub(crate) length: Option<u64>,
    pub(crate) kind: BlobKind,
}

/// Reports a committed Blob service write to the event subscriptions (ADR-0090). Does nothing
/// when events are off.
pub(crate) fn publish(
    app: &App,
    ctx: &Context<'_>,
    event_type: EventType,
    api: &'static str,
    key: &BlobKey,
    written: Written<'_>,
) {
    if let Some((events, change)) = change(app, ctx, event_type, api, key, written) {
        events.emit(change);
    }
}

/// The change to report, with the publisher to report it to; `None` when events are off.
fn change(
    app: &App,
    ctx: &Context<'_>,
    event_type: EventType,
    api: &'static str,
    key: &BlobKey,
    written: Written<'_>,
) -> Option<(crate::events::Events, Change)> {
    // Azure documents only block and page blobs as event sources (ADR-0090).
    if matches!(written.kind, BlobKind::Append { .. }) {
        return None;
    }
    let events = app.config.events.clone()?;
    let change = Change {
        event_type,
        api,
        url: event_url(&storage_endpoint(app, key.container.account.as_str()), key),
        key: key.clone(),
        request_id: ctx.request_id.to_owned(),
        client_request_id: ctx.client_request_id.map(str::to_owned),
        etag: written.entity.map(|entity| entity.tag.simple().to_string()),
        content_type: written.content_type,
        content_length: written.length,
        blob_type: written.kind.name(),
        content_offset: None,
    };
    Some((events, change))
}

pub(crate) fn copy_trace(app: &App, op: &Operation, ctx: &Context<'_>) -> Option<CopyTrace> {
    let (name, source) = match op {
        Operation::CopyBlob(_, _, source) => ("Copy Blob", source),
        Operation::PutBlobFromUrl(_, _, source) => ("Put Blob From URL", source),
        Operation::PutBlockFromUrl(_, _, _, source, _) => ("Put Block From URL", source),
        Operation::Page(PageOperation::PutPageFromUrl(_, _, source)) => {
            ("Put Page From URL", source)
        }
        Operation::Page(PageOperation::AppendBlockFromUrl(_, _, source)) => {
            ("Append Block From URL", source)
        }
        Operation::Lifecycle(LifecycleOperation::IncrementalCopy(copy)) => {
            ("Incremental Copy Blob", &copy.source)
        }
        _ => return None,
    };
    Some(if is_external(app, ctx, source) {
        CopyTrace::External(name)
    } else {
        CopyTrace::Local(name)
    })
}

pub(crate) async fn execute(
    app: &App,
    op: Operation,
    body: Body,
    ctx: &Context<'_>,
) -> Result<Response> {
    if ctx.secondary && !op.is_read_only() {
        return Err(Error::Ext(
            crate::blob::lifecycle::LifecycleError::InsufficientAccountPermissions,
        ));
    }
    let store = &app.store;
    match op {
        Operation::ListContainers(account, page, options) => {
            let endpoint = storage_endpoint(app, account.as_str());
            let xml = respond::container_list_xml(&endpoint, &page);
            if options.deleted {
                let page = store
                    .list_containers_with_deleted(account, page, options.system)
                    .await?;
                return lifecycle::list_containers(xml, page, options.metadata);
            }
            let page = store
                .list_containers_filtered(account, page, options.system)
                .await?;
            respond::list_containers(xml, page, options.metadata)
        }
        Operation::GetServiceProperties(account) => {
            let properties = store.service_properties(account).await?;
            Ok(properties
                .to_xml()
                .finish("StorageServiceProperties", StatusCode::OK))
        }
        Operation::SetServiceProperties(account, options) => {
            let (bytes, _) = read_bounded(app, body, &options).await?;
            let update = ServiceProperties::parse(&bytes)?;
            store.set_service_properties(account, update).await?;
            Ok(empty(StatusCode::ACCEPTED))
        }
        Operation::UserDelegationKey(account, options) => {
            let Credentials::Bearer(principal) = ctx.credentials else {
                return Err(Error::AuthenticationFailed);
            };
            let (bytes, _) = read_bounded(app, body, &options).await?;
            delegation::respond(
                &app.config.delegation,
                &account,
                principal,
                &bytes,
                app.clock.now(),
                app.config.api_version.as_str(),
                ctx.request_id,
            )
        }
        Operation::ServiceStats => {
            // Azure serves replication statistics only from the read-only secondary endpoint.
            if !ctx.secondary {
                return Err(Error::Ext(
                    crate::blob::lifecycle::LifecycleError::StatsOnPrimary,
                ));
            }
            let mut xml = Xml::root("StorageServiceStats", &[]);
            xml.open("GeoReplication");
            xml.element("Status", "live");
            xml.element("LastSyncTime", &httpdate::fmt_http_date(app.clock.now()));
            xml.close("GeoReplication");
            Ok(xml.finish("StorageServiceStats", StatusCode::OK))
        }
        Operation::AccountInfo => {
            let mut response = empty(StatusCode::OK);
            let headers = response.headers_mut();
            set(headers, "x-ms-sku-name", "Standard_LRS")?;
            set(headers, "x-ms-account-kind", "StorageV2")?;
            set(
                headers,
                "x-ms-is-hns-enabled",
                if app.config.hns_accounts.contains(ctx.account) {
                    "true"
                } else {
                    "false"
                },
            )?;
            Ok(response)
        }
        Operation::CreateContainer(key, options) => entity_response(
            StatusCode::CREATED,
            store.create_container(key, options).await?,
        ),
        Operation::ContainerProperties(key, lease, view) => {
            let info = store.container(key, lease).await?;
            respond::container_response(info, matches!(view, ContainerView::Metadata))
        }
        Operation::SetContainerMetadata(key, metadata, guard) => entity_response(
            StatusCode::OK,
            store.set_container_metadata(key, metadata, guard).await?,
        ),
        Operation::GetContainerAcl(key, lease) => {
            let info = store.container(key, lease).await?;
            respond::acl_response(info.entity, info.public_access, &info.identifiers)
        }
        Operation::SetContainerAcl(key, options, public_access, guard) => {
            let (bytes, _) = read_bounded(app, body, &options).await?;
            let identifiers = acl::parse(&bytes)?;
            entity_response(
                StatusCode::OK,
                store
                    .set_container_acl(key, public_access, identifiers, guard)
                    .await?,
            )
        }
        Operation::LeaseContainer(key, action, guard) => {
            lease_response(action, store.lease_container(key, action, guard).await?)
        }
        Operation::DeleteContainer(key, guard) => {
            store.delete_container(key, guard).await?;
            Ok(empty(StatusCode::ACCEPTED))
        }
        Operation::ListBlobs(key, request, lease) => {
            if blob::snapshot::is_extended(&request.include) {
                return blob::snapshot::list(app, key, request, lease).await;
            }
            let endpoint = storage_endpoint(app, key.account.as_str());
            let xml = respond::blob_list_xml(&endpoint, key.name.as_str(), &request);
            let include = request.include.clone();
            let hierarchical = app.config.hns_accounts.contains(&key.account);
            let listing = store.list_blobs(key, request, lease).await?;
            respond::list_blobs(xml, listing, &include, hierarchical)
        }
        Operation::ListDeletedPaths(key, request) => {
            let endpoint = storage_endpoint(app, key.account.as_str());
            let xml = crate::blob::hns::list_xml(&endpoint, key.name.as_str(), &request);
            let page = store
                .list_deleted_paths(
                    key,
                    request.page.prefix,
                    request.after,
                    request.page.limit,
                    ctx.credentials.dfs_caller(false),
                )
                .await?;
            crate::blob::hns::listing(xml, page)
        }
        Operation::UndeletePath(key, id) => crate::blob::hns::undeleted(
            store
                .undelete_path(key, id, ctx.credentials.dfs_caller(true))
                .await?,
        ),
        Operation::PutBlob(key, body_options, mut options) => {
            options.create_only = !ctx.credentials.allows_overwrite();
            // Azure stores an MD5 for a single write whether or not the client sent one.
            let upload = store
                .receive(body, &body_options, Hasher::new(), app.config.upload_idle)
                .await?;
            let checksum = upload.checksums.response(body_options.checksum);
            let create_only = options.create_only;
            let content_type = options.headers.content_type.clone();
            let length = upload.len();
            let (entity, encryption) = store.put_blob(key.clone(), options, upload).await.map_err(
                |error| match error {
                    // Put Blob over an existing blob with a create-only SAS (live, B-51).
                    Error::PermissionMismatch if create_only => Error::UnauthorizedBlobOverwrite,
                    other => other,
                },
            )?;
            publish(
                app,
                ctx,
                EventType::BlobCreated,
                "PutBlob",
                &key,
                Written {
                    entity: Some(&entity),
                    content_type,
                    length: Some(length),
                    kind: BlobKind::Block,
                },
            );
            write_response(
                entity_response(StatusCode::CREATED, entity)?,
                checksum,
                &encryption,
            )
        }
        Operation::PutBlobFromUrl(key, mut options, request) => {
            options.create_only = !ctx.credentials.allows_overwrite();
            let (copy_properties, copy_tags) = (request.copy_properties, request.copy_tags);
            let declared = request.checksum;
            let (source, _) = read_source_detailed(app, ctx, request).await?;
            if copy_properties {
                options.headers = source.info.headers.clone();
            }
            if copy_tags {
                options.tags = source.info.tags.clone();
            }
            let checksum = source.upload.checksums.source_response(declared);
            let (entity, encryption) = store.put_blob(key, options, source.upload).await?;
            write_response(
                entity_response(StatusCode::CREATED, entity)?,
                checksum,
                &encryption,
            )
        }
        Operation::PutBlock(key, id, options, lease, encryption) => {
            let create_only = !ctx.credentials.allows_overwrite();
            let digests = Hasher::declared(options.checksum);
            let upload = store
                .receive(body, &options, digests, app.config.upload_idle)
                .await?;
            let checksum = upload.checksums.response(options.checksum);
            let effective = store
                .put_block(key, id, upload, lease, create_only, encryption)
                .await?;
            write_response(empty(StatusCode::CREATED), checksum, &effective)
        }
        Operation::PutBlockFromUrl(key, id, lease, request, encryption) => {
            let create_only = !ctx.credentials.allows_overwrite();
            let declared = request.checksum;
            let (source, _) = read_source_detailed(app, ctx, request).await?;
            let checksum = source.upload.checksums.source_response(declared);
            let effective = store
                .put_block(key, id, source.upload, lease, create_only, encryption)
                .await?;
            write_response(empty(StatusCode::CREATED), checksum, &effective)
        }
        Operation::PutBlockList(key, body_options, mut options) => {
            options.create_only = !ctx.credentials.allows_overwrite();
            let (bytes, checksums) = read_bounded(app, body, &body_options).await?;
            let blocks = protocol::parse_block_list(&bytes)?;
            let content_type = options.headers.content_type.clone();
            let (entity, encryption, length) = store
                .commit_blocks(
                    key.clone(),
                    options,
                    blocks,
                    app.config.max_assembled_blob_bytes,
                )
                .await?;
            publish(
                app,
                ctx,
                EventType::BlobCreated,
                "PutBlockList",
                &key,
                Written {
                    entity: Some(&entity),
                    content_type,
                    length: Some(length),
                    kind: BlobKind::Block,
                },
            );
            write_response(
                entity_response(StatusCode::CREATED, entity)?,
                checksums.response(body_options.checksum),
                &encryption,
            )
        }
        Operation::GetBlockList(key, kind, guard) => {
            block_list_response(store.blocks(key, kind, guard).await?)
        }
        Operation::ReadBlob(key, options) => {
            let with_body = options.with_body;
            let hns = app.config.hns_accounts.contains(&key.container.account);
            match store.read_path(key, options).await? {
                PathRead::File(download)
                    if with_body && download.info.lifecycle.incremental.is_some() =>
                {
                    Err(Error::Ext(crate::blob::lifecycle::LifecycleError::OperationNotAllowedOnIncrementalCopyBlob))
                }
                PathRead::File(download) => {
                    // A Blob read of a file on an HNS account names the resource type (D-21).
                    respond::download_response(*download, ctx.credentials.overrides()).map(
                        |mut response| {
                            if hns {
                                response.headers_mut().insert(
                                    "x-ms-resource-type",
                                    axum::http::HeaderValue::from_static("file"),
                                );
                            }
                            response
                        },
                    )
                }
                PathRead::Directory(entity, metadata, encryption) => {
                    respond::blob_directory_response(StatusCode::OK, entity, metadata, &encryption)
                }
            }
        }
        Operation::BlobMetadata(key, guard, customer_key) => {
            let download = store
                .read_path(
                    key,
                    crate::domain::BlobRead {
                        guard,
                        range: None,
                        with_body: false,
                        range_checksum: None,
                        customer_key,
                    },
                )
                .await?;
            match download {
                PathRead::File(download) => respond::blob_metadata_response(*download),
                PathRead::Directory(entity, metadata, encryption) => {
                    respond::blob_directory_response(StatusCode::OK, entity, metadata, &encryption)
                }
            }
        }
        Operation::SetBlobProperties(key, headers, md5, replace, guard, change) => {
            let (entity, sequence) = store
                .set_blob_properties(key, headers, md5, replace, guard, change)
                .await?;
            let mut response = entity_response(StatusCode::OK, entity)?;
            if let Some(sequence) = sequence {
                set(
                    response.headers_mut(),
                    "x-ms-blob-sequence-number",
                    &sequence.to_string(),
                )?;
            }
            Ok(response)
        }
        Operation::SetBlobMetadata(key, metadata, guard, encryption) => {
            let (entity, effective) = store
                .set_blob_metadata(key, metadata, guard, encryption)
                .await?;
            let mut response = entity_response(StatusCode::OK, entity)?;
            crate::blob::encryption::write_response_headers(response.headers_mut(), &effective);
            Ok(response)
        }
        Operation::SetBlobTier(key, selector, tier, guard) => {
            let rehydrating = store.set_blob_tier(key, selector, tier, guard).await?;
            Ok(empty(if rehydrating {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            }))
        }
        Operation::LeaseBlob(key, action, conditions) => {
            lease_response(action, store.lease_blob(key, action, conditions).await?)
        }
        Operation::CopyBlob(key, mut options, request) => {
            options.create_only = !ctx.credentials.allows_overwrite();
            let hold = app
                .config
                .async_copy_delay
                .filter(|_| !request.requires_sync);
            let choices = (request.replace_metadata, request.copy_tags);
            let (source, display) = if is_external(app, ctx, &request) {
                require_append_to_seal(request.seal)?;
                read_source(app, ctx, request).await?
            } else {
                let resolved = resolve_source(app, ctx, &request).await?;
                if let Some(response) =
                    page::copy_ranges(app, ctx, &key, &options, &resolved, &request).await?
                {
                    return Ok(response);
                }
                require_append_to_seal(request.seal)?;
                read_resolved(app, resolved, request).await?
            };
            let write = copy_write(options, &source.info, choices, display);
            let id = write
                .copy
                .as_ref()
                .map(|copy| copy.id.clone())
                .unwrap_or_default();
            let copied = change(
                app,
                ctx,
                EventType::BlobCreated,
                "CopyBlob",
                &key,
                Written {
                    entity: None,
                    content_type: write.headers.content_type.clone(),
                    length: Some(source.upload.len()),
                    kind: BlobKind::Block,
                },
            );
            let (entity, encryption) = match hold {
                Some(delay) => {
                    // Azure reports a copy when it completes.
                    let completion = copied.map(|(events, mut change)| {
                        Box::new(move |entity: Entity| {
                            change.etag = Some(entity.tag.simple().to_string());
                            events.emit(change);
                        }) as crate::store::Completion
                    });
                    store
                        .put_blob_pending(key, write, source.upload, delay, completion)
                        .await?
                }
                None => {
                    let (entity, encryption) = store.put_blob(key, write, source.upload).await?;
                    if let Some((events, mut change)) = copied {
                        change.etag = Some(entity.tag.simple().to_string());
                        events.emit(change);
                    }
                    (entity, encryption)
                }
            };
            let mut response = entity_response(StatusCode::ACCEPTED, entity)?;
            set(response.headers_mut(), "x-ms-copy-id", &id)?;
            let status = if hold.is_some() { "pending" } else { "success" };
            set(response.headers_mut(), "x-ms-copy-status", status)?;
            crate::blob::encryption::insert_encryption_identity(
                response.headers_mut(),
                &encryption,
            );
            Ok(response)
        }
        Operation::AbortCopy(key, copy_id, lease) => {
            store.abort_copy(key, copy_id, lease).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Operation::DeleteBlob(
            key,
            guard,
            removal,
            crate::blob::snapshot::DeleteType::Permanent,
        ) => blob::snapshot::delete_response(
            store
                .permanent_delete_blob(key, guard, removal.selector)
                .await?,
        ),
        Operation::DeleteBlob(key, guard, removal, crate::blob::snapshot::DeleteType::Standard) => {
            // Azure reports deleting a blob, not one of its snapshots or versions.
            let reported = app.config.events.is_some()
                && removal.selector.is_none()
                && removal.snapshots != crate::blob::snapshot::DeleteSnapshots::Only;
            let summary = if reported {
                store.blob_summary(key.clone()).await?
            } else {
                None
            };
            let deletion = store.delete_path(key.clone(), guard, removal).await?;
            if let Some((content_type, kind, _)) = summary {
                publish(
                    app,
                    ctx,
                    EventType::BlobDeleted,
                    "DeleteBlob",
                    &key,
                    Written {
                        entity: None,
                        content_type,
                        length: None,
                        kind,
                    },
                );
            }
            blob::snapshot::delete_response(deletion)
        }
        Operation::Page(operation) => page::execute(app, operation, body, ctx).await,
        Operation::Lifecycle(operation) => lifecycle::execute(app, operation, ctx).await,
        Operation::QueryBlob(..) => crate::blob::query::execute(app, op, body, ctx).await,
        other => blob::snapshot::execute(app, other, body, ctx).await,
    }
}

pub(crate) fn storage_endpoint(app: &App, account: &str) -> String {
    format!("{}://{}/{account}/", app.config.scheme(), app.address)
}

/// Authorizes and reads a copy source: on this listener, or when the operator
/// allowed its host, on another one.
async fn read_source(
    app: &App,
    ctx: &Context<'_>,
    request: SourceRequest,
) -> Result<(SourceBytes, String)> {
    let expected = request.checksum;
    let (source, display) = fetch_source(app, ctx, request).await?;
    // Nothing is written unless the bytes that arrived are the ones the caller hashed.
    source.upload.checksums.verify(expected)?;
    Ok((source, display))
}

async fn read_source_detailed(
    app: &App,
    ctx: &Context<'_>,
    request: SourceRequest,
) -> Result<(SourceBytes, String)> {
    let expected = request.checksum;
    let (source, display) = fetch_source(app, ctx, request).await?;
    source.upload.checksums.verify_detailed(expected)?;
    Ok((source, display))
}

async fn fetch_source(
    app: &App,
    ctx: &Context<'_>,
    request: SourceRequest,
) -> Result<(SourceBytes, String)> {
    if is_external(app, ctx, &request) {
        read_external(app, request).await
    } else {
        let resolved = resolve_source(app, ctx, &request).await?;
        read_resolved(app, resolved, request).await
    }
}

/// Only an append blob can be sealed: a copy of any other type that asks for it is invalid.
fn require_append_to_seal(seal: Option<bool>) -> Result<()> {
    if seal == Some(true) {
        Err(Error::InvalidHeader)
    } else {
        Ok(())
    }
}

fn is_external(app: &App, ctx: &Context<'_>, request: &SourceRequest) -> bool {
    !request.url.is_local(app.address.port(), ctx.host)
}

/// Reads a source on an allowed host (`--allow-external-copy-sources`). Source
/// conditions and leases belong to Azure sources, so they are refused here.
async fn read_external(app: &App, request: SourceRequest) -> Result<(SourceBytes, String)> {
    if request.bearer.is_some()
        || request.guard.lease.is_some()
        || request.guard.conditions != Conditions::default()
    {
        return Err(Error::Unsupported);
    }
    let target = blob::external::Target::new(&request.url);
    let range = request.range.as_ref().map(ByteRange::header_value);
    let remote = blob::external::open(
        &app.config.external_copy_sources,
        &target,
        range.as_deref(),
        app.config.max_assembled_blob_bytes,
        app.config.upload_idle,
    )
    .await?;
    let now = u64::try_from(app.clock.now_millis() / 1000).unwrap_or_default();
    let source = blob::external::read(&app.store, remote, now).await?;
    Ok((source, target.display().to_owned()))
}

/// Resolves a copy source on this listener and checks the caller may read it.
async fn resolve_source(
    app: &App,
    ctx: &Context<'_>,
    request: &SourceRequest,
) -> Result<blob::copy::Resolved> {
    let resolved = request.url.resolve(app.address.port(), ctx.host)?;
    blob::copy::authorize_source(
        &app.store,
        &app.config,
        ctx.credentials,
        ctx.account,
        &resolved,
        ctx.connection,
        request.bearer.as_ref(),
    )
    .await?;
    Ok(resolved)
}

async fn read_resolved(
    app: &App,
    resolved: blob::copy::Resolved,
    request: SourceRequest,
) -> Result<(SourceBytes, String)> {
    let source = app
        .store
        .read_source(
            resolved.key.clone(),
            resolved.selector,
            request.guard,
            request.range,
        )
        .await
        .map_err(|error| match error {
            Error::BlobMissing | Error::ContainerMissing => Error::CopySourceMissing,
            other => other,
        })?;
    Ok((source, resolved.display))
}

/// The destination write of a Copy Blob: source properties, and source
/// metadata unless the request supplied its own.
fn copy_write(
    mut options: BlobWrite,
    source: &BlobInfo,
    (replace_metadata, copy_tags): (bool, bool),
    display: String,
) -> BlobWrite {
    options.headers = source.headers.clone();
    if !replace_metadata {
        options.metadata = source.metadata.clone();
    }
    if copy_tags {
        options.tags = source.tags.clone();
    }
    options.md5 = source
        .md5
        .as_deref()
        .and_then(|md5| STANDARD.decode(md5).ok())
        .and_then(|md5| md5.try_into().ok());
    options.copy = Some(CopyRecord {
        id: Uuid::new_v4().to_string(),
        source: display,
        state: Default::default(),
    });
    options
}

fn lease_response(action: LeaseAction, result: LeaseResult) -> Result<Response> {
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

pub(crate) fn block_list_response(list: BlockList) -> Result<Response> {
    let mut xml = Xml::root("BlockList", &[]);
    for (tag, blocks) in [
        ("CommittedBlocks", list.committed),
        ("UncommittedBlocks", list.uncommitted),
    ] {
        if let Some(blocks) = blocks {
            xml.open(tag);
            for (id, length) in blocks {
                xml.open("Block");
                xml.element("Name", &id);
                xml.element("Size", &length.0.to_string());
                xml.close("Block");
            }
            xml.close(tag);
        }
    }
    let mut response = xml.finish("BlockList", StatusCode::OK);
    set(
        response.headers_mut(),
        "x-ms-blob-content-length",
        &list.length.0.to_string(),
    )?;
    if let Some(entity) = list.entity {
        respond::entity_headers(response.headers_mut(), entity)?;
    }
    Ok(response)
}

/// Reads a small body (XML) completely and verifies its checksum.
pub(crate) async fn read_bounded(
    app: &App,
    body: Body,
    options: &UploadOptions,
) -> Result<(axum::body::Bytes, Checksums)> {
    let bytes = Incoming::new(body, app.config.upload_idle)
        .collect(options.length.0 as usize)
        .await
        .map_err(body_error)?;
    if bytes.len() as u64 != options.length.0 {
        return Err(Error::InvalidLength);
    }
    let mut hash = Hasher::new();
    hash.update(&bytes);
    let checksums = hash.finish(options.checksum)?;
    Ok((bytes, checksums))
}
