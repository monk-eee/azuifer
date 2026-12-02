//! Operation handlers: parse typed values from the request, call the store, build the response.

use super::{
    App,
    auth::Overrides,
    error::{Error, Result},
    lease::{self, Kind, Outcome},
    model::{AccessPolicy, Protocol},
    request::{Headers, Operation, Query, RawTarget, Target, file_length},
    resolve_target,
    response::{
        self, EntryDetail, ListEntriesView, decode_marker, empty, etag_headers,
        http_property_headers, node_headers, property_headers, set, share_headers,
    },
    store::{
        FilePatch, LeaseRequest, NewFile, ReadOptions, ReadRange, RenameFlags, ShareRef,
        SnapshotPolicy, Want,
    },
    time, xml,
};
use crate::versions::{Feature, feature_enabled};
use axum::{
    body::{Body, Bytes, to_bytes},
    http::StatusCode,
    response::Response,
};
use std::{net::IpAddr, ops::Range, sync::Arc, time::Duration};

const MAX_XML_BYTES: u64 = 1024 * 1024;

mod content;
mod links;
mod shares;

use content::{copy_file, list_ranges, put_range, put_range_from_url};
use links::{create_hard_link, create_symbolic_link, read_symbolic_link};
use shares::{create_share, get_user_delegation_key, list_shares, set_share_properties};

pub(super) struct Context<'a> {
    pub(super) app: &'a Arc<App>,
    /// The `x-ms-version` the request names (or its SAS `sv`, or the baseline).
    pub(super) version: String,
    pub(super) operation: Operation,
    pub(super) target: Target,
    /// The `Host` the client addressed, when it used host-style addressing.
    pub(super) host: Option<String>,
    pub(super) query: Query,
    pub(super) headers: Headers<'a>,
    pub(super) overrides: Overrides,
    /// Whether the destination request itself was authorized with a SAS token.
    pub(super) is_sas: bool,
    pub(super) principal: Option<crate::oauth::Principal>,
    pub(super) request_id: &'a str,
    pub(super) client_ip: Option<IpAddr>,
}

impl Context<'_> {
    /// Whether the request's `x-ms-version` is at or after the start of `feature`.
    fn at_least(&self, feature: Feature) -> bool {
        feature_enabled(feature, &self.version)
    }

    /// Operations that exist only from a given version answer as a service that does not
    /// know the `restype` would.
    fn require_feature(&self, feature: Feature) -> Result<()> {
        if !self.at_least(feature) {
            return Err(Error::InvalidQueryParameterValue);
        }
        Ok(())
    }

    /// SMB-only operations are refused on an NFS share.
    async fn deny_on_nfs(&self) -> Result<()> {
        let share = self.app.store.share(self.share()?).await?;
        if share.protocol == Protocol::Nfs {
            return Err(Error::XNfs4ShareDeniedException);
        }
        Ok(())
    }

    /// The path named by `x-ms-file-target-file`: a path from the share root, or the URL of
    /// a file of this share. Parsed as a URL path is, so percent-encoding applies, and NFS
    /// shares always preserve trailing dots regardless of `x-ms-allow-trailing-dot`.
    async fn share_path(&self, value: &str) -> Result<super::name::EntryPath> {
        if value.len() > 2048 || value.is_empty() {
            return Err(Error::InvalidHeaderValue);
        }
        let header_keep = self.headers.flag("x-ms-allow-trailing-dot")?;
        if value.starts_with("http://") || value.starts_with("https://") {
            let (raw, query) = local_source_raw(self, value)?;
            if raw.account != self.target.account || raw.share != self.target.share {
                return Err(Error::InvalidHeaderValue);
            }
            let source = resolve_header_target(self.app, raw, &query, header_keep).await?;
            return Ok(source.path);
        }
        let share = self.target.share.as_ref().ok_or(Error::InvalidUri)?;
        let raw = RawTarget::parse(&format!(
            "/{}/{}/{}",
            self.target.account.as_str(),
            share.as_str(),
            value.trim_start_matches('/')
        ))
        .map_err(|_| Error::InvalidHeaderValue)?;
        resolve_header_target(self.app, raw, &Query::default(), header_keep)
            .await
            .map(|target| target.path)
    }

    fn share(&self) -> Result<ShareRef> {
        Ok(ShareRef {
            account: self.target.account.clone(),
            share: self.target.share.clone().ok_or(Error::InvalidUri)?,
            snapshot: self.query.snapshot("sharesnapshot")?,
        })
    }

    /// The live share, for operations that snapshots do not support.
    fn live(&self) -> Result<ShareRef> {
        let target = self.share()?;
        if target.snapshot.is_some() {
            return Err(Error::ShareSnapshotOperationNotSupported);
        }
        Ok(target)
    }

    fn lease_id(&self) -> Result<Option<String>> {
        self.headers.lease_id("x-ms-lease-id")
    }

    fn now(&self) -> i64 {
        self.app.clock.now_millis()
    }

    fn endpoint(&self) -> String {
        let scheme = self.app.config.scheme();
        match &self.host {
            Some(host) => format!("{scheme}://{host}/"),
            None => format!(
                "{scheme}://{}/{}/",
                self.app.address,
                self.target.account.as_str()
            ),
        }
    }
}

fn with_node(status: StatusCode, node: &super::model::NodeInfo) -> Result<Response> {
    let mut response = empty(status);
    node_headers(response.headers_mut(), node)?;
    Ok(response)
}

fn with_etag(status: StatusCode, etag: &str, modified: i64) -> Result<Response> {
    let mut response = empty(status);
    etag_headers(response.headers_mut(), etag, modified)?;
    Ok(response)
}

pub(super) async fn execute(ctx: Context<'_>, body: Body) -> Result<Response> {
    use Operation as O;
    match ctx.operation {
        O::ListShares => list_shares(&ctx).await,
        O::GetUserDelegationKey => get_user_delegation_key(&ctx, body).await,
        O::CreateShare => create_share(&ctx).await,
        O::GetShareProperties | O::GetShareMetadata => {
            let share = ctx.app.store.share(ctx.share()?).await?;
            let mut response = empty(StatusCode::OK);
            share_headers(response.headers_mut(), &share, ctx.now())?;
            Ok(response)
        }
        O::SetShareProperties => set_share_properties(&ctx).await,
        O::SetShareMetadata => {
            let metadata = ctx.headers.metadata()?;
            let share = ctx
                .app
                .store
                .set_share_metadata(ctx.live()?, ctx.lease_id()?, metadata)
                .await?;
            with_etag(StatusCode::OK, &share.etag, share.modified)
        }
        O::DeleteShare => {
            let policy = match ctx.headers.get("x-ms-delete-snapshots")? {
                None => SnapshotPolicy::Refuse,
                Some("include") => SnapshotPolicy::Include,
                Some("include-leased") => SnapshotPolicy::IncludeLeased,
                Some(_) => return Err(Error::InvalidHeaderValue),
            };
            ctx.app
                .store
                .delete_share(ctx.share()?, ctx.lease_id()?, policy)
                .await?;
            Ok(empty(StatusCode::ACCEPTED))
        }
        // Azure serves Get Share ACL on an NFS share (live, F-14); Set Share ACL is unrecorded.
        O::GetShareAcl => {
            let (share, policies) = ctx.app.store.share_acl(ctx.live()?).await?;
            let mut reply = response::access_policies(&policies);
            etag_headers(reply.headers_mut(), &share.etag, share.modified)?;
            Ok(reply)
        }
        O::SetShareAcl => {
            ctx.deny_on_nfs().await?;
            let bytes = read_small(&ctx, body).await?;
            let policies = xml::parse_access_policies(&bytes)?;
            let share = ctx
                .app
                .store
                .set_share_acl(ctx.live()?, ctx.lease_id()?, policies)
                .await?;
            with_etag(StatusCode::OK, &share.etag, share.modified)
        }
        O::GetShareStats => {
            let target = ctx.live()?;
            let share = ctx.app.store.share(target.clone()).await?;
            let usage = ctx.app.store.share_usage(target).await?;
            let mut reply = response::share_stats(usage);
            etag_headers(reply.headers_mut(), &share.etag, share.modified)?;
            Ok(reply)
        }
        O::LeaseShare => {
            let request = lease_request(&ctx.headers)?;
            let (share, outcome) = ctx.app.store.lease_share(ctx.share()?, request).await?;
            lease_response(outcome, &share.etag, share.modified)
        }
        O::SnapshotShare => {
            let metadata = ctx
                .headers
                .has_metadata()
                .then(|| ctx.headers.metadata())
                .transpose()?;
            let share = ctx.app.store.snapshot_share(ctx.live()?, metadata).await?;
            let mut reply = with_etag(StatusCode::CREATED, &share.etag, share.modified)?;
            if let Some(snapshot) = share.snapshot {
                set(reply.headers_mut(), "x-ms-snapshot", &time::iso(snapshot))?;
            }
            Ok(reply)
        }
        O::CreatePermission => shares::create_permission(&ctx, body).await,
        O::GetPermission => shares::get_permission(&ctx).await,
        O::CreateDirectory => {
            let node = ctx
                .app
                .store
                .create_directory(
                    ctx.live()?,
                    ctx.target.path.clone(),
                    ctx.headers.smb(true, &ctx.version)?,
                    ctx.headers.metadata()?,
                    ctx.headers.posix()?,
                )
                .await?;
            with_node(StatusCode::CREATED, &node)
        }
        O::GetDirectoryProperties => {
            let node = ctx
                .app
                .store
                .node(
                    ctx.share()?,
                    ctx.target.path.clone(),
                    Want::Directory,
                    None,
                    ctx.headers.conditions()?,
                )
                .await?;
            let mut reply = empty(StatusCode::OK);
            property_headers(reply.headers_mut(), &node, ctx.now())?;
            Ok(reply)
        }
        O::SetDirectoryProperties => {
            let node = ctx
                .app
                .store
                .set_directory_properties(
                    ctx.live()?,
                    ctx.target.path.clone(),
                    ctx.headers.smb(false, &ctx.version)?,
                    ctx.headers.posix()?,
                )
                .await?;
            with_node(StatusCode::OK, &node)
        }
        O::GetDirectoryMetadata | O::GetFileMetadata => {
            let want = if ctx.operation == O::GetFileMetadata {
                Want::File
            } else {
                Want::Directory
            };
            let node = ctx
                .app
                .store
                .node(
                    ctx.share()?,
                    ctx.target.path.clone(),
                    want,
                    ctx.lease_id()?,
                    ctx.headers.conditions()?,
                )
                .await?;
            let mut reply = empty(StatusCode::OK);
            property_headers(reply.headers_mut(), &node, ctx.now())?;
            set(reply.headers_mut(), "content-length", "0")?;
            Ok(reply)
        }
        O::SetDirectoryMetadata | O::SetFileMetadata => {
            let want = if ctx.operation == O::SetFileMetadata {
                Want::File
            } else {
                Want::Directory
            };
            let node = ctx
                .app
                .store
                .set_metadata(
                    ctx.live()?,
                    ctx.target.path.clone(),
                    want,
                    ctx.lease_id()?,
                    ctx.headers.metadata()?,
                )
                .await?;
            let mut reply = with_etag(StatusCode::OK, &node.etag, node.modified)?;
            set(reply.headers_mut(), "x-ms-request-server-encrypted", "true")?;
            Ok(reply)
        }
        O::DeleteDirectory => {
            ctx.app
                .store
                .delete_directory(ctx.live()?, ctx.target.path.clone())
                .await?;
            Ok(empty(StatusCode::ACCEPTED))
        }
        O::ListFilesAndDirectories => list_entries(&ctx).await,
        O::RenameDirectory | O::RenameFile => rename(&ctx).await,
        O::ListDirectoryHandles
        | O::ListFileHandles
        | O::ForceCloseDirectoryHandles
        | O::ForceCloseFileHandles => handles(&ctx).await,
        O::CreateFile => create_file(&ctx).await,
        O::GetFile | O::GetFileProperties => get_file(&ctx).await,
        O::SetFileProperties => {
            let node = ctx
                .app
                .store
                .set_file_properties(
                    ctx.live()?,
                    ctx.target.path.clone(),
                    ctx.lease_id()?,
                    FilePatch {
                        length: file_length(&ctx.headers, "x-ms-content-length")?,
                        http: ctx.headers.http_properties()?,
                        smb: ctx.headers.smb(false, &ctx.version)?,
                        posix: ctx.headers.posix()?,
                    },
                )
                .await?;
            let mut reply = with_node(StatusCode::OK, &node)?;
            if node.nfs.is_some() {
                response::link_count_header(reply.headers_mut(), node.links)?;
            }
            Ok(reply)
        }
        O::DeleteFile => {
            let links = ctx
                .app
                .store
                .delete_file(ctx.live()?, ctx.target.path.clone(), ctx.lease_id()?)
                .await?;
            let mut reply = empty(StatusCode::ACCEPTED);
            if let Some(links) = links {
                response::link_count_header(reply.headers_mut(), links)?;
            }
            Ok(reply)
        }
        O::PutRange => put_range(&ctx, body).await,
        O::PutRangeFromUrl => put_range_from_url(&ctx).await,
        O::ListRanges => list_ranges(&ctx).await,
        O::CopyFile => copy_file(&ctx).await,
        O::AbortCopyFile => {
            if ctx.headers.get("x-ms-copy-action")? != Some("abort") {
                return Err(Error::InvalidHeaderValue);
            }
            let copy_id = ctx
                .query
                .get("copyid")
                .ok_or(Error::InvalidQueryParameterValue)?
                .to_owned();
            ctx.app
                .store
                .abort_copy(
                    ctx.live()?,
                    ctx.target.path.clone(),
                    copy_id,
                    ctx.lease_id()?,
                )
                .await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        O::LeaseFile => {
            ctx.deny_on_nfs().await?;
            let request = lease_request(&ctx.headers)?;
            let (node, outcome) = ctx
                .app
                .store
                .lease_file(ctx.share()?, ctx.target.path.clone(), request)
                .await?;
            lease_response(outcome, &node.etag, node.modified)
        }
        O::GetFileServiceProperties => {
            let properties = ctx
                .app
                .store
                .service_properties(ctx.target.account.clone())
                .await?;
            Ok(properties.to_response())
        }
        O::SetFileServiceProperties => {
            let bytes = read_small(&ctx, body).await?;
            let patch = super::service::Patch::parse(&bytes)?;
            ctx.app
                .store
                .set_service_properties(ctx.target.account.clone(), patch)
                .await?;
            Ok(empty(StatusCode::ACCEPTED))
        }
        O::RestoreShare => {
            let name = ctx
                .headers
                .get("x-ms-deleted-share-name")?
                .ok_or(Error::MissingRequiredHeader)?;
            let version = ctx
                .headers
                .get("x-ms-deleted-share-version")?
                .ok_or(Error::MissingRequiredHeader)?;
            let share = ctx
                .app
                .store
                .restore_share(
                    ctx.target.account.clone(),
                    name.to_owned(),
                    version.to_owned(),
                    ctx.share()?.share.as_str().to_owned(),
                )
                .await?;
            with_etag(StatusCode::CREATED, &share.etag, share.modified)
        }
        O::CreateHardLink => create_hard_link(&ctx).await,
        O::CreateSymbolicLink => create_symbolic_link(&ctx).await,
        O::GetSymbolicLink => read_symbolic_link(&ctx).await,
    }
}

async fn read_small(ctx: &Context<'_>, body: Body) -> Result<Bytes> {
    let length = ctx.headers.content_length()?;
    if length > MAX_XML_BYTES {
        return Err(Error::RequestBodyTooLarge);
    }
    let bytes = tokio::time::timeout(
        ctx.app.config.upload_timeout,
        to_bytes(body, MAX_XML_BYTES as usize),
    )
    .await
    .map_err(|_| Error::OperationTimedOut)?
    .map_err(|_| Error::InvalidInput)?;
    if bytes.len() as u64 != length {
        return Err(Error::InvalidInput);
    }
    Ok(bytes)
}

fn lease_request(headers: &Headers<'_>) -> Result<LeaseRequest> {
    let id =
        |name| -> Result<String> { headers.lease_id(name)?.ok_or(Error::MissingRequiredHeader) };
    match headers.required("x-ms-lease-action")? {
        "acquire" => {
            let duration = headers
                .required("x-ms-lease-duration")?
                .parse()
                .map_err(|_| Error::InvalidHeaderValue)?;
            Ok(LeaseRequest::Acquire {
                duration,
                proposed: headers.lease_id("x-ms-proposed-lease-id")?,
            })
        }
        "renew" => Ok(LeaseRequest::Renew(id("x-ms-lease-id")?)),
        "change" => Ok(LeaseRequest::Change {
            id: id("x-ms-lease-id")?,
            proposed: id("x-ms-proposed-lease-id")?,
        }),
        "release" => Ok(LeaseRequest::Release(id("x-ms-lease-id")?)),
        "break" => {
            let period = headers
                .number("x-ms-lease-break-period")?
                .map(|period| {
                    i64::try_from(period)
                        .ok()
                        .filter(|period| *period <= lease::MAX_BREAK_PERIOD)
                        .ok_or(Error::InvalidHeaderValue)
                })
                .transpose()?;
            Ok(LeaseRequest::Break(period))
        }
        _ => Err(Error::InvalidHeaderValue),
    }
}

fn lease_response(outcome: Outcome, etag: &str, modified: i64) -> Result<Response> {
    let (status, id, remaining) = match outcome {
        Outcome::Acquired(id) => (StatusCode::CREATED, Some(id), None),
        Outcome::Renewed(id) | Outcome::Changed(id) => (StatusCode::OK, Some(id), None),
        Outcome::Released => (StatusCode::OK, None, None),
        Outcome::Broken(seconds) => (StatusCode::ACCEPTED, None, Some(seconds)),
    };
    let mut reply = with_etag(status, etag, modified)?;
    if let Some(id) = id {
        set(reply.headers_mut(), "x-ms-lease-id", &id)?;
    }
    if let Some(seconds) = remaining {
        set(reply.headers_mut(), "x-ms-lease-time", &seconds.to_string())?;
    }
    Ok(reply)
}

async fn list_entries(ctx: &Context<'_>) -> Result<Response> {
    let includes = ctx.query.includes();
    let target = ctx.share()?;
    let marker = ctx.query.get("marker").filter(|marker| !marker.is_empty());
    let after = marker.map(decode_marker).transpose()?;
    let limit = ctx.query.limit()?;
    let prefix = ctx.query.get("prefix").filter(|prefix| !prefix.is_empty());
    let listing = ctx
        .app
        .store
        .list_directory(
            target.clone(),
            ctx.target.path.clone(),
            prefix.unwrap_or_default().to_owned(),
            after,
            limit,
        )
        .await?;
    let has = |name: &str| includes.iter().any(|include| include == name);
    let view = ListEntriesView {
        endpoint: &ctx.endpoint(),
        target: &target,
        directory: &ctx.target.path.joined(),
        prefix,
        marker,
        limit: ctx.query.get("maxresults").map(|_| limit),
        detail: EntryDetail {
            timestamps: has("timestamps"),
            etag: has("etag"),
            attributes: has("attributes"),
            permission_key: has("permissionkey"),
        },
    };
    Ok(response::list_entries(&view, &listing))
}

/// Splits a same-instance URL (or absolute path) into its raw target and query before
/// share-protocol-aware trailing-dot resolution.
fn local_source_raw(ctx: &Context<'_>, url: &str) -> Result<(RawTarget, Query)> {
    let path_and_query = if let Some(rest) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    {
        let (authority, path) = rest.split_once('/').ok_or(Error::InvalidHeaderValue)?;
        let host = authority.split(':').next().unwrap_or_default();
        let port = authority
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok());
        // Azure CLI builds source URLs as `{account}.file.core.windows.net` regardless of the
        // configured endpoint, so a host-style name of a configured account is local too.
        let host_account = host
            .split_once(".file.")
            .and_then(|(account, _)| crate::domain::AccountName::parse(account).ok())
            .filter(|account| ctx.app.config.accounts.contains_key(account))
            .filter(|account| ctx.app.config.serves(crate::config::Service::File, account));
        if let Some(account) = host_account {
            format!("/{}/{path}", account.as_str())
        } else if port == Some(ctx.app.address.port()) {
            format!("/{path}")
        } else {
            return Err(Error::NotImplemented);
        }
    } else if url.starts_with('/') {
        url.to_owned()
    } else {
        return Err(Error::InvalidHeaderValue);
    };
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query.as_str(), ""));
    // Java's ShareFileClient encodes every `/` in x-ms-copy-source as `%2F` (including
    // the separator after the share name). Neither share names nor path components may
    // contain `/`, so `%2F`/`%2f` in the source path is always a segment separator.
    let normalized = path.replace("%2F", "/").replace("%2f", "/");
    let source = RawTarget::parse(&normalized).map_err(|_| Error::InvalidHeaderValue)?;
    Ok((source, Query::parse(Some(query))?))
}

/// Resolves a path coming from a request header (`x-ms-copy-source`, `x-ms-file-rename-source`,
/// or `x-ms-file-target-file`), translating entry-path syntax errors to `InvalidHeaderValue`.
async fn resolve_header_target(
    app: &App,
    raw: RawTarget,
    query: &Query,
    allow_trailing_dot: bool,
) -> Result<Target> {
    resolve_target(app, raw, query, allow_trailing_dot)
        .await
        .map_err(|error| match error {
            Error::InvalidResourceName
            | Error::InvalidFileOrDirectoryPathName
            | Error::InvalidUri => Error::InvalidHeaderValue,
            other => other,
        })
}

async fn rename(ctx: &Context<'_>) -> Result<Response> {
    if ctx.operation == Operation::RenameFile {
        if ctx.app.store.share(ctx.share()?).await?.protocol == Protocol::Nfs {
            return Err(Error::RenameOnNfs);
        }
    } else {
        ctx.deny_on_nfs().await?;
    }
    let url = ctx.headers.required("x-ms-file-rename-source")?;
    // Azure accepts only the URL of the source, not a bare path (live recording, F-06).
    if url.starts_with('/') {
        return Err(Error::InvalidRenameSource);
    }
    let keep = ctx.headers.flag("x-ms-source-allow-trailing-dot")?;
    let (raw, query) = local_source_raw(ctx, url)?;
    let source = raw
        .into_target(keep)
        .map_err(|_| Error::InvalidHeaderValue)?;
    if query.get("sharesnapshot").is_some() {
        return Err(Error::InvalidQueryParameterValue);
    }
    if source.account != ctx.target.account || source.share != ctx.target.share {
        return Err(Error::RenameAcrossAccountsAndSharesNotSupported);
    }
    if ctx.query.get("sharesnapshot").is_some() {
        return Err(Error::InvalidQueryParameterValue);
    }
    let replace = ctx.headers.flag("x-ms-file-rename-replace-if-exists")?;
    let ignore_readonly = ctx.headers.flag("x-ms-file-rename-ignore-readonly")?;
    if ignore_readonly && !replace {
        return Err(Error::InvalidHeaderValue);
    }
    let flags = RenameFlags {
        replace,
        ignore_readonly,
        source_lease: ctx.headers.lease_id("x-ms-source-lease-id")?,
        dest_lease: ctx.headers.lease_id("x-ms-destination-lease-id")?,
        content_type: ctx.headers.get("x-ms-content-type")?.map(str::to_owned),
        metadata: ctx
            .headers
            .has_metadata()
            .then(|| ctx.headers.metadata())
            .transpose()?,
        smb: ctx.headers.smb(false, &ctx.version)?,
    };
    let node = ctx
        .app
        .store
        .rename(ctx.live()?, source.path, ctx.target.path.clone(), flags)
        .await?;
    with_node(StatusCode::OK, &node)
}

/// Handles are recorded metadata only: there is no SMB session, so none are ever open.
async fn handles(ctx: &Context<'_>) -> Result<Response> {
    ctx.deny_on_nfs().await?;
    let (want, close) = match ctx.operation {
        Operation::ListDirectoryHandles => (Want::Directory, false),
        Operation::ForceCloseDirectoryHandles => (Want::Directory, true),
        Operation::ListFileHandles => (Want::File, false),
        _ => (Want::File, true),
    };
    ctx.app
        .store
        .node(
            ctx.share()?,
            ctx.target.path.clone(),
            want,
            None,
            Default::default(),
        )
        .await?;
    if !close {
        return Ok(response::no_handles());
    }
    ctx.headers.required("x-ms-handle-id")?;
    let mut reply = empty(StatusCode::OK);
    set(reply.headers_mut(), "x-ms-number-of-handles-closed", "0")?;
    set(reply.headers_mut(), "x-ms-number-of-handles-failed", "0")?;
    Ok(reply)
}

async fn create_file(ctx: &Context<'_>) -> Result<Response> {
    match ctx.headers.required("x-ms-type")? {
        value if value.eq_ignore_ascii_case("file") => {}
        _ => return Err(Error::InvalidHeaderValue),
    }
    if let Some(kind) = ctx.headers.get("x-ms-file-file-type")?
        && !kind.eq_ignore_ascii_case("Regular")
    {
        return Err(Error::InvalidHeaderValue);
    }
    let length =
        file_length(&ctx.headers, "x-ms-content-length")?.ok_or(Error::MissingRequiredHeader)?;
    let protocol = ctx.app.store.share(ctx.share()?).await?.protocol;
    if protocol == Protocol::Nfs && ctx.headers.get("x-ms-file-permission")?.is_some() {
        return Err(Error::PermissionHeaderOnNfs);
    }
    if protocol == Protocol::Smb && ctx.headers.get("x-ms-mode")?.is_some() {
        return Err(Error::PosixHeaderOnSmb);
    }
    let node = ctx
        .app
        .store
        .create_file(
            ctx.live()?,
            ctx.target.path.clone(),
            NewFile {
                length,
                http: ctx.headers.http_properties()?.unwrap_or_default(),
                smb: ctx.headers.smb(true, &ctx.version)?,
                metadata: ctx.headers.metadata()?,
                posix: ctx.headers.posix()?,
            },
            ctx.lease_id()?,
        )
        .await?;
    with_node(StatusCode::CREATED, &node)
}

async fn get_file(ctx: &Context<'_>) -> Result<Response> {
    let head = ctx.operation == Operation::GetFileProperties;
    let range = if head { None } else { ctx.headers.range()? };
    let want_md5 = !head && ctx.headers.flag("x-ms-range-get-content-md5")?;
    if want_md5 && range.is_none() {
        return Err(Error::InvalidHeaderValue);
    }
    let read = ctx
        .app
        .store
        .read_file(
            ctx.share()?,
            ctx.target.path.clone(),
            ReadOptions {
                lease_id: ctx.lease_id()?,
                conditions: ctx.headers.conditions()?,
                range: range.map(|range| ReadRange {
                    start: range.start,
                    end: range.end,
                }),
                want_md5,
                with_body: !head,
            },
        )
        .await?;
    let node = &read.info;
    let status = if read.range.is_some() {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    let mut reply = empty(status);
    let headers = reply.headers_mut();
    property_headers(headers, node, ctx.now())?;
    http_property_headers(headers, node)?;
    for (name, value) in &ctx.overrides.0 {
        set(headers, name, value)?;
    }
    // Azure sends the header on a read and not on Get File Properties.
    if !head {
        set(headers, "accept-ranges", "bytes")?;
    }
    match &read.range {
        Some(range) => {
            set(
                headers,
                "content-length",
                &(range.end - range.start).to_string(),
            )?;
            set(
                headers,
                "content-range",
                &format!("bytes {}-{}/{}", range.start, range.end - 1, node.length),
            )?;
        }
        None => set(headers, "content-length", &node.length.to_string())?,
    }
    if let Some(md5) = read.md5.as_ref().or(if read.range.is_none() {
        node.http.md5.as_ref()
    } else {
        None
    }) {
        set(headers, "content-md5", md5)?;
    }
    if !head {
        *reply.body_mut() = Body::from_stream(read.body.into_stream());
    }
    Ok(reply)
}

#[allow(dead_code)]
fn _types(_: Range<u64>, _: Duration, _: Kind, _: AccessPolicy) {}
