use crate::{
    blob::auth::{Credentials, Presented, Target},
    blob::copy::{CopySource, SourceBearer},
    blob::sas::{Need, Public, ScopePolicy},
    blob::snapshot::{Removal, Selector},
    blob::tags::TagFilter,
    config::{Config, Service},
    domain::{BlobRead, BlobWrite, ContainerCreate},
};
use axum::http::{HeaderMap, Method, request::Parts};
use azuifer_core::compat::Relax;
use azuifer_core::{
    address,
    checksum::Checksum,
    domain::{
        AccessTier, AccountName, ApiVersion, BlobKey, BlobPath, BlockId, BlockListKind, ByteRange,
        ContainerKey, ContainerName, ContentHeaders, ContentLength, Error, ListRequest, Metadata,
        PageRequest, PublicAccess, Result,
    },
    lease::{LeaseAction, LeaseId},
    stamp::Ticks,
};
use azuifer_core::{
    auth::{Query, header},
    conditions::{Conditions, Guard},
};
use std::time::SystemTime;

mod lifecycle;
mod page;

mod blob;
mod headers;
mod service;
#[cfg(test)]
mod tests;

use headers::{blob_write, decode};
pub(crate) use headers::{check, check_hns_path, upload_options};
pub use headers::{lease_action, parse_block_list, parse_query};

const MAX_BLOCK_LIST_BYTES: u64 = 8 * 1024 * 1024;
const MAX_XML_BODY_BYTES: u64 = 1024 * 1024;
const MAX_COMMITTED_BLOCKS: usize = 50_000;
const MAX_BATCH_BYTES: u64 = 4 * 1024 * 1024;

const CONDITIONS: &[&str] = &[
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
];
const DATE_CONDITIONS: &[&str] = &["if-modified-since", "if-unmodified-since"];
const LEASE: &[&str] = &["x-ms-lease-id"];
const TAGS: &[&str] = &["x-ms-tags"];
/// What Put Blob, Put Block List, and Copy Blob accept to protect the blob they create.
const PROTECTION: &[&str] = &[
    "x-ms-immutability-policy-until-date",
    "x-ms-immutability-policy-mode",
    "x-ms-legal-hold",
];
const TAG_CONDITION: &[&str] = &["x-ms-if-tags"];
const CHECKSUMS: &[&str] = &["content-md5", "x-ms-content-crc64"];
const BLOB_PROPERTIES: &[&str] = &[
    "x-ms-blob-content-type",
    "x-ms-blob-content-encoding",
    "x-ms-blob-content-language",
    "x-ms-blob-content-disposition",
    "x-ms-blob-cache-control",
    "x-ms-blob-content-md5",
];
const PLAIN_PROPERTIES: &[&str] = &[
    "content-encoding",
    "content-language",
    "content-disposition",
    "cache-control",
];
const SOURCE: &[&str] = &[
    "x-ms-copy-source",
    "x-ms-source-if-match",
    "x-ms-source-if-none-match",
    "x-ms-source-if-modified-since",
    "x-ms-source-if-unmodified-since",
    "x-ms-source-lease-id",
];
const SOURCE_BEARER: &[&str] = &["x-ms-copy-source-authorization"];
/// The hash of the source bytes, which Put Blob From URL takes only as MD5.
const SOURCE_MD5: &[&str] = &["x-ms-source-content-md5"];
const SOURCE_CHECKSUMS: &[&str] = &["x-ms-source-content-md5", "x-ms-source-content-crc64"];
const LEASE_HEADERS: &[&str] = &[
    "x-ms-lease-action",
    "x-ms-lease-id",
    "x-ms-lease-duration",
    "x-ms-proposed-lease-id",
    "x-ms-lease-break-period",
];

const fn need(
    service: Option<&'static str>,
    account: Option<(char, &'static str)>,
    public: Public,
) -> Need {
    Need {
        service,
        account,
        public,
        scope: ScopePolicy::Standard,
    }
}

const ANY_SAS: Need = need(Some("*"), Some(('*', "*")), Public::Never);
const LIST_CONTAINERS: Need = need(None, Some(('s', "l")), Public::Never);
const SERVICE_READ: Need = need(None, Some(('s', "r")), Public::Never);
const SERVICE_WRITE: Need = need(None, Some(('s', "w")), Public::Never);
/// Only a bearer token may ask for a user delegation key; the operation names no SAS permission.
const USER_DELEGATION_KEY: Need = need(None, None, Public::Never);
const CREATE_CONTAINER: Need = need(None, Some(('c', "wc")), Public::Never);
const DELETE_CONTAINER: Need = need(None, Some(('c', "d")), Public::Never);
// Azure refuses a container service SAS for these (B-61..B-63): only List Blobs and blob
// operations take one. It also refuses an Account SAS for the container ACL.
const READ_CONTAINER: Need = need(None, Some(('c', "r")), Public::Container);
const CONTAINER_ACL: Need = need(None, None, Public::Never);
const WRITE_CONTAINER: Need = need(None, Some(('c', "w")), Public::Never);
const LIST_BLOBS: Need = need(Some("l"), Some(('c', "l")), Public::Container);
const READ_BLOB: Need = need(Some("r"), Some(('o', "r")), Public::Blob);
/// Uncommitted blocks are never public: Azure asks an anonymous caller for credentials (B-71).
const READ_UNCOMMITTED: Need = need(Some("r"), Some(('o', "r")), Public::Credentials);
const CREATE_BLOB: Need = need(Some("wc"), Some(('o', "wc")), Public::Never);
const WRITE_BLOB: Need = need(Some("w"), Some(('o', "w")), Public::Never);
const DELETE_BLOB: Need = need(Some("d"), Some(('o', "d")), Public::Never);
const DELETE_BLOB_VERSION: Need = Need {
    service: Some("x"),
    account: Some(('o', "x")),
    public: Public::Never,
    scope: ScopePolicy::BlobVersion,
};
const PERMANENT_DELETE_BLOB: Need = need(Some("y"), Some(('o', "y")), Public::Never);
const BLOB_TAGS: Need = need(Some("t"), Some(('o', "t")), Public::Never);
const FIND_BLOBS_ACCOUNT: Need = need(None, Some(('o', "f")), Public::Never);
const FIND_BLOBS_CONTAINER: Need = need(Some("f"), Some(('o', "f")), Public::Never);

pub(crate) enum ContainerView {
    Properties,
    Metadata,
}

pub(crate) struct SourceRequest {
    pub(crate) url: CopySource,
    pub(crate) bearer: Option<SourceBearer>,
    pub(crate) guard: Guard,
    pub(crate) range: Option<ByteRange>,
    /// The x-ms-source-content-md5 or -crc64 the bytes read from the source must match.
    pub(crate) checksum: Option<Checksum>,
    /// Copy Blob: x-ms-seal-blob sets whether an append destination is sealed.
    pub(crate) seal: Option<bool>,
    /// Put Blob From URL: take content properties from the source (the default).
    pub(crate) copy_properties: bool,
    /// Copy Blob: any `x-ms-meta-*` header replaces the source metadata.
    pub(crate) replace_metadata: bool,
    /// `x-ms-copy-source-tag-option: COPY` takes the source blob's tags.
    pub(crate) copy_tags: bool,
    /// Copy Blob: `x-ms-requires-sync: true` completes the copy before the response.
    pub(crate) requires_sync: bool,
}

/// The parsed envelope of a Submit Batch request.
pub(crate) struct BatchRequest {
    pub(crate) boundary: String,
    pub(crate) upload: UploadOptions,
}

pub(crate) enum Operation {
    ListContainers(
        AccountName,
        PageRequest,
        azuifer_core::domain::ContainerListOptions,
    ),
    GetServiceProperties(AccountName),
    SetServiceProperties(AccountName, UploadOptions),
    UserDelegationKey(AccountName, UploadOptions),
    ServiceStats,
    AccountInfo,
    CreateContainer(ContainerKey, ContainerCreate),
    ContainerProperties(ContainerKey, Option<LeaseId>, ContainerView),
    SetContainerMetadata(ContainerKey, Metadata, Guard),
    GetContainerAcl(ContainerKey, Option<LeaseId>),
    SetContainerAcl(ContainerKey, UploadOptions, PublicAccess, Guard),
    LeaseContainer(ContainerKey, LeaseAction, Guard),
    DeleteContainer(ContainerKey, Guard),
    ListBlobs(ContainerKey, ListRequest, Option<LeaseId>),
    ListDeletedPaths(ContainerKey, crate::blob::hns::DeletedList),
    PutBlob(BlobKey, UploadOptions, BlobWrite),
    PutBlobFromUrl(BlobKey, BlobWrite, SourceRequest),
    PutBlock(
        BlobKey,
        BlockId,
        UploadOptions,
        Option<LeaseId>,
        crate::blob::encryption::EncryptionRequest,
    ),
    PutBlockFromUrl(
        BlobKey,
        BlockId,
        Option<LeaseId>,
        SourceRequest,
        crate::blob::encryption::EncryptionRequest,
    ),
    PutBlockList(BlobKey, UploadOptions, BlobWrite),
    GetBlockList(BlobKey, BlockListKind, Guard),
    BlocksSelected(BlobKey, Selector, BlockListKind, Guard),
    ReadBlob(BlobKey, BlobRead),
    /// A read of a snapshot or version; the flag asks for metadata only.
    ReadSelected(BlobKey, Selector, BlobRead, bool),
    /// Query Blob Contents of the blob, or of one snapshot or version.
    QueryBlob(BlobKey, Option<Selector>, UploadOptions, Guard),
    SnapshotBlob(
        BlobKey,
        Option<Metadata>,
        Guard,
        crate::blob::encryption::EncryptionRequest,
    ),
    UndeleteBlob(BlobKey),
    UndeletePath(BlobKey, String),
    SetBlobTags(BlobKey, Option<Ticks>, UploadOptions, Guard),
    GetBlobTags(BlobKey, Option<Ticks>, Guard),
    FindBlobs(AccountName, Option<ContainerKey>, TagFilter, PageRequest),
    SubmitBatch(Option<ContainerKey>, BatchRequest),
    BlobMetadata(BlobKey, Guard, Option<crate::blob::encryption::CustomerKey>),
    SetBlobProperties(
        BlobKey,
        ContentHeaders,
        Option<[u8; 16]>,
        bool,
        Guard,
        crate::blob::page::PropertyChange,
    ),
    SetBlobMetadata(
        BlobKey,
        Metadata,
        Guard,
        crate::blob::encryption::EncryptionRequest,
    ),
    SetBlobTier(BlobKey, Option<Selector>, AccessTier, Guard),
    LeaseBlob(BlobKey, LeaseAction, Conditions),
    CopyBlob(BlobKey, BlobWrite, SourceRequest),
    AbortCopy(BlobKey, String, Option<LeaseId>),
    DeleteBlob(BlobKey, Guard, Removal, crate::blob::snapshot::DeleteType),
    Page(crate::blob::page::PageOperation),
    Lifecycle(crate::blob::lifecycle::LifecycleOperation),
}

pub(crate) struct UploadOptions {
    pub(crate) length: ContentLength,
    pub(crate) checksum: Option<Checksum>,
}

pub(crate) struct ParsedRequest {
    pub(crate) operation: Operation,
    pub(crate) target: Target,
    pub(crate) credentials: Credentials,
    pub(crate) need: Need,
    pub(crate) secondary: bool,
}

/// The authority a client addressed, from `Host` or an HTTP/2 `:authority`.
pub(crate) fn host(parts: &Parts) -> Option<&str> {
    address::request_host(parts)
}

pub fn parse_target(path: &str) -> Result<Target> {
    let segments = crate::transport::segments(path).ok_or(Error::InvalidName)?;
    let account = AccountName::parse(segments.account)?;
    Ok(match (segments.container, segments.blob) {
        (None | Some(""), None) => Target::Account(account),
        (Some(label), blob) => {
            // `$web` arrives percent-encoded from some SDKs.
            let label = decode(label, false).ok_or(Error::InvalidName)?;
            let key = ContainerKey {
                account,
                name: ContainerName::parse(&label)?,
            };
            if let Some(path) = blob {
                if path.is_empty() {
                    return Err(Error::InvalidName);
                }
                let value = decode(path, false).ok_or(Error::InvalidName)?;
                Target::Blob(BlobKey {
                    container: key,
                    path: BlobPath::parse(value)?,
                })
            } else {
                Target::Container(key)
            }
        }
        (None, Some(_)) => return Err(Error::InvalidName),
    })
}

/// A single path segment without `restype=container` names a blob in the `$root` container, as
/// in `https://account.blob.core.windows.net/blob.txt`; this rewrites it to the explicit form.
fn root_container_path(logical: String, query: &Query) -> String {
    let Some(segments) = crate::transport::segments(&logical) else {
        return logical;
    };
    let (account, Some(name), None) = (segments.account, segments.container, segments.blob) else {
        return logical;
    };
    if name.is_empty()
        || query.get("restype").map(String::as_str) == Some("container")
        || name.starts_with('$')
    {
        return logical;
    }
    format!("/{account}/$root/{name}")
}

struct Request<'a> {
    method: &'a Method,
    query: &'a Query,
    headers: &'a HeaderMap,
    config: &'a Config,
    relax: &'a Relax<'a>,
}

pub(crate) async fn parse(
    parts: &Parts,
    config: &Config,
    now: SystemTime,
    signing_time: SystemTime,
    request_id: &str,
) -> Result<ParsedRequest> {
    parse_with(parts, config, now, signing_time, request_id, None).await
}

/// Parses a Submit Batch sub-request. It carries no `x-ms-version` of its own
/// and runs at the version of the batch request.
pub(crate) async fn parse_batched(
    parts: &Parts,
    config: &Config,
    now: SystemTime,
    signing_time: SystemTime,
    request_id: &str,
    version: &str,
) -> Result<ParsedRequest> {
    parse_with(parts, config, now, signing_time, request_id, Some(version)).await
}

async fn parse_with(
    parts: &Parts,
    config: &Config,
    now: SystemTime,
    signing_time: SystemTime,
    request_id: &str,
    inherited: Option<&str>,
) -> Result<ParsedRequest> {
    let headers = &parts.headers;
    if headers.len() > 100
        || headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.len())
            .sum::<usize>()
            > 32768
    {
        return Err(Error::InvalidHeader);
    }
    let requested_version = match header(headers, "x-ms-version")? {
        Some(version) => ApiVersion::parse(version)?,
        // SAS and anonymous requests may omit the version; signed requests may not.
        None if !headers.contains_key("authorization") => {
            ApiVersion::parse(config.api_version.as_str())?
        }
        None if inherited.is_some() => ApiVersion::parse(inherited.unwrap_or_default())?,
        None => return Err(Error::InvalidVersion),
    };
    if config
        .versions
        .admit(Service::Blob, &requested_version)
        .is_none()
    {
        return Err(Error::InvalidVersion);
    }
    let mut query = parse_query(parts.uri.query())?;
    let resolved =
        address::resolve_endpoint_with_host("blob", parts, !config.disable_product_style_url);
    let logical = root_container_path(resolved.path, &query);
    let target = parse_target(&logical)?;
    let keys = config
        .accounts
        .get(target.account())
        .ok_or(Error::AuthenticationFailed)?;
    let credentials = crate::blob::auth::credentials_for_endpoint(
        &Presented {
            keys,
            oauth: &config.oauth,
            delegation: &config.delegation,
            method: &parts.method,
            signing_path: parts.uri.path(),
            query: &query,
            raw_query: parts.uri.query(),
            headers,
            target: &target,
            now,
            signing_time,
        },
        resolved.secondary,
    )
    .await?;
    check_hns_path(&target, config)?;
    if let Credentials::Sas(ref token) = credentials {
        query.retain(|name, _| {
            !crate::blob::sas::is_sas_param(name) && !token.is_custom_signed_query(name)
        });
    }
    let relax = Relax::new(&config.compat, "blob", request_id);
    let request = Request {
        method: &parts.method,
        query: &query,
        headers,
        config,
        relax: &relax,
    };
    let operation = match target.clone() {
        Target::Account(account) => request.account_operation(account),
        Target::Container(key) => request.container_operation(key),
        Target::Blob(key) => request.blob_operation(key),
    };
    let operation = match operation {
        // An anonymous caller learns nothing about which operations exist.
        Err(Error::Unsupported) if matches!(credentials, Credentials::Anonymous) => {
            return Err(Error::AuthenticationFailed);
        }
        // A repeated `comp` or `restype` folds into a comma list, which Azure refuses as an
        // invalid value (B-71).
        Err(Error::Unsupported)
            if ["comp", "restype"]
                .iter()
                .any(|name| query.get(*name).is_some_and(|value| value.contains(','))) =>
        {
            return Err(Error::InvalidQuery);
        }
        other => other?,
    };
    Ok(ParsedRequest {
        need: operation.need(),
        operation,
        target,
        credentials,
        secondary: resolved.secondary,
    })
}

impl Operation {
    /// Whether this operation is permitted against a read-only `-secondary` endpoint (ADR-0051).
    pub(crate) fn is_read_only(&self) -> bool {
        matches!(
            self,
            Self::ListContainers(..)
                | Self::GetServiceProperties(_)
                | Self::ServiceStats
                | Self::AccountInfo
                | Self::ContainerProperties(..)
                | Self::GetContainerAcl(..)
                | Self::ListBlobs(..)
                | Self::ListDeletedPaths(..)
                | Self::GetBlockList(..)
                | Self::BlocksSelected(..)
                | Self::ReadBlob(..)
                | Self::ReadSelected(..)
                | Self::QueryBlob(..)
                | Self::GetBlobTags(..)
                | Self::FindBlobs(..)
                | Self::BlobMetadata(..)
                | Self::Page(crate::blob::page::PageOperation::PageRanges(..))
        )
    }

    fn need(&self) -> Need {
        match self {
            Self::ListContainers(..) => LIST_CONTAINERS,
            Self::GetServiceProperties(_) | Self::ServiceStats => SERVICE_READ,
            Self::SetServiceProperties(..) => SERVICE_WRITE,
            Self::UserDelegationKey(..) => USER_DELEGATION_KEY,
            Self::AccountInfo => ANY_SAS,
            Self::CreateContainer(..) => CREATE_CONTAINER,
            Self::ContainerProperties(..) => READ_CONTAINER,
            Self::GetContainerAcl(..) | Self::SetContainerAcl(..) => CONTAINER_ACL,
            Self::SetContainerMetadata(..) | Self::LeaseContainer(..) => WRITE_CONTAINER,
            Self::DeleteContainer(..) => DELETE_CONTAINER,
            Self::ListBlobs(..) => LIST_BLOBS,
            Self::ListDeletedPaths(..) => need(Some("l"), Some(('c', "l")), Public::Never),
            Self::UndeletePath(..) => WRITE_BLOB,
            Self::PutBlob(..)
            | Self::PutBlobFromUrl(..)
            | Self::PutBlock(..)
            | Self::PutBlockFromUrl(..)
            | Self::PutBlockList(..)
            | Self::CopyBlob(..) => CREATE_BLOB,
            Self::GetBlockList(_, kind, _) if *kind != BlockListKind::Committed => READ_UNCOMMITTED,
            Self::GetBlockList(..) | Self::ReadBlob(..) | Self::BlobMetadata(..) => READ_BLOB,
            Self::BlocksSelected(_, selector, ..) | Self::ReadSelected(_, selector, ..) => {
                READ_BLOB.for_selector(Some(*selector))
            }
            Self::QueryBlob(_, selector, ..) => READ_BLOB.for_selector(*selector),
            Self::SnapshotBlob(..) => CREATE_BLOB,
            Self::UndeleteBlob(..) => WRITE_BLOB,
            Self::SetBlobTags(_, version, ..) | Self::GetBlobTags(_, version, ..) => {
                if version.is_some() {
                    BLOB_TAGS.for_version()
                } else {
                    BLOB_TAGS
                }
            }
            Self::FindBlobs(_, None, ..) => FIND_BLOBS_ACCOUNT,
            Self::FindBlobs(_, Some(_), ..) => FIND_BLOBS_CONTAINER,
            Self::SubmitBatch(..) => ANY_SAS,
            Self::SetBlobTier(_, selector, ..) => WRITE_BLOB.for_selector(*selector),
            Self::SetBlobProperties(..)
            | Self::SetBlobMetadata(..)
            | Self::LeaseBlob(..)
            | Self::AbortCopy(..) => WRITE_BLOB,
            Self::DeleteBlob(_, _, removal, crate::blob::snapshot::DeleteType::Permanent) => {
                PERMANENT_DELETE_BLOB.for_selector(removal.selector)
            }
            Self::DeleteBlob(_, _, removal, crate::blob::snapshot::DeleteType::Standard) => {
                match removal.selector {
                    Some(Selector::Version(_)) => DELETE_BLOB_VERSION,
                    other => DELETE_BLOB.for_selector(other),
                }
            }
            Self::Page(operation) => operation.need(),
            Self::Lifecycle(operation) => operation.need(),
        }
    }
}

impl Request<'_> {
    fn param(&self, name: &str) -> Option<&str> {
        self.query.get(name).map(String::as_str)
    }

    fn check(&self, params: &[&str], headers: &[&[&str]], metadata: bool) -> Result<()> {
        check(
            self.query,
            self.headers,
            params,
            headers,
            metadata,
            self.relax,
        )
    }

    fn listing(&self) -> Result<PageRequest> {
        PageRequest::parse(
            self.param("prefix"),
            self.param("marker"),
            self.param("maxresults"),
        )
    }
}
