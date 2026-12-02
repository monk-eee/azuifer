use crate::{copy_state::CopyState, stamp::Ticks};
use axum::http::StatusCode;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, time::SystemTime};
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, Error>;

/// Failures specific to page and append blobs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageError {
    InvalidBlobType,
    InvalidPageRange,
    UnalignedPageRange,
    SequenceNumberConditionNotMet,
    SequenceNumberOverflow,
    AppendPositionConditionNotMet,
    MaxBlobSizeConditionNotMet,
    BlobIsSealed,
}

impl PageError {
    pub fn describe(self) -> (StatusCode, &'static str, &'static str) {
        use StatusCode as S;
        match self {
            Self::InvalidBlobType => (
                S::CONFLICT,
                "InvalidBlobType",
                "The blob type is invalid for this operation.",
            ),
            Self::InvalidPageRange => (
                S::RANGE_NOT_SATISFIABLE,
                "InvalidPageRange",
                "The page range specified is invalid.",
            ),
            Self::UnalignedPageRange => (
                S::BAD_REQUEST,
                "InvalidHeaderValue",
                "The value for one of the HTTP headers is not in the correct format.",
            ),
            Self::SequenceNumberConditionNotMet => (
                S::PRECONDITION_FAILED,
                "SequenceNumberConditionNotMet",
                "The sequence number condition specified was not met.",
            ),
            Self::SequenceNumberOverflow => (
                S::CONFLICT,
                "SequenceNumberIncrementTooLarge",
                "The sequence number increment cannot be performed because it would result in overflow of the sequence number.",
            ),
            Self::AppendPositionConditionNotMet => (
                S::PRECONDITION_FAILED,
                "AppendPositionConditionNotMet",
                "The append position condition specified was not met.",
            ),
            Self::MaxBlobSizeConditionNotMet => (
                S::PRECONDITION_FAILED,
                "MaxBlobSizeConditionNotMet",
                "The max blob size condition specified was not met.",
            ),
            Self::BlobIsSealed => (
                S::CONFLICT,
                "BlobIsSealed",
                "The blob is sealed and its contents cannot be modified.",
            ),
        }
    }
}

/// Failures specific to the lifecycle operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LifecycleError {
    HnsRequired,
    DeletedPathParentNotFound,
    SoftDeletedBlobNotFound,
    RestorePathConflict,
    RestorePathAlreadyExists,
    RestoreNonEmptyBody,
    ExpiryNotSupportedForDirectory,
    ImmutableDueToPolicy,
    ImmutableDueToLegalHold,
    InsufficientAccountPermissions,
    StatsOnPrimary,
    ImmutabilityHeaderConflict,
    BlobOperationNotSupported,
    PermanentDeleteIsOff,
    PermanentDeleteNotSupportedOnRootBlob,
    BlobSnapshotNotSoftDeleted,
    IncrementalCopyBlobMismatch,
    IncrementalCopyOfEarlierSnapshot,
    IncrementalCopySourceMustBeSnapshot,
    InvalidSourceBlobType,
    OperationNotAllowedOnIncrementalCopyBlob,
    PreviousSnapshotCannotBeNewer,
    PreviousSnapshotNotFound,
    ConflictingTagOptions,
}

impl LifecycleError {
    pub fn describe(self) -> (StatusCode, &'static str, &'static str) {
        use StatusCode as S;
        match self {
            Self::HnsRequired => (
                S::CONFLICT,
                "HierarchicalNamespaceNotEnabled",
                "The account does not have a hierarchical namespace enabled.",
            ),
            Self::DeletedPathParentNotFound => (
                S::NOT_FOUND,
                "DestinationParentDirectoryNotFound",
                "The destination parent directory was not found.",
            ),
            Self::SoftDeletedBlobNotFound => (
                S::NOT_FOUND,
                "SoftDeletedBlobNotFound",
                "The soft deleted blob was not found.",
            ),
            Self::RestorePathConflict => (
                S::CONFLICT,
                "PathConflict",
                "The path conflicts with a file or directory.",
            ),
            Self::RestorePathAlreadyExists => (
                S::CONFLICT,
                "PathAlreadyExists",
                "The specified path already exists.",
            ),
            Self::RestoreNonEmptyBody => (
                S::BAD_REQUEST,
                "ContentLengthMustBeZero",
                "The Content-Length request header must be zero.",
            ),
            Self::ExpiryNotSupportedForDirectory => (
                S::BAD_REQUEST,
                "ExpiryNotSupportedForDirectory",
                "Set Expiry is not supported for a directory",
            ),
            Self::ImmutableDueToPolicy => (
                S::CONFLICT,
                "BlobImmutableDueToPolicy",
                "This operation is not permitted as the blob is immutable due to a policy.",
            ),
            Self::ImmutableDueToLegalHold => (
                S::CONFLICT,
                "BlobImmutableDueToLegalHold",
                "This operation is not permitted as the blob is immutable due to one or more legal holds.",
            ),
            Self::InsufficientAccountPermissions => (
                S::FORBIDDEN,
                "InsufficientAccountPermissions",
                "Write operations are not allowed.",
            ),
            Self::StatsOnPrimary => (
                S::BAD_REQUEST,
                "InvalidQueryParameterValue",
                "Value for one of the query parameters specified in the request URI is invalid.",
            ),
            Self::ImmutabilityHeaderConflict => (
                S::BAD_REQUEST,
                "ImmutableStorageWithVersioningHeaderConflict",
                "The immutable storage with versioning headers in the request conflict with each other.",
            ),
            Self::BlobOperationNotSupported => (
                S::CONFLICT,
                "BlobOperationNotSupported",
                "Blob operation is not supported.",
            ),
            Self::PermanentDeleteIsOff => (
                S::CONFLICT,
                "PermanentDeleteIsOff",
                "Permanent delete is off on the storage account.",
            ),
            Self::PermanentDeleteNotSupportedOnRootBlob => (
                S::CONFLICT,
                "PermanentDeleteNotSupportedOnRootBlob",
                "Permanent delete is not support on root blob.",
            ),
            Self::BlobSnapshotNotSoftDeleted => (
                S::CONFLICT,
                "BlobSnapshotNotSoftDeleted",
                "This operation is not permitted because one or more snapshots are not soft deleted.",
            ),
            Self::IncrementalCopyBlobMismatch => (
                S::CONFLICT,
                "IncrementalCopyBlobMismatch",
                "The specified source blob is different than the copy source of the existing incremental copy blob.",
            ),
            Self::IncrementalCopyOfEarlierSnapshot => (
                S::CONFLICT,
                "IncrementalCopyOfEarlierVersionSnapshotNotAllowed",
                "The specified snapshot is earlier than the last snapshot copied into the incremental copy blob.",
            ),
            Self::IncrementalCopySourceMustBeSnapshot => (
                S::CONFLICT,
                "IncrementalCopySourceMustBeSnapshot",
                "The source for incremental copy request must be a snapshot.",
            ),
            Self::InvalidSourceBlobType => (
                S::CONFLICT,
                "InvalidSourceBlobType",
                "The copy source blob type is invalid for this operation.",
            ),
            Self::OperationNotAllowedOnIncrementalCopyBlob => (
                S::CONFLICT,
                "OperationNotAllowedOnIncrementalCopyBlob",
                "The specified operation is not allowed on an incremental copy blob.",
            ),
            Self::PreviousSnapshotCannotBeNewer => (
                S::BAD_REQUEST,
                "PreviousSnapshotCannotBeNewer",
                "The prevsnapshot query parameter value cannot be newer than snapshot query parameter value.",
            ),
            Self::PreviousSnapshotNotFound => (
                S::CONFLICT,
                "PreviousSnapshotNotFound",
                "The previous snapshot is not found.",
            ),
            Self::ConflictingTagOptions => (
                S::CONFLICT,
                "InvalidHeaderValue",
                "x-ms-copy-source-tag-option COPY cannot be combined with x-ms-tags.",
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AuthenticationFailed,
    DelegationSasWindow {
        start: SystemTime,
        expiry: SystemTime,
    },
    DelegationKeyExpired {
        start: SystemTime,
        expiry: SystemTime,
    },
    InvalidAuthenticationInfo,
    NoAuthenticationInformation,
    InvalidName,
    InvalidHeader,
    IncompatibleBlobTier,
    InvalidVersion,
    InvalidQuery,
    ContainerRenameUnsupported,
    Unsupported,
    MissingLength,
    InvalidLength,
    TooLarge,
    Md5Mismatch,
    Crc64Mismatch,
    SourceMd5Mismatch {
        user: [u8; 16],
        server: [u8; 16],
    },
    SourceCrc64Mismatch {
        user: u64,
        server: u64,
    },
    ConflictingRangeChecksums,
    ConflictingSourceChecksums,
    InvalidBlockId,
    BlockIdWidthMismatch,
    InvalidBlockList,
    InvalidXml,
    BlockCountExceeded,
    BlockListTooLong,
    ContainerExists,
    ContainerMissing,
    BlobMissing,
    PathConflict,
    DirectoryWriteConflict,
    DirectoryNotEmpty,
    ConditionNotMet,
    NotModified,
    InvalidRange(u64),
    QuotaExceeded,
    Busy,
    Timeout,
    Internal,
    ResourceNotFound,
    PermissionMismatch,
    /// A create-only SAS tried to overwrite an existing blob with Put Blob.
    UnauthorizedBlobOverwrite,
    ResourceTypeMismatch,
    ServiceMismatch,
    SourceIpMismatch,
    ProtocolMismatch,
    BlobAlreadyExists,
    BlobArchived,
    MissingHeader,
    LeaseIdMissing,
    LeaseIdMissingBlob,
    LeaseLost,
    LeaseAlreadyPresent,
    LeaseMismatchBlob,
    LeaseMismatchContainer,
    LeaseMismatchLease,
    LeaseMismatchContainerLease,
    LeaseNotPresentBlob,
    LeaseNotPresentContainer,
    LeaseNotPresentLease,
    LeaseBreakingNoAcquire,
    LeaseBreakingNoChange,
    LeaseBrokenNoRenew,
    NoPendingCopy,
    /// A copy ID that cannot name a copy: Azure answers `InvalidInput` for the nil GUID.
    InvalidCopyId,
    /// The destination blob has a Copy Blob in progress (ADR-0068).
    PendingCopy,
    CopyIdMismatch,
    CopySourceDenied,
    CopySourceMissing,
    CopySourceRange,
    CorsPreflight,
    CorsHeaderMissing,
    SourceConditionNotMet,
    Page(PageError),
    Ext(LifecycleError),
    SnapshotsPresent,
    InvalidTag,
    TagsTooLarge,
    InvalidBatchEnvelope,
    MixedBatchOperations,
    InvalidInput,
    EncryptionPolicyForbidden,
    BlobUsesCustomerSpecifiedEncryption,
    BlobCustomerSpecifiedEncryptionMismatch,
    BlobDoesNotUseCustomerSpecifiedEncryption,
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub struct AccountName(String);

impl AccountName {
    pub fn parse(value: &str) -> Result<Self> {
        if !(3..=24).contains(&value.len())
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        {
            return Err(Error::InvalidName);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone)]
pub struct ContainerName(String);

impl ContainerName {
    pub fn parse(value: &str) -> Result<Self> {
        if matches!(value, "$web" | "$root" | "$logs") {
            return Ok(Self(value.to_owned()));
        }
        if !(3..=63).contains(&value.len())
            || value.starts_with('-')
            || value.ends_with('-')
            || value.contains("--")
            || !value
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(Error::InvalidName);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone)]
pub struct BlobPath(String);

impl BlobPath {
    pub fn parse(value: String) -> Result<Self> {
        if value.is_empty() || value.chars().count() > 1024 || !xml_safe(&value) {
            return Err(Error::InvalidName);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn check_hns(&self) -> Result<()> {
        let mut parts = self.0.split('/');
        if parts.clone().count() > 61 || parts.any(|part| matches!(part, "" | "." | "..")) {
            return Err(Error::InvalidName);
        }
        Ok(())
    }
}

pub fn xml_safe(value: &str) -> bool {
    value
        .chars()
        .all(|c| !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}'))
}

#[derive(Clone)]
pub struct ContainerKey {
    pub account: AccountName,
    pub name: ContainerName,
}

#[derive(Clone)]
pub struct BlobKey {
    pub container: ContainerKey,
    pub path: BlobPath,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub struct ApiVersion(String);

impl ApiVersion {
    pub fn parse(value: &str) -> Result<Self> {
        let digits =
            |part: &str, width| part.len() == width && part.bytes().all(|b| b.is_ascii_digit());
        let (year, rest) = value.split_once('-').ok_or(Error::InvalidVersion)?;
        let (month, day) = rest.split_once('-').ok_or(Error::InvalidVersion)?;
        if !digits(year, 4) || !digits(month, 2) || !digits(day, 2) {
            return Err(Error::InvalidVersion);
        }
        let year: u16 = year.parse().map_err(|_| Error::InvalidVersion)?;
        let month: u8 = month.parse().map_err(|_| Error::InvalidVersion)?;
        let day: u8 = day.parse().map_err(|_| Error::InvalidVersion)?;
        let leap =
            year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(Error::InvalidVersion),
        };
        if year == 0 || day == 0 || day > days {
            return Err(Error::InvalidVersion);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy)]
pub struct ContentLength(pub u64);

pub struct BlockId {
    encoded: String,
    pub width: usize,
}

impl BlockId {
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() > 88 {
            return Err(Error::InvalidBlockId);
        }
        let bytes = STANDARD.decode(value).map_err(|_| Error::InvalidBlockId)?;
        if !(1..=64).contains(&bytes.len()) {
            return Err(Error::InvalidBlockId);
        }
        Ok(Self {
            encoded: value.to_owned(),
            width: bytes.len(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.encoded
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BlockSource {
    Committed,
    Uncommitted,
    Latest,
}

pub struct BlockSelection {
    pub id: BlockId,
    pub source: BlockSource,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum BlockListKind {
    Committed,
    Uncommitted,
    All,
}

pub struct BlockList {
    pub entity: Option<Entity>,
    pub length: ContentLength,
    pub committed: Option<Vec<(String, ContentLength)>>,
    pub uncommitted: Option<Vec<(String, ContentLength)>>,
}

pub struct ETag(String);

impl ETag {
    pub fn parse(value: &str) -> Result<Self> {
        let valid = value.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
        if !valid.is_some_and(|v| {
            !v.is_empty()
                && v.bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'"' && b != b',')
        }) {
            return Err(Error::InvalidHeader);
        }
        Ok(Self(value.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Identity and version of a stored object. `id` names the content extent;
/// `tag` is the ETag, which also changes when only properties or metadata change.
#[derive(Clone, Copy, Debug)]
pub struct Entity {
    pub id: Uuid,
    pub tag: Uuid,
    pub modified: u64,
    /// The version id of a blob in an account with versioning enabled.
    pub version: Option<Ticks>,
}

impl Entity {
    pub fn etag(self) -> ETag {
        ETag(format!("\"{}\"", self.tag.simple()))
    }
}

#[derive(Clone)]
pub struct ByteRange {
    start: u64,
    end: Option<u64>,
}

impl ByteRange {
    pub fn parse(value: &str) -> Result<Self> {
        let (start, end) = value
            .strip_prefix("bytes=")
            .and_then(|v| v.split_once('-'))
            .ok_or(Error::InvalidHeader)?;
        let start = start.parse().map_err(|_| Error::InvalidHeader)?;
        let end = if end.is_empty() {
            None
        } else {
            Some(end.parse().map_err(|_| Error::InvalidHeader)?)
        };
        if end.is_some_and(|end| end < start) {
            return Err(Error::InvalidHeader);
        }
        Ok(Self { start, end })
    }

    /// The `Range` header value that asks for this range.
    pub fn header_value(&self) -> String {
        match self.end {
            Some(end) => format!("bytes={}-{end}", self.start),
            None => format!("bytes={}-", self.start),
        }
    }

    /// Requested length of a bounded range (`end - start + 1`), or `None` if open-ended.
    pub fn requested_len(&self) -> Option<u64> {
        self.end
            .map(|end| end.saturating_sub(self.start).saturating_add(1))
    }

    pub fn resolve(&self, len: ContentLength) -> Result<std::ops::Range<u64>> {
        if self.start >= len.0 {
            return Err(Error::InvalidRange(len.0));
        }
        Ok(self.start..self.end.map_or(len.0, |end| end.min(len.0 - 1) + 1))
    }
}

#[derive(Clone)]
pub struct PageRequest {
    pub prefix: String,
    pub after: String,
    pub limit: u32,
    /// The request named `maxresults`, which Azure then echoes back.
    pub limit_given: bool,
}

impl PageRequest {
    pub fn parse(prefix: Option<&str>, marker: Option<&str>, limit: Option<&str>) -> Result<Self> {
        let prefix = prefix.unwrap_or_default();
        let marker = marker.unwrap_or_default();
        if prefix.chars().count() > 1024 || !xml_safe(prefix) || marker.len() > 5462 {
            return Err(Error::InvalidQuery);
        }
        let after = URL_SAFE_NO_PAD
            .decode(marker)
            .map_err(|_| Error::InvalidQuery)?;
        let after = String::from_utf8(after).map_err(|_| Error::InvalidQuery)?;
        // A marker after a collapsed BlobPrefix is the prefix plus one sentinel character.
        if !xml_safe(&after) || after.chars().count() > 1026 {
            return Err(Error::InvalidQuery);
        }
        let limit_given = limit.is_some();
        let limit = limit
            .map_or(Ok(5000), |value| value.parse::<u32>())
            .map_err(|_| Error::InvalidQuery)?;
        if limit == 0 {
            return Err(Error::InvalidQuery);
        }
        Ok(Self {
            prefix: prefix.to_owned(),
            after,
            limit: limit.min(5000),
            limit_given,
        })
    }

    pub fn marker(&self) -> Option<String> {
        (!self.after.is_empty()).then(|| URL_SAFE_NO_PAD.encode(&self.after))
    }
}

pub struct Page<T> {
    pub items: Vec<(String, T)>,
    pub next: String,
}

impl<T> Page<T> {
    pub fn from_rows(mut items: Vec<(String, T)>, limit: u32) -> Self {
        let next = if items.len() > limit as usize {
            items.truncate(limit as usize);
            items
                .last()
                .map_or_else(String::new, |(name, _)| URL_SAFE_NO_PAD.encode(name))
        } else {
            String::new()
        };
        Self { items, next }
    }
}

pub type Metadata = BTreeMap<String, String>;

/// The standard HTTP content headers of a blob. Empty strings mean "not set".
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ContentHeaders {
    pub content_type: String,
    pub encoding: String,
    pub language: String,
    pub disposition: String,
    pub cache_control: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessTier {
    Hot,
    Cool,
    Cold,
    Archive,
    /// Premium page blob tiers.
    P4,
    P6,
    P10,
    P15,
    P20,
    P30,
    P40,
    P50,
    P60,
    P70,
    P80,
}

impl AccessTier {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "Hot" => Ok(Self::Hot),
            "Cool" => Ok(Self::Cool),
            "Cold" => Ok(Self::Cold),
            "Archive" => Ok(Self::Archive),
            "P4" => Ok(Self::P4),
            "P6" => Ok(Self::P6),
            "P10" => Ok(Self::P10),
            "P15" => Ok(Self::P15),
            "P20" => Ok(Self::P20),
            "P30" => Ok(Self::P30),
            "P40" => Ok(Self::P40),
            "P50" => Ok(Self::P50),
            "P60" => Ok(Self::P60),
            "P70" => Ok(Self::P70),
            "P80" => Ok(Self::P80),
            _ => Err(Error::InvalidHeader),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Hot => "Hot",
            Self::Cool => "Cool",
            Self::Cold => "Cold",
            Self::Archive => "Archive",
            Self::P4 => "P4",
            Self::P6 => "P6",
            Self::P10 => "P10",
            Self::P15 => "P15",
            Self::P20 => "P20",
            Self::P30 => "P30",
            Self::P40 => "P40",
            Self::P50 => "P50",
            Self::P60 => "P60",
            Self::P70 => "P70",
            Self::P80 => "P80",
        }
    }

    pub fn is_premium(self) -> bool {
        !matches!(self, Self::Hot | Self::Cool | Self::Cold | Self::Archive)
    }
}

/// How a blob came to exist by copy. A copy completes at once unless `state` holds it.
#[derive(Clone, Debug)]
pub struct CopyRecord {
    pub id: String,
    pub source: String,
    pub state: CopyState,
}

#[derive(Clone, Debug)]
pub struct CopyInfo {
    pub id: String,
    pub source: String,
    pub completed: u64,
    pub state: CopyState,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PublicAccess {
    #[default]
    Private,
    Blob,
    Container,
}

impl PublicAccess {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "blob" => Ok(Self::Blob),
            "container" => Ok(Self::Container),
            _ => Err(Error::InvalidHeader),
        }
    }

    pub fn name(self) -> Option<&'static str> {
        match self {
            Self::Private => None,
            Self::Blob => Some("blob"),
            Self::Container => Some("container"),
        }
    }
}

/// A stored access policy of a container ACL; times are the ISO 8601 text as sent.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedIdentifier {
    pub id: String,
    pub start: Option<String>,
    pub expiry: Option<String>,
    pub permission: Option<String>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum RangeChecksum {
    Md5,
    Crc64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ContainerListOptions {
    pub metadata: bool,
    pub deleted: bool,
    pub system: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Include {
    Metadata,
    Copy,
    Uncommitted,
    Snapshots,
    Versions,
    Deleted,
    DeletedWithVersions,
    Tags,
    ImmutabilityPolicy,
    LegalHold,
}

pub struct ListRequest {
    pub page: PageRequest,
    pub delimiter: Option<String>,
    pub include: Vec<Include>,
}

pub enum PathEntry {
    File {
        entity: Entity,
        length: ContentLength,
        created: u64,
        expires: Option<i64>,
        encryption_scope: Option<String>,
    },
    Directory {
        entity: Entity,
        created: u64,
        encryption_scope: Option<String>,
    },
}

#[cfg(test)]
mod tests;
