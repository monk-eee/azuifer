//! Lifecycle state of a blob (expiry, immutability, legal hold, incremental copy),
//! the typed operations that change it, and its Azure errors and response fields.

use crate::blob;
use crate::{
    blob::expiry::ExpiryOption,
    blob::immutability::{PolicyRequest, Protection},
    blob::sas::{Need, Public, ScopePolicy},
    blob::snapshot::Selector,
    conditions::Guard,
    domain::{BlobKey, BlobWrite, ContainerKey, Result},
    protocol::SourceRequest,
    respond::set,
    stamp::Ticks,
    wire::Xml,
};
use axum::http::{HeaderMap, StatusCode};

/// The snapshots an incremental copy blob remembers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Incremental {
    /// The last source snapshot copied into the blob.
    pub(crate) source: Ticks,
    /// The snapshot taken of the blob when that copy finished.
    pub(crate) destination: Ticks,
}

/// What a blob carries beyond its content and properties. Times are Unix milliseconds.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Lifecycle {
    pub(crate) expires: Option<i64>,
    pub(crate) protection: Protection,
    /// Whether the account keeps versions, which lets a protected blob be overwritten.
    pub(crate) versioned: bool,
    pub(crate) incremental: Option<Incremental>,
}

impl Lifecycle {
    /// Writes that replace or change a protected blob are refused, except in a
    /// versioned account where the protected state stays behind as a version.
    pub(crate) fn check_write(&self, now: i64) -> Result<()> {
        if self.versioned {
            Ok(())
        } else {
            self.protection.check_delete(now)
        }
    }
}

/// Failures specific to the lifecycle operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LifecycleError {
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
    pub(crate) fn describe(self) -> (StatusCode, &'static str, &'static str) {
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

pub(crate) enum LifecycleOperation {
    SetExpiry(BlobKey, ExpiryOption, Guard),
    SetImmutabilityPolicy(BlobKey, Option<Selector>, PolicyRequest, Guard),
    DeleteImmutabilityPolicy(BlobKey, Option<Selector>, Guard),
    SetLegalHold(BlobKey, Option<Selector>, bool, Guard),
    /// Restore Container: the destination, then the deleted container's name and version.
    RestoreContainer(ContainerKey, String, String),
    /// Incremental Copy Blob from a same-instance page blob snapshot.
    IncrementalCopy(Box<IncrementalCopy>),
}

/// The destination, its writing options, and the source of an Incremental Copy Blob.
pub(crate) struct IncrementalCopy {
    pub(crate) key: BlobKey,
    pub(crate) options: BlobWrite,
    pub(crate) source: SourceRequest,
}

const fn need(service: &'static str) -> Need {
    Need {
        service: Some(service),
        account: Some(('o', service)),
        public: Public::Never,
        scope: ScopePolicy::Standard,
    }
}

impl LifecycleOperation {
    pub(crate) fn need(&self) -> Need {
        match self {
            Self::SetExpiry(..) => need("w"),
            Self::SetImmutabilityPolicy(_, selector, ..)
            | Self::DeleteImmutabilityPolicy(_, selector, ..) => need("i").for_selector(*selector),
            Self::SetLegalHold(_, selector, ..) => need("il").for_selector(*selector),
            Self::IncrementalCopy(..) => need("wc"),
            Self::RestoreContainer(..) => Need {
                service: None,
                account: Some(('c', "w")),
                public: Public::Never,
                scope: ScopePolicy::Standard,
            },
        }
    }
}

/// The lifecycle response headers of Get Blob and Get Blob Properties.
pub(crate) fn lifecycle_headers(headers: &mut HeaderMap, lifecycle: &Lifecycle) -> Result<()> {
    if let Some(expires) = lifecycle.expires {
        set(
            headers,
            "x-ms-expiry-time",
            &blob::expiry::http_time(expires)?,
        )?;
    }
    let protection = &lifecycle.protection;
    if let (Some(until), Some(mode)) = (protection.until, protection.mode) {
        set(
            headers,
            "x-ms-immutability-policy-until-date",
            &blob::expiry::http_time(until)?,
        )?;
        set(headers, "x-ms-immutability-policy-mode", mode.name())?;
    }
    if protection.has_policy() || protection.legal_hold {
        set(
            headers,
            "x-ms-legal-hold",
            if protection.legal_hold {
                "true"
            } else {
                "false"
            },
        )?;
    }
    if let Some(incremental) = lifecycle.incremental {
        set(headers, "x-ms-incremental-copy", "true")?;
        set(
            headers,
            "x-ms-copy-destination-snapshot",
            &incremental.destination.text(),
        )?;
    }
    Ok(())
}

/// The lifecycle elements of a List Blobs `Properties`.
pub(crate) fn lifecycle_elements(
    xml: &mut Xml,
    lifecycle: &Lifecycle,
    force_legal_hold: bool,
) -> Result<()> {
    if let Some(expires) = lifecycle.expires {
        xml.element("Expiry-Time", &blob::expiry::http_time(expires)?);
    }
    let protection = &lifecycle.protection;
    if let (Some(until), Some(mode)) = (protection.until, protection.mode) {
        xml.element(
            "ImmutabilityPolicyUntilDate",
            &blob::expiry::http_time(until)?,
        );
        xml.element("ImmutabilityPolicyMode", mode.name());
    }
    if protection.has_policy() || protection.legal_hold || force_legal_hold {
        xml.element(
            "LegalHold",
            if protection.legal_hold {
                "true"
            } else {
                "false"
            },
        );
    }
    if let Some(incremental) = lifecycle.incremental {
        xml.element("IncrementalCopy", "true");
        xml.element("DestinationSnapshot", &incremental.destination.text());
    }
    Ok(())
}
