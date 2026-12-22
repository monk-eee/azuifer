use axum::http::StatusCode;
use std::time::SystemTime;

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
    /// Put Block or Put Block List over a file that Data Lake Path - Create made.
    DataLakeFile,
    DirectoryWriteConflict,
    DirectoryNotEmpty,
    ConditionNotMet,
    NotModified,
    InvalidRange(u64),
    /// `--in-memory` content would exceed `--memory-limit`.
    QuotaExceeded,
    /// One `--in-memory` object is larger than a SQLite row can hold.
    MemoryValueTooLarge,
    Timeout,
    Internal,
    ResourceNotFound,
    PermissionMismatch,
    /// A service SAS cannot authorize the operation, which names no permission it could hold.
    AuthorizationFailure,
    /// A service SAS signed for a container, presented on an account URL: its signature cannot match.
    SasResourceMismatch,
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
