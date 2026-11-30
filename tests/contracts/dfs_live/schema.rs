use crate::contracts::{
    VERSION,
    cassette::{ApiVersion, ErrorCode, Header, Media, Source, XmlEtag},
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(in crate::contracts) enum Case {
    FilesystemLifecycle,
    PathAppendFlush,
    ListRename,
    AclRecursive,
    LeasePath,
    BlobInterop,
    DirectorySas,
    PathPropertiesRange,
    ReadRangeChecksums,
    CreatePathExpiry,
    CreatePathExpiryErrors,
    RenamePreservesExpiry,
    AppendExistence,
    AppendFlush,
    BlobSetExpiryHns,
    WormImmutability,
}

impl Case {
    pub(in crate::contracts) fn file_stem(self) -> &'static str {
        match self {
            Self::FilesystemLifecycle => "dfs-filesystem-lifecycle",
            Self::PathAppendFlush => "dfs-path-append-flush",
            Self::ListRename => "dfs-list-rename",
            Self::AclRecursive => "dfs-acl-recursive",
            Self::LeasePath => "dfs-lease-path",
            Self::BlobInterop => "dfs-blob-interop",
            Self::DirectorySas => "dfs-directory-sas",
            Self::PathPropertiesRange => "dfs-path-properties-range",
            Self::ReadRangeChecksums => "dfs-read-range-checksums",
            Self::CreatePathExpiry => "dfs-create-path-expiry",
            Self::CreatePathExpiryErrors => "dfs-create-path-expiry-errors",
            Self::RenamePreservesExpiry => "dfs-rename-preserves-expiry",
            Self::AppendExistence => "dfs-append-existence",
            Self::AppendFlush => "dfs-append-flush",
            Self::BlobSetExpiryHns => "blob-set-expiry-hns",
            Self::WormImmutability => "dfs-worm-immutability",
        }
    }

    pub(super) fn steps(self) -> &'static [Step] {
        use Step::*;
        match self {
            Self::FilesystemLifecycle => &[
                CreateFilesystem,
                DuplicateFilesystem,
                SetFilesystemProperties,
                GetFilesystemProperties,
                ListFilesystemsFirst,
                ListFilesystemsNext,
                DeleteFilesystem,
                ReadMissingFilesystem,
            ],
            Self::PathAppendFlush => &[
                CreateDirectory,
                CreateFile,
                AppendAtZero,
                ReadBeforeFlush,
                FlushContiguous,
                ReadFlushed,
                RejectFlushGap,
                VerifyUnchangedLength,
                AppendRetainedTail,
                FlushRetainedTail,
            ],
            Self::ListRename => &[
                ListNonRecursive,
                ListRecursiveFirst,
                ListRecursiveNext,
                RenameGuarded,
                OldPathMissing,
                ListRenamedTree,
                RejectRenameCollision,
                VerifyNoPartialMove,
            ],
            Self::AclRecursive => &[
                SetAclRecursiveFirst,
                SetAclRecursiveNext,
                VerifyDescendantAcl,
                ModifyAclRecursive,
                RemoveAclRecursive,
                VerifyUnaffectedAcl,
            ],
            Self::LeasePath => &[
                AcquireLease,
                RejectAppendWithoutLease,
                AppendWithLease,
                RejectRenameWithoutLease,
                ReleaseLease,
                RenameAfterRelease,
                VerifyRenamedData,
            ],
            Self::BlobInterop => &[
                BlobPut,
                DfsReadBlob,
                DfsAppend,
                DfsFlush,
                BlobReadFlushed,
                DfsRenamePrefix,
                BlobListMoved,
                RejectBlobDeleteDirectory,
                RejectBlobPutOnDirectory,
                BlobListOldEmpty,
            ],
            Self::DirectorySas => &[
                SasReadInside,
                SasListDirectory,
                SasDenyOutside,
                SasDenyWrite,
                SasReadBack,
            ],
            Self::PathPropertiesRange => &[
                SetPathProperties,
                GetPathProperties,
                RejectStaleProperties,
                ReadByteRange,
                RejectRangePastEof,
                ReadUnchanged,
            ],
            Self::ReadRangeChecksums => &[
                ReadRangeMd5,
                ReadConflictingRangeMd5,
                RejectMd5WithoutRange,
                RejectMd5Over4MiB,
                ReadRangeCrc64,
                RejectBothChecksums,
                ReadIfModifiedSince,
                ReadIfUnmodifiedSince,
            ],
            Self::CreatePathExpiry => &[
                CreateRelativeExpiry,
                AppendExpiring,
                FlushExpiring,
                BlobHeadExpiry,
                DfsReadAfterExpiry,
                BlobReadAfterExpiry,
                CreateAbsoluteExpiry,
                BlobHeadAbsolute,
                RecreateNeverExpire,
                BlobHeadCleared,
            ],
            Self::CreatePathExpiryErrors => &[
                RejectDirectoryExpiry,
                CheckDirectoryAbsent,
                RejectRelativeToCreation,
                CheckRelativeFileAbsent,
                RejectPastAbsolute,
                RejectNonNumericRelative,
                RejectNeverExpireWithTime,
                RejectUnknownOption,
                RejectTimeWithoutOption,
                RejectOptionWithoutTime,
            ],
            Self::RenamePreservesExpiry => &[
                CreateExpiringForRename,
                RenameExpiring,
                CheckOldNameGone,
                BlobHeadRenamedExpiry,
                DfsReadBeforeExpiry,
                DfsReadRenamedExpired,
                BlobReadRenamedExpired,
            ],
            Self::AppendExistence => &[
                RejectAppendMissingFile,
                CheckMissingFileAbsent,
                RejectAppendMissingParent,
                CheckMissingParentAbsent,
                RejectAppendDirectory,
            ],
            Self::AppendFlush => &[
                CreateEmptyFile,
                AppendFlushZero,
                ReadDfsSingleRtt,
                ReadBlobSingleRtt,
                AppendNoFlush,
                ReadUnpublished,
                AppendFlushContinuation,
                ReadPublishedBoth,
                RejectBadFlushValue,
                RejectFlushGapAppend,
                ReadAfterGapUnchanged,
                RejectWrongMd5Flush,
                AppendFlushAcquireLease,
                AppendFlushReleaseLease,
                RejectReleaseWithoutFlush,
                RejectContentTypeOnAppend,
                AppendFlushCloseTrue,
            ],
            Self::BlobSetExpiryHns => &[
                SetBlobExpiryRelative,
                ReadBlobExpiryHeader,
                RejectMalformedBlobExpiry,
                VerifyBlobExpiryPreserved,
                ClearBlobExpiry,
                VerifyBlobExpiryCleared,
            ],
            Self::WormImmutability => &[
                WormCreateFile,
                WormAppendNoFlush,
                WormAppendFlush,
                WormFlush,
                WormOverwriteCreate,
                WormSetProperties,
                WormRenameFile,
                WormRenameParent,
                WormRenameOntoHeld,
                WormDeleteFile,
                WormDeleteParentRecursive,
                WormDeleteFilesystem,
                WormSetAccessControl,
                WormSetPathExpiry,
                WormCrossRead,
            ],
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Step {
    CreateFilesystem,
    DuplicateFilesystem,
    SetFilesystemProperties,
    GetFilesystemProperties,
    ListFilesystemsFirst,
    ListFilesystemsNext,
    DeleteFilesystem,
    ReadMissingFilesystem,
    CreateDirectory,
    CreateFile,
    AppendAtZero,
    ReadBeforeFlush,
    FlushContiguous,
    ReadFlushed,
    RejectFlushGap,
    VerifyUnchangedLength,
    AppendRetainedTail,
    FlushRetainedTail,
    ListNonRecursive,
    ListRecursiveFirst,
    ListRecursiveNext,
    RenameGuarded,
    OldPathMissing,
    ListRenamedTree,
    RejectRenameCollision,
    VerifyNoPartialMove,
    SetAclRecursiveFirst,
    SetAclRecursiveNext,
    VerifyDescendantAcl,
    ModifyAclRecursive,
    RemoveAclRecursive,
    VerifyUnaffectedAcl,
    AcquireLease,
    RejectAppendWithoutLease,
    AppendWithLease,
    RejectRenameWithoutLease,
    ReleaseLease,
    RenameAfterRelease,
    VerifyRenamedData,
    BlobPut,
    DfsReadBlob,
    DfsAppend,
    DfsFlush,
    BlobReadFlushed,
    DfsRenamePrefix,
    BlobListMoved,
    RejectBlobDeleteDirectory,
    RejectBlobPutOnDirectory,
    BlobListOldEmpty,
    SasReadInside,
    SasListDirectory,
    SasDenyOutside,
    SasDenyWrite,
    SasReadBack,
    SetPathProperties,
    GetPathProperties,
    RejectStaleProperties,
    ReadByteRange,
    RejectRangePastEof,
    ReadUnchanged,
    ReadRangeMd5,
    ReadConflictingRangeMd5,
    RejectMd5WithoutRange,
    RejectMd5Over4MiB,
    ReadRangeCrc64,
    RejectBothChecksums,
    ReadIfModifiedSince,
    ReadIfUnmodifiedSince,
    CreateRelativeExpiry,
    AppendExpiring,
    FlushExpiring,
    BlobHeadExpiry,
    DfsReadAfterExpiry,
    BlobReadAfterExpiry,
    CreateAbsoluteExpiry,
    BlobHeadAbsolute,
    RecreateNeverExpire,
    BlobHeadCleared,
    RejectDirectoryExpiry,
    CheckDirectoryAbsent,
    RejectRelativeToCreation,
    CheckRelativeFileAbsent,
    RejectPastAbsolute,
    RejectNonNumericRelative,
    RejectNeverExpireWithTime,
    RejectUnknownOption,
    RejectTimeWithoutOption,
    RejectOptionWithoutTime,
    CreateExpiringForRename,
    RenameExpiring,
    CheckOldNameGone,
    BlobHeadRenamedExpiry,
    DfsReadBeforeExpiry,
    DfsReadRenamedExpired,
    BlobReadRenamedExpired,
    RejectAppendMissingFile,
    CheckMissingFileAbsent,
    RejectAppendMissingParent,
    CheckMissingParentAbsent,
    RejectAppendDirectory,
    CreateEmptyFile,
    AppendFlushZero,
    ReadDfsSingleRtt,
    ReadBlobSingleRtt,
    AppendNoFlush,
    ReadUnpublished,
    AppendFlushContinuation,
    ReadPublishedBoth,
    RejectBadFlushValue,
    RejectFlushGapAppend,
    ReadAfterGapUnchanged,
    RejectWrongMd5Flush,
    AppendFlushAcquireLease,
    AppendFlushReleaseLease,
    RejectReleaseWithoutFlush,
    RejectContentTypeOnAppend,
    AppendFlushCloseTrue,
    SetBlobExpiryRelative,
    ReadBlobExpiryHeader,
    RejectMalformedBlobExpiry,
    VerifyBlobExpiryPreserved,
    ClearBlobExpiry,
    VerifyBlobExpiryCleared,
    WormCreateFile,
    WormAppendNoFlush,
    WormAppendFlush,
    WormFlush,
    WormOverwriteCreate,
    WormSetProperties,
    WormRenameFile,
    WormRenameParent,
    WormRenameOntoHeld,
    WormDeleteFile,
    WormDeleteParentRecursive,
    WormDeleteFilesystem,
    WormSetAccessControl,
    WormSetPathExpiry,
    WormCrossRead,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PathSummary {
    pub(super) name: String,
    pub(super) is_directory: bool,
    pub(super) content_length: Option<u64>,
    pub(super) etag: XmlEtag,
    pub(super) expiry_zero: bool,
    pub(super) has_creation_time: bool,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Body {
    Empty {
        empty: bool,
    },
    FilesystemHeader {
        empty: bool,
        namespace_enabled: Header,
        properties: Header,
    },
    FilesystemPage {
        continuation: bool,
        matched_target: bool,
        etag: XmlEtag,
        last_modified: bool,
    },
    PathPage {
        continuation: bool,
        entries: Vec<PathSummary>,
    },
    Bytes {
        matches: bool,
        length: Header,
        content_range: Header,
        checksum: Header,
    },
    PathHead {
        empty: bool,
        length: Header,
        resource_type: Header,
        properties: Header,
        expiry: Header,
        acl_matches: Option<bool>,
    },
    Lease {
        empty: bool,
        lease_id: Header,
    },
    AppendAck {
        empty: bool,
        server_encrypted: Header,
    },
    RecursiveAcl {
        continuation: bool,
        directories_successful: u64,
        files_successful: u64,
        failure_count: u64,
        failed_empty: bool,
        namespace_enabled: Header,
    },
    BlobList {
        names: Vec<String>,
        expected_etag: Option<XmlEtag>,
    },
    CrossRead {
        dfs_matches: bool,
        blob_status: u16,
        blob_matches: bool,
        etags_equal: bool,
    },
    DfsError {
        code: ErrorCode,
        correlation: Header,
    },
    XmlError {
        code: ErrorCode,
        correlation: Header,
    },
    RangeError {
        code: ErrorCode,
        correlation: Header,
        content_range: Header,
    },
    Other,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exchange {
    pub(super) step: Step,
    pub(super) status: u16,
    pub(super) api_version: Header,
    pub(super) request_id: Header,
    pub(super) media: Media,
    pub(super) etag: Header,
    pub(super) last_modified: Header,
    pub(super) error_header: ErrorCode,
    pub(super) body: Body,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(in crate::contracts) struct Cassette {
    pub(super) schema_version: u8,
    pub(super) source: Source,
    pub(in crate::contracts) case: Case,
    pub(super) api_version: ApiVersion,
    pub(super) exchanges: Vec<Exchange>,
}

impl Cassette {
    pub(super) fn new(source: Source, case: Case, exchanges: Vec<Exchange>) -> Self {
        Self {
            schema_version: 1,
            source,
            case,
            api_version: ApiVersion::Baseline,
            exchanges,
        }
    }

    pub(in crate::contracts) fn validate(&self) -> Result<()> {
        ensure!(self.schema_version == 1, "unsupported DFS cassette schema");
        ensure!(
            self.exchanges.iter().map(|exchange| exchange.step).eq(self
                .case
                .steps()
                .iter()
                .copied()),
            "unexpected {:?} step sequence",
            self.case
        );
        for exchange in &self.exchanges {
            ensure!(
                exchange.request_id == Header::Matches,
                "{:?}/{:?}: missing or invalid x-ms-request-id",
                self.case,
                exchange.step
            );
            ensure!(
                exchange.api_version == Header::Matches
                    || (exchange.status == 403
                        && exchange.error_header == ErrorCode::AuthenticationFailed),
                "{:?}/{:?}: unexpected x-ms-version {:?} (expected {VERSION})",
                self.case,
                exchange.step,
                exchange.api_version
            );
            ensure!(
                !matches!(exchange.body, Body::Other),
                "{:?}/{:?}: unprojected response body",
                self.case,
                exchange.step
            );
        }
        Ok(())
    }

    pub(in crate::contracts) fn compare(&self, actual: &Self) -> Result<()> {
        self.validate()?;
        ensure!(
            self.case == actual.case
                && self.schema_version == actual.schema_version
                && self.api_version == actual.api_version
                && self.exchanges.len() == actual.exchanges.len(),
            "DFS cassette identity differs"
        );
        for (expected, observed) in self.exchanges.iter().zip(&actual.exchanges) {
            ensure!(
                expected == observed,
                "{:?}/{:?}: expected {expected:#?}, observed {observed:#?}",
                self.case,
                expected.step
            );
        }
        Ok(())
    }
}
