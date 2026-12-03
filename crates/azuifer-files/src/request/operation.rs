//! The operations FileREST routes to, and what each needs from the caller.

use super::Query;
use crate::{
    auth::{Level, Needs},
    error::{Error, Result},
};
use axum::http::HeaderMap;
use azuifer_core::compat::{self, Relax};

const CONDITIONS: &[&str] = &[
    "if-match",
    "if-none-match",
    "if-modified-since",
    "if-unmodified-since",
];
const LEASE: &[&str] = &["x-ms-lease-id"];
const LEASE_OP: &[&str] = &[
    "x-ms-lease-action",
    "x-ms-lease-duration",
    "x-ms-lease-id",
    "x-ms-proposed-lease-id",
    "x-ms-lease-break-period",
];
const HTTP_PROPS: &[&str] = &[
    "x-ms-content-type",
    "x-ms-content-encoding",
    "x-ms-content-language",
    "x-ms-content-disposition",
    "x-ms-cache-control",
    "x-ms-content-md5",
];
const SMB: &[&str] = &[
    "x-ms-file-attributes",
    "x-ms-file-creation-time",
    "x-ms-file-last-write-time",
    "x-ms-file-change-time",
    "x-ms-file-permission",
    "x-ms-file-permission-key",
    "x-ms-file-permission-format",
];
const POSIX: &[&str] = &["x-ms-mode", "x-ms-owner", "x-ms-group"];
const NFS_COPY: &[&str] = &[
    "x-ms-file-mode-copy-mode",
    "x-ms-file-owner-copy-mode",
    "x-ms-mode",
    "x-ms-owner",
    "x-ms-group",
];
const RANGE: &[&str] = &["range", "x-ms-range"];
const RENAME_HEADERS: &[&str] = &[
    "x-ms-file-rename-source",
    "x-ms-file-rename-replace-if-exists",
    "x-ms-file-rename-ignore-readonly",
    "x-ms-source-lease-id",
    "x-ms-destination-lease-id",
    "x-ms-source-allow-trailing-dot",
    "x-ms-content-type",
];
/// Cross-operation FileREST request headers evaluated at auth/routing rather than per-op.
const COMMON_FILE_HEADERS: &[&str] = &["x-ms-file-request-intent", "x-ms-allow-trailing-dot"];
/// The TypeSpec-generated Python File Share SDK also emits a bare `x-ms-meta` header
/// alongside `x-ms-meta-<key>` on metadata-bearing operations (ADR-0040).
const COMMON_FILE_METADATA_HEADERS: &[&str] = &[
    "x-ms-file-request-intent",
    "x-ms-allow-trailing-dot",
    "x-ms-meta",
];

/// Every FileREST operation the router recognises, named as in the Microsoft reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Operation {
    ListShares,
    GetFileServiceProperties,
    SetFileServiceProperties,
    GetUserDelegationKey,
    CreateShare,
    GetShareProperties,
    SetShareProperties,
    GetShareMetadata,
    SetShareMetadata,
    DeleteShare,
    GetShareAcl,
    SetShareAcl,
    GetShareStats,
    LeaseShare,
    SnapshotShare,
    RestoreShare,
    CreatePermission,
    GetPermission,
    CreateDirectory,
    GetDirectoryProperties,
    SetDirectoryProperties,
    GetDirectoryMetadata,
    SetDirectoryMetadata,
    DeleteDirectory,
    ListFilesAndDirectories,
    RenameDirectory,
    ListDirectoryHandles,
    ForceCloseDirectoryHandles,
    CreateFile,
    GetFile,
    GetFileProperties,
    SetFileProperties,
    GetFileMetadata,
    SetFileMetadata,
    DeleteFile,
    PutRange,
    PutRangeFromUrl,
    ListRanges,
    CopyFile,
    AbortCopyFile,
    LeaseFile,
    RenameFile,
    ListFileHandles,
    ForceCloseFileHandles,
    CreateHardLink,
    CreateSymbolicLink,
    GetSymbolicLink,
}

impl Operation {
    /// Every recognised operation, for the conformance manifest consistency test.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 47] = [
        Self::ListShares,
        Self::GetFileServiceProperties,
        Self::SetFileServiceProperties,
        Self::GetUserDelegationKey,
        Self::CreateShare,
        Self::GetShareProperties,
        Self::SetShareProperties,
        Self::GetShareMetadata,
        Self::SetShareMetadata,
        Self::DeleteShare,
        Self::GetShareAcl,
        Self::SetShareAcl,
        Self::GetShareStats,
        Self::LeaseShare,
        Self::SnapshotShare,
        Self::RestoreShare,
        Self::CreatePermission,
        Self::GetPermission,
        Self::CreateDirectory,
        Self::GetDirectoryProperties,
        Self::SetDirectoryProperties,
        Self::GetDirectoryMetadata,
        Self::SetDirectoryMetadata,
        Self::DeleteDirectory,
        Self::ListFilesAndDirectories,
        Self::RenameDirectory,
        Self::ListDirectoryHandles,
        Self::ForceCloseDirectoryHandles,
        Self::CreateFile,
        Self::GetFile,
        Self::GetFileProperties,
        Self::SetFileProperties,
        Self::GetFileMetadata,
        Self::SetFileMetadata,
        Self::DeleteFile,
        Self::PutRange,
        Self::PutRangeFromUrl,
        Self::ListRanges,
        Self::CopyFile,
        Self::AbortCopyFile,
        Self::LeaseFile,
        Self::RenameFile,
        Self::ListFileHandles,
        Self::ForceCloseFileHandles,
        Self::CreateHardLink,
        Self::CreateSymbolicLink,
        Self::GetSymbolicLink,
    ];

    /// The File service and share operations Azure keeps for the Storage Resource Provider when
    /// the caller holds a bearer token, before 2024-11-04 (live, F-36). Create and Get Permission
    /// and every directory and file operation are data-plane.
    pub(crate) fn is_share_management(self) -> bool {
        matches!(
            self,
            Self::ListShares
                | Self::GetFileServiceProperties
                | Self::SetFileServiceProperties
                | Self::CreateShare
                | Self::GetShareProperties
                | Self::SetShareProperties
                | Self::GetShareMetadata
                | Self::SetShareMetadata
                | Self::DeleteShare
                | Self::GetShareAcl
                | Self::SetShareAcl
                | Self::GetShareStats
                | Self::LeaseShare
                | Self::SnapshotShare
                | Self::RestoreShare
        )
    }

    /// The operation name in the Microsoft REST reference.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::ListShares => "List Shares",
            Self::GetFileServiceProperties => "Get File Service Properties",
            Self::SetFileServiceProperties => "Set File Service Properties",
            Self::GetUserDelegationKey => "Get User Delegation Key",
            Self::CreateShare => "Create Share",
            Self::GetShareProperties => "Get Share Properties",
            Self::SetShareProperties => "Set Share Properties",
            Self::GetShareMetadata => "Get Share Metadata",
            Self::SetShareMetadata => "Set Share Metadata",
            Self::DeleteShare => "Delete Share",
            Self::GetShareAcl => "Get Share ACL",
            Self::SetShareAcl => "Set Share ACL",
            Self::GetShareStats => "Get Share Stats",
            Self::LeaseShare => "Lease Share",
            Self::SnapshotShare => "Snapshot Share",
            Self::RestoreShare => "Restore Share",
            Self::CreatePermission => "Create Permission",
            Self::GetPermission => "Get Permission",
            Self::CreateDirectory => "Create Directory",
            Self::GetDirectoryProperties => "Get Directory Properties",
            Self::SetDirectoryProperties => "Set Directory Properties",
            Self::GetDirectoryMetadata => "Get Directory Metadata",
            Self::SetDirectoryMetadata => "Set Directory Metadata",
            Self::DeleteDirectory => "Delete Directory",
            Self::ListFilesAndDirectories => "List Directories and Files",
            Self::RenameDirectory => "Rename Directory",
            Self::ListDirectoryHandles | Self::ListFileHandles => "List Handles",
            Self::ForceCloseDirectoryHandles | Self::ForceCloseFileHandles => "Force Close Handles",
            Self::CreateFile => "Create File",
            Self::GetFile => "Get File",
            Self::GetFileProperties => "Get File Properties",
            Self::SetFileProperties => "Set File Properties",
            Self::GetFileMetadata => "Get File Metadata",
            Self::SetFileMetadata => "Set File Metadata",
            Self::DeleteFile => "Delete File",
            Self::PutRange => "Put Range",
            Self::PutRangeFromUrl => "Put Range From URL",
            Self::ListRanges => "List Ranges",
            Self::CopyFile => "Copy File",
            Self::AbortCopyFile => "Abort Copy File",
            Self::LeaseFile => "Lease File",
            Self::RenameFile => "Rename File",
            Self::CreateHardLink => "Create Hard Link",
            Self::CreateSymbolicLink => "Create Symbolic Link",
            Self::GetSymbolicLink => "Read Symbolic Link",
        }
    }

    /// The SAS scope and permissions the operation requires.
    pub(crate) fn needs(self) -> Needs {
        let (level, types, account, service) = match self {
            Self::ListShares => (Level::Account, "s", "l", ""),
            Self::CreateShare | Self::RestoreShare => (Level::Share, "c", "cw", ""),
            Self::GetShareProperties
            | Self::GetShareMetadata
            | Self::GetShareStats
            | Self::GetPermission => (Level::Share, "c", "r", ""),
            // Azure refuses an account SAS for a share's access policy (live, F-47).
            Self::GetShareAcl | Self::SetShareAcl => (Level::Share, "c", "", ""),
            Self::SetShareProperties
            | Self::SetShareMetadata
            | Self::LeaseShare
            | Self::CreatePermission => (Level::Share, "c", "w", ""),
            Self::SnapshotShare => (Level::Share, "c", "cw", ""),
            Self::DeleteShare => (Level::Share, "c", "d", ""),
            Self::CreateDirectory => (Level::Directory, "o", "cw", "cw"),
            Self::GetDirectoryProperties
            | Self::GetDirectoryMetadata
            | Self::ListDirectoryHandles => (Level::Directory, "o", "r", "r"),
            Self::SetDirectoryProperties
            | Self::SetDirectoryMetadata
            | Self::RenameDirectory
            | Self::ForceCloseDirectoryHandles => (Level::Directory, "o", "w", "w"),
            Self::DeleteDirectory => (Level::Directory, "o", "d", "d"),
            Self::ListFilesAndDirectories => (Level::Directory, "co", "l", "l"),
            Self::CreateFile | Self::CopyFile => (Level::File, "o", "cw", "cw"),
            Self::GetFile
            | Self::GetFileProperties
            | Self::GetFileMetadata
            | Self::ListRanges
            | Self::ListFileHandles => (Level::File, "o", "r", "r"),
            Self::SetFileProperties
            | Self::SetFileMetadata
            | Self::PutRange
            | Self::PutRangeFromUrl
            | Self::AbortCopyFile
            | Self::LeaseFile
            | Self::RenameFile
            | Self::ForceCloseFileHandles => (Level::File, "o", "w", "w"),
            Self::DeleteFile => (Level::File, "o", "d", "d"),
            Self::GetFileServiceProperties => (Level::Account, "s", "r", ""),
            Self::SetFileServiceProperties => (Level::Account, "s", "w", ""),
            Self::GetUserDelegationKey
            | Self::CreateHardLink
            | Self::CreateSymbolicLink
            | Self::GetSymbolicLink => (Level::Account, "s", "", ""),
        };
        Needs {
            level,
            resource_types: types,
            account_permissions: account,
            service_permissions: service,
        }
    }

    /// Rejects query parameters and `x-ms-*`, conditional, range, checksum, or content
    /// headers that this FileREST operation does not implement (ADR-0040).
    pub(crate) fn check(
        self,
        query: &Query,
        headers: &HeaderMap,
        is_sas: bool,
        relax: &Relax<'_>,
    ) -> Result<()> {
        let (params, allowed_headers, metadata): (&[&str], &[&[&str]], bool) = match self {
            Self::ListShares => (
                &["comp", "prefix", "marker", "maxresults", "include"],
                &[],
                false,
            ),
            Self::GetFileServiceProperties
            | Self::SetFileServiceProperties
            | Self::GetUserDelegationKey => (&["restype", "comp"], &[], false),
            Self::CreateShare => (
                &["restype"],
                &[&[
                    "x-ms-share-quota",
                    "x-ms-access-tier",
                    "x-ms-enabled-protocols",
                    "x-ms-root-squash",
                    "x-ms-enable-snapshot-virtual-directory-access",
                ]],
                true,
            ),
            Self::GetShareProperties => (&["restype", "sharesnapshot"], &[LEASE], false),
            Self::SetShareProperties => (
                &["restype", "comp"],
                &[
                    LEASE,
                    &[
                        "x-ms-share-quota",
                        "x-ms-access-tier",
                        "x-ms-root-squash",
                        "x-ms-enable-snapshot-virtual-directory-access",
                    ],
                ],
                false,
            ),
            Self::GetShareMetadata => (&["restype", "comp", "sharesnapshot"], &[LEASE], false),
            Self::SetShareMetadata => (&["restype", "comp"], &[LEASE], true),
            Self::DeleteShare => (
                &["restype", "sharesnapshot"],
                &[LEASE, &["x-ms-delete-snapshots"]],
                false,
            ),
            Self::GetShareAcl | Self::SetShareAcl | Self::GetShareStats => {
                (&["restype", "comp"], &[LEASE], false)
            }
            Self::LeaseShare => (&["restype", "comp", "sharesnapshot"], &[LEASE_OP], false),
            Self::SnapshotShare => (&["restype", "comp"], &[], true),
            Self::RestoreShare => (
                &["restype", "comp"],
                &[&["x-ms-deleted-share-name", "x-ms-deleted-share-version"]],
                false,
            ),
            Self::CreatePermission => (&["restype", "comp"], &[], false),
            Self::GetPermission => (
                &["restype", "comp"],
                &[&["x-ms-file-permission-key", "x-ms-file-permission-format"]],
                false,
            ),
            Self::CreateDirectory => (&["restype"], &[SMB, POSIX], true),
            Self::GetDirectoryProperties => (&["restype", "sharesnapshot"], &[CONDITIONS], false),
            Self::SetDirectoryProperties => (&["restype", "comp"], &[SMB, POSIX], false),
            Self::GetDirectoryMetadata => (
                &["restype", "comp", "sharesnapshot"],
                &[LEASE, CONDITIONS],
                false,
            ),
            Self::SetDirectoryMetadata => (&["restype", "comp"], &[LEASE], true),
            Self::DeleteDirectory => (&["restype"], &[], false),
            Self::ListFilesAndDirectories => (
                &[
                    "restype",
                    "comp",
                    "prefix",
                    "marker",
                    "maxresults",
                    "include",
                    "sharesnapshot",
                ],
                &[],
                false,
            ),
            Self::RenameDirectory => (
                &["restype", "comp", "sharesnapshot"],
                &[SMB, RENAME_HEADERS],
                true,
            ),
            Self::ListDirectoryHandles => (
                &["restype", "comp", "marker", "maxresults", "sharesnapshot"],
                &[&["x-ms-recursive"]],
                false,
            ),
            Self::ForceCloseDirectoryHandles => (
                &["restype", "comp", "marker", "sharesnapshot"],
                &[&["x-ms-handle-id", "x-ms-recursive"]],
                false,
            ),
            Self::CreateFile => (
                &[],
                &[
                    LEASE,
                    HTTP_PROPS,
                    SMB,
                    POSIX,
                    &["x-ms-type", "x-ms-file-file-type", "x-ms-content-length"],
                ],
                true,
            ),
            Self::GetFile => (
                &["sharesnapshot"],
                &[LEASE, CONDITIONS, RANGE, &["x-ms-range-get-content-md5"]],
                false,
            ),
            Self::GetFileProperties => (&["sharesnapshot"], &[LEASE, CONDITIONS], false),
            Self::SetFileProperties => (
                &["comp"],
                &[LEASE, HTTP_PROPS, SMB, POSIX, &["x-ms-content-length"]],
                false,
            ),
            Self::GetFileMetadata => (&["comp", "sharesnapshot"], &[LEASE, CONDITIONS], false),
            Self::SetFileMetadata => (&["comp"], &[LEASE], true),
            Self::DeleteFile => (&[], &[LEASE], false),
            Self::PutRange => (
                &["comp"],
                &[
                    LEASE,
                    RANGE,
                    &[
                        "x-ms-write",
                        "x-ms-file-last-write-time",
                        "content-md5",
                        "x-ms-content-crc64",
                    ],
                ],
                false,
            ),
            Self::PutRangeFromUrl => (
                &["comp"],
                &[
                    LEASE,
                    RANGE,
                    &[
                        "x-ms-write",
                        "x-ms-file-last-write-time",
                        "x-ms-copy-source",
                        "x-ms-copy-source-authorization",
                        "x-ms-source-range",
                        "x-ms-source-content-crc64",
                        "x-ms-source-content-md5",
                        "x-ms-source-if-match-crc64",
                        "x-ms-source-if-none-match-crc64",
                        "x-ms-source-allow-trailing-dot",
                    ],
                ],
                false,
            ),
            Self::ListRanges => (
                &["comp", "sharesnapshot", "prevsharesnapshot"],
                &[LEASE, RANGE],
                false,
            ),
            Self::CopyFile => (
                &[],
                &[
                    LEASE,
                    SMB,
                    NFS_COPY,
                    &[
                        "x-ms-copy-source",
                        "x-ms-copy-source-authorization",
                        "x-ms-file-copy-mode",
                        "x-ms-file-copy-ignore-read-only",
                        "x-ms-file-copy-ignore-readonly",
                        "x-ms-source-allow-trailing-dot",
                    ],
                ],
                true,
            ),
            Self::AbortCopyFile => (&["comp", "copyid"], &[LEASE, &["x-ms-copy-action"]], false),
            Self::LeaseFile => (&["comp"], &[LEASE_OP], false),
            Self::RenameFile => (&["comp", "sharesnapshot"], &[SMB, RENAME_HEADERS], true),
            Self::ListFileHandles => (
                &["comp", "marker", "maxresults", "sharesnapshot"],
                &[],
                false,
            ),
            Self::ForceCloseFileHandles => (
                &["comp", "marker", "sharesnapshot"],
                &[&["x-ms-handle-id"]],
                false,
            ),
            Self::CreateHardLink => (
                &["restype", "sharesnapshot"],
                &[LEASE, &["x-ms-type", "x-ms-file-target-file"]],
                false,
            ),
            Self::CreateSymbolicLink => (
                &["restype", "sharesnapshot"],
                &[LEASE, SMB, POSIX, &["x-ms-link-text"]],
                true,
            ),
            Self::GetSymbolicLink => (&["restype", "sharesnapshot"], &[], false),
        };
        let is_service = matches!(
            self,
            Self::ListShares | Self::GetFileServiceProperties | Self::SetFileServiceProperties
        );
        let query_keys = query.keys().filter(|key| {
            !(is_sas && azuifer_core::sas::is_sas_param(key))
                && (is_service || *key != "sharesnapshot")
        });
        let extra = if metadata {
            COMMON_FILE_METADATA_HEADERS
        } else {
            COMMON_FILE_HEADERS
        };
        if compat::check(
            query_keys,
            headers,
            params,
            allowed_headers,
            extra,
            metadata,
            relax,
        ) {
            Ok(())
        } else {
            Err(Error::NotImplemented)
        }
    }
}
