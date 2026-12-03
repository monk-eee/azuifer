//! Contract cassettes for Azure Files (FileREST) and for Blob journeys: Bearer data-plane journeys projected into a
//! typed form (ADR-0057, recording plan rows F-04 .. F-34).
//!
//! A cassette keeps, per exchange, the status, the Azure error code and message text, headers
//! as `missing`, `present` or an exact value for a small allow-list of non-sensitive
//! enumerations, and a typed body. No URL, share or account name, ETag, ID, timestamp,
//! credential or raw body is ever written.

use super::{
    MAX_CASSETTE_BYTES, Service,
    cassette::{ApiVersion, Header, Source},
    finish_cleanup, read_bounded, send,
};
use anyhow::{Context as _, Result, ensure};
use reqwest::{
    Url,
    blocking::{Client, RequestBuilder},
    header::HeaderMap,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File};

mod audit_edges;
mod blob;
mod blob_config;
mod blob_grid;
mod blob_grid_blobs;
mod blob_grid_more;
mod blob_pending;
mod delegated;
mod dfs_deletes;
mod dfs_encryption;
mod dfs_grid;
#[cfg(test)]
mod dump;
mod files_cross;
mod files_grid;
mod files_grid_paths;
mod files_keys;
mod files_more;
mod files_names_cors;
mod files_nfs;
mod files_sas_copy;
mod files_smb;
mod final_journeys;
mod journeys;
mod key_sas_blob;
mod probe;
mod projection;
mod queue_grid;
mod queue_keys;
mod stems;
mod table_grid;
mod table_keys;

use probe::Store;
use projection::{Expect, Show, project};

/// Response headers whose exact value may be kept: fixed enumerations and numbers.
const EXACT: &[&str] = &[
    "accept-ranges",
    "content-length",
    "content-type",
    "x-ms-content-length",
    "x-ms-blob-committed-block-count",
    "x-ms-blob-sealed",
    "x-ms-blob-public-access",
    "x-ms-immutable-storage-with-versioning-enabled",
    "x-ms-default-encryption-scope",
    "x-ms-deny-encryption-scope-override",
    "x-ms-encryption-scope",
    "x-ms-encryption-key-sha256",
    "x-ms-blob-type",
    "x-ms-copy-status",
    "x-ms-copy-source-status-code",
    "x-ms-copy-source-error-code",
    "x-ms-file-attributes",
    "x-ms-file-file-type",
    "x-ms-link-count",
    "x-ms-link-text",
    "x-ms-mode",
    "x-ms-owner",
    "x-ms-group",
    "x-ms-lease-duration",
    "x-ms-lease-state",
    "x-ms-lease-status",
    "x-ms-request-server-encrypted",
    "x-ms-resource-type",
    "x-ms-share-quota",
    "x-ms-enabled-protocols",
    "x-ms-root-squash",
    "x-ms-access-tier",
    "x-ms-server-encrypted",
    "x-ms-type",
    "x-ms-version",
    "x-ms-properties",
    "x-ms-permissions",
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-max-age",
    "access-control-expose-headers",
    "access-control-allow-credentials",
    "vary",
];
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Case {
    Directories,
    Files,
    Metadata,
    Listing,
    Intent,
    ManagementApis,
    Leases,
    Permissions,
    Copies,
    TrailingDots,
    RangeAllocation,
    ManagementVersions,
    BlobSealedCopy,
    BlobTags,
    BlobSourceChecksums,
    BlobQuerySql,
    BlobPublicAccess,
    BlobEncryption,
    FilesSharedKeyIntent,
    FilesShareAcl,
    QueueAclAndSas,
    QueueGridService,
    QueueGridMetadataAcl,
    QueueGridRead,
    QueueGridWrite,
    TableAclAndSas,
    TableGridService,
    TableGridUpsert,
    TableGridModify,
    TableGridRead,
    DfsPathSoftDelete,
    DfsPathDelete,
    DfsPathExpiry,
    DfsPathEncryption,
    DfsGridFilesystems,
    DfsGridWrites,
    DfsGridReads,
    DfsGridAcl,
    FilesNfsLinks,
    FilesNfsSymlinkDefaults,
    FilesNfsMissingParent,
    FilesNfsListLink,
    FilesNfsRecreateLinked,
    FilesNfsShareProperties,
    FilesNfsHeaderModels,
    FilesNfsCopyPosix,
    FilesNfsProtocolGate,
    FilesNfsVersionGate,
    FilesNfsLinkOperations,
    QueueDelegation,
    TableDelegation,
    FilesDelegation,
    BlobCreateOnlySas,
    BlobGridService,
    BlobGridContainerRead,
    BlobGridContainerWrite,
    BlobGridBlobRead,
    BlobGridBlobWrite,
    BlobGridDelegation,
    BlobGridPages,
    BlobGridBlocks,
    BlobGridCopies,
    BlobGridLeaseQuery,
    BlobPendingCopyAbort,
    BlobPendingCopyVersioning,
    TableKeyOrder,
    FilesShareLifecycle,
    FilesCopySourceSas,
    FilesRangeChecksums,
    FilesServiceProperties,
    FilesCopyTamperedSas,
    FilesBinaryPermissions,
    FilesBinaryPermissionHeaders,
    FilesRangeCrc64Errors,
    FilesCrossAccountCopy,
    FilesSnapshotCopies,
    FilesEncodedNames,
    FilesServiceCors,
    FilesTrailingDotHeaders,
    DfsAccessControl,
    DfsRecursiveAcl,
    TableBearerRoles,
    FilesGridService,
    FilesGridShareRead,
    FilesGridShareWrite,
    FilesGridDirectoryRead,
    FilesGridDirectoryWrite,
    FilesGridRenameLease,
    FilesGridFileRead,
    FilesGridFileWrite,
    FilesGridCopy,
    FilesGridNfsLinks,
    DfsRecursiveDeleteLease,
    FilesShareBreakingLease,
    TableMissingProperty,
    BlobRepeatedQuery,
}

impl Case {
    pub(super) fn service(self) -> Service {
        match self {
            Self::QueueAclAndSas
            | Self::QueueGridService
            | Self::QueueGridMetadataAcl
            | Self::QueueGridRead
            | Self::QueueGridWrite
            | Self::QueueDelegation => Service::Queue,
            Self::TableAclAndSas
            | Self::TableGridService
            | Self::TableGridUpsert
            | Self::TableGridModify
            | Self::TableGridRead
            | Self::TableDelegation
            | Self::TableBearerRoles
            | Self::TableMissingProperty
            | Self::TableKeyOrder => Service::Table,
            Self::BlobCreateOnlySas
            | Self::BlobGridService
            | Self::BlobGridContainerRead
            | Self::BlobGridContainerWrite
            | Self::BlobGridBlobRead
            | Self::BlobGridBlobWrite
            | Self::BlobGridDelegation
            | Self::BlobGridPages
            | Self::BlobGridBlocks
            | Self::BlobGridCopies
            | Self::BlobGridLeaseQuery
            | Self::BlobPendingCopyAbort
            | Self::BlobPendingCopyVersioning => Service::Blob,
            Self::DfsPathSoftDelete
            | Self::DfsPathDelete
            | Self::DfsPathExpiry
            | Self::DfsPathEncryption
            | Self::DfsAccessControl
            | Self::DfsRecursiveDeleteLease
            | Self::BlobRepeatedQuery
            | Self::DfsRecursiveAcl => Service::Blob,
            Self::DfsGridFilesystems
            | Self::DfsGridWrites
            | Self::DfsGridReads
            | Self::DfsGridAcl => Service::Blob,
            Self::BlobSealedCopy
            | Self::BlobTags
            | Self::BlobSourceChecksums
            | Self::BlobQuerySql
            | Self::BlobPublicAccess
            | Self::BlobEncryption => Service::Blob,
            _ => Service::File,
        }
    }

    fn is_nfs(self) -> bool {
        matches!(
            self,
            Self::FilesNfsLinks
                | Self::FilesNfsSymlinkDefaults
                | Self::FilesNfsMissingParent
                | Self::FilesNfsListLink
                | Self::FilesNfsRecreateLinked
                | Self::FilesNfsShareProperties
                | Self::FilesNfsHeaderModels
                | Self::FilesNfsCopyPosix
                | Self::FilesNfsProtocolGate
                | Self::FilesNfsVersionGate
                | Self::FilesNfsLinkOperations
                | Self::FilesGridNfsLinks
        )
    }

    fn store(self) -> Store {
        match self.service() {
            Service::Blob => Store::Container,
            Service::Queue => Store::Queue,
            Service::Table => Store::Table,
            _ if self.is_nfs() => Store::NfsShare,
            _ => Store::Share,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum View {
    Missing,
    Present,
    Is(String),
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Body {
    Empty {
        matches: bool,
    },
    Bytes {
        matches: bool,
    },
    Leaves {
        leaves: Vec<(String, String)>,
    },
    /// Query Blob Contents over synthetic data: the result text, the bytes scanned, and every
    /// error record as (fatal, name, description, position).
    Query {
        data: String,
        scanned: Option<u64>,
        errors: Vec<(bool, String, String, u64)>,
    },
    Error {
        code: String,
        message: String,
        correlation: Header,
        extras: BTreeMap<String, String>,
    },
    Other,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exchange {
    step: String,
    version: String,
    status: u16,
    headers: BTreeMap<String, View>,
    body: Body,
}

impl Exchange {
    fn validate(&self) -> Result<()> {
        let word = |text: &str| {
            !text.is_empty()
                && text.len() <= 96
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" -_.()=/,:*".contains(&b))
        };
        ensure!(word(&self.step), "invalid step name");
        ensure!(word(&self.version), "invalid API version");
        ensure!(
            (200..500).contains(&self.status),
            "{}: a server-side failure is not a contract (HTTP {})",
            self.step,
            self.status
        );
        for (name, view) in &self.headers {
            if let View::Is(value) = view {
                ensure!(
                    EXACT.contains(&name.as_str())
                        || name.starts_with("x-ms-meta-")
                        || name == "x-ms-error-code",
                    "{}: header `{name}` may not be recorded verbatim",
                    self.step
                );
                ensure!(word(value), "{}: unsuitable header value", self.step);
            }
        }
        ensure!(
            self.headers.get("x-ms-request-id") == Some(&View::Present),
            "{}: the response has no request ID",
            self.step
        );
        if let Body::Error {
            code, correlation, ..
        } = &self.body
        {
            ensure!(
                !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphanumeric()),
                "{}: unsuitable error code",
                self.step
            );
            ensure!(
                *correlation == Header::Matches,
                "{}: the error does not carry the request ID",
                self.step
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cassette {
    schema_version: u8,
    source: Source,
    pub(super) case: Case,
    api_version: ApiVersion,
    exchanges: Vec<Exchange>,
}

impl Cassette {
    fn from_probe(source: Source, case: Case, probe: probe::Probe<'_>) -> Self {
        Self {
            schema_version: 1,
            api_version: ApiVersion::Baseline,
            source,
            case,
            exchanges: probe.into_exchanges(),
        }
    }

    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "unsupported FileREST cassette schema"
        );
        ensure!(!self.exchanges.is_empty(), "empty FileREST cassette");
        for exchange in &self.exchanges {
            exchange.validate()?;
        }
        Ok(())
    }

    pub(super) fn compare(&self, actual: &Self) -> Result<()> {
        self.validate()?;
        actual.validate()?;
        ensure!(
            self.case == actual.case
                && self.schema_version == actual.schema_version
                && self.api_version == actual.api_version,
            "{:?}: the cassette identity differs",
            self.case
        );
        super::replay::compare_exchanges(
            format_args!("{:?}", self.case),
            &self.exchanges,
            &actual.exchanges,
        )
    }
}

/// One response, read once.
pub(super) struct Reply {
    pub(super) status: u16,
    pub(super) headers: HeaderMap,
    pub(super) bytes: Vec<u8>,
}

impl Reply {
    pub(super) fn receive(builder: RequestBuilder) -> Result<Self> {
        let response = send(builder, "send FileREST contract request")?;
        Ok(Self {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            bytes: read_bounded(response)?,
        })
    }

    fn element(&self, name: &str) -> Option<String> {
        let text = std::str::from_utf8(&self.bytes).ok()?;
        let open = format!("<{name}>");
        let start = text.find(&open)? + open.len();
        let end = text[start..].find(&format!("</{name}>"))? + start;
        Some(text[start..end].to_owned())
    }

    fn field(&self, name: &'static str) -> Option<&str> {
        super::cassette::header_text(&self.headers, name)
    }
}

/// Runs the journey of `case`.
fn run_case(probe: &mut probe::Probe<'_>, case: Case) -> Result<()> {
    match case {
        Case::Directories => probe.directories()?,
        Case::Files => probe.files()?,
        Case::Metadata => probe.metadata()?,
        Case::Listing => probe.listing()?,
        Case::Intent => probe.intent()?,
        Case::ManagementApis => probe.management()?,
        Case::Leases => probe.leases()?,
        Case::Permissions => probe.permissions()?,
        Case::Copies => probe.copies()?,
        Case::TrailingDots => probe.trailing_dots()?,
        Case::RangeAllocation => probe.range_allocation()?,
        Case::ManagementVersions => probe.management_versions()?,
        Case::BlobSealedCopy => probe.sealed_copy()?,
        Case::BlobTags => probe.tags()?,
        Case::BlobSourceChecksums => probe.source_checksums()?,
        Case::BlobQuerySql => probe.query_sql()?,
        Case::BlobPublicAccess => probe.public_access()?,
        Case::BlobEncryption => probe.encryption()?,
        Case::FilesSharedKeyIntent => probe.shared_key_intent()?,
        Case::FilesShareAcl => probe.share_acl()?,
        Case::QueueAclAndSas => probe.queue_acl_and_sas()?,
        Case::QueueGridService => probe.queue_grid_service()?,
        Case::QueueGridMetadataAcl => probe.queue_grid_metadata_acl()?,
        Case::QueueGridRead => probe.queue_grid_read()?,
        Case::QueueGridWrite => probe.queue_grid_write()?,
        Case::TableAclAndSas => probe.table_acl_and_sas()?,
        Case::TableGridService => probe.table_grid_service()?,
        Case::TableGridUpsert => probe.table_grid_upsert()?,
        Case::TableGridModify => probe.table_grid_modify()?,
        Case::TableGridRead => probe.table_grid_read()?,
        Case::TableBearerRoles => probe.table_bearer_roles()?,
        Case::FilesShareBreakingLease => probe.audit_share_breaking_lease()?,
        Case::TableMissingProperty => probe.audit_table_missing_property()?,
        Case::BlobRepeatedQuery => probe.audit_repeated_query_names()?,
        Case::DfsPathSoftDelete
        | Case::DfsPathDelete
        | Case::DfsPathExpiry
        | Case::DfsPathEncryption
        | Case::DfsAccessControl
        | Case::DfsRecursiveDeleteLease
        | Case::DfsRecursiveAcl => {
            anyhow::bail!("HNS cases run through observe_hns")
        }
        Case::DfsGridFilesystems | Case::DfsGridWrites | Case::DfsGridReads | Case::DfsGridAcl => {
            anyhow::bail!("HNS cases run through observe_hns")
        }
        Case::FilesNfsLinks => probe.nfs_links()?,
        Case::FilesNfsSymlinkDefaults => probe.nfs_symlink_defaults()?,
        Case::FilesNfsMissingParent => probe.nfs_missing_parent()?,
        Case::FilesNfsListLink => probe.nfs_list_link()?,
        Case::FilesNfsRecreateLinked => probe.nfs_recreate_linked()?,
        Case::FilesNfsShareProperties => probe.nfs_share_properties()?,
        Case::FilesNfsLinkOperations => probe.nfs_link_operations()?,
        Case::FilesNfsHeaderModels => probe.nfs_header_models()?,
        Case::FilesNfsCopyPosix => probe.nfs_copy_posix()?,
        Case::FilesNfsProtocolGate => probe.nfs_protocol_gate()?,
        Case::FilesNfsVersionGate => probe.nfs_version_gate()?,
        Case::QueueDelegation => probe.queue_delegation()?,
        Case::TableDelegation => probe.table_delegation()?,
        Case::FilesDelegation => probe.files_delegation()?,
        Case::BlobCreateOnlySas => probe.create_only_sas()?,
        Case::BlobGridService => probe.blob_grid_service()?,
        Case::BlobGridContainerRead => probe.blob_grid_container_read()?,
        Case::BlobGridContainerWrite => probe.blob_grid_container_write()?,
        Case::BlobGridBlobRead => probe.blob_grid_blob_read()?,
        Case::BlobGridBlobWrite => probe.blob_grid_blob_write()?,
        Case::BlobGridDelegation => probe.blob_grid_delegation()?,
        Case::BlobGridPages => probe.blob_grid_pages()?,
        Case::BlobGridBlocks => probe.blob_grid_blocks()?,
        Case::BlobGridCopies => probe.blob_grid_copies()?,
        Case::BlobGridLeaseQuery => probe.blob_grid_lease_query()?,
        Case::BlobPendingCopyAbort => probe.pending_copy_abort()?,
        Case::BlobPendingCopyVersioning => probe.pending_copy_versioning()?,
        Case::TableKeyOrder => probe.table_key_order()?,
        Case::FilesShareLifecycle => probe.share_lifecycle()?,
        Case::FilesCopySourceSas => probe.copy_with_source_sas()?,
        Case::FilesRangeChecksums => probe.range_source_checksums()?,
        Case::FilesServiceProperties => probe.service_properties()?,
        Case::FilesCopyTamperedSas => probe.copy_with_tampered_source_sas()?,
        Case::FilesBinaryPermissions => probe.binary_permissions()?,
        Case::FilesBinaryPermissionHeaders => probe.binary_permission_headers()?,
        Case::FilesRangeCrc64Errors => probe.range_crc64_errors()?,
        Case::FilesEncodedNames => probe.encoded_names()?,
        Case::FilesServiceCors => probe.service_cors()?,
        Case::FilesCrossAccountCopy => probe.cross_account_copy()?,
        Case::FilesSnapshotCopies => probe.snapshot_copies()?,
        Case::FilesTrailingDotHeaders => probe.trailing_dot_headers()?,
        Case::FilesGridService => probe.files_grid_service()?,
        Case::FilesGridShareRead => probe.files_grid_share_read()?,
        Case::FilesGridShareWrite => probe.files_grid_share_write()?,
        Case::FilesGridDirectoryRead => probe.files_grid_directory_read()?,
        Case::FilesGridDirectoryWrite => probe.files_grid_directory_write()?,
        Case::FilesGridRenameLease => probe.files_grid_rename_lease()?,
        Case::FilesGridFileRead => probe.files_grid_file_read()?,
        Case::FilesGridFileWrite => probe.files_grid_file_write()?,
        Case::FilesGridCopy => probe.files_grid_copy()?,
        Case::FilesGridNfsLinks => probe.files_grid_nfs_links()?,
    }
    Ok(())
}

pub(super) fn observe(
    client: &Client,
    endpoint: &Url,
    bearer: &str,
    source: Source,
    case: Case,
) -> Result<Cassette> {
    probe::with_share(client, endpoint, bearer, source, case.store(), |share| {
        let mut probe = probe::Probe::new(client, endpoint, bearer, share);
        if matches!(
            case,
            Case::FilesSharedKeyIntent
                | Case::FilesShareAcl
                | Case::QueueAclAndSas
                | Case::QueueGridService
                | Case::QueueGridMetadataAcl
                | Case::QueueGridRead
                | Case::QueueGridWrite
                | Case::TableAclAndSas
                | Case::TableGridService
                | Case::TableGridUpsert
                | Case::TableGridModify
                | Case::TableGridRead
                | Case::BlobCreateOnlySas
                | Case::BlobGridService
                | Case::BlobGridContainerRead
                | Case::BlobGridContainerWrite
                | Case::BlobGridBlobRead
                | Case::BlobGridBlobWrite
                | Case::BlobGridDelegation
                | Case::BlobGridPages
                | Case::BlobGridBlocks
                | Case::BlobGridCopies
                | Case::BlobGridLeaseQuery
                | Case::FilesCopySourceSas
                | Case::FilesRangeChecksums
                | Case::FilesServiceProperties
                | Case::FilesCopyTamperedSas
                | Case::FilesBinaryPermissions
                | Case::FilesBinaryPermissionHeaders
                | Case::FilesRangeCrc64Errors
                | Case::FilesCrossAccountCopy
                | Case::FilesSnapshotCopies
                | Case::FilesEncodedNames
                | Case::FilesServiceCors
                | Case::FilesTrailingDotHeaders
                | Case::FilesGridService
                | Case::FilesGridShareRead
                | Case::FilesGridShareWrite
                | Case::FilesGridDirectoryRead
                | Case::FilesGridDirectoryWrite
                | Case::FilesGridRenameLease
                | Case::FilesGridFileRead
                | Case::FilesGridFileWrite
                | Case::FilesGridCopy
                | Case::FilesGridNfsLinks
                | Case::FilesShareBreakingLease
                | Case::TableMissingProperty
                | Case::BlobRepeatedQuery
        ) {
            probe = probe.with_key(files_keys::key_for(source)?);
        }
        if matches!(
            case,
            Case::BlobGridDelegation
                | Case::BlobGridPages
                | Case::BlobGridBlocks
                | Case::BlobGridCopies
                | Case::BlobGridLeaseQuery
        ) {
            let key = probe.quiet_delegation_key()?;
            probe = probe.with_delegation(key);
        }
        if let Some(token) = final_journeys::other_token(case, source)? {
            probe = probe.with_other(token);
        }
        if let Some(second) = blob_pending::second(case, endpoint, source)? {
            probe = probe.with_second(second);
        }
        let teardown = match files_cross::second_share(case, (client, endpoint, bearer, source))? {
            Some((second, teardown)) => {
                probe = probe.with_second(second);
                Some(teardown)
            }
            None => None,
        };
        let outcome = run_case(&mut probe, case);
        match teardown {
            Some(teardown) => finish_cleanup(outcome, teardown.run())?,
            None => outcome?,
        }
        Ok(Cassette::from_probe(source, case, probe))
    })
}

pub(super) fn observe_hns(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
    source: Source,
    case: Case,
) -> Result<Cassette> {
    match case {
        Case::DfsGridFilesystems | Case::DfsGridWrites | Case::DfsGridReads | Case::DfsGridAcl => {
            dfs_grid::observe(client, blob, dfs, bearer, source, case)
        }
        Case::DfsRecursiveDeleteLease => {
            audit_edges::observe_hns(client, blob, dfs, bearer, source, case)
        }
        _ => dfs_deletes::observe_hns(client, blob, dfs, bearer, source, case),
    }
}

pub(super) fn local_hns(case: Case) -> Result<Cassette> {
    super::with_local_hns(|client, blob, dfs, bearer| {
        observe_hns(client, blob, dfs, bearer, Source::Synthetic, case)
    })
}

pub(super) fn local(case: Case) -> Result<Cassette> {
    let accounts = files_cross::local_accounts(case);
    let env: Vec<(&str, &str)> = accounts
        .iter()
        .map(|accounts| ("AZURITE_ACCOUNTS", accounts.as_str()))
        .collect();
    if case == Case::BlobPendingCopyVersioning || case == Case::BlobPendingCopyAbort {
        return blob_pending::local(case, &env, observe);
    }
    if case == Case::BlobRepeatedQuery {
        // Azure ignores an unknown name, which strict mode refuses; let the one probed through.
        return super::replay::local_case_args(
            case.service(),
            &[
                "--compatibility-mode",
                "lenient",
                "--compatibility-allow",
                "foo",
            ],
            &env,
            case,
            observe,
        );
    }
    if case == Case::TableBearerRoles {
        return final_journeys::local_table_roles(case);
    }
    if case == Case::FilesGridService {
        // Restore Share needs the share retention that Azure keeps on the account.
        return super::replay::local_case_args(
            case.service(),
            &["--share-retention-days", "7"],
            &env,
            case,
            observe,
        );
    }
    super::replay::local_case(case.service(), &env, case, observe)
}

pub(super) fn reviewed(case: Case) -> Result<Cassette> {
    let path = super::replay::fixture_path(case.file_stem());
    let bytes =
        read_bounded(File::open(path).with_context(|| format!("missing {case:?} Azure fixture"))?)?;
    ensure!(
        (bytes.len() as u64) < MAX_CASSETTE_BYTES,
        "FileREST cassette is too large"
    );
    let expected: Cassette = serde_json::from_slice(&bytes)
        .map_err(|error| anyhow::anyhow!("invalid FileREST cassette: {error}"))?;
    ensure!(
        expected.source == Source::Azure && expected.case == case,
        "expected reviewed Azure observation"
    );
    expected.validate()?;
    Ok(expected)
}

// Each entry registers two separately filterable tests, without enabling live Azure by default.
macro_rules! wire_case_tests {
    ($register:ident, $service:ident, $hns:ident) => {
        $register! { $service, "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account";
            Directories: replay_files_directory_lifecycle, check_live_files_directory_lifecycle;
            Files: replay_files_file_lifecycle, check_live_files_file_lifecycle;
            Metadata: replay_files_metadata_rename_delete, check_live_files_metadata_rename_delete;
            Listing: replay_files_listing, check_live_files_listing;
            Intent: replay_files_request_intent, check_live_files_request_intent;
            ManagementApis: replay_files_management_apis, check_live_files_management_apis;
            Leases: replay_files_leases, check_live_files_leases;
            Permissions: replay_files_permissions, check_live_files_permissions;
            Copies: replay_files_copies, check_live_files_copy_from_url;
            TrailingDots: replay_files_trailing_dots, check_live_files_trailing_dots;
            RangeAllocation: replay_files_range_allocation, check_live_files_range_allocation;
            ManagementVersions: replay_files_management_versions, check_live_files_management_versions;
            BlobSealedCopy: replay_blob_sealed_copy, check_live_blob_sealed_copy;
            BlobSourceChecksums: replay_blob_source_checksums, check_live_blob_source_checksums;
            BlobQuerySql: replay_blob_query_sql, check_live_blob_query_sql;
            BlobPublicAccess: replay_blob_public_access, check_live_blob_public_access;
            BlobEncryption: replay_blob_encryption, check_live_blob_encryption;
            FilesSharedKeyIntent: replay_files_shared_key_intent, check_live_files_shared_key_intent;
            FilesShareAcl: replay_files_share_acl, check_live_files_share_acl;
            QueueAclAndSas: replay_queue_acl_and_sas, check_live_queue_acl_and_sas;
            QueueGridService: replay_queue_grid_service, check_live_queue_grid_service;
            QueueGridMetadataAcl: replay_queue_grid_metadata_acl, check_live_queue_grid_metadata_acl;
            QueueGridRead: replay_queue_grid_read, check_live_queue_grid_read;
            QueueGridWrite: replay_queue_grid_write, check_live_queue_grid_write;
            TableAclAndSas: replay_table_acl_and_sas, check_live_table_acl_and_sas;
            TableGridService: replay_table_grid_service, check_live_table_grid_service;
            TableGridUpsert: replay_table_grid_upsert, check_live_table_grid_upsert;
            TableGridModify: replay_table_grid_modify, check_live_table_grid_modify;
            TableGridRead: replay_table_grid_read, check_live_table_grid_read;
            FilesNfsLinks: replay_files_nfs_links, check_live_files_nfs_links;
            FilesNfsSymlinkDefaults: replay_files_nfs_symlink_defaults, check_live_files_nfs_symlink_defaults;
            FilesNfsMissingParent: replay_files_nfs_missing_parent, check_live_files_nfs_missing_parent;
            FilesNfsListLink: replay_files_nfs_list_link, check_live_files_nfs_list_link;
            FilesNfsRecreateLinked: replay_files_nfs_recreate_linked, check_live_files_nfs_recreate_linked;
            FilesNfsShareProperties: replay_files_nfs_share_properties, check_live_files_nfs_share_properties;
            QueueDelegation: replay_queue_delegation, check_live_queue_delegation;
            TableDelegation: replay_table_delegation, check_live_table_delegation;
            FilesDelegation: replay_files_delegation, check_live_files_delegation;
            BlobCreateOnlySas: replay_blob_create_only_sas, check_live_blob_create_only_sas;
            BlobGridService: replay_blob_grid_service, check_live_blob_grid_service;
            BlobGridContainerRead: replay_blob_grid_container_read, check_live_blob_grid_container_read;
            BlobGridContainerWrite: replay_blob_grid_container_write, check_live_blob_grid_container_write;
            BlobGridBlobRead: replay_blob_grid_blob_read, check_live_blob_grid_blob_read;
            BlobGridBlobWrite: replay_blob_grid_blob_write, check_live_blob_grid_blob_write;
            BlobGridDelegation: replay_blob_grid_delegation, check_live_blob_grid_delegation;
            BlobGridPages: replay_blob_grid_pages, check_live_blob_grid_pages;
            BlobGridBlocks: replay_blob_grid_blocks, check_live_blob_grid_blocks;
            BlobGridCopies: replay_blob_grid_copies, check_live_blob_grid_copies;
            BlobGridLeaseQuery: replay_blob_grid_lease_query, check_live_blob_grid_lease_query;
            BlobPendingCopyAbort: replay_blob_pending_copy_abort, check_live_blob_pending_copy_abort;
            BlobPendingCopyVersioning: replay_blob_pending_copy_versioning, check_live_blob_pending_copy_versioning;
            TableKeyOrder: replay_table_key_order, check_live_table_key_order;
            FilesShareLifecycle: replay_files_share_lifecycle, check_live_files_share_lifecycle;
            FilesCopySourceSas: replay_files_copy_source_sas, check_live_files_copy_source_sas;
            FilesRangeChecksums: replay_files_range_checksums, check_live_files_range_checksums;
            FilesNfsHeaderModels: replay_files_nfs_header_models, check_live_files_nfs_header_models;
            FilesNfsLinkOperations: replay_files_nfs_link_operations, check_live_files_nfs_link_operations;
            FilesNfsProtocolGate: replay_files_nfs_protocol_gate, check_live_files_nfs_protocol_gate;
            FilesNfsVersionGate: replay_files_nfs_version_gate, check_live_files_nfs_version_gate;
            FilesNfsCopyPosix: replay_files_nfs_copy_posix, check_live_files_nfs_copy_posix;
            FilesServiceProperties: replay_files_service_properties, check_live_files_service_properties;
            FilesCopyTamperedSas: replay_files_copy_tampered_sas, check_live_files_copy_tampered_sas;
            FilesBinaryPermissions: replay_files_binary_permissions, check_live_files_binary_permissions;
            FilesBinaryPermissionHeaders: replay_files_binary_permission_headers, check_live_files_binary_permission_headers;
            FilesRangeCrc64Errors: replay_files_range_crc64_errors, check_live_files_range_crc64_errors;
            FilesCrossAccountCopy: replay_files_cross_account_copy, check_live_files_cross_account_copy;
            FilesSnapshotCopies: replay_files_snapshot_copies, check_live_files_snapshot_copies;
            FilesEncodedNames: replay_files_encoded_names, check_live_files_encoded_names;
            FilesServiceCors: replay_files_service_cors, check_live_files_service_cors;
            FilesTrailingDotHeaders: replay_files_trailing_dot_headers, check_live_files_trailing_dot_headers;
            BlobTags: replay_blob_tags, check_live_blob_tags;
            TableBearerRoles: replay_table_bearer_roles, check_live_table_bearer_roles;
            FilesGridService: replay_files_grid_service, check_live_files_grid_service;
            FilesGridShareRead: replay_files_grid_share_read, check_live_files_grid_share_read;
            FilesGridShareWrite: replay_files_grid_share_write, check_live_files_grid_share_write;
            FilesGridDirectoryRead: replay_files_grid_directory_read, check_live_files_grid_directory_read;
            FilesGridDirectoryWrite: replay_files_grid_directory_write, check_live_files_grid_directory_write;
            FilesGridRenameLease: replay_files_grid_rename_lease, check_live_files_grid_rename_lease;
            FilesGridFileRead: replay_files_grid_file_read, check_live_files_grid_file_read;
            FilesGridFileWrite: replay_files_grid_file_write, check_live_files_grid_file_write;
            FilesGridCopy: replay_files_grid_copy, check_live_files_grid_copy;
            FilesGridNfsLinks: replay_files_grid_nfs_links, check_live_files_grid_nfs_links;
            FilesShareBreakingLease: replay_files_share_breaking_lease, check_live_files_share_breaking_lease;
            TableMissingProperty: replay_table_missing_property, check_live_table_missing_property;
            BlobRepeatedQuery: replay_blob_repeated_query, check_live_blob_repeated_query;
        }
        $register! { $hns, "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account";
            DfsRecursiveDeleteLease: replay_dfs_recursive_delete_lease, check_live_dfs_recursive_delete_lease;
            DfsAccessControl: replay_dfs_access_control, check_live_dfs_access_control;
            DfsRecursiveAcl: replay_dfs_recursive_acl, check_live_dfs_recursive_acl;
            DfsGridFilesystems: replay_dfs_grid_filesystems, check_live_dfs_grid_filesystems;
            DfsGridWrites: replay_dfs_grid_writes, check_live_dfs_grid_writes;
            DfsGridReads: replay_dfs_grid_reads, check_live_dfs_grid_reads;
            DfsGridAcl: replay_dfs_grid_acl, check_live_dfs_grid_acl;
            DfsPathEncryption: replay_dfs_path_encryption, check_live_dfs_path_encryption;
            DfsPathExpiry: replay_dfs_path_expiry, check_live_dfs_path_expiry;
            DfsPathDelete: replay_dfs_path_delete, check_live_dfs_path_delete;
            DfsPathSoftDelete: replay_dfs_path_soft_delete, check_live_dfs_path_soft_delete;
        }
    };
}
pub(super) use wire_case_tests;

macro_rules! register_replays {
    ($observe:ident, $reason:literal; $($case:ident: $replay:ident, $live:ident;)+) => {
        $(
            #[test]
            fn $replay() -> Result<()> {
                let case = Case::$case;
                reviewed(case)?.compare(&$observe(case)?)
            }
        )+
    };
}

wire_case_tests!(register_replays, local, local_hns);
