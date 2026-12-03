use super::{Case, local};
use anyhow::Result;
use std::path::Path;

#[test]
#[ignore = "writes Azuifer's observation of each case to dist/azuifer-contracts for review"]
fn dump_local_files_observations() -> Result<()> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/azuifer-contracts");
    std::fs::create_dir_all(&directory)?;
    for case in [
        Case::Directories,
        Case::Files,
        Case::Metadata,
        Case::Listing,
        Case::Intent,
        Case::ManagementApis,
        Case::Leases,
        Case::Permissions,
        Case::Copies,
        Case::TrailingDots,
        Case::RangeAllocation,
        Case::ManagementVersions,
        Case::BlobSealedCopy,
        Case::BlobTags,
        Case::BlobSourceChecksums,
        Case::BlobQuerySql,
        Case::BlobPublicAccess,
        Case::BlobEncryption,
        Case::FilesSharedKeyIntent,
        Case::FilesShareAcl,
        Case::QueueAclAndSas,
        Case::QueueGridService,
        Case::QueueGridMetadataAcl,
        Case::QueueGridRead,
        Case::QueueGridWrite,
        Case::TableAclAndSas,
        Case::TableGridService,
        Case::TableGridUpsert,
        Case::TableGridModify,
        Case::TableGridRead,
        Case::FilesNfsLinks,
        Case::FilesNfsSymlinkDefaults,
        Case::FilesNfsMissingParent,
        Case::FilesNfsListLink,
        Case::FilesNfsRecreateLinked,
        Case::FilesNfsShareProperties,
        Case::FilesNfsHeaderModels,
        Case::FilesNfsCopyPosix,
        Case::FilesNfsProtocolGate,
        Case::FilesNfsVersionGate,
        Case::FilesNfsLinkOperations,
        Case::QueueDelegation,
        Case::TableDelegation,
        Case::FilesDelegation,
        Case::BlobCreateOnlySas,
        Case::BlobGridService,
        Case::BlobGridContainerRead,
        Case::BlobGridContainerWrite,
        Case::BlobGridBlobRead,
        Case::BlobGridBlobWrite,
        Case::BlobPendingCopyAbort,
        Case::BlobPendingCopyVersioning,
        Case::TableKeyOrder,
        Case::FilesShareLifecycle,
        Case::FilesCopySourceSas,
        Case::FilesRangeChecksums,
    ] {
        std::fs::write(
            directory.join(format!("{}.json", case.file_stem())),
            serde_json::to_vec_pretty(&local(case)?)?,
        )?;
    }
    Ok(())
}
