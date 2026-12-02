use super::{Record, Source, run_live, save_azure, wire};
use anyhow::Result;

fn live_wire(case: wire::Case) -> Result<()> {
    run_live(
        case.service(),
        || wire::reviewed(case),
        |client, _, endpoint, bearer| wire::observe(client, endpoint, bearer, Source::Azure, case),
        || wire::local(case),
        wire::Cassette::compare,
        |azure| {
            azure.validate()?;
            save_azure(Record::Wire(azure))
        },
    )
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_directory_lifecycle() -> Result<()> {
    live_wire(wire::Case::Directories)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_file_lifecycle() -> Result<()> {
    live_wire(wire::Case::Files)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_metadata_rename_delete() -> Result<()> {
    live_wire(wire::Case::Metadata)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_listing() -> Result<()> {
    live_wire(wire::Case::Listing)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_request_intent() -> Result<()> {
    live_wire(wire::Case::Intent)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_management_apis() -> Result<()> {
    live_wire(wire::Case::ManagementApis)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_sealed_copy() -> Result<()> {
    live_wire(wire::Case::BlobSealedCopy)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_tags() -> Result<()> {
    live_wire(wire::Case::BlobTags)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_source_checksums() -> Result<()> {
    live_wire(wire::Case::BlobSourceChecksums)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_query_sql() -> Result<()> {
    live_wire(wire::Case::BlobQuerySql)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_leases() -> Result<()> {
    live_wire(wire::Case::Leases)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_permissions() -> Result<()> {
    live_wire(wire::Case::Permissions)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_copy_from_url() -> Result<()> {
    live_wire(wire::Case::Copies)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_trailing_dots() -> Result<()> {
    live_wire(wire::Case::TrailingDots)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_range_allocation() -> Result<()> {
    live_wire(wire::Case::RangeAllocation)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_management_versions() -> Result<()> {
    live_wire(wire::Case::ManagementVersions)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_public_access() -> Result<()> {
    live_wire(wire::Case::BlobPublicAccess)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_encryption() -> Result<()> {
    live_wire(wire::Case::BlobEncryption)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_shared_key_intent() -> Result<()> {
    live_wire(wire::Case::FilesSharedKeyIntent)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_share_acl() -> Result<()> {
    live_wire(wire::Case::FilesShareAcl)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_queue_acl_and_sas() -> Result<()> {
    live_wire(wire::Case::QueueAclAndSas)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_table_acl_and_sas() -> Result<()> {
    live_wire(wire::Case::TableAclAndSas)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_path_soft_delete() -> Result<()> {
    let case = wire::Case::DfsPathSoftDelete;
    match std::env::var_os(super::CAPTURE) {
        Some(flag) if flag == "1" => {
            super::dfs_checks::with_azure_hns(|_, client, _, blob, dfs, bearer| {
                let azure = wire::observe_hns(client, blob, dfs, bearer, Source::Azure, case)?;
                azure.validate()?;
                save_azure(Record::Wire(&azure))
            })
        }
        _ => anyhow::bail!("set AZUIFER_CONTRACT_CAPTURE=1 to capture this case"),
    }
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_path_delete() -> Result<()> {
    let case = wire::Case::DfsPathDelete;
    match std::env::var_os(super::CAPTURE) {
        Some(flag) if flag == "1" => {
            super::dfs_checks::with_azure_hns(|_, client, _, blob, dfs, bearer| {
                let azure = wire::observe_hns(client, blob, dfs, bearer, Source::Azure, case)?;
                azure.validate()?;
                save_azure(Record::Wire(&azure))
            })
        }
        _ => anyhow::bail!("set AZUIFER_CONTRACT_CAPTURE=1 to capture this case"),
    }
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_path_expiry() -> Result<()> {
    let case = wire::Case::DfsPathExpiry;
    match std::env::var_os(super::CAPTURE) {
        Some(flag) if flag == "1" => {
            super::dfs_checks::with_azure_hns(|_, client, _, blob, dfs, bearer| {
                let azure = wire::observe_hns(client, blob, dfs, bearer, Source::Azure, case)?;
                azure.validate()?;
                save_azure(Record::Wire(&azure))
            })
        }
        _ => anyhow::bail!("set AZUIFER_CONTRACT_CAPTURE=1 to capture this case"),
    }
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_path_encryption() -> Result<()> {
    let case = wire::Case::DfsPathEncryption;
    match std::env::var_os(super::CAPTURE) {
        Some(flag) if flag == "1" => {
            super::dfs_checks::with_azure_hns(|_, client, _, blob, dfs, bearer| {
                let azure = wire::observe_hns(client, blob, dfs, bearer, Source::Azure, case)?;
                azure.validate()?;
                save_azure(Record::Wire(&azure))
            })
        }
        _ => anyhow::bail!("set AZUIFER_CONTRACT_CAPTURE=1 to capture this case"),
    }
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_links() -> Result<()> {
    live_wire(wire::Case::FilesNfsLinks)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_symlink_defaults() -> Result<()> {
    live_wire(wire::Case::FilesNfsSymlinkDefaults)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_missing_parent() -> Result<()> {
    live_wire(wire::Case::FilesNfsMissingParent)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_list_link() -> Result<()> {
    live_wire(wire::Case::FilesNfsListLink)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_recreate_linked() -> Result<()> {
    live_wire(wire::Case::FilesNfsRecreateLinked)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_share_properties() -> Result<()> {
    live_wire(wire::Case::FilesNfsShareProperties)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_queue_delegation() -> Result<()> {
    live_wire(wire::Case::QueueDelegation)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_table_delegation() -> Result<()> {
    live_wire(wire::Case::TableDelegation)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_delegation() -> Result<()> {
    live_wire(wire::Case::FilesDelegation)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_blob_create_only_sas() -> Result<()> {
    live_wire(wire::Case::BlobCreateOnlySas)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_table_key_order() -> Result<()> {
    live_wire(wire::Case::TableKeyOrder)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_share_lifecycle() -> Result<()> {
    live_wire(wire::Case::FilesShareLifecycle)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_copy_source_sas() -> Result<()> {
    live_wire(wire::Case::FilesCopySourceSas)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_range_checksums() -> Result<()> {
    live_wire(wire::Case::FilesRangeChecksums)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_header_models() -> Result<()> {
    live_wire(wire::Case::FilesNfsHeaderModels)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_service_properties() -> Result<()> {
    live_wire(wire::Case::FilesServiceProperties)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_copy_posix() -> Result<()> {
    live_wire(wire::Case::FilesNfsCopyPosix)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_protocol_gate() -> Result<()> {
    live_wire(wire::Case::FilesNfsProtocolGate)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_version_gate() -> Result<()> {
    live_wire(wire::Case::FilesNfsVersionGate)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_copy_tampered_sas() -> Result<()> {
    live_wire(wire::Case::FilesCopyTamperedSas)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_binary_permissions() -> Result<()> {
    live_wire(wire::Case::FilesBinaryPermissions)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_binary_permission_headers() -> Result<()> {
    live_wire(wire::Case::FilesBinaryPermissionHeaders)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_range_crc64_errors() -> Result<()> {
    live_wire(wire::Case::FilesRangeCrc64Errors)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_cross_account_copy() -> Result<()> {
    live_wire(wire::Case::FilesCrossAccountCopy)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_snapshot_copies() -> Result<()> {
    live_wire(wire::Case::FilesSnapshotCopies)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_encoded_names() -> Result<()> {
    live_wire(wire::Case::FilesEncodedNames)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_service_cors() -> Result<()> {
    live_wire(wire::Case::FilesServiceCors)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_trailing_dot_headers() -> Result<()> {
    live_wire(wire::Case::FilesTrailingDotHeaders)
}

#[test]
#[ignore = "live Azure access: requires a signed-in Azure CLI and an explicitly tagged test account"]
fn check_live_files_nfs_link_operations() -> Result<()> {
    live_wire(wire::Case::FilesNfsLinkOperations)
}
