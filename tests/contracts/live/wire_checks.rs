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
