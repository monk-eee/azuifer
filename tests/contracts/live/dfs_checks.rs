use super::{CAPTURE, LiveTarget, Record, Source, check_drift, dfs_live, save_azure};
use anyhow::{Result, anyhow};
use reqwest::{Url, blocking::Client, redirect::Policy};
use std::time::Duration;

pub(super) fn with_azure_hns<T>(
    observe: impl FnOnce(&LiveTarget, &Client, &str, &Url, &Url, &str) -> Result<T>,
) -> Result<T> {
    let target = LiveTarget::configured()?;
    let (blob, dfs) = target.verified_hns_endpoints()?;
    let client = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|_| anyhow!("could not initialize the Azure HTTPS client"))?;
    let bearer = match crate::contracts::capture_credential("AZUIFER_LIVE_STORAGE_BEARER")? {
        Some(bearer) => bearer,
        None => target.bearer()?,
    };
    observe(&target, &client, &target.account, &blob, &dfs, &bearer)
}

fn live_dfs(case: dfs_live::Case) -> Result<()> {
    match std::env::var_os(CAPTURE) {
        Some(flag) if flag == "1" => {
            let azure = with_azure_hns(|_, client, account, blob, dfs, bearer| {
                dfs_live::observe(client, account, blob, dfs, bearer, Source::Azure, case)
            })?;
            azure.validate()?;
            return save_azure(Record::Dfs(&azure));
        }
        Some(_) => {
            return Err(anyhow!(
                "unset {CAPTURE} for checks or set it to 1 to capture"
            ));
        }
        None => (),
    }
    let baseline = dfs_live::reviewed(case)?;
    check_drift(
        &baseline,
        with_azure_hns(|_, client, account, blob, dfs, bearer| {
            dfs_live::observe(client, account, blob, dfs, bearer, Source::Azure, case)
        }),
        dfs_live::local(case),
        dfs_live::Cassette::compare,
    )?;
    println!("Azure and Azuifer each matched the reviewed HNS/DFS cassette");
    Ok(())
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_filesystem_lifecycle() -> Result<()> {
    live_dfs(dfs_live::Case::FilesystemLifecycle)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_path_append_flush() -> Result<()> {
    live_dfs(dfs_live::Case::PathAppendFlush)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_list_rename() -> Result<()> {
    live_dfs(dfs_live::Case::ListRename)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_acl_recursive() -> Result<()> {
    live_dfs(dfs_live::Case::AclRecursive)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_lease_path() -> Result<()> {
    live_dfs(dfs_live::Case::LeasePath)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_blob_interop() -> Result<()> {
    live_dfs(dfs_live::Case::BlobInterop)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_directory_sas() -> Result<()> {
    live_dfs(dfs_live::Case::DirectorySas)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_path_properties_range() -> Result<()> {
    live_dfs(dfs_live::Case::PathPropertiesRange)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_read_range_checksums() -> Result<()> {
    live_dfs(dfs_live::Case::ReadRangeChecksums)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_create_path_expiry() -> Result<()> {
    live_dfs(dfs_live::Case::CreatePathExpiry)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_create_path_expiry_errors() -> Result<()> {
    live_dfs(dfs_live::Case::CreatePathExpiryErrors)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_rename_preserves_expiry() -> Result<()> {
    live_dfs(dfs_live::Case::RenamePreservesExpiry)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_append_existence() -> Result<()> {
    live_dfs(dfs_live::Case::AppendExistence)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_append_flush() -> Result<()> {
    live_dfs(dfs_live::Case::AppendFlush)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_hns_blob_set_expiry() -> Result<()> {
    live_dfs(dfs_live::Case::BlobSetExpiryHns)
}

#[test]
#[ignore = "live Azure HNS access: requires a signed-in Azure CLI and a tagged HNS test account"]
fn check_live_dfs_worm_immutability() -> Result<()> {
    match std::env::var_os(CAPTURE) {
        Some(flag) if flag == "1" => {
            let azure = with_azure_hns(|target, client, _, blob, dfs, bearer| {
                dfs_live::observe_worm(
                    client,
                    blob,
                    dfs,
                    bearer,
                    |container| target.create_unlocked_immutability_policy(container),
                    |container, etag| target.delete_unlocked_immutability_policy(container, etag),
                )
            })?;
            azure.validate()?;
            return save_azure(Record::Dfs(&azure));
        }
        Some(_) => {
            return Err(anyhow!(
                "unset {CAPTURE} for checks or set it to 1 to capture"
            ));
        }
        None => (),
    }
    let baseline = dfs_live::reviewed(dfs_live::Case::WormImmutability)?;
    check_drift(
        &baseline,
        with_azure_hns(|target, client, _, blob, dfs, bearer| {
            dfs_live::observe_worm(
                client,
                blob,
                dfs,
                bearer,
                |container| target.create_unlocked_immutability_policy(container),
                |container, etag| target.delete_unlocked_immutability_policy(container, etag),
            )
        }),
        dfs_live::local_worm(),
        dfs_live::Cassette::compare,
    )?;
    println!("Azure and Azuifer each matched the reviewed D-19 WORM cassette");
    Ok(())
}
