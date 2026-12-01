use super::{LiveTarget, az};
use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};

/// Creates or deletes one disposable SMB share through Azure Resource Manager. Azure refuses
/// Bearer share management on the Files data plane before API version 2024-11-04, and the
/// account disallows Shared Key. Only a synthetic `azuifer-contract-` name is accepted, on the
/// account the opt-in tag already verified.
pub(in crate::contracts) fn share_rm(action: &str, name: &str, nfs: bool) -> Result<()> {
    ensure!(
        matches!(action, "create" | "delete")
            && name.starts_with("azuifer-contract-")
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "refusing to manage a share that is not a synthetic contract share"
    );
    let target = LiveTarget::configured()?;
    target.verified_endpoint(super::Service::File)?;
    let mut arguments = vec![
        "storage",
        "share-rm",
        action,
        "--subscription",
        &target.subscription,
        "--resource-group",
        &target.resource_group,
        "--storage-account",
        &target.account,
        "--name",
        name,
    ];
    if action == "create" && nfs {
        // A premium NFS share starts at 100 GiB.
        arguments.extend([
            "--quota",
            "100",
            "--enabled-protocols",
            "NFS",
            "--root-squash",
            "NoRootSquash",
        ]);
    } else if action == "create" {
        arguments.extend(["--quota", "5"]);
    } else {
        arguments.push("--yes");
    }
    az(&arguments, "manage the disposable test share").map(drop)
}

/// The first account key of the opt-in account, decoded and held in memory only. The account
/// must carry the opt-in tag, which `verified_endpoint` checks first.
pub(in crate::contracts) fn account_key() -> Result<Vec<u8>> {
    let target = LiveTarget::configured()?;
    target.verified_endpoint(super::Service::File)?;
    let raw = az(
        &[
            "storage",
            "account",
            "keys",
            "list",
            "--subscription",
            &target.subscription,
            "--resource-group",
            &target.resource_group,
            "--account-name",
            &target.account,
            "--query",
            "[0].value",
        ],
        "read the disposable account key",
    )?;
    let text: String = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("Azure CLI returned an unusable account key"))?;
    STANDARD
        .decode(text.trim())
        .context("the account key is not base64")
}
