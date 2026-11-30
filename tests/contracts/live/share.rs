use super::{LiveTarget, az};
use anyhow::{Result, ensure};

/// Creates or deletes one disposable SMB share through Azure Resource Manager. Azure refuses
/// Bearer share management on the Files data plane before API version 2024-11-04, and the
/// account disallows Shared Key. Only a synthetic `azuifer-contract-` name is accepted, on the
/// account the opt-in tag already verified.
pub(in crate::contracts) fn share_rm(action: &str, name: &str) -> Result<()> {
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
    if action == "create" {
        arguments.extend(["--quota", "5"]);
    } else {
        arguments.push("--yes");
    }
    az(&arguments, "manage the disposable test share").map(drop)
}
