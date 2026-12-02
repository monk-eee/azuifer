use super::{LiveTarget, SECOND_ACCOUNT, Service, az, valid_account};
use anyhow::{Context as _, Result, ensure};

/// The fixed synthetic name of the container Azure Resource Manager creates with version-level
/// immutability; the local server seeds the same name.
pub(in crate::contracts) const VLW_CONTAINER: &str = "azuifer-vlw";

/// Creates or deletes the version-level-immutability container through Azure Resource Manager,
/// which is the only way Azure sets that flag. Only the synthetic name is accepted, on the
/// account the opt-in tag already verified.
pub(in crate::contracts) fn container_rm(action: &str) -> Result<()> {
    ensure!(
        matches!(action, "create" | "delete"),
        "unknown container action"
    );
    let target = LiveTarget::configured()?;
    target.verified_endpoint(Service::Blob)?;
    let mut arguments = vec![
        "storage",
        "container-rm",
        action,
        "--subscription",
        &target.subscription,
        "--resource-group",
        &target.resource_group,
        "--storage-account",
        &target.account,
        "--name",
        VLW_CONTAINER,
    ];
    if action == "create" {
        arguments.extend(["--enable-vlw", "true"]);
    } else {
        arguments.push("--yes");
    }
    az(
        &arguments,
        "manage the version-level immutability container",
    )
    .map(drop)
}

/// The Blob endpoint of the second opt-in account, which must carry the opt-in tag.
pub(in crate::contracts) fn second_blob_endpoint() -> Result<reqwest::Url> {
    let target = LiveTarget::configured()?;
    let account = std::env::var(SECOND_ACCOUNT)
        .ok()
        .filter(|name| valid_account(name))
        .with_context(|| format!("{SECOND_ACCOUNT} must name a second test account"))?;
    ensure!(account != target.account, "the second account must differ");
    let raw = az(
        &[
            "storage",
            "account",
            "show",
            "--subscription",
            &target.subscription,
            "--resource-group",
            &target.resource_group,
            "--name",
            &account,
        ],
        "verify the second storage account",
    )?;
    let info: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| anyhow::anyhow!("Azure CLI returned invalid storage account metadata"))?;
    ensure!(
        info["tags"][super::OPT_IN_TAG].as_str() == Some("true"),
        "the second account is not tagged {}=true",
        super::OPT_IN_TAG
    );
    let endpoint = format!("https://{account}.blob.core.windows.net/");
    ensure!(
        info["primaryEndpoints"]["blob"].as_str() == Some(endpoint.as_str()),
        "the second account does not use a public Azure blob HTTPS endpoint"
    );
    Ok(reqwest::Url::parse(&endpoint)?)
}
