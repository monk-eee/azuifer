use super::{LiveTarget, az};
use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};

/// Creates or deletes one disposable SMB share through Azure Resource Manager. Azure refuses
/// Bearer share management on the Files data plane before API version 2024-11-04, and the
/// account disallows Shared Key. Only a synthetic `azuifer-contract-` name is accepted, on the
/// account the opt-in tag already verified.
pub(in crate::contracts) fn share_rm(action: &str, name: &str, nfs: bool) -> Result<()> {
    let target = LiveTarget::configured()?;
    target.verified_endpoint(super::Service::File)?;
    share_rm_on(&target, &target.account, action, name, nfs)
}

/// The same for `account`, which must already have passed the opt-in tag check.
fn share_rm_on(
    target: &LiveTarget,
    account: &str,
    action: &str,
    name: &str,
    nfs: bool,
) -> Result<()> {
    ensure!(
        matches!(action, "create" | "delete")
            && name.starts_with("azuifer-contract-")
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
        "refusing to manage a share that is not a synthetic contract share"
    );
    let mut arguments = vec![
        "storage",
        "share-rm",
        action,
        "--subscription",
        &target.subscription,
        "--resource-group",
        &target.resource_group,
        "--storage-account",
        account,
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
        // The journey may have left snapshots of the share behind.
        arguments.extend(["--yes", "--include", "snapshots"]);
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

/// A second opt-in account of the same resource group, for journeys that cross accounts or
/// need a premium NFS share: its endpoint and first key, held in memory only.
pub(in crate::contracts) struct SecondAccount {
    target: LiveTarget,
    account: String,
    pub(in crate::contracts) endpoint: reqwest::Url,
    pub(in crate::contracts) key: Vec<u8>,
}

impl SecondAccount {
    pub(in crate::contracts) fn configured() -> Result<Self> {
        let target = LiveTarget::configured()?;
        let account = std::env::var(super::SECOND_ACCOUNT)
            .ok()
            .filter(|name| super::valid_account(name))
            .with_context(|| {
                format!("{} must name a second test account", super::SECOND_ACCOUNT)
            })?;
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
        let endpoint = format!("https://{account}.file.core.windows.net/");
        ensure!(
            info["primaryEndpoints"]["file"].as_str() == Some(endpoint.as_str()),
            "the second account does not use a public Azure file HTTPS endpoint"
        );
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
                &account,
                "--query",
                "[0].value",
            ],
            "read the second account key",
        )?;
        let text: String = serde_json::from_slice(&raw)
            .map_err(|_| anyhow::anyhow!("Azure CLI returned an unusable account key"))?;
        Ok(Self {
            key: STANDARD
                .decode(text.trim())
                .context("the account key is not base64")?,
            endpoint: reqwest::Url::parse(&endpoint)?,
            account,
            target,
        })
    }

    /// Creates or deletes a disposable share of the second account through Azure Resource Manager.
    pub(in crate::contracts) fn share_rm(&self, action: &str, name: &str, nfs: bool) -> Result<()> {
        share_rm_on(&self.target, &self.account, action, name, nfs)
    }
}
