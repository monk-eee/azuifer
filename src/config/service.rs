use crate::error::{Result, ensure};
use azuifer_core::domain::AccountName;
pub(crate) use azuifer_core::service::Service;
use std::collections::{BTreeSet, HashMap, HashSet};

/// Data Lake runs on the hierarchical namespace, so an account cannot be limited to it
/// without having one.
pub(super) fn check_service_limits(
    limits: &HashMap<AccountName, BTreeSet<Service>>,
    hns: &HashSet<AccountName>,
) -> Result<()> {
    for (account, services) in limits {
        ensure!(
            !services.contains(&Service::Dfs) || hns.contains(account),
            "account `{}` lists the dfs service but has no hierarchical namespace; set hns = true",
            account.as_str()
        );
    }
    Ok(())
}
