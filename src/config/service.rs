use anyhow::{Context as _, Result, ensure};
use azuifer_core::domain::AccountName;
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

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Service {
    Blob,
    Queue,
    Table,
    Dfs,
    File,
}

impl Service {
    pub(crate) const ALL: [Self; 5] = [Self::Blob, Self::Queue, Self::Table, Self::Dfs, Self::File];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Queue => "queue",
            Self::Table => "table",
            Self::Dfs => "dfs",
            Self::File => "file",
        }
    }

    pub(super) fn default_port(self) -> u16 {
        match self {
            Self::Blob => 10000,
            Self::Queue => 10001,
            Self::Table => 10002,
            Self::Dfs => 10003,
            Self::File => 10004,
        }
    }

    pub(super) fn parse_list(value: &str) -> Result<BTreeSet<Self>> {
        Self::parse_names(value.split(',').map(str::trim))
    }

    /// A non-empty set of known service names, each named once.
    pub(crate) fn parse_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<BTreeSet<Self>> {
        let mut services = BTreeSet::new();
        for name in names {
            let service = Self::ALL
                .into_iter()
                .find(|service| service.name() == name)
                .with_context(|| format!("unknown service `{name}`"))?;
            ensure!(services.insert(service), "duplicate service `{name}`");
        }
        ensure!(
            !services.is_empty(),
            "services must name at least one service"
        );
        Ok(services)
    }
}
