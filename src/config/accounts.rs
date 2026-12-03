//! Account credential, per-account service limit, and fixture-seed loading for `Config`.

use super::{DEV_ACCOUNT, PUBLIC_DEV_KEY};
use crate::error::FromAnyhow as _;
use crate::error::{Result, ensure};
use azuifer_core::{domain::AccountName, service::Service};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use ohno::IntoAppError as _;
use serde::Deserialize;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    path::Path,
};

/// One `[[accounts]]` entry (ADR-0043, ADR-0062). `hns` and `versioning` join the lists
/// given by `hns_accounts` and `versioning_accounts`; `services` limits the account to a
/// subset of the services the process runs; `containers`, `queues`, `tables`, and `shares`
/// declare startup resources to seed idempotently.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AccountConfig {
    name: String,
    keys: Vec<String>,
    #[serde(default)]
    hns: bool,
    #[serde(default)]
    versioning: bool,
    services: Option<Vec<String>>,
    #[serde(default)]
    containers: Vec<crate::seed::ContainerEntry>,
    #[serde(default)]
    queues: Vec<crate::seed::QueueEntry>,
    #[serde(default)]
    tables: Vec<crate::seed::TableEntry>,
    #[serde(default)]
    shares: Vec<crate::seed::ShareEntry>,
}

impl AccountConfig {
    fn new(name: String, keys: Vec<String>) -> Self {
        Self {
            name,
            keys,
            hns: false,
            versioning: false,
            services: None,
            containers: Vec::new(),
            queues: Vec::new(),
            tables: Vec::new(),
            shares: Vec::new(),
        }
    }
}

/// The accounts the configuration defines and what each one enables.
pub(super) struct Accounts {
    pub(super) keys: HashMap<AccountName, Vec<Vec<u8>>>,
    pub(super) hns: HashSet<AccountName>,
    pub(super) versioning: HashSet<AccountName>,
    pub(super) services: HashMap<AccountName, BTreeSet<Service>>,
    pub(super) seeds: crate::seed::SeedPlan,
    pub(super) uses_public_dev_key: bool,
}

pub(super) fn account_list(
    value: Option<String>,
    accounts: &HashMap<AccountName, Vec<Vec<u8>>>,
    option: &str,
) -> Result<HashSet<AccountName>> {
    let mut selected = HashSet::new();
    for name in value
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
    {
        if name.is_empty() {
            continue;
        }
        let account =
            AccountName::parse(name).map_err(|_| ohno::app_err!("invalid name in {option}"))?;
        ensure!(
            accounts.contains_key(&account),
            "account `{name}` in {option} is not configured"
        );
        ensure!(
            selected.insert(account),
            "duplicate account `{name}` in {option}"
        );
    }
    Ok(selected)
}

pub(super) fn load_accounts<F>(
    mut entries: Vec<AccountConfig>,
    loopback: bool,
    allow_dev_key_on_bind: bool,
    root: &Path,
    get_env: &mut F,
) -> Result<Accounts>
where
    F: FnMut(&str) -> Result<Option<String>>,
{
    if let Some(raw) = get_env("AZURITE_ACCOUNTS")?
        && let Some(azurite_entries) = crate::azurite_compat::parse_azurite_accounts(&raw).app()?
    {
        for (name, keys) in azurite_entries {
            match entries.iter_mut().find(|entry| entry.name == name) {
                Some(entry) => entry.keys = keys,
                None => entries.push(AccountConfig::new(name, keys)),
            }
        }
    }
    let env_name = get_env("AZUIFER_ACCOUNT_NAME")?;
    if let Some(key) = get_env("AZUIFER_ACCOUNT_KEY")? {
        let name = env_name.unwrap_or_else(|| DEV_ACCOUNT.into());
        // The environment supplies the credential only; the file keeps the account's settings.
        match entries.iter_mut().find(|entry| entry.name == name) {
            Some(entry) => entry.keys = vec![key],
            None => entries.push(AccountConfig::new(name, vec![key])),
        }
    } else {
        ensure!(
            env_name.is_none(),
            "AZUIFER_ACCOUNT_NAME requires AZUIFER_ACCOUNT_KEY"
        );
    }
    if entries.is_empty() {
        entries.push(AccountConfig::new(
            DEV_ACCOUNT.into(),
            vec![PUBLIC_DEV_KEY.into()],
        ));
    }
    build_accounts(entries, loopback, allow_dev_key_on_bind, root)
}

pub(super) fn build_accounts(
    entries: Vec<AccountConfig>,
    loopback: bool,
    allow_dev_key_on_bind: bool,
    root: &Path,
) -> Result<Accounts> {
    let mut inputs = crate::seed::FixtureInputs::new(root);
    let mut result = Accounts {
        keys: HashMap::new(),
        hns: HashSet::new(),
        versioning: HashSet::new(),
        services: HashMap::new(),
        seeds: crate::seed::SeedPlan::default(),
        uses_public_dev_key: false,
    };
    for entry in entries {
        let name =
            AccountName::parse(&entry.name).map_err(|_| ohno::app_err!("invalid account name"))?;
        ensure!(
            (1..=2).contains(&entry.keys.len()),
            "an account must have one or two Shared Keys"
        );
        let keys = entry
            .keys
            .into_iter()
            .map(|key| {
                let is_dev_key = key == PUBLIC_DEV_KEY;
                if is_dev_key {
                    result.uses_public_dev_key = true;
                }
                ensure!(
                    loopback || allow_dev_key_on_bind || !is_dev_key,
                    "the public development Shared Key requires loopback"
                );
                let key = STANDARD
                    .decode(key)
                    .map_err(|_| ohno::app_err!("Shared Key must be valid Base64"))?;
                ensure!(
                    (32..=64).contains(&key.len()),
                    "Shared Key must decode to 32 through 64 bytes"
                );
                Ok(key)
            })
            .collect::<Result<Vec<_>>>()?;
        let allowed_services = if let Some(names) = &entry.services {
            let services = Service::parse_names(names.iter().map(String::as_str))
                .app()
                .into_app_err_with(|| {
                    format!("invalid services for account `{}`", name.as_str())
                })?;
            result.services.insert(name.clone(), services.clone());
            Some(services)
        } else {
            None
        };
        let account_seeds = crate::seed::parse_account_seeds(
            &name,
            crate::seed::RawAccountSeeds {
                containers: entry.containers,
                queues: entry.queues,
                tables: entry.tables,
                shares: entry.shares,
            },
            allowed_services.as_ref(),
            &mut inputs,
        )?;
        result.seeds.push(name.clone(), account_seeds);
        if entry.hns {
            result.hns.insert(name.clone());
        }
        if entry.versioning {
            result.versioning.insert(name.clone());
        }
        ensure!(
            result.keys.insert(name, keys).is_none(),
            "duplicate account in configuration"
        );
    }
    Ok(result)
}
