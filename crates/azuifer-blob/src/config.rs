//! Narrow configuration for the Blob and DFS services without depending on root CLI/config.

use crate::blob::external::Allowlist;
use azuifer_core::{
    domain::{AccountName, ApiVersion},
    runtime::ServiceRuntime,
};
use std::{collections::HashSet, ops::Deref, sync::Arc, time::Duration};

pub(crate) use BlobConfig as Config;
pub(crate) use azuifer_core::service::Service;

#[derive(Clone)]
pub struct BlobConfig {
    pub runtime: Arc<ServiceRuntime>,
    pub max_blob_bytes: u64,
    pub max_block_bytes: u64,
    pub max_assembled_blob_bytes: u64,
    pub test_clock: bool,
    pub hns_accounts: HashSet<AccountName>,
    pub versioning_accounts: HashSet<AccountName>,
    pub external_copy_sources: Allowlist,
    pub async_copy_delay: Option<Duration>,
    pub api_version: ApiVersion,
    /// Blob event publishing (ADR-0090); `None`, the default, publishes nothing.
    pub events: Option<crate::events::Events>,
}

impl Deref for BlobConfig {
    type Target = ServiceRuntime;

    fn deref(&self) -> &Self::Target {
        &self.runtime
    }
}
