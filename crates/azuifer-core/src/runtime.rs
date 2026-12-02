//! Narrow runtime configuration shared by every service crate without depending on root CLI/config.

use crate::{
    compat, delegation, domain::AccountName, oauth::OAuth, service::Service, versions::Versions,
};
use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::Duration,
};

/// How long a request queues for one of the 16 active-request permits before the
/// listener answers `503 ServerBusy`; AzCopy opens hundreds of connections at once.
pub const PERMIT_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct ServiceRuntime {
    pub accounts: Arc<HashMap<AccountName, Vec<Vec<u8>>>>,
    pub account_services: Arc<HashMap<AccountName, BTreeSet<Service>>>,
    pub oauth: Arc<OAuth>,
    pub delegation: Arc<delegation::Keys>,
    pub versions: Arc<Versions>,
    pub compat: compat::Policy,
    pub upload_timeout: Duration,
    pub https: bool,
    pub disable_product_style_url: bool,
}

impl ServiceRuntime {
    /// `https` when the listeners terminate TLS, otherwise `http`.
    pub fn scheme(&self) -> &'static str {
        if self.https { "https" } else { "http" }
    }

    /// Whether `service` answers requests for `account`.
    pub fn serves(&self, service: Service, account: &AccountName) -> bool {
        self.account_services
            .get(account)
            .is_none_or(|services| services.contains(&service))
    }

    /// Standard test configuration with the public `devstoreaccount1` emulator key.
    #[cfg(any(test, feature = "test-util"))]
    pub fn for_test() -> Arc<Self> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        const PUBLIC_DEV_KEY: &str = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
        let account = AccountName::parse("devstoreaccount1").expect("valid dev account");
        let key = STANDARD.decode(PUBLIC_DEV_KEY).expect("valid base64 key");
        let mut accounts = HashMap::new();
        accounts.insert(account, vec![key]);
        Arc::new(Self {
            accounts: Arc::new(accounts),
            account_services: Arc::new(HashMap::new()),
            oauth: Arc::new(OAuth::default()),
            delegation: Arc::new(delegation::Keys::default()),
            versions: Arc::new(Versions::load(false).expect("embedded version manifest")),
            compat: compat::Policy::default(),
            upload_timeout: Duration::from_secs(60),
            https: false,
            disable_product_style_url: false,
        })
    }
}
