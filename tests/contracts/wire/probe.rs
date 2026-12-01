use super::{Exchange, Reply, Show, project};
use crate::contracts::{cassette::Source, finish_cleanup, live};
use anyhow::{Result, ensure};
use reqwest::{
    Method, Url,
    blocking::{Client, RequestBuilder},
};
use std::time::SystemTime;
use uuid::Uuid;

pub(super) const BASELINE: &str = "2023-11-03";
/// The version local setup uses: the first at which Azure lets a bearer token manage shares.
const MANAGEMENT: &str = "2024-11-04";

/// One request of a journey: a path below the share, and the headers that differ from the
/// default Bearer request at the baseline version that names the `backup` intent.
pub(super) struct Call {
    method: Method,
    path: String,
    version: &'static str,
    intent: Option<&'static str>,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    account: bool,
    anonymous: bool,
}

/// Which kind of test resource a journey runs inside.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Store {
    Share,
    Container,
}

impl Call {
    pub(super) fn new(method: Method, path: &str) -> Self {
        Self {
            method,
            path: path.to_owned(),
            version: BASELINE,
            intent: Some("backup"),
            headers: Vec::new(),
            body: Vec::new(),
            account: false,
            anonymous: false,
        }
    }

    /// A Blob request: no Files intent header.
    pub(super) fn blob(method: Method, path: &str) -> Self {
        Self {
            intent: None,
            ..Self::new(method, path)
        }
    }

    pub(super) fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_owned()));
        self
    }

    pub(super) fn body(mut self, bytes: &[u8]) -> Self {
        self.body = bytes.to_vec();
        self
    }

    pub(super) fn version(mut self, version: &'static str) -> Self {
        self.version = version;
        self
    }

    pub(super) fn intent(mut self, intent: Option<&'static str>) -> Self {
        self.intent = intent;
        self
    }

    /// No credential at all.
    pub(super) fn anonymous(mut self) -> Self {
        self.anonymous = true;
        self
    }

    /// The path is below the account rather than the share.
    pub(super) fn account(mut self) -> Self {
        self.account = true;
        self
    }
}

pub(super) struct Probe<'a> {
    client: &'a Client,
    endpoint: &'a Url,
    bearer: &'a str,
    share: &'a str,
    exchanges: Vec<Exchange>,
}

impl<'a> Probe<'a> {
    pub(super) fn new(
        client: &'a Client,
        endpoint: &'a Url,
        bearer: &'a str,
        share: &'a str,
    ) -> Self {
        Self {
            client,
            endpoint,
            bearer,
            share,
            exchanges: Vec::new(),
        }
    }

    pub(super) fn into_exchanges(self) -> Vec<Exchange> {
        self.exchanges
    }

    pub(super) fn share(&self) -> &str {
        self.share
    }

    pub(super) fn endpoint(&self) -> &Url {
        self.endpoint
    }

    /// The Bearer token, for a `x-ms-copy-source-authorization` header. It is never recorded.
    pub(super) fn token(&self) -> &str {
        self.bearer
    }

    fn build(&self, call: &Call) -> Result<RequestBuilder> {
        let target = if call.account {
            call.path.clone()
        } else {
            format!("{}{}", self.share, call.path)
        };
        let mut builder = self
            .client
            .request(call.method.clone(), self.endpoint.join(&target)?)
            .header("x-ms-version", call.version)
            .header("x-ms-date", httpdate::fmt_http_date(SystemTime::now()));
        if !call.anonymous {
            builder = builder.bearer_auth(self.bearer);
        }
        if let Some(intent) = call.intent {
            builder = builder.header("x-ms-file-request-intent", intent);
        }
        for (name, value) in &call.headers {
            builder = builder.header(*name, value);
        }
        if matches!(call.method, Method::PUT | Method::POST) {
            builder = builder.body(call.body.clone());
        }
        Ok(builder)
    }

    /// Sends `call` and records its projection as the next exchange of the cassette.
    pub(super) fn step(&mut self, name: &str, call: Call, show: Show<'_>) -> Result<Reply> {
        let reply = Reply::receive(self.build(&call)?)?;
        self.exchanges
            .push(project(name, call.version, &reply, &show)?);
        Ok(reply)
    }

    /// Sends `call` without recording it.
    pub(super) fn fetch(&self, call: Call) -> Result<Reply> {
        Reply::receive(self.build(&call)?)
    }

    /// Sends `call` as unrecorded setup that must succeed.
    pub(super) fn setup(&self, call: Call, status: u16, phase: &'static str) -> Result<()> {
        let reply = Reply::receive(self.build(&call)?)?;
        ensure!(
            reply.status == status,
            "{phase}: HTTP {}, expected {status}",
            reply.status
        );
        Ok(())
    }
}

fn setup_store(
    client: &Client,
    endpoint: &Url,
    bearer: &str,
    store: Store,
    method: Method,
    name: &str,
    status: u16,
) -> Result<()> {
    let kind = if store == Store::Share {
        "share"
    } else {
        "container"
    };
    let url = endpoint.join(&format!("{name}?restype={kind}"))?;
    let mut request = client
        .request(method.clone(), url)
        .header(
            "x-ms-version",
            if store == Store::Share {
                MANAGEMENT
            } else {
                BASELINE
            },
        )
        .header("x-ms-date", httpdate::fmt_http_date(SystemTime::now()))
        .bearer_auth(bearer)
        .body(Vec::new());
    if store == Store::Share {
        request = request.header("x-ms-file-request-intent", "backup");
    }
    let reply = Reply::receive(request)?;
    ensure!(
        reply.status == status,
        "{method} test share: HTTP {}, expected {status}",
        reply.status
    );
    Ok(())
}

/// Runs `observe` on a fresh share and deletes the share afterwards. Azure refuses Bearer
/// share management before 2024-11-04 (Storage Resource Provider only), so on Azure the
/// share is created and deleted through Azure Resource Manager.
pub(super) fn with_share<T>(
    client: &Client,
    endpoint: &Url,
    bearer: &str,
    source: Source,
    store: Store,
    observe: impl FnOnce(&str) -> Result<T>,
) -> Result<T> {
    let name = format!(
        "azuifer-contract-{}",
        &Uuid::new_v4().simple().to_string()[..20]
    );
    // Azure refuses Bearer share management here; a container is an ordinary data-plane call.
    let through_arm = source == Source::Azure && store == Store::Share;
    if through_arm {
        live::share_rm("create", &name)?;
    } else {
        setup_store(client, endpoint, bearer, store, Method::PUT, &name, 201)?;
    }
    let outcome = observe(&name);
    let cleanup = if through_arm {
        live::share_rm("delete", &name)
    } else {
        setup_store(client, endpoint, bearer, store, Method::DELETE, &name, 202)
    };
    finish_cleanup(outcome, cleanup)
}
