use super::{Body, Exchange, Expect, Reply, Show, project};
use crate::contracts::{cassette::Source, finish_cleanup, live};
use anyhow::{Context as _, Result, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{
    Method, Url,
    blocking::{Client, RequestBuilder},
};
use sha2::{Digest as _, Sha256};
use std::time::SystemTime;
use uuid::Uuid;

pub(super) const BASELINE: &str = "2023-11-03";
/// The version local setup uses: the first at which Azure lets a bearer token manage shares.
const MANAGEMENT: &str = "2024-11-04";

/// Percent-encodes the `+`, `/` and `=` of a base64 signature for a query string.
pub(super) fn escape(text: &str) -> String {
    text.replace('+', "%2B")
        .replace('/', "%2F")
        .replace('=', "%3D")
}

/// [`escape`], and the `:` of a timestamp too.
pub(super) fn escape_colons(text: &str) -> String {
    escape(text).replace(':', "%3A")
}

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
    shared_key: bool,
    lite: bool,
    table_key: bool,
    dfs: bool,
    second: bool,
    other: bool,
}

/// A share of another account (or another share of this one) that a journey also uses.
pub(super) struct Second {
    pub(super) endpoint: Url,
    pub(super) share: String,
    /// The account key of the second account; `None` when it is the same account.
    pub(super) key: Option<Vec<u8>>,
}

/// Which kind of test resource a journey runs inside.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Store {
    Share,
    NfsShare,
    Container,
    Queue,
    Table,
}

pub(super) fn cpk(call: Call, key: &[u8; 32]) -> Call {
    call.header("x-ms-encryption-key", &STANDARD.encode(key))
        .header(
            "x-ms-encryption-key-sha256",
            &STANDARD.encode(Sha256::digest(key)),
        )
        .header("x-ms-encryption-algorithm", "AES256")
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
            shared_key: false,
            lite: false,
            table_key: false,
            dfs: false,
            second: false,
            other: false,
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

    /// Signed with the account key instead of a Bearer token.
    pub(super) fn shared_key(mut self) -> Self {
        self.shared_key = true;
        self
    }

    /// Carries a SAS in its query string and no other credential.
    pub(super) fn with_sas(mut self, sas: &str) -> Self {
        let separator = if self.path.contains('?') { '&' } else { '?' };
        self.path.push(separator);
        self.path.push_str(sas);
        self.anonymous = true;
        self
    }

    /// Signed with the account key in the Shared Key Lite scheme (Blob, Queue and Files).
    pub(super) fn shared_key_lite(mut self) -> Self {
        self.lite = true;
        self
    }

    /// Signed in the Table service's Shared Key Lite scheme: the date and the resource.
    pub(super) fn table_key_lite(mut self) -> Self {
        self.lite = true;
        self.table_key = true;
        self
    }

    /// Signed for the Table service, which uses a shorter string to sign.
    pub(super) fn table_key(mut self) -> Self {
        self.shared_key = true;
        self.table_key = true;
        self
    }

    /// Sent to the Data Lake endpoint instead of the Blob endpoint.
    pub(super) fn dfs(mut self) -> Self {
        self.dfs = true;
        self
    }

    /// Sent with the token of the journey's second identity instead of the first.
    pub(super) fn by_other(mut self) -> Self {
        self.other = true;
        self
    }

    /// Addressed to the second share of the journey.
    pub(super) fn on_second(mut self) -> Self {
        self.second = true;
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
    key: Option<Vec<u8>>,
    dfs: Option<Url>,
    second: Option<Second>,
    delegation: Option<super::delegated::Key>,
    other: Option<String>,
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
            key: None,
            dfs: None,
            second: None,
            delegation: None,
            other: None,
            exchanges: Vec::new(),
        }
    }

    /// The Data Lake endpoint for calls marked `dfs`, both live and during replay.
    pub(super) fn with_dfs(mut self, dfs: Url) -> Self {
        self.dfs = Some(dfs);
        self
    }

    /// The second share, for calls marked `on_second`.
    pub(super) fn with_second(mut self, second: Second) -> Self {
        self.second = Some(second);
        self
    }

    /// The token of a second identity, for calls marked `by_other`. It is never recorded.
    pub(super) fn with_other(mut self, token: String) -> Self {
        self.other = Some(token);
        self
    }

    /// The object IDs of the two identities, read from their tokens.
    pub(super) fn identities(&self) -> Result<(String, String)> {
        let other = self.other.as_deref().context("no second identity")?;
        Ok((token_oid(self.bearer)?, token_oid(other)?))
    }

    /// An Access Control answer as leaves, with the two identities named instead of numbered.
    fn access_body(&self, reply: &Reply) -> Result<Body> {
        let (me, other) = self.identities()?;
        let named = |text: &str| -> Result<String> {
            let text = text.replace(&me, "{me}").replace(&other, "{other}");
            ensure!(
                !text
                    .split(|c: char| !(c.is_ascii_hexdigit() || c == '-'))
                    .any(|part| Uuid::parse_str(part).is_ok()),
                "an unknown principal in an access control answer"
            );
            Ok(text)
        };
        let field = |name| reply.field(name).unwrap_or_default().to_owned();
        let mut leaves = Vec::new();
        for (leaf, header) in [
            ("owner", "x-ms-owner"),
            ("group", "x-ms-group"),
            ("permissions", "x-ms-permissions"),
        ] {
            leaves.push((leaf.to_owned(), named(&field(header))?));
        }
        for entry in field("x-ms-acl")
            .split(',')
            .filter(|entry| !entry.is_empty())
        {
            leaves.push(("acl".to_owned(), named(entry)?));
        }
        Ok(Body::Leaves { leaves })
    }

    pub(super) fn second(&self) -> Option<&Second> {
        self.second.as_ref()
    }

    /// The account key, held in memory only, for requests marked `shared_key`.
    pub(super) fn with_key(mut self, key: Vec<u8>) -> Self {
        self.key = Some(key);
        self
    }

    /// A user delegation key, held in memory only, for the SAS a grid signs.
    pub(super) fn with_delegation(mut self, key: super::delegated::Key) -> Self {
        self.delegation = Some(key);
        self
    }

    pub(super) fn delegation(&self) -> Option<&super::delegated::Key> {
        self.delegation.as_ref()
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

    /// The account key for `shared_key` calls and SAS signing; never recorded.
    pub(super) fn account_key(&self) -> Option<&[u8]> {
        self.key.as_deref()
    }

    /// The Bearer token, for a `x-ms-copy-source-authorization` header. It is never recorded.
    pub(super) fn token(&self) -> &str {
        self.bearer
    }

    fn build(&self, call: &Call) -> Result<RequestBuilder> {
        let second = if call.second {
            Some(self.second.as_ref().context("no second share")?)
        } else {
            None
        };
        let share = second.map_or(self.share, |second| second.share.as_str());
        let target = if call.account {
            call.path.clone()
        } else {
            format!("{share}{}", call.path)
        };
        let base = match (call.dfs, second) {
            (true, _) => self.dfs.as_ref().context("no Data Lake endpoint")?,
            (false, Some(second)) => &second.endpoint,
            (false, None) => self.endpoint,
        };
        let url = base.join(&target)?;
        let date = httpdate::fmt_http_date(SystemTime::now());
        let mut builder = self
            .client
            .request(call.method.clone(), url.clone())
            .header("x-ms-version", call.version)
            .header("x-ms-date", &date);
        if call.shared_key {
            let key = second
                .and_then(|second| second.key.as_deref())
                .or(self.key.as_deref())
                .context("no account key for a Shared Key call")?;
            builder = builder.header("authorization", shared_key_header(call, &url, &date, key)?);
        } else if call.lite {
            let key = self
                .key
                .as_deref()
                .context("no account key for Shared Key Lite")?;
            builder = builder.header(
                "authorization",
                shared_key_lite_header(call, &url, &date, key)?,
            );
        } else if !call.anonymous {
            builder = builder.bearer_auth(if call.other {
                self.other.as_deref().context("no second identity")?
            } else {
                self.bearer
            });
        }
        if let Some(intent) = call.intent {
            builder = builder.header("x-ms-file-request-intent", intent);
        }
        for (name, value) in &call.headers {
            builder = builder.header(*name, value);
        }
        if matches!(call.method, Method::PUT | Method::POST | Method::PATCH) {
            builder = builder.body(call.body.clone());
        }
        Ok(builder)
    }

    /// Sends `call` and records its projection as the next exchange of the cassette.
    pub(super) fn step(&mut self, name: &str, call: Call, show: Show<'_>) -> Result<Reply> {
        let version = call.version;
        let reply = self.fetch(call)?;
        let mut exchange = project(name, version, &reply, &show)?;
        if matches!(show.body, Expect::Access) && reply.status < 400 {
            exchange.body = self.access_body(&reply)?;
        }
        self.exchanges.push(exchange);
        Ok(reply)
    }

    /// Like `step`, but sends the request again while `again` holds for the answer, and
    /// records only the last answer: for an operation Azure refuses until earlier work settles.
    pub(super) fn step_until(
        &mut self,
        name: &str,
        make: &dyn Fn(&Self) -> Result<Call>,
        show: Show<'_>,
        again: &dyn Fn(&Reply) -> bool,
    ) -> Result<Reply> {
        for attempt in 1.. {
            let call = make(self)?;
            let version = call.version;
            let reply = self.fetch(call)?;
            if attempt < 40 && again(&reply) {
                std::thread::sleep(std::time::Duration::from_secs(5));
                continue;
            }
            self.exchanges.push(project(name, version, &reply, &show)?);
            return Ok(reply);
        }
        unreachable!("the loop returns on its last attempt")
    }

    /// Sends `call` without recording it.
    pub(super) fn fetch(&self, call: Call) -> Result<Reply> {
        Reply::receive(self.build(&call)?)
    }

    /// Sends `call` as unrecorded setup that must succeed.
    pub(super) fn setup(&self, call: Call, status: u16, phase: &'static str) -> Result<()> {
        let reply = self.fetch(call)?;
        ensure!(
            reply.status == status,
            "{phase}: HTTP {}, expected {status}",
            reply.status
        );
        Ok(())
    }
}

pub(super) fn setup_store(
    client: &Client,
    endpoint: &Url,
    bearer: &str,
    store: Store,
    method: Method,
    name: &str,
    status: u16,
) -> Result<()> {
    let url = match store {
        Store::Share | Store::NfsShare => endpoint.join(&format!("{name}?restype=share"))?,
        Store::Container => endpoint.join(&format!("{name}?restype=container"))?,
        Store::Queue => endpoint.join(name)?,
        Store::Table if method == Method::PUT => endpoint.join("Tables")?,
        Store::Table => endpoint.join(&format!("Tables('{name}')"))?,
    };
    let mut request = client
        .request(method.clone(), url)
        .header(
            "x-ms-version",
            if matches!(store, Store::Share | Store::NfsShare) {
                MANAGEMENT
            } else {
                BASELINE
            },
        )
        .header("x-ms-date", httpdate::fmt_http_date(SystemTime::now()))
        .bearer_auth(bearer)
        .body(Vec::new());
    if store == Store::Share && method == Method::DELETE {
        // A journey may leave snapshots of its share behind.
        request = request.header("x-ms-delete-snapshots", "include");
    }
    if store == Store::Table {
        request = request
            .header("accept", "application/json;odata=nometadata")
            .header("dataserviceversion", "3.0");
        if method == Method::PUT {
            // Creating a table is a POST to the Tables collection.
            request = client
                .request(Method::POST, endpoint.join("Tables")?)
                .header("x-ms-version", BASELINE)
                .header("x-ms-date", httpdate::fmt_http_date(SystemTime::now()))
                .bearer_auth(bearer)
                .header("accept", "application/json;odata=nometadata")
                .header("dataserviceversion", "3.0")
                .header("prefer", "return-no-content")
                .header("content-type", "application/json")
                .body(format!("{{\"TableName\":\"{name}\"}}"));
        }
    }
    if matches!(store, Store::Share | Store::NfsShare) {
        request = request.header("x-ms-file-request-intent", "backup");
    }
    if store == Store::NfsShare && method == Method::PUT {
        request = request.header("x-ms-enabled-protocols", "NFS");
        // The Azure share is a 100 GiB share, the minimum of a premium account.
        request = request.header("x-ms-share-quota", "100");
    }
    if store == Store::Share && method == Method::PUT {
        // The Azure share is created through ARM with a quota of 5 GiB.
        request = request.header("x-ms-share-quota", "5");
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
    // Table names allow letters and digits only.
    let prefix = if store == Store::Table {
        "azuifercontract"
    } else {
        "azuifer-contract-"
    };
    let name = format!("{prefix}{}", &Uuid::new_v4().simple().to_string()[..20]);
    // Azure refuses Bearer share management here; a container is an ordinary data-plane call.
    let through_arm = source == Source::Azure && matches!(store, Store::Share | Store::NfsShare);
    let nfs = store == Store::NfsShare;
    if through_arm {
        live::share_rm("create", &name, nfs)?;
    } else {
        setup_store(
            client,
            endpoint,
            bearer,
            store,
            Method::PUT,
            &name,
            if store == Store::Table { 204 } else { 201 },
        )?;
    }
    let outcome = observe(&name);
    let cleanup = if through_arm {
        live::share_rm("delete", &name, nfs)
    } else {
        setup_store(
            client,
            endpoint,
            bearer,
            store,
            Method::DELETE,
            &name,
            if matches!(store, Store::Queue | Store::Table) {
                204
            } else {
                202
            },
        )
    };
    finish_cleanup(outcome, cleanup)
}

/// The account the signature names: the first host label on Azure, the first path segment on
/// the path-style local endpoint.
pub(super) fn signing_account(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    if host.parse::<std::net::IpAddr>().is_ok() || host == "localhost" {
        url.path_segments()
            .and_then(|mut parts| parts.next())
            .unwrap_or_default()
            .to_owned()
    } else {
        host.split('.').next().unwrap_or_default().to_owned()
    }
}

/// `Authorization: SharedKey` for Blob, Queue and Files requests (the 2009-09-19 string to sign).
fn shared_key_header(call: &Call, url: &Url, date: &str, key: &[u8]) -> Result<String> {
    let account = signing_account(url);
    if call.table_key {
        return table_key_header(call, url, date, key, &account);
    }
    let mut named: Vec<(String, String)> = vec![
        ("x-ms-date".into(), date.to_owned()),
        ("x-ms-version".into(), call.version.to_owned()),
    ];
    if let Some(intent) = call.intent {
        named.push(("x-ms-file-request-intent".into(), intent.to_owned()));
    }
    let mut plain = std::collections::BTreeMap::new();
    for (name, value) in &call.headers {
        if name.starts_with("x-ms-") {
            named.push(((*name).to_owned(), value.trim().to_owned()));
        } else {
            plain.insert((*name).to_lowercase(), value.clone());
        }
    }
    named.sort();
    let headers: String = named.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let mut resource = format!("/{account}{}", url.path());
    let mut query: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    for (name, value) in url.query_pairs() {
        query
            .entry(name.to_lowercase())
            .or_default()
            .push(value.into_owned());
    }
    for (name, mut values) in query {
        values.sort();
        resource.push_str(&format!("\n{name}:{}", values.join(",")));
    }
    let field = |name: &str| plain.get(name).cloned().unwrap_or_default();
    let length = if matches!(call.method, Method::PUT | Method::POST | Method::PATCH)
        && !call.body.is_empty()
    {
        call.body.len().to_string()
    } else {
        String::new()
    };
    let to_sign = format!(
        "{}\n{}\n{}\n{length}\n{}\n{}\n\n{}\n{}\n{}\n{}\n{}\n{headers}{resource}",
        call.method,
        field("content-encoding"),
        field("content-language"),
        field("content-md5"),
        field("content-type"),
        field("if-modified-since"),
        field("if-match"),
        field("if-none-match"),
        field("if-unmodified-since"),
        field("range"),
    );
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid account key"))?;
    mac.update(to_sign.as_bytes());
    Ok(format!(
        "SharedKey {account}:{}",
        STANDARD.encode(mac.finalize().into_bytes())
    ))
}

/// `Authorization: SharedKeyLite` for Blob, Queue and Files: the verb, MD5 and content type,
/// the canonicalized `x-ms-*` headers (which carry the date) and the resource with only `comp`.
fn shared_key_lite_header(call: &Call, url: &Url, date: &str, key: &[u8]) -> Result<String> {
    let account = signing_account(url);
    if call.table_key {
        let mut resource = format!("/{account}{}", url.path());
        if let Some((_, comp)) = url.query_pairs().find(|(name, _)| name == "comp") {
            resource.push_str(&format!("?comp={comp}"));
        }
        let mut mac = Hmac::<Sha256>::new_from_slice(key)
            .map_err(|_| anyhow::anyhow!("invalid account key"))?;
        mac.update(format!("{date}\n{resource}").as_bytes());
        return Ok(format!(
            "SharedKeyLite {account}:{}",
            STANDARD.encode(mac.finalize().into_bytes())
        ));
    }
    let mut named: Vec<(String, String)> = vec![
        ("x-ms-date".into(), date.to_owned()),
        ("x-ms-version".into(), call.version.to_owned()),
    ];
    let mut plain = std::collections::BTreeMap::new();
    for (name, value) in &call.headers {
        if name.starts_with("x-ms-") {
            named.push(((*name).to_owned(), value.trim().to_owned()));
        } else {
            plain.insert((*name).to_lowercase(), value.clone());
        }
    }
    named.sort();
    let headers: String = named.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let mut resource = format!("/{account}{}", url.path());
    if let Some((_, comp)) = url.query_pairs().find(|(name, _)| name == "comp") {
        resource.push_str(&format!("?comp={comp}"));
    }
    let field = |name: &str| plain.get(name).cloned().unwrap_or_default();
    let to_sign = format!(
        "{}\n{}\n{}\n\n{headers}{resource}",
        call.method,
        field("content-md5"),
        field("content-type"),
    );
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid account key"))?;
    mac.update(to_sign.as_bytes());
    Ok(format!(
        "SharedKeyLite {account}:{}",
        STANDARD.encode(mac.finalize().into_bytes())
    ))
}

/// `Authorization: SharedKey` for the Table service: verb, MD5, content type, date and the
/// resource with only `comp` of the query.
fn table_key_header(
    call: &Call,
    url: &Url,
    date: &str,
    key: &[u8],
    account: &str,
) -> Result<String> {
    let field = |name: &str| {
        call.headers
            .iter()
            .find(|(header, _)| header.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    };
    let mut resource = format!("/{account}{}", url.path());
    if let Some((_, comp)) = url.query_pairs().find(|(name, _)| name == "comp") {
        resource.push_str(&format!("?comp={comp}"));
    }
    let to_sign = format!(
        "{}\n{}\n{}\n{date}\n{resource}",
        call.method,
        field("content-md5"),
        field("content-type"),
    );
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid account key"))?;
    mac.update(to_sign.as_bytes());
    Ok(format!(
        "SharedKey {account}:{}",
        STANDARD.encode(mac.finalize().into_bytes())
    ))
}

/// The `oid` claim of a bearer token, which names the identity an ACL entry refers to.
fn token_oid(token: &str) -> Result<String> {
    let payload = token.split('.').nth(1).context("not a JWT")?;
    let claims: serde_json::Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?;
    claims["oid"]
        .as_str()
        .map(str::to_owned)
        .context("the token has no oid claim")
}
