//! Live Azure recording and offline replay harness for account configuration,
//! CORS (Blob, Queue, Table), `$root`/`$logs`, Static Website, `List Containers`
//! `include=system`, and FileREST share snapshots/soft-delete
//! (B-34, B-36, B-37, B-54, Q-06, T-08, F-11).

mod blob_config;
mod cors;
mod files_history;

use super::{
    ACCOUNT, Server, Service, VERSION, basic_token,
    cassette::{ApiVersion, Source, header_text},
    client, read_bounded,
};
use anyhow::{Context as _, Result, anyhow, ensure};
use reqwest::{
    Method, Url,
    blocking::{Client, RequestBuilder, Response},
    redirect::Policy,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

const SUBSCRIPTION: &str = "AZUIFER_LIVE_STORAGE_SUBSCRIPTION";
const RESOURCE_GROUP: &str = "AZUIFER_LIVE_STORAGE_RESOURCE_GROUP";
const LIVE_ACCOUNT: &str = "AZUIFER_LIVE_STORAGE_ACCOUNT";
const OPT_IN_TAG: &str = "azuifer-contract-tests";
const CAPTURE: &str = "AZUIFER_CONTRACT_CAPTURE";

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfigCassette {
    pub(super) schema_version: u8,
    pub(super) source: Source,
    pub(super) api_version: ApiVersion,
    pub(super) responses: Vec<Record>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub(super) step: String,
    pub(super) status: u16,
    pub(super) request_id: bool,
    pub(super) error_code: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) checks: BTreeMap<String, serde_json::Value>,
}

impl ConfigCassette {
    pub(super) fn new(source: Source, responses: Vec<Record>) -> Self {
        Self {
            schema_version: 1,
            source,
            api_version: ApiVersion::Baseline,
            responses,
        }
    }

    pub(super) fn load_azure(bytes: &[u8]) -> Result<Self> {
        let cassette: Self = serde_json::from_slice(bytes)?;
        ensure!(cassette.schema_version == 1, "unsupported cassette schema");
        ensure!(
            cassette.source == Source::Azure,
            "cassette is not from Azure"
        );
        Ok(cassette)
    }

    pub(super) fn compare(&self, actual: &Self) -> Result<()> {
        ensure!(
            self.responses.len() == actual.responses.len(),
            "exchange count mismatch: reviewed {}, actual {}",
            self.responses.len(),
            actual.responses.len()
        );
        for (expected, got) in self.responses.iter().zip(&actual.responses) {
            ensure!(
                expected == got,
                "step {} drifted:\n  expected: {}\n  actual:   {}",
                expected.step,
                serde_json::to_string(expected)?,
                serde_json::to_string(got)?,
            );
        }
        Ok(())
    }

    pub(super) fn save_fixture(&self, stem: &str) -> Result<()> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("contracts")
            .join("cassettes")
            .join(format!("{stem}.json"));
        let mut json = serde_json::to_string_pretty(self)?;
        json.push('\n');
        fs::write(&path, json).with_context(|| format!("write {}", path.display()))?;
        println!(
            "Wrote {} ({} exchanges)",
            path.display(),
            self.responses.len()
        );
        Ok(())
    }
}

pub(super) struct Target {
    pub(super) client: Client,
    pub(super) account: String,
    pub(super) primary: Url,
    pub(super) web_url: Url,
    pub(super) web_host: Option<String>,
    pub(super) bearer: String,
    pub(super) is_azure: bool,
    pub(super) source: Source,
    pub(super) subscription: String,
    pub(super) resource_group: String,
    _server: Option<Server>,
}

impl Target {
    pub(super) fn local(service: Service, extra_args: &[&str]) -> Result<Self> {
        let svc = service.name();
        let mut args = vec![
            "--in-memory",
            "--services",
            svc,
            "--tls-generate",
            "--oauth",
            "basic",
        ];
        args.extend_from_slice(extra_args);
        let server = Server::start(&args, &[]);
        let http = client(Some(&server.generated_certificate()));
        let base = server.url(svc).trim_end_matches('/').to_owned();
        let port = base
            .rsplit(':')
            .next()
            .context("missing local service port")?;
        let primary = Url::parse(&format!("{base}/{ACCOUNT}/"))?;
        let web_url = Url::parse(&format!("{base}/"))?;
        let web_host = Some(format!("{ACCOUNT}.web.localhost:{port}"));
        let bearer = basic_token();
        Ok(Self {
            client: http,
            account: ACCOUNT.to_owned(),
            primary,
            web_url,
            web_host,
            bearer,
            is_azure: false,
            source: Source::Synthetic,
            subscription: String::new(),
            resource_group: String::new(),
            _server: Some(server),
        })
    }

    pub(super) fn live(service: Service) -> Result<Self> {
        let sub = env_var(SUBSCRIPTION)?;
        let rg = env_var(RESOURCE_GROUP)?;
        let account = env_var(LIVE_ACCOUNT)?;
        let meta = az_json(&[
            "storage",
            "account",
            "show",
            "--subscription",
            &sub,
            "--resource-group",
            &rg,
            "--name",
            &account,
            "--output",
            "json",
        ])?;
        let tag = meta
            .pointer(&format!("/tags/{OPT_IN_TAG}"))
            .and_then(|v| v.as_str());
        ensure!(
            tag == Some("true"),
            "{account} must carry tag {OPT_IN_TAG}=true"
        );
        let ep_key = match service {
            Service::Blob => "blob",
            Service::Queue => "queue",
            Service::Table => "table",
            Service::File => "file",
        };
        let ep = meta
            .pointer(&format!("/primaryEndpoints/{ep_key}"))
            .and_then(|v| v.as_str())
            .with_context(|| format!("missing primaryEndpoints.{ep_key}"))?;
        let web = meta
            .pointer("/primaryEndpoints/web")
            .and_then(|v| v.as_str())
            .unwrap_or(ep);
        let bearer = az_token("https://storage.azure.com/")?;
        let http = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(60))
            .build()?;
        Ok(Self {
            client: http,
            account,
            primary: Url::parse(ep)?,
            web_url: Url::parse(web)?,
            web_host: None,
            bearer,
            is_azure: true,
            source: Source::Azure,
            subscription: sub,
            resource_group: rg,
            _server: None,
        })
    }

    pub(super) fn req(&self, method: Method, url: Url) -> RequestBuilder {
        self.client
            .request(method, url)
            .header("x-ms-version", VERSION)
    }

    pub(super) fn auth_req(&self, method: Method, url: Url) -> RequestBuilder {
        self.req(method, url)
            .header("authorization", format!("Bearer {}", self.bearer))
    }

    pub(super) fn file_req(&self, method: Method, url: Url) -> RequestBuilder {
        self.auth_req(method, url)
            .header("x-ms-file-request-intent", "backup")
    }

    pub(super) fn web_req(&self, method: Method, path: &str) -> Result<RequestBuilder> {
        let mut builder = self
            .client
            .request(method, self.web_url.join(path.trim_start_matches('/'))?);
        if let Some(host) = &self.web_host {
            builder = builder.header("host", host);
        }
        Ok(builder)
    }

    pub(super) fn arm_token(&self) -> Result<String> {
        az_token("https://management.azure.com/")
    }

    pub(super) fn arm_share_url(&self, share: &str, extra_query: &str) -> Result<Url> {
        let q = if extra_query.is_empty() {
            "api-version=2023-05-01".to_owned()
        } else {
            format!("api-version=2023-05-01&{extra_query}")
        };
        Ok(Url::parse(&format!(
            "https://management.azure.com/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Storage/storageAccounts/{}/fileServices/default/shares/{share}?{q}",
            self.subscription, self.resource_group, self.account
        ))?)
    }

    pub(super) fn arm_shares_list_url(&self, extra_query: &str) -> Result<Url> {
        let q = if extra_query.is_empty() {
            "api-version=2023-05-01".to_owned()
        } else {
            format!("api-version=2023-05-01&{extra_query}")
        };
        Ok(Url::parse(&format!(
            "https://management.azure.com/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Storage/storageAccounts/{}/fileServices/default/shares?{q}",
            self.subscription, self.resource_group, self.account
        ))?)
    }
}

pub(super) fn observe_response<F>(
    step: &str,
    response: Response,
    fill: F,
) -> Result<(Record, reqwest::header::HeaderMap, Vec<u8>)>
where
    F: FnOnce(&reqwest::header::HeaderMap, &[u8], &mut BTreeMap<String, serde_json::Value>),
{
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = read_bounded(response)?;
    let request_id = header_text(&headers, "x-ms-request-id").is_some_and(|v| !v.is_empty());
    let mut error_code = header_text(&headers, "x-ms-error-code").map(str::to_owned);
    if error_code.is_none() && status >= 400 {
        let text = String::from_utf8_lossy(&body);
        if let Some(code) = xml_tag(&text, "Code").or_else(|| xml_tag(&text, "code")) {
            error_code = Some(code.to_owned());
        }
    }
    let mut checks = BTreeMap::new();
    fill(&headers, &body, &mut checks);
    let record = Record {
        step: step.to_owned(),
        status,
        request_id,
        error_code,
        checks,
    };
    Ok((record, headers, body))
}

pub(super) fn xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = start + xml[start..].find(&close)?;
    Some(&xml[start..end])
}

pub(super) fn xml_tags<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        let after = &rest[i + open.len()..];
        let Some(j) = after.find(&close) else {
            break;
        };
        out.push(&after[..j]);
        rest = &after[j + close.len()..];
    }
    out
}

pub(super) fn pct(value: &str) -> String {
    let mut out = String::with_capacity(value.len() * 3);
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(super) fn is_capture_mode() -> bool {
    std::env::var(CAPTURE).is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn env_var(name: &str) -> Result<String> {
    std::env::var(name).with_context(|| format!("missing env var {name}"))
}

fn az_output(args: &[&str]) -> Result<String> {
    let candidates: &[&str] = if cfg!(windows) {
        &["az.cmd", "az"]
    } else {
        &["az"]
    };
    let mut last_err = None;
    for bin in candidates {
        match Command::new(bin).args(args).stdin(Stdio::null()).output() {
            Ok(out) => {
                ensure!(
                    out.status.success(),
                    "{bin} {:?} failed: {}",
                    args,
                    String::from_utf8_lossy(&out.stderr)
                );
                return Ok(String::from_utf8(out.stdout)?);
            }
            Err(err) if err.kind() == ErrorKind::NotFound => last_err = Some(err),
            Err(err) => return Err(err.into()),
        }
    }
    Err(anyhow!(
        "Azure CLI not found: {:?}",
        last_err.map(|e| e.to_string())
    ))
}

fn az_json(args: &[&str]) -> Result<serde_json::Value> {
    Ok(serde_json::from_str(&az_output(args)?)?)
}

pub(super) fn az_token(resource: &str) -> Result<String> {
    Ok(az_output(&[
        "account",
        "get-access-token",
        "--resource",
        resource,
        "--query",
        "accessToken",
        "-o",
        "tsv",
    ])?
    .trim()
    .to_owned())
}
