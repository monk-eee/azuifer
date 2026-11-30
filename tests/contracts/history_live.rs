//! Live Azure recording and offline replay harness for Blob history, WORM,
//! RA-GRS secondary endpoints (Blob/Queue/Table), Table batch limits,
//! permanent delete, and Blob SAS/User-Delegation bindings (B-25..B-58, Q-07, Q-11, T-09, T-15, T-17).

mod geo;
mod sas_perm;
mod soft_delete;
mod versioning;
mod worm;
mod worm_create;

use super::{
    ACCOUNT, Server, Service, VERSION, basic_token,
    cassette::{ApiVersion, Source, header_text},
    client, iso, read_bounded,
};
use anyhow::{Context as _, Result, anyhow, ensure};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use hmac::{Hmac, KeyInit as _, Mac as _};
use reqwest::{
    Method, Url,
    blocking::{Client, RequestBuilder, Response},
    redirect::Policy,
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    fs,
    io::ErrorKind,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, SystemTime},
};
use uuid::Uuid;

const SUBSCRIPTION: &str = "AZUIFER_LIVE_STORAGE_SUBSCRIPTION";
const RESOURCE_GROUP: &str = "AZUIFER_LIVE_STORAGE_RESOURCE_GROUP";
const LIVE_ACCOUNT: &str = "AZUIFER_LIVE_STORAGE_ACCOUNT";
const SOFT_ACCOUNT: &str = "AZUIFER_LIVE_SOFT_ACCOUNT";
const OPT_IN_TAG: &str = "azuifer-contract-tests";
const CAPTURE: &str = "AZUIFER_CONTRACT_CAPTURE";

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HistoryCassette {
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

impl HistoryCassette {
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
    pub(super) secondary: Url,
    pub(super) bearer: String,
    pub(super) is_azure: bool,
    pub(super) source: Source,
    pub(super) caller_oid: String,
    pub(super) caller_tid: String,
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
        let trusting = client(Some(&server.generated_certificate()));
        let base = server.url(svc);
        let primary = Url::parse(&format!("{base}/{ACCOUNT}/"))?;
        let secondary = Url::parse(&format!("{base}/{ACCOUNT}-secondary/"))?;
        let bearer = basic_token();
        let (caller_oid, caller_tid) = jwt_claims(&bearer)?;
        Ok(Self {
            client: trusting,
            account: ACCOUNT.to_owned(),
            primary,
            secondary,
            bearer,
            is_azure: false,
            source: Source::Synthetic,
            caller_oid,
            caller_tid,
            _server: Some(server),
        })
    }

    pub(super) fn azure(service: Service) -> Result<Self> {
        Self::azure_from_env(service, LIVE_ACCOUNT)
    }

    pub(super) fn azure_soft(service: Service) -> Result<Self> {
        Self::azure_from_env(service, SOFT_ACCOUNT)
    }

    fn azure_from_env(service: Service, acct_env: &str) -> Result<Self> {
        let env_req = |name| {
            std::env::var(name)
                .ok()
                .filter(|v| !v.is_empty())
                .with_context(|| format!("{name} must be set for live capture"))
        };
        let subscription = env_req(SUBSCRIPTION)?;
        let resource_group = env_req(RESOURCE_GROUP)?;
        let account = env_req(acct_env)?;
        let raw = az(&[
            "storage",
            "account",
            "show",
            "--subscription",
            &subscription,
            "--resource-group",
            &resource_group,
            "--name",
            &account,
        ])?;
        let info: serde_json::Value = serde_json::from_slice(&raw)?;
        ensure!(
            info["tags"][OPT_IN_TAG].as_str() == Some("true"),
            "account must be tagged {OPT_IN_TAG}=true"
        );
        let svc = service.name();
        let primary = Url::parse(&format!("https://{account}.{svc}.core.windows.net/"))?;
        let secondary = Url::parse(&format!(
            "https://{account}-secondary.{svc}.core.windows.net/"
        ))?;
        let tok_raw = az(&[
            "account",
            "get-access-token",
            "--subscription",
            &subscription,
            "--resource",
            "https://storage.azure.com/",
        ])?;
        let tok_json: serde_json::Value = serde_json::from_slice(&tok_raw)?;
        let bearer = tok_json["accessToken"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("empty Azure bearer token")?
            .to_owned();
        let (caller_oid, caller_tid) = jwt_claims(&bearer)?;
        let http = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            client: http,
            account,
            primary,
            secondary,
            bearer,
            is_azure: true,
            source: Source::Azure,
            caller_oid,
            caller_tid,
            _server: None,
        })
    }

    pub(super) fn req(&self, method: Method, url: Url) -> RequestBuilder {
        self.req_ver(method, url, VERSION)
    }

    pub(super) fn req_ver(&self, method: Method, url: Url, ver: &str) -> RequestBuilder {
        self.client
            .request(method, url)
            .header("x-ms-version", ver)
            .header("x-ms-date", httpdate::fmt_http_date(SystemTime::now()))
    }

    pub(super) fn auth_req(&self, method: Method, url: Url) -> RequestBuilder {
        self.req(method, url).bearer_auth(&self.bearer)
    }

    pub(super) fn create_container(&self, name: &str) -> Result<()> {
        let url = self.primary.join(&format!("{name}?restype=container"))?;
        let resp = self
            .auth_req(Method::PUT, url)
            .header("content-length", "0")
            .send()?;
        ensure!(
            resp.status().as_u16() == 201,
            "create container {name}: HTTP {}",
            resp.status()
        );
        Ok(())
    }

    pub(super) fn delete_container_best_effort(&self, name: &str) {
        if let Ok(url) = self.primary.join(&format!("{name}?restype=container")) {
            let _ = self.auth_req(Method::DELETE, url).send();
        }
    }

    pub(super) fn set_soft_delete(&self, enabled: bool, allow_permanent: bool) -> Result<()> {
        let body = format!(
            "<StorageServiceProperties><DeleteRetentionPolicy>\
             <Enabled>{enabled}</Enabled><Days>7</Days>\
             <AllowPermanentDelete>{allow_permanent}</AllowPermanentDelete>\
             </DeleteRetentionPolicy></StorageServiceProperties>"
        );
        let url = self.primary.join("?restype=service&comp=properties")?;
        let resp = self
            .auth_req(Method::PUT, url)
            .header("content-type", "application/xml")
            .body(body)
            .send()?;
        ensure!(
            resp.status().as_u16() == 202,
            "set service properties: HTTP {}",
            resp.status()
        );
        Ok(())
    }

    pub(super) fn get_udk(&self, ver: &str, delegated_user_tid: Option<&str>) -> Result<Udk> {
        let start = iso(-120);
        let expiry = iso(3600);
        let dut = delegated_user_tid
            .map(|t| format!("<DelegatedUserTid>{t}</DelegatedUserTid>"))
            .unwrap_or_default();
        let body =
            format!("<KeyInfo><Start>{start}</Start><Expiry>{expiry}</Expiry>{dut}</KeyInfo>");
        let url = self
            .primary
            .join("?restype=service&comp=userdelegationkey")?;
        let resp = self
            .req_ver(Method::POST, url, ver)
            .bearer_auth(&self.bearer)
            .header("content-type", "application/xml")
            .body(body)
            .send()?;
        ensure!(
            resp.status().as_u16() == 200,
            "get UDK (ver={ver}): HTTP {}",
            resp.status()
        );
        let text = String::from_utf8(read_bounded(resp)?)?;
        Udk::parse(&text)
    }
}

pub(super) struct Udk {
    pub(super) oid: String,
    pub(super) tid: String,
    pub(super) start: String,
    pub(super) expiry: String,
    pub(super) service: String,
    pub(super) version: String,
    pub(super) delegated_user_tid: Option<String>,
    pub(super) key: Vec<u8>,
}

impl Udk {
    pub(super) fn parse(xml: &str) -> Result<Self> {
        let xml = xml.trim_start_matches('\u{feff}');
        let req_tag = |tag| xml_tag(xml, tag).with_context(|| format!("missing <{tag}> in UDK"));
        Ok(Self {
            oid: req_tag("SignedOid")?,
            tid: req_tag("SignedTid")?,
            start: req_tag("SignedStart")?,
            expiry: req_tag("SignedExpiry")?,
            service: req_tag("SignedService")?,
            version: req_tag("SignedVersion")?,
            delegated_user_tid: xml_tag(xml, "SignedDelegatedUserTid"),
            key: STANDARD.decode(req_tag("Value")?)?,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sign_sas(
        &self,
        account: &str,
        sv: &str,
        sr: &str,
        sp: &str,
        container: &str,
        blob: &str,
        snap: &str,
        sduoid: &str,
        srh_pairs: &[(&str, &str)],
        srq_pairs: &[(&str, &str)],
    ) -> Result<String> {
        let se = iso(1800);
        let canon = format!("/blob/{account}/{container}/{blob}");
        let skdutid = self.delegated_user_tid.as_deref().unwrap_or("");
        let srh_canon: String = srh_pairs
            .iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect();
        let srq_canon: String = srq_pairs
            .iter()
            .map(|(k, v)| format!("\n{k}:{v}"))
            .collect();
        let mut fields = vec![
            sp,
            "",
            &se,
            &canon,
            &self.oid,
            &self.tid,
            &self.start,
            &self.expiry,
            &self.service,
            &self.version,
            "",
            "",
            "",
        ];
        if sv >= "2025-07-05" {
            fields.extend([skdutid, sduoid]);
        }
        fields.extend(["", "https", sv, sr]);
        if sv >= "2020-02-10" {
            fields.push(snap);
        }
        if sv >= "2020-12-06" {
            fields.push("");
        }
        if sv >= "2026-04-06" {
            fields.extend([srh_canon.as_str(), srq_canon.as_str()]);
        }
        fields.extend(["", "", "", "", ""]);
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)?;
        mac.update(fields.join("\n").as_bytes());
        let sig = STANDARD.encode(mac.finalize().into_bytes());
        let mut parts = vec![
            format!("sv={sv}"),
            format!("sr={sr}"),
            format!("sp={sp}"),
            "spr=https".to_owned(),
            format!("se={}", pct(&se)),
            format!("skoid={}", pct(&self.oid)),
            format!("sktid={}", pct(&self.tid)),
            format!("skt={}", pct(&self.start)),
            format!("ske={}", pct(&self.expiry)),
            format!("sks={}", self.service),
            format!("skv={}", self.version),
        ];
        if !skdutid.is_empty() {
            parts.push(format!("skdutid={}", pct(skdutid)));
        }
        if !sduoid.is_empty() {
            parts.push(format!("sduoid={}", pct(sduoid)));
        }
        if !srh_pairs.is_empty() {
            let ks: Vec<_> = srh_pairs.iter().map(|(k, _)| pct(k)).collect();
            parts.push(format!("srh={}", ks.join(",")));
        }
        if !srq_pairs.is_empty() {
            let ks: Vec<_> = srq_pairs.iter().map(|(k, _)| pct(k)).collect();
            parts.push(format!("srq={}", ks.join(",")));
        }
        parts.push(format!("sig={}", pct(&sig)));
        Ok(parts.join("&"))
    }
}

pub(super) fn pct(value: &str) -> String {
    percent_encoding::utf8_percent_encode(value, percent_encoding::NON_ALPHANUMERIC).to_string()
}

pub(super) fn xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].to_owned())
}

pub(super) fn extract_error_code(
    resp_headers: &reqwest::header::HeaderMap,
    body: &str,
) -> Option<String> {
    if let Some(code) = header_text(resp_headers, "x-ms-error-code") {
        return Some(code.to_owned());
    }
    let clean = body.trim_start_matches('\u{feff}');
    if let Some(code) = xml_tag(clean, "Code").or_else(|| xml_tag(clean, "m:code")) {
        return Some(code);
    }
    if let Ok(json) = serde_json::from_str::<serde_json::Value>(clean)
        && let Some(code) = json["odata.error"]["code"].as_str()
    {
        return Some(code.to_owned());
    }
    None
}

pub(super) fn observe_response(
    step: &str,
    resp: Response,
    extra: impl FnOnce(&reqwest::header::HeaderMap, &str, &mut BTreeMap<String, serde_json::Value>),
) -> Result<(Record, reqwest::header::HeaderMap, String)> {
    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let request_id =
        header_text(&headers, "x-ms-request-id").is_some_and(|id| Uuid::parse_str(id).is_ok());
    let raw = read_bounded(resp)?;
    let body = String::from_utf8_lossy(&raw)
        .trim_start_matches('\u{feff}')
        .to_owned();
    let error_code = extract_error_code(&headers, &body);
    let mut checks = BTreeMap::new();
    extra(&headers, &body, &mut checks);
    let record = Record {
        step: step.to_owned(),
        status,
        request_id,
        error_code,
        checks,
    };
    Ok((record, headers, body))
}

pub(super) fn capture_mode() -> bool {
    std::env::var_os(CAPTURE).is_some_and(|v| v == "1")
}

pub(super) fn future_http_date(secs: u64) -> String {
    httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(secs))
}

pub(super) fn past_http_date(secs: u64) -> String {
    httpdate::fmt_http_date(SystemTime::now() - Duration::from_secs(secs))
}

fn jwt_claims(token: &str) -> Result<(String, String)> {
    let part = token.split('.').nth(1).context("malformed JWT")?;
    let bytes = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| anyhow!("invalid JWT payload"))?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes)?;
    let oid = claims["oid"]
        .as_str()
        .unwrap_or("00000000-0000-0000-0000-000000000000")
        .to_owned();
    let tid = claims["tid"]
        .as_str()
        .unwrap_or("72f988bf-86f1-41af-91ab-2d7cd011db47")
        .to_owned();
    Ok((oid, tid))
}

fn az(arguments: &[&str]) -> Result<Vec<u8>> {
    let invoke = |exe| {
        Command::new(exe)
            .args(arguments)
            .args(["--only-show-errors", "--output", "json"])
            .env("AZURE_CORE_COLLECT_TELEMETRY", "no")
            .stdin(Stdio::null())
            .output()
    };
    let out = match invoke("az") {
        Err(e) if cfg!(windows) && e.kind() == ErrorKind::NotFound => invoke("az.cmd"),
        r => r,
    }?;
    ensure!(out.status.success(), "az {:?} failed", arguments);
    Ok(out.stdout)
}
