//! Opt-in service registration with a supervising `azuniverse` host (`AZUNIVERSE_ADMIN_URL`).
//!
//! When `azuifer serve` is launched by `azuniverse up --with azuifer`, the host sets
//! `AZUNIVERSE_ADMIN_URL` (for example `http://127.0.0.1:10010`). Azuifer registers its
//! active storage endpoints at `POST /discovery/register` and deregisters at
//! `DELETE /discovery/register/azuifer` on graceful shutdown. Only loopback `http://`
//! host URLs are contacted, and registration failures never block standalone startup.

use crate::config::{Config, DEV_ACCOUNT, PUBLIC_DEV_KEY, Service, product_env};
use crate::error::Result as ConfigResult;
use azuifer_core::domain::AccountName;
use azuniverse_runtime::{AdminBind, AdminToken, ProductEnv, RuntimeArgs, RuntimeDefaults};
use ohno::IntoAppError as _;
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tracing::{debug, warn};

/// Environment variable set by `azuniverse up` pointing to its loopback admin API.
pub const ADMIN_URL_ENV: &str = "AZUNIVERSE_ADMIN_URL";
const SERVICE_NAME: &str = "azuifer";
/// Required header for mutating `azuniverse` host admin endpoints (`azuniverse_ui::MUTATION_HEADER`).
const MUTATION_HEADER: &str = "x-azuniverse-ui";
const HOST_IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RESPONSE_HEAD_BYTES: usize = 4096;

pub(crate) struct HostSettings {
    url: String,
    env: ProductEnv,
}

impl HostSettings {
    pub(crate) fn from_env(
        get_env: &mut impl FnMut(&str) -> ConfigResult<Option<String>>,
    ) -> ConfigResult<Option<Self>> {
        let Some(url) = get_env(ADMIN_URL_ENV)?.filter(|url| !url.trim().is_empty()) else {
            return Ok(None);
        };
        Ok(Some(Self {
            url,
            env: product_env("AZUNIVERSE", get_env)?,
        }))
    }

    fn token(env: ProductEnv) -> ConfigResult<AdminToken> {
        let args = RuntimeArgs {
            admin_bind: Some(AdminBind::Loopback),
            in_memory: Some(true),
            ..RuntimeArgs::default()
        };
        let config = args
            .resolve_in(
                &RuntimeDefaults {
                    product: "azuniverse",
                    admin_port: 10010,
                    location: Default::default(),
                },
                &env,
            )
            .into_app_err("invalid host token configuration")?;
        config
            .find_admin_token()
            .into_app_err("could not load the host token")?
            .into_app_err("set AZUNIVERSE_ADMIN_TOKEN or AZUNIVERSE_ADMIN_TOKEN_FILE to register")
    }
}

/// Active registration handle held by [`crate::server`] to deregister on graceful shutdown.
#[derive(Debug, Clone)]
pub(crate) struct HostRegistration {
    host_addr: SocketAddr,
    host_header: String,
    token: AdminToken,
}

impl HostRegistration {
    /// Registers `azuifer` with a loopback `azuniverse` host at `host_admin_url`.
    ///
    /// Returns `None` (without failing startup) if `host_admin_url` is not a valid loopback
    /// `http://` URL or if the host rejects or cannot be reached.
    pub(crate) async fn register(
        host: &HostSettings,
        admin_addr: SocketAddr,
        bound: &[(Service, SocketAddr)],
        config: &Config,
        product_token: &AdminToken,
    ) -> Option<Self> {
        let Some((host_addr, host_header)) = parse_loopback_http(&host.url) else {
            warn!("ignoring invalid or non-loopback AZUNIVERSE_ADMIN_URL; continuing standalone");
            return None;
        };
        let env = host.env.clone();
        let token = match azuifer_core::exec::spawn_blocking(move || HostSettings::token(env)).await
        {
            Ok(Ok(token)) => token,
            Ok(Err(error)) => {
                warn!(%error, "skipping azuniverse discovery registration");
                return None;
            }
            Err(error) => {
                warn!(%error, "host token loading did not complete; skipping discovery registration");
                return None;
            }
        };
        let payload =
            build_registration_payload(admin_addr, bound, config.scheme(), config, product_token)
                .to_string();

        let registration = Self {
            host_addr,
            host_header,
            token,
        };
        match registration
            .send("POST", "/discovery/register", Some(&payload))
            .await
        {
            Ok(status) if (200..300).contains(&status) => Some(registration),
            Ok(status) => {
                warn!(
                    status,
                    host = %registration.host_header,
                    "azuniverse host rejected discovery registration"
                );
                None
            }
            Err(err) => {
                warn!(
                    error = %err,
                    host = %registration.host_header,
                    "could not reach azuniverse host for discovery registration"
                );
                None
            }
        }
    }

    /// Best-effort deregistration called during graceful shutdown.
    pub(crate) async fn deregister(&self) {
        match self
            .send("DELETE", "/discovery/register/azuifer", None)
            .await
        {
            Ok(status) if (200..300).contains(&status) => (),
            Ok(status) => {
                warn!(status, host = %self.host_header, "azuniverse host rejected discovery deregistration")
            }
            Err(error) => {
                debug!(%error, host = %self.host_header, "could not reach azuniverse host for discovery deregistration")
            }
        }
    }

    async fn send(&self, method: &str, path: &str, json: Option<&str>) -> Result<u16, String> {
        send_host_request(
            self.host_addr,
            &self.host_header,
            &self.token,
            method,
            path,
            json,
        )
        .await
    }
}

/// Discovery endpoint name reported to `azuniverse` for each Azuifer service.
pub(crate) fn endpoint_name(service: Service) -> &'static str {
    match service {
        Service::Blob => "blob",
        Service::Queue => "queue",
        Service::Table => "table",
        Service::Dfs => "dfs",
        Service::File => "files",
    }
}

pub(crate) fn build_registration_payload(
    admin_addr: SocketAddr,
    bound: &[(Service, SocketAddr)],
    scheme: &str,
    config: &Config,
    product_token: &AdminToken,
) -> Value {
    let endpoints: Vec<Value> = bound
        .iter()
        .map(|&(service, addr)| {
            json!({
                "name": endpoint_name(service),
                "url": format!("{scheme}://{addr}"),
                "port": addr.port(),
            })
        })
        .collect();

    let mut connection_strings = Vec::new();
    if let Some(value) = public_dev_connection_string(bound, scheme, config) {
        connection_strings.push(json!({
            "env": "AZURE_STORAGE_CONNECTION_STRING",
            "value": value,
        }));
    }

    json!({
        "name": SERVICE_NAME,
        "admin_url": format!("http://{admin_addr}"),
        "admin_token": product_token.expose(),
        "endpoints": endpoints,
        "connection_strings": connection_strings,
    })
}

fn public_dev_connection_string(
    bound: &[(Service, SocketAddr)],
    scheme: &str,
    config: &Config,
) -> Option<String> {
    if !config.has_public_dev_account() {
        return None;
    }
    let dev_account = AccountName::parse(DEV_ACCOUNT).ok()?;
    let mut parts = String::new();
    for &(service, addr) in bound {
        if !config.serves(service, &dev_account) {
            continue;
        }
        let key = match service {
            Service::Blob => "BlobEndpoint",
            Service::Queue => "QueueEndpoint",
            Service::Table => "TableEndpoint",
            Service::File => "FileEndpoint",
            Service::Dfs => continue,
        };
        parts.push_str(&format!("{key}={scheme}://{addr}/{DEV_ACCOUNT};"));
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!(
        "DefaultEndpointsProtocol={scheme};AccountName={DEV_ACCOUNT};AccountKey={PUBLIC_DEV_KEY};{parts}"
    ))
}

/// Parses a loopback `http://` URL into `(SocketAddr, host_header)`. Refuses non-loopback hosts,
/// `https://`, userinfo, paths, queries, fragments, and port `0`.
pub(crate) fn parse_loopback_http(url: &str) -> Option<(SocketAddr, String)> {
    let rest = url.trim().strip_prefix("http://")?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '@', '?', '#', ' ', '\t', '\r', '\n']) {
        return None;
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return (addr.ip().is_loopback() && addr.port() != 0).then(|| (addr, authority.to_owned()));
    }
    if let Some((host, port_raw)) = authority.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && let Ok(port) = port_raw.parse::<u16>()
        && port != 0
    {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        return Some((addr, authority.to_owned()));
    }
    None
}

async fn send_host_request(
    addr: SocketAddr,
    host_header: &str,
    token: &AdminToken,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<u16, String> {
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let body = json_body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n{MUTATION_HEADER}: 1\r\nAuthorization: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            token.bearer(),
            body.len()
        );
        if json_body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;

        let mut buf = Vec::with_capacity(256);
        let mut chunk = [0u8; 512];
        while buf.len() < MAX_RESPONSE_HEAD_BYTES {
            let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let take = n.min(MAX_RESPONSE_HEAD_BYTES - buf.len());
            buf.extend_from_slice(&chunk[..take]);
            if buf.windows(2).any(|w| w == b"\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&buf);
        head.lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| "malformed HTTP status from azuniverse host".to_owned())
    };
    tokio::time::timeout(HOST_IO_TIMEOUT, fut)
        .await
        .map_err(|_| "azuniverse host request timed out".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Options;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    fn host(url: impl Into<String>, token: &AdminToken) -> HostSettings {
        HostSettings {
            url: url.into(),
            env: ProductEnv::from_pairs([("AZUNIVERSE_ADMIN_TOKEN", token.expose())]),
        }
    }

    fn sample_bound() -> Vec<(Service, SocketAddr)> {
        vec![
            (Service::Blob, "127.0.0.1:10000".parse().unwrap()),
            (Service::Queue, "127.0.0.1:10001".parse().unwrap()),
            (Service::Table, "127.0.0.1:10002".parse().unwrap()),
            (Service::Dfs, "127.0.0.1:10003".parse().unwrap()),
            (Service::File, "127.0.0.1:10004".parse().unwrap()),
        ]
    }

    #[test]
    fn accepts_only_loopback_http_admin_urls() {
        for valid in [
            "http://127.0.0.1:10010",
            "http://127.0.0.1:10010/",
            "http://[::1]:10010",
            "http://localhost:10010",
            "  http://LOCALHOST:10010/  ",
        ] {
            assert!(
                parse_loopback_http(valid).is_some(),
                "expected valid: {valid}"
            );
        }
        for invalid in [
            "",
            "http://10.0.0.5:10010",
            "http://0.0.0.0:10010",
            "http://example.com:10010",
            "https://127.0.0.1:10010",
            "http://user:pass@127.0.0.1:10010",
            "http://127.0.0.1:0",
            "http://localhost:0",
            "http://127.0.0.1:10010/admin",
            "http://127.0.0.1:10010?x=1",
            "http://127.0.0.1:10010#frag",
        ] {
            assert!(
                parse_loopback_http(invalid).is_none(),
                "expected invalid: {invalid}"
            );
        }
    }

    #[test]
    fn payload_registers_all_bound_services_and_public_dev_connection_string() {
        let config = Config::load_without_env_accounts(Options::default()).unwrap();
        let admin_addr: SocketAddr = "127.0.0.1:10005".parse().unwrap();
        let bound = sample_bound();

        let token = AdminToken::generate().unwrap();
        let payload = build_registration_payload(admin_addr, &bound, "https", &config, &token);
        assert_eq!(payload["name"], "azuifer");
        assert_eq!(payload["admin_url"], "http://127.0.0.1:10005");

        let endpoints = payload["endpoints"].as_array().unwrap();
        assert_eq!(endpoints.len(), 5);
        assert_eq!(
            endpoints[0],
            json!({"name": "blob", "url": "https://127.0.0.1:10000", "port": 10000})
        );
        assert_eq!(
            endpoints[1],
            json!({"name": "queue", "url": "https://127.0.0.1:10001", "port": 10001})
        );
        assert_eq!(
            endpoints[2],
            json!({"name": "table", "url": "https://127.0.0.1:10002", "port": 10002})
        );
        assert_eq!(
            endpoints[3],
            json!({"name": "dfs", "url": "https://127.0.0.1:10003", "port": 10003})
        );
        assert_eq!(
            endpoints[4],
            json!({"name": "files", "url": "https://127.0.0.1:10004", "port": 10004})
        );

        let conn_strings = payload["connection_strings"].as_array().unwrap();
        assert_eq!(conn_strings.len(), 1);
        assert_eq!(conn_strings[0]["env"], "AZURE_STORAGE_CONNECTION_STRING");
        let value = conn_strings[0]["value"].as_str().unwrap();
        assert!(value.starts_with("DefaultEndpointsProtocol=https;AccountName=devstoreaccount1;"));
        assert!(value.contains("BlobEndpoint=https://127.0.0.1:10000/devstoreaccount1;"));
        assert!(value.contains("QueueEndpoint=https://127.0.0.1:10001/devstoreaccount1;"));
        assert!(value.contains("TableEndpoint=https://127.0.0.1:10002/devstoreaccount1;"));
        assert!(value.contains("FileEndpoint=https://127.0.0.1:10004/devstoreaccount1;"));
    }

    #[test]
    fn payload_omits_connection_string_when_account_key_is_custom() {
        let custom_key = STANDARD.encode([7u8; 32]);
        let config = Config::load_with_env(Options::default(), |name| {
            Ok((name == "AZUIFER_ACCOUNT_KEY").then(|| custom_key.clone()))
        })
        .unwrap();
        let admin_addr: SocketAddr = "127.0.0.1:10005".parse().unwrap();
        let token = AdminToken::generate().unwrap();
        let payload =
            build_registration_payload(admin_addr, &sample_bound(), "http", &config, &token);

        assert!(payload["connection_strings"].as_array().unwrap().is_empty());
        assert!(!payload.to_string().contains(&custom_key));
    }

    async fn read_http_request(stream: &mut TcpStream) -> (String, String, Vec<u8>) {
        let mut raw = Vec::new();
        let mut buf = [0u8; 1024];
        let mut header_end = None;
        let mut content_length = 0usize;
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if header_end.is_none()
                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&raw[..pos]);
                content_length = head
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    })
                    .unwrap_or(0);
            }
            if let Some(end) = header_end
                && raw.len() >= end + content_length
            {
                break;
            }
        }
        let end = header_end.unwrap_or(raw.len());
        let head = String::from_utf8_lossy(&raw[..end]).into_owned();
        let first = head.lines().next().unwrap_or("").to_owned();
        let body = raw[end..].to_vec();
        (first, head, body)
    }

    #[tokio::test]
    async fn register_and_deregister_round_trip_with_loopback_stub() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host_addr = listener.local_addr().unwrap();
        let recorded = Arc::new(Mutex::new(Vec::<(String, String, String)>::new()));
        let recorded_bg = Arc::clone(&recorded);

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (first, head, body) = read_http_request(&mut stream).await;
                let response = if first.starts_with("POST /discovery/register ") {
                    "HTTP/1.1 200 OK\r\nContent-Length: 18\r\nConnection: close\r\n\r\n{\"replaced\":false}"
                } else {
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                stream.write_all(response.as_bytes()).await.unwrap();
                recorded_bg.lock().unwrap().push((
                    first,
                    head,
                    String::from_utf8_lossy(&body).into_owned(),
                ));
            }
        });

        let config = Config::load_without_env_accounts(Options::default()).unwrap();
        let host_token = AdminToken::generate().unwrap();
        let product_token = AdminToken::generate().unwrap();
        let admin_addr: SocketAddr = "127.0.0.1:10005".parse().unwrap();
        let reg = HostRegistration::register(
            &host(format!("http://{host_addr}"), &host_token),
            admin_addr,
            &sample_bound(),
            &config,
            &product_token,
        )
        .await
        .expect("registration should succeed against loopback stub");

        reg.deregister().await;
        server.await.unwrap();

        let requests = recorded.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].0, "POST /discovery/register HTTP/1.1");
        assert!(
            requests[0]
                .1
                .to_ascii_lowercase()
                .contains("x-azuniverse-ui: 1"),
            "missing registration mutation header"
        );
        assert!(
            requests[0]
                .1
                .lines()
                .any(|line| line == format!("Authorization: {}", host_token.bearer()))
        );
        let body: Value = serde_json::from_str(&requests[0].2).unwrap();
        assert_eq!(body["name"], "azuifer");
        assert_eq!(body["admin_url"], "http://127.0.0.1:10005");
        assert!(
            body["admin_token"]
                .as_str()
                .is_some_and(|value| product_token.matches(value.as_bytes()))
        );
        let names: Vec<&str> = body["endpoints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["blob", "queue", "table", "dfs", "files"]);

        assert_eq!(requests[1].0, "DELETE /discovery/register/azuifer HTTP/1.1");
        assert!(
            requests[1]
                .1
                .to_ascii_lowercase()
                .contains("x-azuniverse-ui: 1"),
            "missing deregistration mutation header"
        );
        assert!(
            requests[1]
                .1
                .lines()
                .any(|line| line == format!("Authorization: {}", host_token.bearer()))
        );
    }

    #[tokio::test]
    async fn register_ignores_non_loopback_rejected_or_unreachable_hosts() {
        let config = Config::load_without_env_accounts(Options::default()).unwrap();
        let admin_addr: SocketAddr = "127.0.0.1:10005".parse().unwrap();
        let bound = sample_bound();
        let token = AdminToken::generate().unwrap();

        assert!(
            HostRegistration::register(
                &host("http://10.0.0.5:10010", &token),
                admin_addr,
                &bound,
                &config,
                &token
            )
            .await
            .is_none()
        );
        assert!(
            HostRegistration::register(
                &host("https://127.0.0.1:10010", &token),
                admin_addr,
                &bound,
                &config,
                &token
            )
            .await
            .is_none()
        );

        // Non-2xx response returns None without failing.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rejecting_addr = listener.local_addr().unwrap();
        let reject_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut stream).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        });
        assert!(
            HostRegistration::register(
                &host(format!("http://{rejecting_addr}"), &token),
                admin_addr,
                &bound,
                &config,
                &token
            )
            .await
            .is_none()
        );
        reject_task.await.unwrap();

        // Unreachable loopback port returns None without failing.
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        assert!(
            HostRegistration::register(
                &host(format!("http://{closed_addr}"), &token),
                admin_addr,
                &bound,
                &config,
                &token
            )
            .await
            .is_none()
        );
    }
}
