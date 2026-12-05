//! Bearer-token (OAuth) authentication shared by every service (ADR-0011, ADR-0006).
//!
//! Three modes. `off` (the default) rejects every bearer token with Azure's
//! `InvalidAuthenticationInfo`. `basic` is the reduced-validation mode of Azurite:
//! the token must be a well-formed JWT with an Entra-shaped issuer, a storage
//! audience, and a valid time window, but its signature is not verified, so it is
//! refused on a non-loopback bind. `jwks` verifies RS256 signatures against a local
//! JWKS file or an HTTPS URL and requires the configured issuer and audience.
//!
//! Authorization is deliberately coarse. In `basic` mode every operation is
//! allowed, as in Azurite. In `jwks` mode a token with a `roles` claim is limited by
//! the Azure data roles it names (see [`Principal::permits`]); a token without one
//! is allowed everything.

use crate::jwt::{Jwt, JwtError, KeySet};
use crate::service::Service;
use anyhow::{Context as _, Result, anyhow, ensure};
use axum::{http::Method, response::Response};
use azuniverse_http::Refresh;
use clap::{Args, ValueEnum};
use serde::Deserialize;
use std::{
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio_util::sync::CancellationToken;

/// Sent with every 401 so SDKs learn which resource to request a token for.
const CHALLENGE: &str = "Bearer authorization_uri=https://login.microsoftonline.com/common/oauth2/authorize resource_id=https://storage.azure.com";
const STORAGE_AUDIENCE: &str = "https://storage.azure.com";
const SERVICE_HOSTS: [&str; 5] = ["blob", "queue", "table", "dfs", "file"];
/// Entra's own clock-skew tolerance for `exp` and `nbf`.
const TOLERANCE_SECONDS: f64 = 300.0;
const REFRESH_INTERVAL: Duration = Duration::from_secs(3600);
const MISS_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

mod jwks;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Reject bearer tokens.
    #[default]
    Off,
    /// Validate claims only, like Azurite. Loopback only.
    Basic,
    /// Validate RS256 signatures against a JWKS and the configured issuer and audience.
    Jwks,
}

#[derive(Args, Default)]
pub struct OAuthOptions {
    /// Bearer token validation: off, basic (claims only, loopback only), or jwks.
    #[arg(long = "oauth", env = "AZUIFER_OAUTH", global = true, value_enum)]
    pub mode: Option<Mode>,
    /// JWKS file or HTTPS URL holding the RS256 verification keys (`--oauth jwks`).
    #[arg(long = "oauth-jwks", env = "AZUIFER_OAUTH_JWKS", global = true)]
    jwks: Option<String>,
    /// Comma-separated accepted `iss` values (`--oauth jwks`).
    #[arg(long = "oauth-issuer", env = "AZUIFER_OAUTH_ISSUER", global = true)]
    issuer: Option<String>,
    /// Comma-separated accepted `aud` values; defaults to the Azure Storage audiences.
    #[arg(long = "oauth-audience", env = "AZUIFER_OAUTH_AUDIENCE", global = true)]
    audience: Option<String>,
}

/// The `[oauth]` table of the TOML configuration.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileSettings {
    mode: Option<Mode>,
    jwks: Option<String>,
    issuer: Option<String>,
    audience: Option<String>,
}

enum Source {
    File(PathBuf),
    Url(crate::http_client::Uri),
}

#[derive(Default)]
pub struct OAuth {
    mode: Mode,
    source: Option<Source>,
    issuers: Vec<String>,
    audiences: Vec<String>,
    keys: RwLock<Arc<KeySet>>,
    refresh: Refresh<(), Result<(), Arc<jwks::FetchError>>>,
    last_miss: Mutex<Option<Instant>>,
}

/// The facts of a request that decide which audiences are acceptable.
pub struct Request<'a> {
    pub account: &'a str,
    /// The `Host` the client addressed.
    pub host: Option<&'a str>,
    pub now: SystemTime,
}

/// A bearer token that failed validation. The reason is for diagnostics only; the
/// client always receives the same Azure error.
#[derive(Debug, Eq, PartialEq)]
pub struct Rejected(pub &'static str);

/// The caller a validated token identifies.
#[derive(Clone, Debug, Default)]
pub struct Principal {
    pub oid: Option<String>,
    pub tid: Option<String>,
    /// Set only in `jwks` mode, from the token's `roles` claim.
    roles: Option<Vec<String>>,
}

impl OAuth {
    pub fn resolve(options: OAuthOptions, file: FileSettings, loopback: bool) -> Result<Self> {
        let mode = options.mode.or(file.mode).unwrap_or_default();
        let jwks = options.jwks.or(file.jwks);
        let issuer = options.issuer.or(file.issuer);
        let audience = options.audience.or(file.audience);
        if mode != Mode::Jwks {
            ensure!(
                jwks.is_none() && issuer.is_none() && audience.is_none(),
                "--oauth-jwks, --oauth-issuer, and --oauth-audience require --oauth jwks"
            );
        }
        ensure!(
            mode != Mode::Basic || loopback,
            "--oauth basic does not verify signatures and requires loopback binding"
        );
        let list = |value: Option<String>| -> Vec<String> {
            value
                .iter()
                .flat_map(|value| value.split(','))
                .map(|item| item.trim().to_owned())
                .filter(|item| !item.is_empty())
                .collect()
        };
        let (issuers, audiences) = (list(issuer), list(audience));
        let source = if mode == Mode::Jwks {
            ensure!(!issuers.is_empty(), "--oauth jwks requires --oauth-issuer");
            Some(source(&jwks.ok_or_else(|| {
                anyhow!("--oauth jwks requires --oauth-jwks")
            })?)?)
        } else {
            None
        };
        Ok(Self {
            mode,
            source,
            issuers,
            audiences,
            keys: RwLock::default(),
            refresh: Refresh::new(),
            last_miss: Mutex::default(),
        })
    }

    /// Loads the JWKS. Startup fails when it cannot be read, so validated mode
    /// never runs without keys.
    pub async fn load_keys(&self) -> Result<()> {
        let Some(source) = &self.source else {
            return Ok(());
        };
        match source {
            Source::File(path) => {
                let document = tokio::fs::read(path)
                    .await
                    .context("could not read the JWKS file")?;
                let keys = KeySet::parse(&document).map_err(|reason| anyhow!(reason))?;
                *self.keys.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(keys);
                Ok(())
            }
            Source::Url(url) => {
                let observed = self
                    .keys
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                self.refresh_remote(url, false, observed).await
            }
        }
    }

    async fn refresh_remote(
        &self,
        url: &crate::http_client::Uri,
        on_miss: bool,
        observed: Arc<KeySet>,
    ) -> Result<()> {
        self.refresh
            .execute(&(), || async {
                if !Arc::ptr_eq(
                    &observed,
                    &self.keys.read().unwrap_or_else(PoisonError::into_inner),
                ) {
                    return Ok(());
                }
                if on_miss {
                    let last = self
                        .last_miss
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if last.is_some_and(|at| at.elapsed() < MISS_REFRESH_INTERVAL) {
                        return Ok(());
                    }
                }
                let fetched = jwks::fetch(url).await.map_err(Arc::new);
                if on_miss {
                    *self
                        .last_miss
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
                }
                let keys = fetched?;
                *self.keys.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(keys);
                Ok(())
            })
            .await
            .context("the JWKS refresh task failed")?
            .map_err(anyhow::Error::new)
    }

    fn refreshes(&self) -> bool {
        matches!(self.source, Some(Source::Url(_)))
    }

    pub async fn authenticate(
        &self,
        token: &str,
        request: &Request<'_>,
    ) -> Result<Principal, Rejected> {
        let token = crate::privacy::Credential::new(token);
        let outcome = self.check(token.expose(), request).await;
        if let Err(Rejected(reason)) = &outcome {
            crate::observability::record(crate::observability::OAuthRejectedEvent { reason });
        }
        outcome
    }

    async fn check(&self, token: &str, request: &Request<'_>) -> Result<Principal, Rejected> {
        if self.mode == Mode::Off {
            return Err(Rejected("bearer tokens are disabled (--oauth off)"));
        }
        let jwt = Jwt::parse(token).map_err(|error| Rejected(error.reason()))?;
        if self.mode == Mode::Jwks {
            let keys = self
                .keys
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            let verified = jwt.verify(&keys);
            if let (Err(JwtError::UnknownKey), Some(Source::Url(url))) = (&verified, &self.source) {
                if let Err(error) = self.refresh_remote(url, true, keys).await {
                    crate::observability::record(
                        crate::observability::OAuthJwksMissRefreshFailedEvent {
                            error: error.to_string(),
                        },
                    );
                }
                let refreshed = self
                    .keys
                    .read()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                jwt.verify(&refreshed)
                    .map_err(|error| Rejected(error.reason()))?;
            } else {
                verified.map_err(|error| Rejected(error.reason()))?;
            }
        }
        let claims = jwt.claims;
        let issuer = claims.iss.as_deref().unwrap_or_default();
        let issuer_ok = match self.mode {
            Mode::Jwks => self
                .issuers
                .iter()
                .any(|accepted| accepted.trim_end_matches('/') == issuer.trim_end_matches('/')),
            _ => entra_issuer(issuer),
        };
        if !issuer_ok {
            return Err(Rejected("the token issuer is not accepted"));
        }
        if !claims
            .aud
            .values()
            .iter()
            .any(|value| self.audience_accepted(value, request))
        {
            return Err(Rejected("the token audience is not accepted"));
        }
        let now = request
            .now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Rejected("the clock is before 1970"))?
            .as_secs_f64();
        let expiry = claims.exp.ok_or(Rejected("the token has no exp claim"))?;
        if now > expiry + TOLERANCE_SECONDS {
            return Err(Rejected("the token has expired"));
        }
        if claims
            .nbf
            .is_some_and(|start| now + TOLERANCE_SECONDS < start)
        {
            return Err(Rejected("the token is not valid yet"));
        }
        Ok(Principal {
            oid: claims.oid,
            tid: claims.tid,
            roles: if self.mode == Mode::Jwks {
                claims.roles
            } else {
                None
            },
        })
    }

    fn audience_accepted(&self, audience: &str, request: &Request<'_>) -> bool {
        let audience = normalize(audience);
        if !self.audiences.is_empty() {
            return self
                .audiences
                .iter()
                .any(|accepted| normalize(accepted) == audience);
        }
        let account = request.account;
        audience == STORAGE_AUDIENCE
            || SERVICE_HOSTS
                .iter()
                .any(|service| audience == format!("https://{account}.{service}.core.windows.net"))
            || request.host.is_some_and(|host| {
                let host = host.to_ascii_lowercase();
                ["https", "http"].iter().any(|scheme| {
                    audience == format!("{scheme}://{host}")
                        || audience == format!("{scheme}://{host}/{account}")
                })
            })
    }
}

/// Reloads a remote JWKS periodically until `stop`; a failed refresh keeps the
/// keys already loaded.
pub async fn refresh_keys(oauth: &OAuth, stop: CancellationToken) {
    if !oauth.refreshes() {
        return;
    }
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(REFRESH_INTERVAL) => {}
        }
        if let Err(error) = oauth.load_keys().await {
            crate::observability::record(crate::observability::OAuthJwksRefreshFailedEvent {
                error: error.to_string(),
            });
        }
    }
}

fn normalize(value: &str) -> String {
    value.trim_end_matches('/').to_ascii_lowercase()
}

/// `https://sts.windows.net/{tenant}/` or `https://login.microsoftonline.com/{tenant}/v2.0`.
fn entra_issuer(issuer: &str) -> bool {
    let tenant = issuer
        .strip_prefix("https://sts.windows.net/")
        .and_then(|rest| rest.strip_suffix('/'))
        .or_else(|| {
            issuer
                .strip_prefix("https://login.microsoftonline.com/")
                .and_then(|rest| rest.strip_suffix("/v2.0"))
        });
    tenant.is_some_and(|tenant| {
        !tenant.is_empty()
            && tenant
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
    })
}

fn source(value: &str) -> Result<Source> {
    if !value.starts_with("http://") && !value.starts_with("https://") {
        return Ok(Source::File(value.into()));
    }
    let parsed: axum::http::Uri = value.parse().context("--oauth-jwks is not a valid URL")?;
    let scheme = parsed
        .scheme_str()
        .ok_or_else(|| anyhow!("--oauth-jwks is not a valid URL"))?;
    let host = parsed
        .host()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| anyhow!("--oauth-jwks is not a valid URL"))?;
    let local = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback());
    ensure!(
        scheme.eq_ignore_ascii_case("https") || local,
        "--oauth-jwks must use https unless it points at the local machine"
    );
    let url =
        crate::http_client::Uri::try_from(parsed).context("--oauth-jwks is not a valid URL")?;
    Ok(Source::Url(url))
}

impl Principal {
    /// Whether the token names data roles (`jwks` mode); DFS lets such a token bypass
    /// the POSIX ACLs, as an Azure role assignment does.
    pub fn has_roles(&self) -> bool {
        self.roles.is_some()
    }

    /// Whether the token's roles allow `service` and, if `write`, changes. Tokens
    /// without a `roles` claim (and every `basic` token) are allowed everything.
    ///
    /// Recognised: `Storage Blob Data Owner|Contributor|Reader` (Blob and DFS),
    /// `Storage Queue Data Contributor|Reader`, `Storage Table Data Contributor|Reader`,
    /// and `Storage File Data Privileged Contributor|Reader` plus the
    /// `SMB Share Contributor|Elevated Contributor|Reader` roles (Files).
    pub fn permits(&self, service: Service, write: bool) -> bool {
        let Some(roles) = &self.roles else {
            return true;
        };
        let prefix = match service {
            Service::Blob | Service::Dfs => "storage blob data ",
            Service::Queue => "storage queue data ",
            Service::Table => "storage table data ",
            Service::File => "storage file data ",
        };
        roles.iter().any(|role| {
            let role = role.to_ascii_lowercase();
            let Some(name) = role.strip_prefix(prefix) else {
                return false;
            };
            match name {
                "owner" | "contributor" => true,
                "reader" => !write,
                "privileged contributor"
                | "smb share contributor"
                | "smb share elevated contributor" => service == Service::File,
                "privileged reader" | "smb share reader" => service == Service::File && !write,
                _ => false,
            }
        })
    }

    /// Whether the token's roles allow `Get User Delegation Key` for `service` (ADR-0066).
    /// Grants access to the service's `Storage <Service> Delegator` role, account-level
    /// `Contributor` / `Storage Account Contributor`, or any data role on `service`.
    pub fn permits_delegation(&self, service: Service) -> bool {
        let Some(roles) = &self.roles else {
            return true;
        };
        if self.permits(service, false) {
            return true;
        }
        let delegator = match service {
            Service::Blob | Service::Dfs => "storage blob delegator",
            Service::Queue => "storage queue delegator",
            Service::Table => "storage table delegator",
            Service::File => "storage file delegator",
        };
        roles.iter().any(|role| {
            let role = role.to_ascii_lowercase();
            role == delegator || role == "contributor" || role == "storage account contributor"
        })
    }
}

/// The token of an `Authorization: Bearer <token>` header.
pub fn bearer(authorization: &str) -> Option<&str> {
    let (scheme, token) = authorization.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// Whether the method only reads. Everything else needs a writer role.
pub fn is_write(method: &Method) -> bool {
    !matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Adds the `WWW-Authenticate` challenge Azure sends with a 401, once for all services.
pub async fn add_challenge(mut response: Response) -> Response {
    if response.status() == axum::http::StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(
            "www-authenticate",
            axum::http::HeaderValue::from_static(CHALLENGE),
        );
    }
    response
}

#[cfg(test)]
mod tests;
