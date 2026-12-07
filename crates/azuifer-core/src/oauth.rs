//! Bearer-token (OAuth) authentication shared by every service (ADR-0011, ADR-0006).
//!
//! Three modes. `off` (the default) rejects every bearer token with Azure's
//! `InvalidAuthenticationInfo`. `basic` is the reduced-validation mode of Azurite:
//! the token must be a well-formed JWT with an Entra-shaped issuer, a storage
//! audience, and a valid time window, but its signature is not verified, so it is
//! refused on a non-loopback bind. `jwks` verifies RS256 signatures against a local
//! JWKS file or an HTTPS URL and requires the configured issuer and audience. The
//! token checks run on `azuniverse-identity` through [`crate::jwt`] (ADR-0083); the
//! request-dependent audiences, key refresh and roles stay here.
//!
//! Authorization is deliberately coarse. In `basic` mode every operation is
//! allowed, as in Azurite. In `jwks` mode a token with a `roles` claim is limited by
//! the Azure data roles it names (see [`Principal::permits`]); a token without one
//! is allowed everything.

use crate::jwt::{self, KeySet, Refusal};
use crate::service::Service;
use anyhow::{Context as _, Result, anyhow, ensure};
use axum::{http::Method, response::Response};
use azuniverse_http::Refresh;
use azuniverse_identity::{JwtError, Validator};
use clap::{Args, ValueEnum};
use serde::Deserialize;
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};
use tokio_util::sync::CancellationToken;

/// Sent with every 401 so SDKs learn which resource to request a token for.
const CHALLENGE: &str = "Bearer authorization_uri=https://login.microsoftonline.com/common/oauth2/authorize resource_id=https://storage.azure.com";
const STORAGE_AUDIENCE: &str = "https://storage.azure.com";
const SERVICE_HOSTS: [&str; 5] = ["blob", "queue", "table", "dfs", "file"];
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
    audiences: Vec<String>,
    /// Signature, issuer and time-window checks; `None` in `off` mode.
    validator: Option<Validator>,
    /// Bumped on every key installation, so a refresh can tell whether the keys a
    /// caller verified against are still current.
    generation: AtomicU64,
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
        let validator = match mode {
            Mode::Off => None,
            Mode::Basic | Mode::Jwks => Some(
                jwt::validator(mode == Mode::Jwks, &issuers).map_err(|reason| anyhow!(reason))?,
            ),
        };
        Ok(Self {
            mode,
            source,
            audiences,
            validator,
            generation: AtomicU64::default(),
            refresh: Refresh::new(),
            last_miss: Mutex::default(),
        })
    }

    fn install(&self, keys: KeySet) {
        if let Some(validator) = &self.validator {
            validator.replace_keys(keys);
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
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
                let keys = jwt::parse_jwks(&document).map_err(|reason| anyhow!(reason))?;
                self.install(keys);
                Ok(())
            }
            Source::Url(url) => {
                let observed = self.generation.load(Ordering::Acquire);
                self.refresh_remote(url, false, observed).await
            }
        }
    }

    async fn refresh_remote(
        &self,
        url: &crate::http_client::Uri,
        on_miss: bool,
        observed: u64,
    ) -> Result<()> {
        self.refresh
            .execute(&(), || async {
                if self.generation.load(Ordering::Acquire) != observed {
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
                self.install(fetched?);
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
        const DISABLED: Rejected = Rejected("bearer tokens are disabled (--oauth off)");
        let validator = match &self.validator {
            Some(validator) if self.mode != Mode::Off => validator,
            _ => return Err(DISABLED),
        };
        let accept = |audience: &str| self.audience_accepted(audience, request);
        let observed = self.generation.load(Ordering::Acquire);
        let mut outcome = validator.validate_at_with(token, request.now, accept);
        if let (Err(Refusal::Jwt(JwtError::UnknownKey)), Some(Source::Url(url))) =
            (&outcome, &self.source)
        {
            if let Err(error) = self.refresh_remote(url, true, observed).await {
                crate::observability::record(
                    crate::observability::OAuthJwksMissRefreshFailedEvent {
                        error: error.to_string(),
                    },
                );
            }
            outcome = validator.validate_at_with(token, request.now, accept);
        }
        let verified = outcome.map_err(|refusal| Rejected(jwt::reason(refusal)))?;
        let roles = verified.trusted_roles().map(<[String]>::to_vec);
        Ok(Principal {
            oid: verified.oid,
            tid: verified.tid,
            roles,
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
