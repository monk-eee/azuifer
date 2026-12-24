//! FileREST authentication: Shared Key, Shared Key Lite, OAuth Bearer, account SAS,
//! service SAS, and user-delegation SAS.
//!
//! The signature primitives, window checks, and constant-time comparison live in
//! [`azuifer_core::auth`], [`azuifer_core::sas`], and [`azuifer_core::delegation`]; this module owns only what
//! differs for the File service (string-to-sign layouts, resource canonicalisation, and
//! permission scopes).

use super::{
    error::{Error, Result},
    model::AccessPolicy,
    request::Query,
};
use axum::http::{HeaderMap, Method};
use azuifer_core::delegation::{self, DelegatedCheck, SignedService};
use azuifer_core::domain::AccountName;
use azuifer_core::service::Service;
use azuifer_core::{
    auth::{self, canonical, fold_whitespace},
    oauth::{self, OAuth, Principal},
    sas::Sas,
};
use std::{collections::BTreeMap, net::IpAddr, time::SystemTime};

/// How a request is credentialed, before any signature is checked.
pub(super) enum Credentials {
    SharedKey {
        account: String,
        signature: String,
    },
    SharedKeyLite {
        account: String,
        signature: String,
    },
    Sas {
        /// Bearer token paired with a user-bound delegation SAS (`sduoid`), if present.
        bearer: Option<String>,
    },
    /// An OAuth bearer token, validated by [`verify_bearer`].
    Bearer(String),
}

/// Where in the namespace an operation acts, for SAS scope checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Level {
    Account,
    Share,
    Directory,
    File,
}

/// What an operation demands of a SAS. Permission strings list alternatives: holding any
/// one letter suffices. An empty service-SAS list means a service SAS cannot do this.
#[derive(Clone, Copy, Debug)]
pub(super) struct Needs {
    pub(super) level: Level,
    /// Account SAS resource types (`s` service, `c` container/share, `o` object).
    pub(super) resource_types: &'static str,
    pub(super) account_permissions: &'static str,
    pub(super) service_permissions: &'static str,
}

/// Response header overrides a service SAS may request (`rscc`, `rscd`, `rsce`, `rscl`, `rsct`).
#[derive(Clone, Debug, Default)]
pub(super) struct Overrides(pub(super) Vec<(&'static str, String)>);

pub(super) fn credentials(headers: &HeaderMap, query: &Query) -> Result<Credentials> {
    if query.get("sig").is_some() {
        let joined = query.joined();
        let bearer = match auth::header(headers, "authorization")
            .map_err(|_| Error::AuthenticationFailed)?
        {
            Some(value) if query.get("sduoid").is_some() => Some(
                oauth::bearer(value)
                    .ok_or(Error::AuthenticationFailed)?
                    .to_owned(),
            ),
            Some(_) if delegation::is_delegated(&joined) => {
                return Err(Error::AuthenticationFailed);
            }
            _ => None,
        };
        return Ok(Credentials::Sas { bearer });
    }
    let authorization = auth::header(headers, "authorization")
        .map_err(|_| Error::AuthenticationFailed)?
        .ok_or(Error::NoAuthenticationInformation)?;
    let (scheme, rest) = authorization
        .split_once(' ')
        .ok_or(Error::AuthenticationFailed)?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return oauth::bearer(authorization)
            .map(|token| Credentials::Bearer(token.to_owned()))
            .ok_or(Error::InvalidAuthenticationInfo);
    }
    let (account, signature) = rest.split_once(':').ok_or(Error::AuthenticationFailed)?;
    let (account, signature) = (account.to_owned(), signature.to_owned());
    match scheme {
        "SharedKey" => Ok(Credentials::SharedKey { account, signature }),
        "SharedKeyLite" => Ok(Credentials::SharedKeyLite { account, signature }),
        _ => Err(Error::AuthenticationFailed),
    }
}

/// Everything signature verification needs to know about the request.
pub(super) struct Signed<'a> {
    pub(super) account: &'a AccountName,
    pub(super) keys: &'a [Vec<u8>],
    pub(super) delegation: &'a delegation::Keys,
    pub(super) method: &'a Method,
    pub(super) raw_path: &'a str,
    pub(super) query: &'a Query,
    pub(super) headers: &'a HeaderMap,
    pub(super) now: SystemTime,
    /// What the date of a request signed with an account key is compared with.
    pub(super) signing_time: SystemTime,
    /// Whether the listener terminates TLS, so `spr=https` can be enforced.
    pub(super) https: bool,
    /// Authenticated caller for a user-bound delegation SAS (`sduoid`).
    pub(super) principal: Option<&'a Principal>,
    /// The share named in the path and the decoded entry path, for SAS resource strings.
    pub(super) share: Option<&'a str>,
    pub(super) path: &'a str,
    pub(super) client_ip: Option<IpAddr>,
}

/// Verifies a Shared Key or Shared Key Lite header.
pub(super) fn verify_header(credentials: &Credentials, request: &Signed<'_>) -> Result<()> {
    let (name, signature, lite) = match credentials {
        Credentials::SharedKey { account, signature } => (account, signature, false),
        Credentials::SharedKeyLite { account, signature } => (account, signature, true),
        Credentials::Sas { .. } | Credentials::Bearer(_) => {
            return Err(Error::AuthenticationFailed);
        }
    };
    if name != request.account.as_str() {
        return Err(Error::AuthenticationFailed);
    }
    let date = auth::header(request.headers, "x-ms-date")
        .and_then(|date| match date {
            Some(date) => Ok(Some(date)),
            None => auth::header(request.headers, "date"),
        })
        .map_err(|_| Error::AuthenticationFailed)?
        .ok_or(Error::AuthenticationFailed)?;
    auth::check_skew(date, request.signing_time).map_err(|_| Error::AuthenticationFailed)?;
    let message = if lite {
        lite_string(request)?
    } else {
        canonical(
            request.account,
            request.method,
            request.raw_path,
            &request.query.joined(),
            request.headers,
        )
        .map_err(|_| Error::AuthenticationFailed)?
    };
    auth::verify_signature(request.keys, &message, signature)
        .map_err(|_| Error::AuthenticationFailed)
}

/// Validates an OAuth bearer token and returns the authenticated principal.
pub(super) async fn authenticate_bearer(
    oauth: &OAuth,
    token: &str,
    request: &Signed<'_>,
) -> Result<Principal> {
    let host = auth::header(request.headers, "host").map_err(|_| Error::InvalidHeaderValue)?;
    oauth
        .authenticate(
            token,
            &oauth::Request {
                account: request.account.as_str(),
                host,
                now: request.now,
            },
        )
        .await
        .map_err(|_| Error::InvalidAuthenticationInfo)
}

/// Validates an OAuth bearer token; Reader roles may only read.
pub(super) async fn verify_bearer(
    oauth: &OAuth,
    token: &str,
    request: &Signed<'_>,
) -> Result<Principal> {
    let principal = authenticate_bearer(oauth, token, request).await?;
    if principal.permits(Service::File, oauth::is_write(request.method)) {
        Ok(principal)
    } else {
        Err(Error::AuthorizationPermissionMismatch)
    }
}

/// Shared Key Lite: verb, MD5, type, date, `x-ms-` headers, and the path plus `comp` only.
fn lite_string(request: &Signed<'_>) -> Result<String> {
    let header = |name: &str| -> Result<&str> {
        auth::header(request.headers, name)
            .map(Option::unwrap_or_default)
            .map_err(|_| Error::AuthenticationFailed)
    };
    let date = if request.headers.contains_key("x-ms-date") {
        ""
    } else {
        header("date")?
    };
    let mut text = format!(
        "{}\n{}\n{}\n{}\n",
        request.method.as_str(),
        header("content-md5")?,
        header("content-type")?,
        date
    );
    let mut extensions = BTreeMap::new();
    for (name, value) in request.headers {
        if name.as_str().starts_with("x-ms-") {
            let value = value.to_str().map_err(|_| Error::AuthenticationFailed)?;
            if extensions.insert(name.as_str(), value).is_some() {
                return Err(Error::AuthenticationFailed);
            }
        }
    }
    for (name, value) in extensions {
        text.push_str(&format!("{name}:{}\n", fold_whitespace(value)));
    }
    text.push('/');
    text.push_str(request.account.as_str());
    text.push_str(request.raw_path);
    if let Some(comp) = request.query.get("comp") {
        text.push_str("?comp=");
        text.push_str(comp);
    }
    Ok(text)
}

/// A verified SAS and what it may touch.
pub(super) struct SasGrant {
    kind: Kind,
    permissions: String,
    pub(super) overrides: Overrides,
}

enum Kind {
    Account { services: String, types: String },
    Service { resource: String },
}

/// Verifies a SAS query and returns its grant. `policy` is the share's stored access
/// policy named by `si`, if the caller found one.
pub(super) fn verify_sas(request: &Signed<'_>, policy: Option<&AccessPolicy>) -> Result<SasGrant> {
    let original = request.query.joined();
    if delegation::is_delegated(&original) {
        return verify_delegated_sas(request, &original);
    }
    if request.principal.is_some()
        || original.contains_key("sduoid")
        || original.contains_key("skdutid")
    {
        return Err(Error::AuthenticationFailed);
    }
    let mut effective = original.clone();
    if original.contains_key("si") {
        let policy = policy.ok_or(Error::SasIdentifierNotFound)?;
        for (name, value) in [
            ("st", &policy.start),
            ("se", &policy.expiry),
            ("sp", &policy.permission),
        ] {
            if !effective.contains_key(name)
                && let Some(value) = value
            {
                effective.insert(name.to_owned(), value.clone());
            }
        }
    }
    let sas = Sas::from_query(&effective)
        .map_err(|_| Error::AuthenticationFailed)?
        .ok_or(Error::AuthenticationFailed)?;
    let field = |name: &str| original.get(name).map_or("", String::as_str);
    let version = field("sv");
    if version.is_empty() {
        return Err(Error::AuthenticationFailed);
    }
    let (to_sign, kind) = if original.contains_key("ss") && original.contains_key("srt") {
        let mut text = format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
            request.account.as_str(),
            field("sp"),
            field("ss"),
            field("srt"),
            field("st"),
            field("se"),
            field("sip"),
            field("spr"),
            version
        );
        if version >= "2020-12-06" {
            text.push_str(field("ses"));
            text.push('\n');
        }
        (
            text,
            Kind::Account {
                services: field("ss").to_owned(),
                types: field("srt").to_owned(),
            },
        )
    } else {
        let resource = field("sr");
        let share = request.share.ok_or(Error::AuthenticationFailed)?;
        let canonical_resource = match resource {
            "s" => format!("/file/{}/{share}", request.account.as_str()),
            "f" => format!(
                "/file/{}/{share}/{}",
                request.account.as_str(),
                request.path
            ),
            _ => return Err(Error::AuthenticationFailed),
        };
        let mut text = format!(
            "{}\n{}\n{}\n{}\n{}\n",
            field("sp"),
            field("st"),
            field("se"),
            canonical_resource,
            field("si")
        );
        if version >= "2015-04-05" {
            text.push_str(&format!("{}\n{}\n", field("sip"), field("spr")));
        }
        text.push_str(&format!(
            "{version}\n{}\n{}\n{}\n{}\n{}",
            field("rscc"),
            field("rscd"),
            field("rsce"),
            field("rscl"),
            field("rsct")
        ));
        (
            text,
            Kind::Service {
                resource: resource.to_owned(),
            },
        )
    };
    sas.verify(request.keys, &to_sign)
        .map_err(|_| Error::AuthenticationFailed)?;
    sas.check_window(request.now)
        .map_err(|_| Error::AuthenticationFailed)?;
    sas.check_ip(request.client_ip)
        .map_err(|error| match error {
            azuifer_core::domain::Error::SourceIpMismatch => Error::AuthorizationSourceIPMismatch,
            _ => Error::AuthenticationFailed,
        })?;
    Ok(SasGrant {
        kind,
        permissions: sas.field("sp").to_owned(),
        overrides: response_overrides(&original),
    })
}

fn verify_delegated_sas(
    request: &Signed<'_>,
    original: &BTreeMap<String, String>,
) -> Result<SasGrant> {
    if original.contains_key("ss") || original.contains_key("srt") {
        return Err(Error::AuthenticationFailed);
    }
    let sas = Sas::from_query(original)
        .map_err(|_| Error::AuthenticationFailed)?
        .ok_or(Error::AuthenticationFailed)?;
    if !sas.field("sks").is_empty() && sas.field("sks") != SignedService::File.code() {
        return Err(Error::SasKeyTargetService);
    }
    let resource = sas.field("sr");
    let share = request
        .share
        .ok_or(Error::AuthorizationPermissionMismatch)?;
    let canonical = match resource {
        "s" => format!("/file/{}/{share}", request.account.as_str()),
        "f" => format!(
            "/file/{}/{share}/{}",
            request.account.as_str(),
            request.path
        ),
        _ => return Err(Error::AuthenticationFailed),
    };
    delegation::verify_delegated_sas(
        request.delegation,
        &sas,
        &DelegatedCheck {
            account: request.account,
            service: SignedService::File,
            canonical: &canonical,
            principal: request.principal,
            now: request.now,
            https: request.https,
            client_ip: request.client_ip,
        },
    )
    .map_err(|error| match error {
        azuifer_core::domain::Error::ServiceMismatch => Error::SasKeyTargetService,
        azuifer_core::domain::Error::ProtocolMismatch => Error::AuthorizationProtocolMismatch,
        azuifer_core::domain::Error::SourceIpMismatch => Error::AuthorizationSourceIPMismatch,
        _ => Error::AuthenticationFailed,
    })?;
    Ok(SasGrant {
        kind: Kind::Service {
            resource: resource.to_owned(),
        },
        permissions: sas.field("sp").to_owned(),
        overrides: response_overrides(original),
    })
}

fn response_overrides(original: &BTreeMap<String, String>) -> Overrides {
    let field = |name: &str| original.get(name).map_or("", String::as_str);
    Overrides(
        [
            ("rscc", "cache-control"),
            ("rscd", "content-disposition"),
            ("rsce", "content-encoding"),
            ("rscl", "content-language"),
            ("rsct", "content-type"),
        ]
        .into_iter()
        .filter(|(name, _)| !field(name).is_empty())
        .map(|(name, header)| (header, field(name).to_owned()))
        .collect(),
    )
}

impl SasGrant {
    /// Checks the SAS covers an operation, returning `AuthorizationPermissionMismatch` if not.
    pub(super) fn authorize(&self, needs: &Needs) -> Result<()> {
        let holds = |letters: &str| {
            letters
                .chars()
                .any(|letter| self.permissions.contains(letter))
        };
        let allowed = match &self.kind {
            Kind::Account { services, types } => {
                services.contains('f')
                    && needs
                        .resource_types
                        .chars()
                        .any(|kind| types.contains(kind))
                    && holds(needs.account_permissions)
            }
            Kind::Service { resource } => {
                let in_scope = match needs.level {
                    Level::Account | Level::Share => false,
                    Level::Directory => resource == "s",
                    Level::File => resource == "s" || resource == "f",
                };
                in_scope && holds(needs.service_permissions)
            }
        };
        if allowed {
            Ok(())
        } else if (matches!(self.kind, Kind::Service { .. })
            && matches!(needs.level, Level::Account | Level::Share))
            || (matches!(self.kind, Kind::Account { .. })
                && matches!(needs.level, Level::Share)
                && needs.account_permissions.is_empty())
        {
            // A service SAS never covers share or account operations (live, F-40), and no SAS
            // covers a share's access policy (live, F-47).
            Err(Error::AuthorizationFailure)
        } else {
            Err(Error::AuthorizationPermissionMismatch)
        }
    }
}

#[cfg(test)]
mod tests;
