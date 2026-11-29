//! Blob SAS strings-to-sign and token interpretation for signed versions
//! 2015-04-05 through 2026-04-06 (ADR-0011, ADR-0058). Account, service, and
//! user-delegation tokens are recognised here; user-delegation signing keys and
//! dynamic request bindings live in [`crate::delegation`].

use crate::{
    auth::Query,
    blob_snapshot::Selector,
    delegation::{self, Keys},
    domain::{AccountName, Error, Result, SignedIdentifier},
    oauth::Principal,
    sas::{self, Sas},
};
use axum::http::HeaderMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

#[cfg(test)]
mod tests;

/// Query parameters that belong to a SAS rather than to the operation.
const SAS_PARAMS: [&str; 34] = [
    "sv",
    "ss",
    "srt",
    "sp",
    "st",
    "se",
    "sip",
    "spr",
    "sig",
    "sr",
    "si",
    "ses",
    "sst",
    "rscc",
    "rscd",
    "rsce",
    "rscl",
    "rsct",
    "skoid",
    "sktid",
    "skt",
    "ske",
    "sks",
    "skv",
    "saoid",
    "suoid",
    "scid",
    "skdutid",
    "sduoid",
    "srh",
    "srq",
    "sdd",
    "sdddd",
    "snapshot-time",
];

pub(crate) fn is_sas_param(name: &str) -> bool {
    SAS_PARAMS.contains(&name)
}

/// Response header overrides a service SAS may impose on Get Blob.
#[derive(Clone, Debug, Default)]
pub(crate) struct Overrides {
    pub(crate) cache_control: Option<String>,
    pub(crate) disposition: Option<String>,
    pub(crate) encoding: Option<String>,
    pub(crate) language: Option<String>,
    pub(crate) content_type: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Scope {
    Blob,
    /// A blob snapshot (`sr=bs`); requires exact `snapshot=` timestamp.
    BlobSnapshot,
    /// A blob version (`sr=bv`); requires exact `versionid=` timestamp.
    BlobVersion,
    Container,
    /// A DFS directory (`sr=d`); `sdd` is the depth of the signed directory.
    Directory,
}

/// Which service-SAS scopes an operation accepts (ADR-0058).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum ScopePolicy {
    /// Base blob, container, or directory SAS only; refuses `sr=bs` and `sr=bv`.
    #[default]
    Standard,
    /// Snapshot-addressed operation: also accepts `sr=bs`.
    BlobSnapshot,
    /// Version-addressed operation: also accepts `sr=bv`.
    BlobVersion,
}

impl ScopePolicy {
    pub(crate) fn allows(self, scope: Scope) -> bool {
        match scope {
            Scope::Blob | Scope::Container | Scope::Directory => true,
            Scope::BlobSnapshot => self == Self::BlobSnapshot,
            Scope::BlobVersion => self == Self::BlobVersion,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Kind {
    Account,
    Service {
        identifier: Option<String>,
        scope: Scope,
    },
}

pub(crate) struct Token {
    pub(crate) kind: Kind,
    sas: Sas,
    pub(crate) overrides: Overrides,
    /// The lifetime of the user delegation key that signed the token, if any.
    key_window: Option<(SystemTime, SystemTime)>,
    /// Lowercased decoded query parameter names explicitly signed via `srq`.
    signed_query: Vec<String>,
    /// Whether the authorized permissions (`sp` or stored access policy) include `w`.
    can_overwrite: AtomicBool,
}

/// What an operation asks of a SAS or of anonymous access.
#[derive(Clone, Copy)]
pub(crate) struct Need {
    /// Any of these service-SAS permission letters; `None` means a service SAS cannot do it.
    pub(crate) service: Option<&'static str>,
    /// The account-SAS resource type (`s`, `c`, `o`) and any of its permission letters.
    pub(crate) account: Option<(char, &'static str)>,
    pub(crate) public: Public,
    pub(crate) scope: ScopePolicy,
}

impl Need {
    pub(crate) const fn for_selector(self, selector: Option<Selector>) -> Self {
        let scope = match selector {
            None => ScopePolicy::Standard,
            Some(Selector::Snapshot(_)) => ScopePolicy::BlobSnapshot,
            Some(Selector::Version(_)) => ScopePolicy::BlobVersion,
        };
        Self { scope, ..self }
    }

    pub(crate) const fn for_version(self) -> Self {
        Self {
            scope: ScopePolicy::BlobVersion,
            ..self
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Public {
    Never,
    /// Allowed when the container is public at `blob` or `container` level.
    Blob,
    /// Allowed only when the container is public at `container` level.
    Container,
}

/// The resource a request addresses, as the string-to-sign needs it.
pub(crate) struct Resource<'a> {
    pub(crate) account: &'a AccountName,
    pub(crate) container: Option<&'a str>,
    pub(crate) blob: Option<&'a str>,
}

/// Live HTTP request inputs checked during SAS signature verification (`srh`, `srq`, `sduoid`).
pub(crate) struct VerifyRequest<'a> {
    pub(crate) query: &'a Query,
    pub(crate) raw_query: Option<&'a str>,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) principal: Option<&'a Principal>,
}

/// Facts about the connection the token is presented on.
pub(crate) struct Connection {
    pub(crate) now: SystemTime,
    pub(crate) client_ip: Option<IpAddr>,
    pub(crate) https: bool,
}

impl Token {
    /// Parses and signature-checks a SAS. The time window, permissions, resource
    /// scope, source address, and protocol are checked later by [`Token::authorize`],
    /// once any stored access policy has been loaded. A user-delegation SAS (`skoid`)
    /// is signed with a key issued by Get User Delegation Key rather than an account key.
    pub(crate) fn verify(
        req: &VerifyRequest<'_>,
        resource: &Resource<'_>,
        keys: &[Vec<u8>],
        delegation: &Keys,
    ) -> Result<Option<Self>> {
        let Some(sas) = Sas::from_query(req.query)? else {
            return Ok(None);
        };
        if !sas.has("sv") {
            return Err(Error::AuthenticationFailed);
        }
        let version = sas.field("sv");
        if version < "2015-04-05" {
            return Err(Error::AuthenticationFailed);
        }
        let delegated = sas.has("skoid") || sas.has("sktid");
        let mut signed_query = Vec::new();
        let (kind, string_to_sign) = if sas.has("ss") && sas.has("srt") {
            if delegated
                || req.principal.is_some()
                || ["sduoid", "skdutid", "srh", "srq"]
                    .iter()
                    .any(|name| sas.has(name))
            {
                return Err(Error::AuthenticationFailed);
            }
            (Kind::Account, account_string(&sas, resource.account))
        } else {
            let snapshot_min_ver = if delegated {
                "2020-02-10"
            } else {
                "2018-11-09"
            };
            let scope = match sas.field("sr") {
                "b" => Scope::Blob,
                "c" => Scope::Container,
                "d" if version >= "2020-02-10" => Scope::Directory,
                "bs" if version >= snapshot_min_ver => Scope::BlobSnapshot,
                "bv" if version >= snapshot_min_ver => Scope::BlobVersion,
                _ if !delegated && version < "2018-11-09" => {
                    if resource.blob.is_some() {
                        Scope::Blob
                    } else {
                        Scope::Container
                    }
                }
                _ => return Err(Error::AuthenticationFailed),
            };
            let container = resource.container.ok_or(Error::ResourceTypeMismatch)?;
            if scope != Scope::Container && resource.blob.is_none() {
                return Err(Error::ResourceTypeMismatch);
            }
            // A snapshot or version SAS is signed over the exact selector it names
            // and refuses requests carrying the wrong selector or both selectors.
            let snapshot = match scope {
                Scope::BlobSnapshot => {
                    if req.query.contains_key("versionid") {
                        return Err(Error::AuthenticationFailed);
                    }
                    req.query
                        .get("snapshot")
                        .map(String::as_str)
                        .ok_or(Error::AuthenticationFailed)?
                }
                Scope::BlobVersion => {
                    if req.query.contains_key("snapshot") {
                        return Err(Error::AuthenticationFailed);
                    }
                    req.query
                        .get("versionid")
                        .map(String::as_str)
                        .ok_or(Error::AuthenticationFailed)?
                }
                _ => "",
            };
            let canonical = match (scope, resource.blob) {
                (Scope::Blob | Scope::BlobSnapshot | Scope::BlobVersion, Some(blob)) => {
                    format!("/blob/{}/{container}/{blob}", resource.account.as_str())
                }
                (Scope::Directory, Some(blob)) => {
                    let directory = signed_directory(blob, sas.field("sdd"))?;
                    format!(
                        "/blob/{}/{container}/{directory}",
                        resource.account.as_str()
                    )
                }
                _ => format!("/blob/{}/{container}", resource.account.as_str()),
            };
            if delegated {
                if sas.has("si") || sas.field("sks") != "b" || sas.field("skv") < "2018-11-09" {
                    return Err(Error::AuthenticationFailed);
                }
                verify_delegated_user(&sas, version, req.principal)?;
                let (srh, srq) = if sas.has("srh") || sas.has("srq") {
                    if version < "2026-04-06" {
                        return Err(Error::AuthenticationFailed);
                    }
                    let bindings = delegation::canonicalize_request_bindings(
                        &sas,
                        req.query,
                        req.raw_query,
                        req.headers,
                    )?;
                    signed_query = bindings.signed_query_names;
                    (bindings.headers, bindings.query)
                } else {
                    (String::new(), String::new())
                };
                (
                    Kind::Service {
                        identifier: None,
                        scope,
                    },
                    delegation::string_to_sign(&sas, &canonical, snapshot, &srh, &srq),
                )
            } else {
                if req.principal.is_some()
                    || ["sduoid", "skdutid", "srh", "srq"]
                        .iter()
                        .any(|name| sas.has(name))
                {
                    return Err(Error::AuthenticationFailed);
                }
                let identifier = sas.has("si").then(|| sas.field("si").to_owned());
                (
                    Kind::Service { identifier, scope },
                    service_string(&sas, &canonical, snapshot),
                )
            }
        };
        let key_window = if delegated {
            let (key, window) = delegation.find(resource.account, &sas)?;
            sas.verify(&[key], &string_to_sign)?;
            Some(window)
        } else {
            sas.verify(keys, &string_to_sign)?;
            None
        };
        let overrides = if matches!(kind, Kind::Service { .. }) {
            let field = |name| sas.has(name).then(|| sas.field(name).to_owned());
            Overrides {
                cache_control: field("rscc"),
                disposition: field("rscd"),
                encoding: field("rsce"),
                language: field("rscl"),
                content_type: field("rsct"),
            }
        } else {
            Overrides::default()
        };
        Ok(Some(Self {
            kind,
            sas,
            overrides,
            key_window,
            signed_query,
            can_overwrite: AtomicBool::new(false),
        }))
    }

    pub(crate) fn identifier(&self) -> Option<&str> {
        match &self.kind {
            Kind::Service { identifier, .. } => identifier.as_deref(),
            Kind::Account => None,
        }
    }

    /// Whether the authorized SAS permissions allow overwriting an existing blob (`w`).
    pub(crate) fn allows_overwrite(&self) -> bool {
        self.can_overwrite.load(Ordering::Relaxed)
    }

    /// Whether `name` is a custom query parameter signed via `srq` (and not a reserved
    /// Azure protocol query parameter) so strict parameter checks allow it through.
    pub(crate) fn is_custom_signed_query(&self, name: &str) -> bool {
        self.signed_query.iter().any(|signed| signed == name)
            && !crate::compat::is_reserved_query(name)
    }

    /// The object id of the user represented by a user-delegation SAS: the bound end user
    /// (`sduoid`) when user-bound, otherwise the delegating user (`skoid`).
    pub(crate) fn delegated_oid(&self) -> Option<&str> {
        self.key_window.map(|_| {
            if self.sas.has("sduoid") {
                self.sas.field("sduoid")
            } else {
                self.sas.field("skoid")
            }
        })
    }

    /// Checks window, permissions, resource scope/type, source address, and protocol.
    pub(crate) fn authorize(
        &self,
        need: &Need,
        policy: Option<&SignedIdentifier>,
        connection: &Connection,
    ) -> Result<()> {
        let (start, expiry, permissions) = match (self.identifier(), policy) {
            (Some(_), None) => return Err(Error::AuthenticationFailed),
            (Some(_), Some(policy)) => {
                let time = |sent: Option<SystemTime>, stored: &Option<String>| match sent {
                    Some(time) => Ok(Some(time)),
                    None => stored.as_deref().map(sas::parse_time).transpose(),
                };
                let permissions = if self.sas.has("sp") {
                    self.sas.field("sp")
                } else {
                    policy.permission.as_deref().unwrap_or_default()
                };
                (
                    time(self.sas.start(), &policy.start)?,
                    time(self.sas.expiry(), &policy.expiry)?,
                    permissions,
                )
            }
            (None, _) => (self.sas.start(), self.sas.expiry(), self.sas.field("sp")),
        };
        if let Err(error) = sas::check_window(start, expiry, connection.now) {
            return Err(match (self.key_window, start, expiry) {
                (Some(_), Some(start), Some(expiry)) => {
                    Error::DelegationSasWindow { start, expiry }
                }
                _ => error,
            });
        }
        if let Some((key_start, key_expiry)) = self.key_window {
            if connection.now >= key_expiry {
                return Err(Error::DelegationKeyExpired {
                    start: key_start,
                    expiry: key_expiry,
                });
            }
            sas::check_window(Some(key_start), Some(key_expiry), connection.now)?;
        }
        let grants =
            |any: &str| any == "*" || any.chars().any(|letter| permissions.contains(letter));
        match &self.kind {
            Kind::Account => {
                if !self.sas.field("ss").contains('b') {
                    return Err(Error::ServiceMismatch);
                }
                let (resource, any) = need.account.ok_or(Error::PermissionMismatch)?;
                if resource != '*' && !self.sas.field("srt").contains(resource) {
                    return Err(Error::ResourceTypeMismatch);
                }
                if !grants(any) {
                    return Err(Error::PermissionMismatch);
                }
            }
            Kind::Service { scope, .. } => {
                if !need.scope.allows(*scope) {
                    return Err(Error::ResourceTypeMismatch);
                }
                let any = need.service.ok_or(Error::ResourceTypeMismatch)?;
                if !grants(any) {
                    return Err(Error::PermissionMismatch);
                }
            }
        }
        self.can_overwrite
            .store(permissions.contains('w'), Ordering::Relaxed);
        self.check_connection(connection)
    }

    fn check_connection(&self, connection: &Connection) -> Result<()> {
        match self.sas.field("spr") {
            "https" if !connection.https => return Err(Error::ProtocolMismatch),
            "" | "https" | "https,http" | "http,https" => (),
            _ => return Err(Error::AuthenticationFailed),
        }
        self.sas.check_ip(connection.client_ip)
    }
}

/// Validates user-bound user-delegation SAS claims (`sduoid`, `skdutid`, `sv >= 2025-07-05`).
fn verify_delegated_user(sas: &Sas, version: &str, principal: Option<&Principal>) -> Result<()> {
    let has_sduoid = sas.has("sduoid");
    let has_skdutid = sas.has("skdutid");
    if !has_sduoid && !has_skdutid {
        return if principal.is_some() {
            Err(Error::AuthenticationFailed)
        } else {
            Ok(())
        };
    }
    if version < "2025-07-05" || !has_sduoid {
        return Err(Error::AuthenticationFailed);
    }
    let principal = principal.ok_or(Error::AuthenticationFailed)?;
    let expected_oid = sas.field("sduoid");
    if !principal
        .oid
        .as_deref()
        .is_some_and(|oid| oid.eq_ignore_ascii_case(expected_oid))
    {
        return Err(Error::AuthenticationFailed);
    }
    let expected_tid = if has_skdutid {
        sas.field("skdutid")
    } else {
        sas.field("sktid")
    };
    if !principal
        .tid
        .as_deref()
        .is_some_and(|tid| tid.eq_ignore_ascii_case(expected_tid))
    {
        return Err(Error::AuthenticationFailed);
    }
    Ok(())
}

/// The directory a directory SAS signs: the first `sdd` components of the requested path.
fn signed_directory(path: &str, depth: &str) -> Result<String> {
    let depth: usize = depth.parse().map_err(|_| Error::AuthenticationFailed)?;
    let parts: Vec<&str> = path.split('/').take(depth).collect();
    if parts.len() < depth {
        return Err(Error::AuthenticationFailed);
    }
    Ok(parts.join("/"))
}

/// Account SAS string-to-sign. Version 2020-12-06 added the encryption scope.
fn account_string(sas: &Sas, account: &AccountName) -> String {
    let mut fields = vec![
        account.as_str(),
        sas.field("sp"),
        sas.field("ss"),
        sas.field("srt"),
        sas.field("st"),
        sas.field("se"),
        sas.field("sip"),
        sas.field("spr"),
        sas.field("sv"),
    ];
    if sas.field("sv") >= "2020-12-06" {
        fields.push(sas.field("ses"));
    }
    let mut text = fields.join("\n");
    text.push('\n');
    text
}

/// Service SAS string-to-sign. Version 2018-11-09 added the resource and
/// snapshot time; 2020-12-06 added the encryption scope.
fn service_string(sas: &Sas, canonical: &str, snapshot: &str) -> String {
    let version = sas.field("sv");
    let mut fields = vec![
        sas.field("sp"),
        sas.field("st"),
        sas.field("se"),
        canonical,
        sas.field("si"),
        sas.field("sip"),
        sas.field("spr"),
        version,
    ];
    if version >= "2018-11-09" {
        fields.push(sas.field("sr"));
        fields.push(snapshot);
    }
    if version >= "2020-12-06" {
        fields.push(sas.field("ses"));
    }
    fields.extend(["rscc", "rscd", "rsce", "rscl", "rsct"].map(|name| sas.field(name)));
    fields.join("\n")
}
