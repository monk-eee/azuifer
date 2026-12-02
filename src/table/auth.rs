//! Table authentication: Shared Key, Shared Key Lite, OAuth Bearer, account SAS,
//! service SAS, and user-delegation SAS (ADR-0011, ADR-0066).

use super::{
    error::{Kind, Result, TableError},
    model::{EntityKey, KeyRange, TableName},
    store::Store,
};
use crate::{
    auth::{Query, check_skew, header, verify_signature},
    config::Service,
    delegation::{self, DelegatedCheck, SignedService},
    domain::AccountName,
    oauth::{self, OAuth, Principal},
    sas::Sas,
};
use axum::http::{HeaderMap, Method};
use std::{net::IpAddr, time::SystemTime};

/// What a request is allowed to do, established once the signature is verified.
#[derive(Debug)]
pub(super) enum Credential {
    SharedKey,
    /// A validated OAuth bearer token.
    Bearer(Principal),
    AccountSas {
        services: String,
        resource_types: String,
        permissions: String,
    },
    ServiceSas {
        table: String,
        permissions: String,
        range: KeyRange,
    },
}

/// An operation's required access, independent of how the caller authenticated.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Access {
    ServiceRead,
    ServiceWrite,
    UserDelegationKey,
    ListTables,
    CreateTable,
    DeleteTable,
    TableAcl,
    EntityRead,
    EntityAdd,
    EntityUpdate,
    EntityUpsert,
    EntityDelete,
}

impl Access {
    fn reads(self) -> bool {
        matches!(
            self,
            Self::ServiceRead | Self::ListTables | Self::EntityRead
        )
    }

    /// The account SAS resource type letters (any one) and permission letters (all of
    /// one alternative) that grant this access.
    fn account_sas(self) -> Option<(&'static str, &'static [&'static str])> {
        Some(match self {
            Self::ServiceRead => ("s", &["r"]),
            Self::ServiceWrite => ("s", &["w"]),
            Self::ListTables => ("sc", &["l"]),
            Self::CreateTable => ("c", &["c", "w"]),
            Self::DeleteTable => ("c", &["d"]),
            Self::EntityRead => ("o", &["r"]),
            Self::EntityAdd => ("o", &["a"]),
            Self::EntityUpdate => ("o", &["u"]),
            Self::EntityUpsert => ("o", &["au"]),
            Self::EntityDelete => ("o", &["d"]),
            Self::TableAcl | Self::UserDelegationKey => return None,
        })
    }

    /// The service SAS permission letters that grant this access, when it can be granted.
    fn service_sas(self) -> Option<&'static str> {
        match self {
            Self::EntityRead => Some("r"),
            Self::EntityAdd => Some("a"),
            Self::EntityUpdate => Some("u"),
            Self::EntityUpsert => Some("au"),
            Self::EntityDelete => Some("d"),
            _ => None,
        }
    }
}

fn denied() -> TableError {
    TableError::new(Kind::AuthorizationFailure)
}

fn has_all(granted: &str, wanted: &str) -> bool {
    wanted.chars().all(|letter| granted.contains(letter))
}

impl Credential {
    pub(super) fn authorize(
        &self,
        access: Access,
        table: Option<&TableName>,
        key: Option<&EntityKey>,
    ) -> Result<()> {
        if access == Access::UserDelegationKey {
            return match self {
                Self::Bearer(principal) => principal
                    .permits_delegation(Service::Table)
                    .then_some(())
                    .ok_or_else(denied),
                _ => Err(TableError::new(Kind::AuthenticationFailed)),
            };
        }
        match self {
            Self::SharedKey => Ok(()),
            Self::Bearer(principal) => principal
                .permits(Service::Table, !access.reads())
                .then_some(())
                .ok_or_else(denied),
            Self::AccountSas {
                services,
                resource_types,
                permissions,
            } => {
                let (types, alternatives) = access.account_sas().ok_or_else(denied)?;
                let allowed = services.contains('t')
                    && types.chars().any(|t| resource_types.contains(t))
                    && alternatives
                        .iter()
                        .any(|letters| has_all(permissions, letters));
                allowed.then_some(()).ok_or_else(denied)
            }
            Self::ServiceSas {
                table: signed,
                permissions,
                range,
            } => {
                let letters = access.service_sas().ok_or_else(denied)?;
                let same_table = table.is_some_and(|table| table.key() == *signed);
                let in_range = key.is_none_or(|key| range.contains(key));
                (same_table && has_all(permissions, letters) && in_range)
                    .then_some(())
                    .ok_or_else(denied)
            }
        }
    }

    /// The entity range a service SAS restricts queries to.
    pub(super) fn range(&self) -> Option<&KeyRange> {
        match self {
            Self::ServiceSas { range, .. } => Some(range),
            _ => None,
        }
    }

    pub(super) fn principal(&self) -> Option<&Principal> {
        match self {
            Self::Bearer(principal) => Some(principal),
            _ => None,
        }
    }
}

/// Everything signature verification reads from the request.
pub(super) struct Presented<'a> {
    pub(super) account: &'a AccountName,
    pub(super) keys: &'a [Vec<u8>],
    pub(super) oauth: &'a OAuth,
    pub(super) delegation: &'a delegation::Keys,
    pub(super) method: &'a Method,
    pub(super) raw_path: &'a str,
    pub(super) query: &'a Query,
    pub(super) headers: &'a HeaderMap,
    pub(super) table: Option<&'a TableName>,
    pub(super) batch: bool,
    pub(super) now: SystemTime,
    /// Whether the listener terminates TLS, so an HTTPS-only SAS can match.
    pub(super) https: bool,
    pub(super) client_ip: Option<IpAddr>,
}

/// Validates an `Authorization: Bearer` header, or returns `None` when the request
/// carries no bearer token for `authenticate` to handle.
pub(super) async fn bearer(oauth: &OAuth, request: &Presented<'_>) -> Result<Option<Credential>> {
    let Some(token) = header(request.headers, "authorization")?.and_then(oauth::bearer) else {
        return Ok(None);
    };
    if request.query.contains_key("sig") {
        return Ok(None);
    }
    let principal = oauth
        .authenticate(
            token,
            &oauth::Request {
                account: request.account.as_str(),
                host: header(request.headers, "host")?,
                now: request.now,
            },
        )
        .await
        .map_err(|_| TableError::new(Kind::InvalidBearer))?;
    Ok(Some(Credential::Bearer(principal)))
}

pub(super) async fn authenticate(store: &Store, request: &Presented<'_>) -> Result<Credential> {
    let authorization = header(request.headers, "authorization")?;
    if request.query.contains_key("sig") {
        if let Some(value) = authorization {
            if !request.query.contains_key("sduoid") || !delegation::is_delegated(request.query) {
                return Err(TableError::new(Kind::AuthenticationFailed));
            }
            let token =
                oauth::bearer(value).ok_or_else(|| TableError::new(Kind::AuthenticationFailed))?;
            let principal = request
                .oauth
                .authenticate(
                    token,
                    &oauth::Request {
                        account: request.account.as_str(),
                        host: header(request.headers, "host")?,
                        now: request.now,
                    },
                )
                .await
                .map_err(|_| TableError::new(Kind::AuthenticationFailed))?;
            return delegated_sas(request, Some(&principal));
        }
        return sas(store, request).await;
    }
    let authorization = authorization.ok_or_else(|| TableError::new(Kind::AuthenticationFailed))?;
    let (scheme, credentials) = authorization
        .split_once(' ')
        .ok_or_else(|| TableError::new(Kind::AuthenticationFailed))?;
    match scheme {
        "SharedKey" | "SharedKeyLite" => {
            shared_key(request, scheme == "SharedKeyLite", credentials)
        }
        "Bearer" => Err(TableError::new(Kind::InvalidBearer)),
        _ => Err(TableError::new(Kind::AuthenticationFailed)),
    }
}

fn shared_key(request: &Presented<'_>, lite: bool, credentials: &str) -> Result<Credential> {
    let failed = || TableError::new(Kind::AuthenticationFailed);
    let (name, signature) = credentials.split_once(':').ok_or_else(failed)?;
    if name != request.account.as_str() {
        return Err(failed());
    }
    let date = header(request.headers, "x-ms-date")?
        .or(header(request.headers, "date")?)
        .ok_or_else(failed)?;
    check_skew(date, request.now)?;
    let comp = request.query.get("comp").map(String::as_str);
    let md5 = header(request.headers, "content-md5")?.unwrap_or_default();
    let content_type = header(request.headers, "content-type")?.unwrap_or_default();
    // Secondary-location requests are signed with the primary path (the account name
    // never carries `-secondary` in a signature), so accept either form.
    let primary = request.raw_path.replacen("-secondary", "", 1);
    let nested =
        request
            .raw_path
            .replacen(&format!("{}-secondary/", request.account.as_str()), "", 1);
    let mut result = Err(failed());
    for path in [request.raw_path, primary.as_str(), nested.as_str()] {
        let message = if lite {
            shared_key_lite_string_to_sign(date, request.account.as_str(), path, comp)
        } else {
            shared_key_string_to_sign(
                request.method.as_str(),
                md5,
                content_type,
                date,
                request.account.as_str(),
                path,
                comp,
            )
        };
        result = verify_signature(request.keys, &message, signature).map_err(TableError::from);
        if result.is_ok() {
            break;
        }
    }
    result?;
    Ok(Credential::SharedKey)
}

fn resource(account: &str, raw_path: &str, comp: Option<&str>) -> String {
    let mut text = format!("/{account}{raw_path}");
    if let Some(comp) = comp {
        text.push_str("?comp=");
        text.push_str(comp);
    }
    text
}

/// Shared Key for the Table service: only `comp` is signed from the query, and `Date`
/// carries the `x-ms-date` value when that header is used.
pub(super) fn shared_key_string_to_sign(
    method: &str,
    content_md5: &str,
    content_type: &str,
    date: &str,
    account: &str,
    raw_path: &str,
    comp: Option<&str>,
) -> String {
    format!(
        "{method}\n{content_md5}\n{content_type}\n{date}\n{}",
        resource(account, raw_path, comp)
    )
}

pub(super) fn shared_key_lite_string_to_sign(
    date: &str,
    account: &str,
    raw_path: &str,
    comp: Option<&str>,
) -> String {
    format!("{date}\n{}", resource(account, raw_path, comp))
}

fn field<'a>(query: &'a Query, name: &str) -> &'a str {
    query.get(name).map_or("", String::as_str)
}

/// Account SAS string-to-sign for service versions 2015-04-05 and later.
pub(super) fn account_sas_string_to_sign(account: &str, query: &Query) -> String {
    let mut text = format!(
        "{account}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        field(query, "sp"),
        field(query, "ss"),
        field(query, "srt"),
        field(query, "st"),
        field(query, "se"),
        field(query, "sip"),
        field(query, "spr"),
        field(query, "sv"),
    );
    if field(query, "sv") >= "2020-12-06" {
        text.push_str(field(query, "ses"));
        text.push('\n');
    }
    text
}

/// Service SAS string-to-sign for a table. The resource names the lower-cased table.
pub(super) fn service_sas_string_to_sign(account: &str, table_key: &str, query: &Query) -> String {
    let version = field(query, "sv");
    let canonical = if version >= "2015-02-21" {
        format!("/table/{account}/{table_key}")
    } else {
        format!("/{account}/{table_key}")
    };
    let mut parts = vec![
        field(query, "sp"),
        field(query, "st"),
        field(query, "se"),
        &canonical,
        field(query, "si"),
    ];
    if version >= "2015-04-05" {
        parts.extend([field(query, "sip"), field(query, "spr")]);
    }
    parts.extend([
        version,
        field(query, "spk"),
        field(query, "srk"),
        field(query, "epk"),
        field(query, "erk"),
    ]);
    parts.join("\n")
}

async fn sas(store: &Store, request: &Presented<'_>) -> Result<Credential> {
    let failed = || TableError::new(Kind::AuthenticationFailed);
    let query = request.query;
    if query.get("restype").map(String::as_str) == Some("service")
        && query.get("comp").map(String::as_str) == Some("userdelegationkey")
    {
        return Err(failed());
    }
    if delegation::is_delegated(query) {
        return delegated_sas(request, None);
    }
    if query.contains_key("sduoid") || query.contains_key("skdutid") {
        return Err(failed());
    }
    if field(query, "sv").is_empty() || (field(query, "spr") == "https" && !request.https) {
        return Err(failed());
    }
    if query.contains_key("ss") {
        return account_sas(request);
    }
    let table = request.table.ok_or_else(denied)?;
    if !field(query, "tn").eq_ignore_ascii_case(table.as_str()) {
        return Err(denied());
    }
    let mut effective = query.clone();
    if let Some(identifier) = query.get("si") {
        let policies = store
            .table_acl(request.account.clone(), table.clone())
            .await
            .map_err(|_| failed())?;
        let policy = policies
            .iter()
            .find(|policy| policy.id == *identifier)
            .ok_or_else(failed)?;
        for (name, value) in [
            ("sp", &policy.permission),
            ("st", &policy.start),
            ("se", &policy.expiry),
        ] {
            match (query.get(name), value) {
                (None, Some(value)) => {
                    effective.insert(name.to_owned(), value.clone());
                }
                (Some(_), _) => return Err(failed()),
                (None, None) => {}
            }
        }
    }
    let token = Sas::from_query(&effective)?.ok_or_else(failed)?;
    token.check_window(request.now)?;
    let message = service_sas_string_to_sign(request.account.as_str(), &table.key(), query);
    token.verify(request.keys, &message)?;
    token.check_ip(request.client_ip)?;
    Ok(Credential::ServiceSas {
        table: table.key(),
        permissions: effective.get("sp").cloned().unwrap_or_default(),
        range: key_range(query)?,
    })
}

fn delegated_sas(request: &Presented<'_>, principal: Option<&Principal>) -> Result<Credential> {
    let failed = || TableError::new(Kind::AuthenticationFailed);
    let query = request.query;
    if query.get("restype").map(String::as_str) == Some("service")
        && query.get("comp").map(String::as_str) == Some("userdelegationkey")
    {
        return Err(failed());
    }
    let token = Sas::from_query(query)?.ok_or_else(failed)?;
    if !token.field("sks").is_empty() && token.field("sks") != SignedService::Table.code() {
        return Err(failed());
    }
    let signed_table = match request.table {
        Some(table) => {
            if !field(query, "tn").eq_ignore_ascii_case(table.as_str()) {
                return Err(denied());
            }
            table.key()
        }
        None if request.batch => TableName::parse(field(query, "tn"))
            .map_err(|_| denied())?
            .key(),
        None => return Err(denied()),
    };
    let canonical = format!("/table/{}/{signed_table}", request.account.as_str());
    delegation::verify_delegated_sas(
        request.delegation,
        &token,
        &DelegatedCheck {
            account: request.account,
            service: SignedService::Table,
            canonical: &canonical,
            principal,
            now: request.now,
            https: request.https,
            client_ip: request.client_ip,
        },
    )?;
    Ok(Credential::ServiceSas {
        table: signed_table,
        permissions: token.field("sp").to_owned(),
        range: key_range(query)?,
    })
}

fn key_range(query: &Query) -> Result<KeyRange> {
    let failed = || TableError::new(Kind::AuthenticationFailed);
    let boundary = |partition: &str, row: &str| -> Result<Option<(String, Option<String>)>> {
        match (field(query, partition), field(query, row)) {
            ("", "") => Ok(None),
            ("", _) => Err(failed()),
            (partition, "") => Ok(Some((partition.to_owned(), None))),
            (partition, row) => Ok(Some((partition.to_owned(), Some(row.to_owned())))),
        }
    };
    Ok(KeyRange {
        lower: boundary("spk", "srk")?,
        upper: boundary("epk", "erk")?,
    })
}

fn account_sas(request: &Presented<'_>) -> Result<Credential> {
    let token = Sas::from_query(request.query)?
        .ok_or_else(|| TableError::new(Kind::AuthenticationFailed))?;
    token.check_window(request.now)?;
    let message = account_sas_string_to_sign(request.account.as_str(), request.query);
    token.verify(request.keys, &message)?;
    token.check_ip(request.client_ip)?;
    Ok(Credential::AccountSas {
        services: token.field("ss").to_owned(),
        resource_types: token.field("srt").to_owned(),
        permissions: token.field("sp").to_owned(),
    })
}

#[cfg(test)]
mod tests;
