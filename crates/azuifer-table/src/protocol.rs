//! Maps a Table HTTP request to a typed operation (parse and validate once at the edge).

use super::{
    auth::Access,
    batch::{self, Batch},
    edm::{self, Metadata, Select},
    error::{Kind, OdataErrorFormat, Result, TableError},
    filter::{self, Expr},
    model::{EntityKey, KeyValue, Precondition, Properties, TableName},
    service::{self, AccessPolicy},
    store::{WriteKind, WriteOp},
    transport,
};
use axum::http::{HeaderMap, Method, request::Parts};
use azuifer_core::auth::{Query, header};
use azuifer_core::compat::{self, Relax};
use azuifer_core::{address, domain::AccountName};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use std::collections::BTreeMap;

mod negotiation;

pub(super) use negotiation::explicit_json_level;
use negotiation::{format, require_json};

const MAX_QUERY_BYTES: usize = 32 * 1024;
const MAX_PAGE: usize = 1000;

/// The resource a request path addresses, after the account segment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Target {
    Service,
    Tables,
    TableItem(String),
    Batch,
    Table(TableName),
    Entities(TableName),
    Entity(TableName, EntityKey),
}

impl Target {
    /// The table a request addresses, which service SAS tokens are scoped to.
    pub(super) fn table(&self) -> Option<&TableName> {
        match self {
            Self::Table(table) | Self::Entities(table) | Self::Entity(table, _) => Some(table),
            _ => None,
        }
    }
}

/// Response shape negotiated from the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Format {
    pub(super) level: Metadata,
    pub(super) return_content: bool,
}

pub(super) struct TableQuery {
    pub(super) filter: Option<Expr>,
    pub(super) top: usize,
    pub(super) after: Option<String>,
}

pub(super) struct EntityQuery {
    pub(super) filter: Option<Expr>,
    pub(super) select: Option<Select>,
    pub(super) top: usize,
    pub(super) start: Option<(String, String)>,
}

pub(super) enum Operation {
    GetServiceProperties,
    SetServiceProperties(BTreeMap<String, String>),
    GetServiceStats,
    GetUserDelegationKey(Vec<u8>),
    QueryTables(TableQuery),
    GetTable(TableName),
    CreateTable(TableName),
    DeleteTable(TableName),
    GetAcl(TableName),
    SetAcl(TableName, Vec<AccessPolicy>),
    QueryEntities(TableName, EntityQuery),
    GetEntity(TableName, EntityKey, Option<Select>),
    Write(TableName, WriteOp),
    Batch(Batch),
}

pub(super) struct Request {
    pub(super) operation: Operation,
    pub(super) format: Format,
}

impl Operation {
    /// Calls `check` with each access the operation needs, stopping at the first refusal.
    pub(super) fn check_access(
        &self,
        check: &mut impl FnMut(Access, Option<&TableName>, Option<&EntityKey>) -> Result<()>,
    ) -> Result<()> {
        match self {
            Self::GetServiceProperties | Self::GetServiceStats => {
                check(Access::ServiceRead, None, None)
            }
            Self::SetServiceProperties(_) => check(Access::ServiceWrite, None, None),
            Self::GetUserDelegationKey(_) => check(Access::UserDelegationKey, None, None),
            Self::QueryTables(_) | Self::GetTable(_) => check(Access::ListTables, None, None),
            Self::CreateTable(_) => check(Access::CreateTable, None, None),
            Self::DeleteTable(_) => check(Access::DeleteTable, None, None),
            Self::GetAcl(table) | Self::SetAcl(table, _) => {
                check(Access::TableAcl, Some(table), None)
            }
            Self::QueryEntities(table, _) => check(Access::EntityRead, Some(table), None),
            Self::GetEntity(table, key, _) => check(Access::EntityRead, Some(table), Some(key)),
            Self::Write(table, op) => {
                let access = match (&op.kind, &op.condition) {
                    (WriteKind::Insert, _) => Access::EntityAdd,
                    (WriteKind::Delete, _) => Access::EntityDelete,
                    (_, Precondition::None) => Access::EntityUpsert,
                    _ => Access::EntityUpdate,
                };
                check(access, Some(table), Some(&op.key))
            }
            Self::Batch(batch) => {
                for sub in &batch.requests {
                    sub.request.operation.check_access(check)?;
                }
                Ok(())
            }
        }
    }
}

fn decode(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let malformed = bytes.iter().enumerate().any(|(at, byte)| {
        *byte == b'%'
            && !bytes
                .get(at + 1..at + 3)
                .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    });
    if malformed {
        return None;
    }
    percent_decode_str(value)
        .decode_utf8()
        .ok()
        .map(|text| text.into_owned())
}

/// Parses the query string; names are case-folded, duplicates are refused.
pub(super) fn parse_query(query: Option<&str>) -> Result<Query> {
    let mut result = Query::new();
    let invalid = || TableError::new(Kind::InvalidQueryParameterValue);
    for pair in query
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        if query.is_some_and(|query| query.len() > MAX_QUERY_BYTES) {
            return Err(invalid());
        }
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decode(&name.replace('+', " "))
            .ok_or_else(invalid)?
            .to_ascii_lowercase();
        let value = decode(&value.replace('+', " ")).ok_or_else(invalid)?;
        if result.insert(name, value).is_some() {
            return Err(invalid());
        }
    }
    Ok(result)
}

/// The request path in path-style form, and whether the request used host-style
/// addressing. `{account}[-secondary].table.{domain}` supplies the account segment
/// unless `allow_host_style` is `false` (Azurite `--disableProductStyleUrl`).
pub(super) fn logical_path(parts: &Parts, allow_host_style: bool) -> (String, bool) {
    let label = allow_host_style
        .then(|| address::host_label("table", address::request_host(parts)))
        .flatten()
        .filter(|label| {
            AccountName::parse(label.strip_suffix("-secondary").unwrap_or(label)).is_ok()
        });
    match label {
        Some(label) => (format!("/{label}{}", parts.uri.path()), true),
        None => (parts.uri.path().to_owned(), false),
    }
}

/// Splits a `/account/...` path into the account and the addressed resource. A
/// `-secondary` account suffix selects the read-only secondary location.
pub(super) fn parse_path(path: &str) -> Result<(AccountName, bool, Target)> {
    let Some((account, remainder)) = transport::split_account(path) else {
        // An empty account segment is a bad name; every other unmatched shape is bad input.
        if path
            .strip_prefix('/')
            .and_then(|rest| rest.split('/').next())
            == Some("")
        {
            AccountName::parse("")?;
        }
        return Err(TableError::new(Kind::InvalidInput));
    };
    let (account, secondary) = account
        .strip_suffix("-secondary")
        .map_or((account, false), |primary| (primary, true));
    let account = AccountName::parse(account)?;
    // Some SDKs build the secondary URL as `/<account>-secondary/<account>/...`.
    let remainder = match remainder.strip_prefix(account.as_str()) {
        Some(tail) if secondary && (tail.is_empty() || tail.starts_with('/')) => {
            tail.trim_start_matches('/')
        }
        _ => remainder,
    };
    Ok((account, secondary, parse_target(remainder)?))
}

/// Parses the resource part of a path, such as `Tables`, `t()`, or `t(PartitionKey='a',RowKey='b')`.
pub(super) fn parse_target(remainder: &str) -> Result<Target> {
    let segment = remainder.strip_suffix('/').unwrap_or(remainder);
    if segment.is_empty() {
        return Ok(Target::Service);
    }
    if segment.contains('/') {
        return Err(TableError::new(Kind::InvalidInput));
    }
    let segment = decode(segment).ok_or_else(|| TableError::new(Kind::InvalidInput))?;
    if segment == "$batch" {
        return Ok(Target::Batch);
    }
    if segment.eq_ignore_ascii_case("Tables") {
        return Ok(Target::Tables);
    }
    let Some((name, tail)) = segment.split_once('(') else {
        return Ok(Target::Table(TableName::parse(&segment)?));
    };
    let inner = tail
        .strip_suffix(')')
        .ok_or_else(|| TableError::new(Kind::InvalidInput))?;
    if name.eq_ignore_ascii_case("Tables") {
        let table = inner
            .strip_prefix('\'')
            .and_then(|text| text.strip_suffix('\''))
            .ok_or_else(|| TableError::new(Kind::InvalidInput))?;
        return Ok(Target::TableItem(table.replace("''", "'")));
    }
    let table = TableName::parse(name)?;
    if inner.is_empty() {
        return Ok(Target::Entities(table));
    }
    Ok(Target::Entity(table, parse_key_spec(inner)?))
}

fn quoted(text: &str) -> Option<(String, &str)> {
    let mut chars = text.strip_prefix('\'')?.char_indices().peekable();
    let mut value = String::new();
    while let Some((at, c)) = chars.next() {
        if c != '\'' {
            value.push(c);
        } else if chars.peek().is_some_and(|(_, next)| *next == '\'') {
            value.push('\'');
            chars.next();
        } else {
            return Some((value, text.get(at + 2..)?));
        }
    }
    None
}

fn parse_key_spec(inner: &str) -> Result<EntityKey> {
    let invalid = || TableError::new(Kind::InvalidInput);
    let rest = inner.strip_prefix("PartitionKey=").ok_or_else(invalid)?;
    let (partition, rest) = quoted(rest).ok_or_else(invalid)?;
    let rest = rest.trim_start().strip_prefix(',').ok_or_else(invalid)?;
    let rest = rest
        .trim_start()
        .strip_prefix("RowKey=")
        .ok_or_else(invalid)?;
    let (row, rest) = quoted(rest).ok_or_else(invalid)?;
    if !rest.trim().is_empty() {
        return Err(invalid());
    }
    Ok(EntityKey {
        partition: KeyValue::parse(&partition)?,
        row: KeyValue::parse(&row)?,
    })
}

/// The effective method, honouring `X-HTTP-Method` on POST.
pub(super) fn effective_method(method: &Method, headers: &HeaderMap) -> Result<Method> {
    let mut values = headers.get_all("x-http-method").iter();
    let Some(first) = values.next() else {
        return Ok(method.clone());
    };
    if values.next().is_some() || *method != Method::POST {
        return Err(TableError::new(Kind::InvalidInput));
    }
    match first
        .to_str()
        .map_err(|_| TableError::new(Kind::InvalidInput))?
        .to_ascii_uppercase()
        .as_str()
    {
        "MERGE" => {
            Ok(Method::from_bytes(b"MERGE").map_err(|_| TableError::new(Kind::InvalidInput))?)
        }
        "PATCH" => Ok(Method::PATCH),
        "PUT" => Ok(Method::PUT),
        "DELETE" => Ok(Method::DELETE),
        _ => Err(TableError::new(Kind::InvalidInput)),
    }
}

/// Continuation tokens look like Azure's `1!<length>!<base64>` and are opaque to clients.
pub(super) fn encode_token(value: &str) -> String {
    let encoded = URL_SAFE_NO_PAD.encode(value);
    format!("1!{}!{encoded}", encoded.len())
}

fn decode_token(token: &str) -> Result<String> {
    let invalid = || TableError::new(Kind::InvalidQueryParameterValue);
    let mut parts = token.splitn(3, '!');
    let (version, length, encoded) = (parts.next(), parts.next(), parts.next());
    let (Some("1"), Some(length), Some(encoded)) = (version, length, encoded) else {
        return Err(invalid());
    };
    if length.parse::<usize>() != Ok(encoded.len()) {
        return Err(invalid());
    }
    let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| invalid())?;
    String::from_utf8(bytes).map_err(|_| invalid())
}

fn top(query: &Query) -> Result<usize> {
    let Some(value) = query.get("$top") else {
        return Ok(MAX_PAGE);
    };
    match value.parse::<i64>() {
        Ok(top) if top >= 1 => Ok(usize::try_from(top).map_or(MAX_PAGE, |top| top.min(MAX_PAGE))),
        _ => Err(TableError::with(
            Kind::OutOfRangeInput,
            format!("The '$top' parameter of value '{value}' is out of range."),
        )),
    }
}

fn reject_unsupported_options(query: &Query) -> Result<()> {
    if [
        "$orderby",
        "$skip",
        "$expand",
        "$inlinecount",
        "$skiptoken",
        "$count",
        "$search",
    ]
    .iter()
    .any(|name| query.contains_key(*name))
    {
        return Err(TableError::new(Kind::NotImplemented));
    }
    Ok(())
}

fn parse_filter(query: &Query, level: Metadata) -> Result<Option<Expr>> {
    query
        .get("$filter")
        .map(|text| {
            filter::parse(text)
                .map_err(|error| error.with_odata_format(OdataErrorFormat::Json(level)))
        })
        .transpose()
}

fn precondition(headers: &HeaderMap) -> Result<Precondition> {
    Precondition::parse(
        header(headers, "if-match")?,
        header(headers, "if-none-match")?,
    )
}

fn check(
    query: &Query,
    headers: &HeaderMap,
    allowed_query: &[&str],
    allowed_headers: &[&[&str]],
    allow_sas: bool,
    relax: &Relax<'_>,
) -> Result<()> {
    let is_sas = allow_sas && query.contains_key("sig");
    let query_keys = query
        .keys()
        .map(String::as_str)
        .filter(|key| !(is_sas && compat::is_table_sas_param(key)));
    if compat::check(
        query_keys,
        headers,
        allowed_query,
        allowed_headers,
        &[],
        false,
        relax,
    ) {
        Ok(())
    } else {
        Err(TableError::new(Kind::NotImplemented))
    }
}

/// Builds the typed request from an already routed method and target.
pub(super) fn build(
    method: &Method,
    target: Target,
    query: &Query,
    headers: &HeaderMap,
    body: &[u8],
    allow_sas: bool,
    relax: &Relax<'_>,
) -> Result<Request> {
    let comp = query.get("comp").map(String::as_str);
    // Service properties and ACLs are XML documents; JSON negotiation does not apply.
    let format = if matches!(target, Target::Service) || comp == Some("acl") {
        Format {
            level: Metadata::Minimal,
            return_content: true,
        }
    } else {
        format(headers, query)?
    };
    let not_allowed = || TableError::new(Kind::MethodNotAllowed);
    let merge = method.as_str() == "MERGE" || *method == Method::PATCH;
    let operation = match target {
        Target::Service => match (method, query.get("restype").map(String::as_str), comp) {
            (&Method::GET, Some("service"), Some("properties")) => {
                check(query, headers, &["restype", "comp"], &[], allow_sas, relax)?;
                Operation::GetServiceProperties
            }
            (&Method::GET, Some("service"), Some("stats")) => {
                check(query, headers, &["restype", "comp"], &[], allow_sas, relax)?;
                Operation::GetServiceStats
            }
            (&Method::PUT, Some("service"), Some("properties")) => {
                check(query, headers, &["restype", "comp"], &[], allow_sas, relax)?;
                Operation::SetServiceProperties(service::parse_properties(body)?)
            }
            (&Method::POST, Some("service"), Some("userdelegationkey")) => {
                check(query, headers, &["restype", "comp"], &[], allow_sas, relax)?;
                Operation::GetUserDelegationKey(body.to_vec())
            }
            (_, Some("service"), Some("userdelegationkey")) => return Err(not_allowed()),
            (&Method::GET | &Method::PUT, _, _) => {
                return Err(TableError::new(Kind::InvalidQueryParameterValue));
            }
            _ => return Err(not_allowed()),
        },
        Target::Tables => match *method {
            Method::GET => {
                reject_unsupported_options(query)?;
                check(
                    query,
                    headers,
                    &["$filter", "$top", "$format", "nexttablename"],
                    &[],
                    allow_sas,
                    relax,
                )?;
                Operation::QueryTables(TableQuery {
                    filter: parse_filter(query, format.level)?,
                    top: top(query)?,
                    after: query.get("nexttablename").cloned(),
                })
            }
            Method::POST => {
                check(query, headers, &["$format"], &[], allow_sas, relax)?;
                require_json(headers, format.level)?;
                Operation::CreateTable(edm::parse_table_name(body)?)
            }
            _ => return Err(not_allowed()),
        },
        Target::TableItem(name) => {
            let table = TableName::parse(&name)?;
            match *method {
                Method::GET => {
                    check(query, headers, &["$format"], &[], allow_sas, relax)?;
                    Operation::GetTable(table)
                }
                Method::DELETE => {
                    check(query, headers, &["$format"], &[], allow_sas, relax)?;
                    Operation::DeleteTable(table)
                }
                _ => return Err(not_allowed()),
            }
        }
        Target::Batch => return Err(not_allowed()),
        Target::Table(table) => match (method, comp) {
            (&Method::GET, Some("acl")) => {
                check(query, headers, &["comp"], &[], allow_sas, relax)?;
                Operation::GetAcl(table)
            }
            (&Method::PUT, Some("acl")) => {
                check(query, headers, &["comp"], &[], allow_sas, relax)?;
                Operation::SetAcl(table, service::parse_acl(body)?)
            }
            (&Method::POST, None) => {
                check(query, headers, &["$format"], &[], allow_sas, relax)?;
                require_json(headers, format.level)?;
                Operation::Write(table, insert_entity(body)?)
            }
            _ => return Err(not_allowed()),
        },
        Target::Entities(table) => match *method {
            Method::GET => {
                reject_unsupported_options(query)?;
                check(
                    query,
                    headers,
                    &[
                        "$filter",
                        "$select",
                        "$top",
                        "$format",
                        "nextpartitionkey",
                        "nextrowkey",
                    ],
                    &[],
                    allow_sas,
                    relax,
                )?;
                let start = query.get("nextpartitionkey").map(|partition| {
                    let row = query
                        .get("nextrowkey")
                        .map_or(Ok(String::new()), |row| decode_token(row));
                    Ok::<_, TableError>((decode_token(partition)?, row?))
                });
                Operation::QueryEntities(
                    table,
                    EntityQuery {
                        filter: parse_filter(query, format.level)?,
                        select: query
                            .get("$select")
                            .map(|s| Select::parse(s))
                            .transpose()?
                            .flatten(),
                        top: top(query)?,
                        start: start.transpose()?,
                    },
                )
            }
            _ => return Err(not_allowed()),
        },
        Target::Entity(table, key) => match method.as_str() {
            "GET" => {
                check(
                    query,
                    headers,
                    &["$select", "$format"],
                    &[],
                    allow_sas,
                    relax,
                )?;
                Operation::GetEntity(
                    table,
                    key,
                    query
                        .get("$select")
                        .map(|s| Select::parse(s))
                        .transpose()?
                        .flatten(),
                )
            }
            "DELETE" => {
                check(
                    query,
                    headers,
                    &["$format"],
                    &[&["if-match", "if-none-match"]],
                    allow_sas,
                    relax,
                )?;
                let condition = precondition(headers)?;
                if condition == Precondition::None {
                    return Err(TableError::with(
                        Kind::InvalidInput,
                        "The If-Match header is required for delete operations.",
                    ));
                }
                write(table, WriteKind::Delete, key, Properties::new(), condition)
            }
            "PUT" | "MERGE" | "PATCH" => {
                check(
                    query,
                    headers,
                    &["$format"],
                    &[&["if-match", "if-none-match"]],
                    allow_sas,
                    relax,
                )?;
                require_json(headers, format.level)?;
                let condition = precondition(headers)?;
                let entity = edm::parse_entity(body)?;
                let mismatch = entity
                    .partition
                    .as_ref()
                    .is_some_and(|p| *p != key.partition)
                    || entity.row.as_ref().is_some_and(|r| *r != key.row);
                if mismatch {
                    return Err(TableError::with(
                        Kind::InvalidInput,
                        "The values provided for PartitionKey and RowKey do not match the request URI.",
                    ));
                }
                let kind = if merge {
                    WriteKind::Merge
                } else {
                    WriteKind::Replace
                };
                write(table, kind, key, entity.properties, condition)
            }
            _ => return Err(not_allowed()),
        },
    };
    Ok(Request { operation, format })
}

pub(super) fn insert_entity(body: &[u8]) -> Result<WriteOp> {
    let entity = edm::parse_entity(body)?;
    let (Some(partition), Some(row)) = (entity.partition, entity.row) else {
        return Err(TableError::new(Kind::PropertiesNeedValue));
    };
    Ok(WriteOp {
        kind: WriteKind::Insert,
        key: EntityKey { partition, row },
        properties: entity.properties,
        condition: Precondition::None,
    })
}

fn write(
    table: TableName,
    kind: WriteKind,
    key: EntityKey,
    properties: Properties,
    condition: Precondition,
) -> Operation {
    Operation::Write(
        table,
        WriteOp {
            kind,
            key,
            properties,
            condition,
        },
    )
}

/// The batch operation, whose members are parsed by the `batch` module.
pub(super) fn build_batch(
    query: &Query,
    headers: &HeaderMap,
    body: &[u8],
    account: &str,
    relax: &Relax<'_>,
) -> std::result::Result<Request, batch::BatchError> {
    check(query, headers, &[], &[], true, relax)?;
    let format = format(headers, &Query::new())?;
    let content_type = header(headers, "content-type")
        .map_err(TableError::from)?
        .unwrap_or_default();
    Ok(Request {
        operation: Operation::Batch(batch::parse(content_type, body, account, relax)?),
        format,
    })
}

#[cfg(test)]
mod tests;
