//! Contract cassettes for Azure Files (FileREST) and for Blob journeys: Bearer data-plane journeys projected into a
//! typed form (ADR-0057, recording plan rows F-04 .. F-34).
//!
//! A cassette keeps, per exchange, the status, the Azure error code and message text, headers
//! as `missing`, `present` or an exact value for a small allow-list of non-sensitive
//! enumerations, and a typed body. No URL, share or account name, ETag, ID, timestamp,
//! credential or raw body is ever written.

use super::{
    MAX_CASSETTE_BYTES, Service,
    cassette::{ApiVersion, Header, Source, error_message, flat_xml},
    finish_cleanup, read_bounded, send, with_local_service_env,
};
use anyhow::{Context as _, Result, ensure};
use quick_xml::{Reader, events::Event};
use reqwest::{
    Url,
    blocking::{Client, RequestBuilder},
    header::HeaderMap,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs::File, path::Path};
use uuid::Uuid;

mod blob;
mod blob_config;
mod delegated;
mod dfs_deletes;
mod dfs_encryption;
mod files_cross;
mod files_keys;
mod files_more;
mod files_names_cors;
mod files_nfs;
mod files_sas_copy;
mod files_smb;
mod journeys;
mod key_sas_blob;
mod probe;
mod queue_keys;
mod table_keys;

use probe::{BASELINE, Store};

/// Response headers whose exact value may be kept: fixed enumerations and numbers.
const EXACT: &[&str] = &[
    "accept-ranges",
    "content-length",
    "content-type",
    "x-ms-content-length",
    "x-ms-blob-committed-block-count",
    "x-ms-blob-sealed",
    "x-ms-blob-public-access",
    "x-ms-default-encryption-scope",
    "x-ms-deny-encryption-scope-override",
    "x-ms-encryption-scope",
    "x-ms-encryption-key-sha256",
    "x-ms-blob-type",
    "x-ms-copy-status",
    "x-ms-copy-source-status-code",
    "x-ms-copy-source-error-code",
    "x-ms-file-attributes",
    "x-ms-file-file-type",
    "x-ms-link-count",
    "x-ms-link-text",
    "x-ms-mode",
    "x-ms-owner",
    "x-ms-group",
    "x-ms-lease-duration",
    "x-ms-lease-state",
    "x-ms-lease-status",
    "x-ms-request-server-encrypted",
    "x-ms-resource-type",
    "x-ms-share-quota",
    "x-ms-enabled-protocols",
    "x-ms-root-squash",
    "x-ms-access-tier",
    "x-ms-server-encrypted",
    "x-ms-type",
    "x-ms-version",
    "access-control-allow-origin",
    "access-control-allow-methods",
    "access-control-allow-headers",
    "access-control-max-age",
    "access-control-expose-headers",
    "access-control-allow-credentials",
    "vary",
];
/// Error-body elements whose text may be kept: the synthetic input Azure echoes back.
const ECHOED: &[&str] = &[
    "HeaderName",
    "HeaderValue",
    "QueryParameterName",
    "QueryParameterValue",
];
/// List and range elements whose text may be kept: synthetic names, sizes and bounds.
const LEAVES: &[&str] = &[
    "Name",
    "Content-Length",
    "MaxResults",
    "Prefix",
    "Start",
    "End",
    "Key",
    "Value",
    "TagValue",
    "Where",
    "DefaultEncryptionScope",
    "Quota",
    "EnabledProtocols",
    "RootSquash",
    "DenyEncryptionScopeOverride",
    "EncryptionScope",
    "CustomerProvidedKeySha256",
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Case {
    Directories,
    Files,
    Metadata,
    Listing,
    Intent,
    ManagementApis,
    Leases,
    Permissions,
    Copies,
    TrailingDots,
    RangeAllocation,
    ManagementVersions,
    BlobSealedCopy,
    BlobTags,
    BlobSourceChecksums,
    BlobQuerySql,
    BlobPublicAccess,
    BlobEncryption,
    FilesSharedKeyIntent,
    FilesShareAcl,
    QueueAclAndSas,
    TableAclAndSas,
    DfsPathSoftDelete,
    DfsPathDelete,
    DfsPathExpiry,
    DfsPathEncryption,
    FilesNfsLinks,
    FilesNfsSymlinkDefaults,
    FilesNfsMissingParent,
    FilesNfsListLink,
    FilesNfsRecreateLinked,
    FilesNfsShareProperties,
    FilesNfsHeaderModels,
    FilesNfsCopyPosix,
    FilesNfsProtocolGate,
    FilesNfsVersionGate,
    FilesNfsLinkOperations,
    QueueDelegation,
    TableDelegation,
    FilesDelegation,
    BlobCreateOnlySas,
    TableKeyOrder,
    FilesShareLifecycle,
    FilesCopySourceSas,
    FilesRangeChecksums,
    FilesServiceProperties,
    FilesCopyTamperedSas,
    FilesBinaryPermissions,
    FilesBinaryPermissionHeaders,
    FilesRangeCrc64Errors,
    FilesCrossAccountCopy,
    FilesSnapshotCopies,
    FilesEncodedNames,
    FilesServiceCors,
    FilesTrailingDotHeaders,
}

impl Case {
    pub(super) fn service(self) -> Service {
        match self {
            Self::QueueAclAndSas | Self::QueueDelegation => Service::Queue,
            Self::TableAclAndSas | Self::TableDelegation | Self::TableKeyOrder => Service::Table,
            Self::BlobCreateOnlySas => Service::Blob,
            Self::DfsPathSoftDelete
            | Self::DfsPathDelete
            | Self::DfsPathExpiry
            | Self::DfsPathEncryption => Service::Blob,
            Self::BlobSealedCopy
            | Self::BlobTags
            | Self::BlobSourceChecksums
            | Self::BlobQuerySql
            | Self::BlobPublicAccess
            | Self::BlobEncryption => Service::Blob,
            _ => Service::File,
        }
    }

    fn is_nfs(self) -> bool {
        matches!(
            self,
            Self::FilesNfsLinks
                | Self::FilesNfsSymlinkDefaults
                | Self::FilesNfsMissingParent
                | Self::FilesNfsListLink
                | Self::FilesNfsRecreateLinked
                | Self::FilesNfsShareProperties
                | Self::FilesNfsHeaderModels
                | Self::FilesNfsCopyPosix
                | Self::FilesNfsProtocolGate
                | Self::FilesNfsVersionGate
                | Self::FilesNfsLinkOperations
        )
    }

    fn store(self) -> Store {
        match self.service() {
            Service::Blob => Store::Container,
            Service::Queue => Store::Queue,
            Service::Table => Store::Table,
            _ if self.is_nfs() => Store::NfsShare,
            _ => Store::Share,
        }
    }

    pub(super) fn file_stem(self) -> &'static str {
        match self {
            Self::Directories => "files-directory-lifecycle",
            Self::Files => "files-file-lifecycle",
            Self::Metadata => "files-metadata-rename-delete",
            Self::Listing => "files-list-directories-and-files",
            Self::Intent => "files-request-intent",
            Self::ManagementApis => "files-management-apis-need-srp",
            Self::Leases => "files-leases",
            Self::Permissions => "files-permissions",
            Self::Copies => "files-copy-from-url",
            Self::TrailingDots => "files-trailing-dot",
            Self::RangeAllocation => "files-range-allocation",
            Self::ManagementVersions => "files-management-versions",
            Self::BlobSealedCopy => "blob-copy-seal-blob",
            Self::BlobTags => "blob-tags-and-find",
            Self::BlobSourceChecksums => "blob-from-url-source-checksums",
            Self::BlobQuerySql => "blob-query-sql-extensions",
            Self::BlobPublicAccess => "blob-public-access",
            Self::BlobEncryption => "blob-encryption-scopes-cpk",
            Self::FilesSharedKeyIntent => "files-shared-key-intent",
            Self::FilesShareAcl => "files-share-acl-policy-sas",
            Self::QueueAclAndSas => "queue-acl-and-service-sas",
            Self::TableAclAndSas => "table-acl-and-service-sas",
            Self::DfsPathSoftDelete => "dfs-path-soft-delete",
            Self::DfsPathDelete => "dfs-path-delete",
            Self::DfsPathExpiry => "dfs-path-expiry",
            Self::DfsPathEncryption => "dfs-path-encryption",
            Self::FilesNfsLinks => "files-nfs-links",
            Self::FilesNfsSymlinkDefaults => "files-nfs-symlink-defaults",
            Self::FilesNfsMissingParent => "files-nfs-missing-parent",
            Self::FilesNfsListLink => "files-nfs-list-link",
            Self::FilesNfsRecreateLinked => "files-nfs-recreate-linked",
            Self::FilesNfsShareProperties => "files-nfs-share-properties",
            Self::FilesNfsHeaderModels => "files-nfs-header-models",
            Self::FilesNfsCopyPosix => "files-nfs-copy-posix",
            Self::FilesNfsProtocolGate => "files-nfs-protocol-gate",
            Self::FilesNfsVersionGate => "files-nfs-version-gate",
            Self::FilesNfsLinkOperations => "files-nfs-link-operations",
            Self::QueueDelegation => "queue-user-delegation-sas",
            Self::TableDelegation => "table-user-delegation-sas",
            Self::FilesDelegation => "files-user-delegation-sas",
            Self::BlobCreateOnlySas => "blob-create-only-sas",
            Self::TableKeyOrder => "table-key-order",
            Self::FilesShareLifecycle => "files-share-lifecycle",
            Self::FilesCopySourceSas => "files-copy-source-sas",
            Self::FilesRangeChecksums => "files-range-source-checksums",
            Self::FilesServiceProperties => "files-service-properties",
            Self::FilesCopyTamperedSas => "files-copy-tampered-source-sas",
            Self::FilesBinaryPermissions => "files-binary-permissions",
            Self::FilesBinaryPermissionHeaders => "files-binary-permission-headers",
            Self::FilesRangeCrc64Errors => "files-range-crc64-errors",
            Self::FilesCrossAccountCopy => "files-cross-account-copy",
            Self::FilesSnapshotCopies => "files-snapshot-copies",
            Self::FilesEncodedNames => "files-encoded-names",
            Self::FilesServiceCors => "files-service-cors",
            Self::FilesTrailingDotHeaders => "files-trailing-dot-headers",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum View {
    Missing,
    Present,
    Is(String),
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Body {
    Empty {
        matches: bool,
    },
    Bytes {
        matches: bool,
    },
    Leaves {
        leaves: Vec<(String, String)>,
    },
    /// Query Blob Contents over synthetic data: the result text, the bytes scanned, and every
    /// error record as (fatal, name, description, position).
    Query {
        data: String,
        scanned: Option<u64>,
        errors: Vec<(bool, String, String, u64)>,
    },
    Error {
        code: String,
        message: String,
        correlation: Header,
        extras: BTreeMap<String, String>,
    },
    Other,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Exchange {
    step: String,
    version: String,
    status: u16,
    headers: BTreeMap<String, View>,
    body: Body,
}

impl Exchange {
    fn validate(&self) -> Result<()> {
        let word = |text: &str| {
            !text.is_empty()
                && text.len() <= 96
                && text
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" -_.()=/,:*".contains(&b))
        };
        ensure!(word(&self.step), "invalid step name");
        ensure!(word(&self.version), "invalid API version");
        ensure!(
            (200..500).contains(&self.status),
            "{}: a server-side failure is not a contract (HTTP {})",
            self.step,
            self.status
        );
        for (name, view) in &self.headers {
            if let View::Is(value) = view {
                ensure!(
                    EXACT.contains(&name.as_str())
                        || name.starts_with("x-ms-meta-")
                        || name == "x-ms-error-code",
                    "{}: header `{name}` may not be recorded verbatim",
                    self.step
                );
                ensure!(word(value), "{}: unsuitable header value", self.step);
            }
        }
        ensure!(
            self.headers.get("x-ms-request-id") == Some(&View::Present),
            "{}: the response has no request ID",
            self.step
        );
        if let Body::Error {
            code, correlation, ..
        } = &self.body
        {
            ensure!(
                !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphanumeric()),
                "{}: unsuitable error code",
                self.step
            );
            ensure!(
                *correlation == Header::Matches,
                "{}: the error does not carry the request ID",
                self.step
            );
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Cassette {
    schema_version: u8,
    source: Source,
    pub(super) case: Case,
    api_version: ApiVersion,
    exchanges: Vec<Exchange>,
}

impl Cassette {
    pub(super) fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "unsupported FileREST cassette schema"
        );
        ensure!(!self.exchanges.is_empty(), "empty FileREST cassette");
        for exchange in &self.exchanges {
            exchange.validate()?;
        }
        Ok(())
    }

    pub(super) fn compare(&self, actual: &Self) -> Result<()> {
        self.validate()?;
        actual.validate()?;
        ensure!(
            self.case == actual.case
                && self.schema_version == actual.schema_version
                && self.api_version == actual.api_version
                && self.exchanges.len() == actual.exchanges.len(),
            "{:?}: the exchange count or identity differs ({} reviewed, {} observed)",
            self.case,
            self.exchanges.len(),
            actual.exchanges.len()
        );
        let drifted: Vec<String> = self
            .exchanges
            .iter()
            .zip(&actual.exchanges)
            .filter(|(expected, observed)| expected != observed)
            .map(|(expected, observed)| format!("expected {expected:#?}, observed {observed:#?}"))
            .collect();
        ensure!(
            drifted.is_empty(),
            "{:?}: {} exchanges differ:\n{}",
            self.case,
            drifted.len(),
            drifted.join("\n")
        );
        Ok(())
    }
}

/// One response, read once.
pub(super) struct Reply {
    pub(super) status: u16,
    pub(super) headers: HeaderMap,
    pub(super) bytes: Vec<u8>,
}

impl Reply {
    pub(super) fn receive(builder: RequestBuilder) -> Result<Self> {
        let response = send(builder, "send FileREST contract request")?;
        Ok(Self {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            bytes: read_bounded(response)?,
        })
    }

    fn field(&self, name: &'static str) -> Option<&str> {
        super::cassette::header_text(&self.headers, name)
    }
}

/// What a step keeps of its response.
#[derive(Clone, Copy, Default)]
pub(super) struct Show<'a> {
    /// Headers recorded as present or missing.
    pub(super) present: &'a [&'static str],
    /// Headers recorded with their exact value.
    pub(super) exact: &'a [&'static str],
    pub(super) body: Expect<'a>,
}

#[derive(Clone, Copy, Default)]
pub(super) enum Expect<'a> {
    #[default]
    Empty,
    Bytes(&'a [u8]),
    Leaves,
    LeavesWith(&'a [&'a str]),
    /// An Avro-framed Query Blob Contents result.
    Query,
    /// A body that names resources outside the test: only its status matters.
    Opaque,
    /// The number of rows in the named JSON array (Table `value` or DFS `paths`).
    Rows(&'a str),
    /// A Table JSON result: the first code point of each PartitionKey, in the order returned.
    Keys,
    /// A JSON object of synthetic string members, kept verbatim.
    Fields,
}

fn project_body(reply: &Reply, show: &Show<'_>) -> Result<Body> {
    if reply.status >= 400 {
        return Ok(error_body(reply));
    }
    Ok(match show.body {
        Expect::Empty => Body::Empty {
            matches: reply.bytes.is_empty(),
        },
        Expect::Bytes(expected) => Body::Bytes {
            matches: reply.bytes == expected,
        },
        Expect::Leaves => Body::Leaves {
            leaves: leaves(&reply.bytes, &[]).context("unreadable XML listing")?,
        },
        Expect::LeavesWith(exact) => Body::Leaves {
            leaves: leaves(&reply.bytes, exact).context("unreadable XML listing")?,
        },
        Expect::Query => blob::query_body(&reply.bytes)?,
        Expect::Opaque => Body::Other,
        Expect::Fields => Body::Leaves {
            leaves: json_fields(&reply.bytes)?,
        },
        Expect::Keys => Body::Leaves {
            leaves: partition_keys(&reply.bytes),
        },
        Expect::Rows(field) => Body::Leaves {
            leaves: vec![(
                "value".to_owned(),
                json_rows(&reply.bytes, field)?.to_string(),
            )],
        },
    })
}

fn json_fields(bytes: &[u8]) -> Result<Vec<(String, String)>> {
    let json: serde_json::Value = serde_json::from_slice(bytes)?;
    json.as_object()
        .context("the body is not a JSON object")?
        .iter()
        .map(|(name, value)| {
            Ok((
                name.clone(),
                value.as_str().context("not a string")?.to_owned(),
            ))
        })
        .collect()
}

fn partition_keys(bytes: &[u8]) -> Vec<(String, String)> {
    let json: serde_json::Value = serde_json::from_slice(bytes).unwrap_or_default();
    json["value"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter_map(|row| row["PartitionKey"].as_str()?.chars().next())
                .map(|first| ("PartitionKey".to_owned(), format!("U+{:04X}", first as u32)))
                .collect()
        })
        .unwrap_or_default()
}

fn json_rows(bytes: &[u8], field: &str) -> Result<usize> {
    let json: serde_json::Value = serde_json::from_slice(bytes)?;
    json[field]
        .as_array()
        .map(Vec::len)
        .with_context(|| format!("listing has no {field} array"))
}

/// A Table JSON error: its code and message, with the request ID checked like an XML error.
fn json_error(reply: &Reply) -> Option<Body> {
    let json: serde_json::Value = serde_json::from_slice(&reply.bytes).ok()?;
    let (error, text) = match json.get("odata.error") {
        Some(error) => (error, error["message"]["value"].as_str()?),
        None => {
            let error = json.get("error")?;
            (error, error["message"].as_str()?)
        }
    };
    let (message, correlation) = error_message(text, reply.field("x-ms-request-id"));
    Some(Body::Error {
        code: error["code"].as_str()?.to_owned(),
        message: message.to_owned(),
        correlation,
        extras: BTreeMap::new(),
    })
}

fn error_body(reply: &Reply) -> Body {
    let Some(fields) = std::str::from_utf8(&reply.bytes)
        .ok()
        .and_then(|text| flat_xml(text, "Error"))
    else {
        if let Some(body) = json_error(reply) {
            return body;
        }
        return if reply.bytes.is_empty() {
            Body::Empty { matches: true }
        } else {
            Body::Other
        };
    };
    let raw = fields.get("Message").map_or("", String::as_str);
    let text = quick_xml::escape::unescape(raw).map_or_else(|_| raw.to_owned(), |t| t.into_owned());
    let (message, correlation) = error_message(&text, reply.field("x-ms-request-id"));
    Body::Error {
        code: fields.get("Code").cloned().unwrap_or_default(),
        message: message.to_owned(),
        correlation,
        extras: fields
            .iter()
            .filter(|(name, _)| !matches!(name.as_str(), "Code" | "Message"))
            .map(|(name, value)| {
                let kept = ECHOED.contains(&name.as_str());
                (
                    name.clone(),
                    if kept {
                        anonymize(value)
                    } else {
                        "(present)".into()
                    },
                )
            })
            .collect(),
    }
}

/// Replaces the random name of the test share, which Azure echoes in some errors.
fn anonymize(text: &str) -> String {
    const PREFIX: &str = "azuifer-contract-";
    match text.find(PREFIX) {
        Some(at) => {
            let end = (at + PREFIX.len() + 20).min(text.len());
            format!("{}{{share}}{}", &text[..at], anonymize(&text[end..]))
        }
        None => text.to_owned(),
    }
}

/// Records `Encoded="true"`, which marks a listed name that was percent-encoded for XML.
fn encoded_flag(
    tag: &quick_xml::events::BytesStart<'_>,
    path: &[String],
    out: &mut Vec<(String, String)>,
) {
    if tag
        .try_get_attribute("Encoded")
        .ok()
        .flatten()
        .is_some_and(|attribute| attribute.value.as_ref() == "true")
    {
        out.push((format!("{}@Encoded", path.join("/")), "true".to_owned()));
    }
}

/// The text leaves of an XML listing as `path -> text`, keeping only allow-listed values.
fn leaves(bytes: &[u8], exact: &[&str]) -> Result<Vec<(String, String)>> {
    let text = std::str::from_utf8(bytes)?.trim_start_matches('\u{feff}');
    let mut reader = Reader::from_str(text);
    reader.config_mut().trim_text(true);
    let (mut path, mut out) = (Vec::<String>::new(), Vec::new());
    // `<a></a>` and `<a />` are one document: an element with no text is `(empty)`.
    let mut childless = false;
    loop {
        match reader.read_event()? {
            Event::Start(tag) => {
                path.push(tag.name().into_inner().to_owned());
                encoded_flag(&tag, &path, &mut out);
                childless = true;
            }
            Event::Empty(tag) => {
                let name = tag.name().into_inner();
                path.push(name.to_owned());
                encoded_flag(&tag, &path, &mut out);
                out.push((path.join("/"), "(empty)".to_owned()));
                path.pop();
            }
            Event::Text(value) => {
                childless = false;
                let value = value.into_inner().into_owned();
                let name = path.last().cloned().unwrap_or_default();
                // A delegation key's Value is a secret, whatever its name.
                let kept = (LEAVES.contains(&name.as_str()) || exact.contains(&name.as_str()))
                    && path.first().is_none_or(|root| root != "UserDelegationKey");
                out.push((
                    path.join("/"),
                    if kept {
                        anonymize(&value)
                    } else {
                        "(present)".to_owned()
                    },
                ));
            }
            Event::End(_) => {
                if childless {
                    out.push((path.join("/"), "(empty)".to_owned()));
                }
                childless = false;
                path.pop();
            }
            Event::Eof => return Ok(out),
            _ => {}
        }
    }
}

fn view(headers: &HeaderMap, name: &'static str, exact: bool) -> View {
    match super::cassette::header_text(headers, name) {
        // Azure sends `application/xml`; Azuifer adds a charset. Both name the same media.
        Some(value) if exact && name == "content-type" => View::Is(
            value
                .strip_suffix("; charset=utf-8")
                .unwrap_or(value)
                .to_owned(),
        ),
        Some(value) if exact => View::Is(value.to_owned()),
        Some(_) => View::Present,
        None if headers.contains_key(name) => View::Present,
        None => View::Missing,
    }
}

pub(super) fn project(
    step: &str,
    version: &str,
    reply: &Reply,
    show: &Show<'_>,
) -> Result<Exchange> {
    let mut headers = BTreeMap::new();
    headers.insert(
        "x-ms-request-id".to_owned(),
        match reply.field("x-ms-request-id") {
            Some(id) if Uuid::parse_str(id).is_ok() => View::Present,
            _ => View::Missing,
        },
    );
    for name in ["date", "x-ms-error-code"] {
        headers.insert(
            name.to_owned(),
            view(&reply.headers, name, name == "x-ms-error-code"),
        );
    }
    // Azure leaves the version out of some early rejections, and Azuifer stamps its baseline on
    // every response (ADR-0045), so a version is compared only on a success at the baseline.
    if reply.status < 400 {
        headers.insert(
            "x-ms-version".into(),
            view(&reply.headers, "x-ms-version", version == BASELINE),
        );
    }
    for (names, exact) in [(show.present, false), (show.exact, true)] {
        for name in names {
            headers.insert((*name).to_owned(), view(&reply.headers, name, exact));
        }
    }
    Ok(Exchange {
        step: step.to_owned(),
        version: version.to_owned(),
        status: reply.status,
        headers,
        body: project_body(reply, show)?,
    })
}

/// Runs the journey of `case`.
fn run_case(probe: &mut probe::Probe<'_>, case: Case) -> Result<()> {
    match case {
        Case::Directories => probe.directories()?,
        Case::Files => probe.files()?,
        Case::Metadata => probe.metadata()?,
        Case::Listing => probe.listing()?,
        Case::Intent => probe.intent()?,
        Case::ManagementApis => probe.management()?,
        Case::Leases => probe.leases()?,
        Case::Permissions => probe.permissions()?,
        Case::Copies => probe.copies()?,
        Case::TrailingDots => probe.trailing_dots()?,
        Case::RangeAllocation => probe.range_allocation()?,
        Case::ManagementVersions => probe.management_versions()?,
        Case::BlobSealedCopy => probe.sealed_copy()?,
        Case::BlobTags => probe.tags()?,
        Case::BlobSourceChecksums => probe.source_checksums()?,
        Case::BlobQuerySql => probe.query_sql()?,
        Case::BlobPublicAccess => probe.public_access()?,
        Case::BlobEncryption => probe.encryption()?,
        Case::FilesSharedKeyIntent => probe.shared_key_intent()?,
        Case::FilesShareAcl => probe.share_acl()?,
        Case::QueueAclAndSas => probe.queue_acl_and_sas()?,
        Case::TableAclAndSas => probe.table_acl_and_sas()?,
        Case::DfsPathSoftDelete
        | Case::DfsPathDelete
        | Case::DfsPathExpiry
        | Case::DfsPathEncryption => {
            anyhow::bail!("HNS cases run through observe_hns")
        }
        Case::FilesNfsLinks => probe.nfs_links()?,
        Case::FilesNfsSymlinkDefaults => probe.nfs_symlink_defaults()?,
        Case::FilesNfsMissingParent => probe.nfs_missing_parent()?,
        Case::FilesNfsListLink => probe.nfs_list_link()?,
        Case::FilesNfsRecreateLinked => probe.nfs_recreate_linked()?,
        Case::FilesNfsShareProperties => probe.nfs_share_properties()?,
        Case::FilesNfsLinkOperations => probe.nfs_link_operations()?,
        Case::FilesNfsHeaderModels => probe.nfs_header_models()?,
        Case::FilesNfsCopyPosix => probe.nfs_copy_posix()?,
        Case::FilesNfsProtocolGate => probe.nfs_protocol_gate()?,
        Case::FilesNfsVersionGate => probe.nfs_version_gate()?,
        Case::QueueDelegation => probe.queue_delegation()?,
        Case::TableDelegation => probe.table_delegation()?,
        Case::FilesDelegation => probe.files_delegation()?,
        Case::BlobCreateOnlySas => probe.create_only_sas()?,
        Case::TableKeyOrder => probe.table_key_order()?,
        Case::FilesShareLifecycle => probe.share_lifecycle()?,
        Case::FilesCopySourceSas => probe.copy_with_source_sas()?,
        Case::FilesRangeChecksums => probe.range_source_checksums()?,
        Case::FilesServiceProperties => probe.service_properties()?,
        Case::FilesCopyTamperedSas => probe.copy_with_tampered_source_sas()?,
        Case::FilesBinaryPermissions => probe.binary_permissions()?,
        Case::FilesBinaryPermissionHeaders => probe.binary_permission_headers()?,
        Case::FilesRangeCrc64Errors => probe.range_crc64_errors()?,
        Case::FilesEncodedNames => probe.encoded_names()?,
        Case::FilesServiceCors => probe.service_cors()?,
        Case::FilesCrossAccountCopy => probe.cross_account_copy()?,
        Case::FilesSnapshotCopies => probe.snapshot_copies()?,
        Case::FilesTrailingDotHeaders => probe.trailing_dot_headers()?,
    }
    Ok(())
}

pub(super) fn observe(
    client: &Client,
    endpoint: &Url,
    bearer: &str,
    source: Source,
    case: Case,
) -> Result<Cassette> {
    probe::with_share(client, endpoint, bearer, source, case.store(), |share| {
        let mut probe = probe::Probe::new(client, endpoint, bearer, share);
        if matches!(
            case,
            Case::FilesSharedKeyIntent
                | Case::FilesShareAcl
                | Case::QueueAclAndSas
                | Case::TableAclAndSas
                | Case::BlobCreateOnlySas
                | Case::FilesCopySourceSas
                | Case::FilesRangeChecksums
                | Case::FilesServiceProperties
                | Case::FilesCopyTamperedSas
                | Case::FilesBinaryPermissions
                | Case::FilesBinaryPermissionHeaders
                | Case::FilesRangeCrc64Errors
                | Case::FilesCrossAccountCopy
                | Case::FilesSnapshotCopies
                | Case::FilesEncodedNames
                | Case::FilesServiceCors
                | Case::FilesTrailingDotHeaders
        ) {
            probe = probe.with_key(files_keys::key_for(source)?);
        }
        let teardown = match files_cross::second_share(case, (client, endpoint, bearer, source))? {
            Some((second, teardown)) => {
                probe = probe.with_second(second);
                Some(teardown)
            }
            None => None,
        };
        let outcome = run_case(&mut probe, case);
        match teardown {
            Some(teardown) => finish_cleanup(outcome, teardown.run())?,
            None => outcome?,
        }
        Ok(Cassette {
            schema_version: 1,
            api_version: ApiVersion::Baseline,
            source,
            case,
            exchanges: probe.into_exchanges(),
        })
    })
}

pub(super) fn observe_hns(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
    source: Source,
    case: Case,
) -> Result<Cassette> {
    dfs_deletes::observe_hns(client, blob, dfs, bearer, source, case)
}

pub(super) fn local_hns(case: Case) -> Result<Cassette> {
    super::with_local_hns(|client, blob, dfs, bearer| {
        observe_hns(client, blob, dfs, bearer, Source::Synthetic, case)
    })
}

pub(super) fn local(case: Case) -> Result<Cassette> {
    let accounts = files_cross::local_accounts(case);
    let env: Vec<(&str, &str)> = accounts
        .iter()
        .map(|accounts| ("AZURITE_ACCOUNTS", accounts.as_str()))
        .collect();
    with_local_service_env(case.service(), &env, |client, endpoint, bearer| {
        observe(client, endpoint, bearer, Source::Synthetic, case)
    })
}

pub(super) fn reviewed(case: Case) -> Result<Cassette> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/contracts/cassettes")
        .join(format!("{}.json", case.file_stem()));
    let bytes =
        read_bounded(File::open(path).with_context(|| format!("missing {case:?} Azure fixture"))?)?;
    ensure!(
        (bytes.len() as u64) < MAX_CASSETTE_BYTES,
        "FileREST cassette is too large"
    );
    let expected: Cassette = serde_json::from_slice(&bytes)
        .map_err(|error| anyhow::anyhow!("invalid FileREST cassette: {error}"))?;
    ensure!(
        expected.source == Source::Azure && expected.case == case,
        "expected reviewed Azure observation"
    );
    expected.validate()?;
    Ok(expected)
}

#[test]
fn replay_files_directory_lifecycle() -> Result<()> {
    reviewed(Case::Directories)?.compare(&local(Case::Directories)?)
}

#[test]
fn replay_files_file_lifecycle() -> Result<()> {
    reviewed(Case::Files)?.compare(&local(Case::Files)?)
}

#[test]
fn replay_files_metadata_rename_delete() -> Result<()> {
    reviewed(Case::Metadata)?.compare(&local(Case::Metadata)?)
}

#[test]
fn replay_files_listing() -> Result<()> {
    reviewed(Case::Listing)?.compare(&local(Case::Listing)?)
}

#[test]
fn replay_files_request_intent() -> Result<()> {
    reviewed(Case::Intent)?.compare(&local(Case::Intent)?)
}

#[test]
fn replay_files_management_apis() -> Result<()> {
    reviewed(Case::ManagementApis)?.compare(&local(Case::ManagementApis)?)
}

#[test]
fn replay_files_leases() -> Result<()> {
    reviewed(Case::Leases)?.compare(&local(Case::Leases)?)
}

#[test]
fn replay_files_permissions() -> Result<()> {
    reviewed(Case::Permissions)?.compare(&local(Case::Permissions)?)
}

#[test]
fn replay_files_copies() -> Result<()> {
    reviewed(Case::Copies)?.compare(&local(Case::Copies)?)
}

#[test]
fn replay_files_trailing_dots() -> Result<()> {
    reviewed(Case::TrailingDots)?.compare(&local(Case::TrailingDots)?)
}

#[test]
fn replay_files_range_allocation() -> Result<()> {
    reviewed(Case::RangeAllocation)?.compare(&local(Case::RangeAllocation)?)
}

#[test]
fn replay_files_management_versions() -> Result<()> {
    reviewed(Case::ManagementVersions)?.compare(&local(Case::ManagementVersions)?)
}

#[test]
fn replay_blob_sealed_copy() -> Result<()> {
    reviewed(Case::BlobSealedCopy)?.compare(&local(Case::BlobSealedCopy)?)
}

#[test]
fn replay_blob_source_checksums() -> Result<()> {
    reviewed(Case::BlobSourceChecksums)?.compare(&local(Case::BlobSourceChecksums)?)
}

#[test]
fn replay_blob_query_sql() -> Result<()> {
    reviewed(Case::BlobQuerySql)?.compare(&local(Case::BlobQuerySql)?)
}

#[test]
fn replay_blob_public_access() -> Result<()> {
    reviewed(Case::BlobPublicAccess)?.compare(&local(Case::BlobPublicAccess)?)
}

#[test]
fn replay_blob_encryption() -> Result<()> {
    reviewed(Case::BlobEncryption)?.compare(&local(Case::BlobEncryption)?)
}

#[test]
fn replay_files_shared_key_intent() -> Result<()> {
    reviewed(Case::FilesSharedKeyIntent)?.compare(&local(Case::FilesSharedKeyIntent)?)
}

#[test]
fn replay_files_share_acl() -> Result<()> {
    reviewed(Case::FilesShareAcl)?.compare(&local(Case::FilesShareAcl)?)
}

#[test]
fn replay_queue_acl_and_sas() -> Result<()> {
    reviewed(Case::QueueAclAndSas)?.compare(&local(Case::QueueAclAndSas)?)
}

#[test]
fn replay_table_acl_and_sas() -> Result<()> {
    reviewed(Case::TableAclAndSas)?.compare(&local(Case::TableAclAndSas)?)
}

#[test]
fn replay_dfs_path_encryption() -> Result<()> {
    reviewed(Case::DfsPathEncryption)?.compare(&local_hns(Case::DfsPathEncryption)?)
}

#[test]
fn replay_dfs_path_expiry() -> Result<()> {
    reviewed(Case::DfsPathExpiry)?.compare(&local_hns(Case::DfsPathExpiry)?)
}

#[test]
fn replay_dfs_path_delete() -> Result<()> {
    reviewed(Case::DfsPathDelete)?.compare(&local_hns(Case::DfsPathDelete)?)
}

#[test]
fn replay_dfs_path_soft_delete() -> Result<()> {
    reviewed(Case::DfsPathSoftDelete)?.compare(&local_hns(Case::DfsPathSoftDelete)?)
}

#[test]
fn replay_files_nfs_links() -> Result<()> {
    reviewed(Case::FilesNfsLinks)?.compare(&local(Case::FilesNfsLinks)?)
}

#[test]
fn replay_files_nfs_symlink_defaults() -> Result<()> {
    reviewed(Case::FilesNfsSymlinkDefaults)?.compare(&local(Case::FilesNfsSymlinkDefaults)?)
}

#[test]
fn replay_files_nfs_missing_parent() -> Result<()> {
    reviewed(Case::FilesNfsMissingParent)?.compare(&local(Case::FilesNfsMissingParent)?)
}

#[test]
fn replay_files_nfs_list_link() -> Result<()> {
    reviewed(Case::FilesNfsListLink)?.compare(&local(Case::FilesNfsListLink)?)
}

#[test]
fn replay_files_nfs_recreate_linked() -> Result<()> {
    reviewed(Case::FilesNfsRecreateLinked)?.compare(&local(Case::FilesNfsRecreateLinked)?)
}

#[test]
fn replay_files_nfs_share_properties() -> Result<()> {
    reviewed(Case::FilesNfsShareProperties)?.compare(&local(Case::FilesNfsShareProperties)?)
}

#[test]
fn replay_queue_delegation() -> Result<()> {
    reviewed(Case::QueueDelegation)?.compare(&local(Case::QueueDelegation)?)
}

#[test]
fn replay_table_delegation() -> Result<()> {
    reviewed(Case::TableDelegation)?.compare(&local(Case::TableDelegation)?)
}

#[test]
fn replay_files_delegation() -> Result<()> {
    reviewed(Case::FilesDelegation)?.compare(&local(Case::FilesDelegation)?)
}

#[test]
fn replay_blob_create_only_sas() -> Result<()> {
    reviewed(Case::BlobCreateOnlySas)?.compare(&local(Case::BlobCreateOnlySas)?)
}

#[test]
fn replay_table_key_order() -> Result<()> {
    reviewed(Case::TableKeyOrder)?.compare(&local(Case::TableKeyOrder)?)
}

#[test]
fn replay_files_share_lifecycle() -> Result<()> {
    reviewed(Case::FilesShareLifecycle)?.compare(&local(Case::FilesShareLifecycle)?)
}

#[test]
fn replay_files_copy_source_sas() -> Result<()> {
    reviewed(Case::FilesCopySourceSas)?.compare(&local(Case::FilesCopySourceSas)?)
}

#[test]
fn replay_files_range_checksums() -> Result<()> {
    reviewed(Case::FilesRangeChecksums)?.compare(&local(Case::FilesRangeChecksums)?)
}

#[test]
fn replay_files_nfs_header_models() -> Result<()> {
    reviewed(Case::FilesNfsHeaderModels)?.compare(&local(Case::FilesNfsHeaderModels)?)
}

#[test]
fn replay_files_nfs_link_operations() -> Result<()> {
    reviewed(Case::FilesNfsLinkOperations)?.compare(&local(Case::FilesNfsLinkOperations)?)
}

#[test]
fn replay_files_nfs_protocol_gate() -> Result<()> {
    reviewed(Case::FilesNfsProtocolGate)?.compare(&local(Case::FilesNfsProtocolGate)?)
}

#[test]
fn replay_files_nfs_version_gate() -> Result<()> {
    reviewed(Case::FilesNfsVersionGate)?.compare(&local(Case::FilesNfsVersionGate)?)
}

#[test]
fn replay_files_nfs_copy_posix() -> Result<()> {
    reviewed(Case::FilesNfsCopyPosix)?.compare(&local(Case::FilesNfsCopyPosix)?)
}

#[test]
fn replay_files_service_properties() -> Result<()> {
    reviewed(Case::FilesServiceProperties)?.compare(&local(Case::FilesServiceProperties)?)
}

#[test]
fn replay_files_copy_tampered_sas() -> Result<()> {
    reviewed(Case::FilesCopyTamperedSas)?.compare(&local(Case::FilesCopyTamperedSas)?)
}

#[test]
fn replay_files_binary_permissions() -> Result<()> {
    reviewed(Case::FilesBinaryPermissions)?.compare(&local(Case::FilesBinaryPermissions)?)
}

#[test]
fn replay_files_binary_permission_headers() -> Result<()> {
    reviewed(Case::FilesBinaryPermissionHeaders)?
        .compare(&local(Case::FilesBinaryPermissionHeaders)?)
}

#[test]
fn replay_files_range_crc64_errors() -> Result<()> {
    reviewed(Case::FilesRangeCrc64Errors)?.compare(&local(Case::FilesRangeCrc64Errors)?)
}

#[test]
fn replay_files_cross_account_copy() -> Result<()> {
    reviewed(Case::FilesCrossAccountCopy)?.compare(&local(Case::FilesCrossAccountCopy)?)
}

#[test]
fn replay_files_snapshot_copies() -> Result<()> {
    reviewed(Case::FilesSnapshotCopies)?.compare(&local(Case::FilesSnapshotCopies)?)
}

#[test]
fn replay_files_encoded_names() -> Result<()> {
    reviewed(Case::FilesEncodedNames)?.compare(&local(Case::FilesEncodedNames)?)
}

#[test]
fn replay_files_service_cors() -> Result<()> {
    reviewed(Case::FilesServiceCors)?.compare(&local(Case::FilesServiceCors)?)
}

#[test]
fn replay_files_trailing_dot_headers() -> Result<()> {
    reviewed(Case::FilesTrailingDotHeaders)?.compare(&local(Case::FilesTrailingDotHeaders)?)
}

#[test]
fn replay_blob_tags() -> Result<()> {
    reviewed(Case::BlobTags)?.compare(&local(Case::BlobTags)?)
}

#[test]
#[ignore = "writes Azuifer's observation of each case to dist/azuifer-contracts for review"]
fn dump_local_files_observations() -> Result<()> {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("dist/azuifer-contracts");
    std::fs::create_dir_all(&directory)?;
    for case in [
        Case::Directories,
        Case::Files,
        Case::Metadata,
        Case::Listing,
        Case::Intent,
        Case::ManagementApis,
        Case::Leases,
        Case::Permissions,
        Case::Copies,
        Case::TrailingDots,
        Case::RangeAllocation,
        Case::ManagementVersions,
        Case::BlobSealedCopy,
        Case::BlobTags,
        Case::BlobSourceChecksums,
        Case::BlobQuerySql,
        Case::BlobPublicAccess,
        Case::BlobEncryption,
        Case::FilesSharedKeyIntent,
        Case::FilesShareAcl,
        Case::QueueAclAndSas,
        Case::TableAclAndSas,
        Case::FilesNfsLinks,
        Case::FilesNfsSymlinkDefaults,
        Case::FilesNfsMissingParent,
        Case::FilesNfsListLink,
        Case::FilesNfsRecreateLinked,
        Case::FilesNfsShareProperties,
        Case::FilesNfsHeaderModels,
        Case::FilesNfsCopyPosix,
        Case::FilesNfsProtocolGate,
        Case::FilesNfsVersionGate,
        Case::FilesNfsLinkOperations,
        Case::QueueDelegation,
        Case::TableDelegation,
        Case::FilesDelegation,
        Case::BlobCreateOnlySas,
        Case::TableKeyOrder,
        Case::FilesShareLifecycle,
        Case::FilesCopySourceSas,
        Case::FilesRangeChecksums,
    ] {
        std::fs::write(
            directory.join(format!("{}.json", case.file_stem())),
            serde_json::to_vec_pretty(&local(case)?)?,
        )?;
    }
    Ok(())
}
