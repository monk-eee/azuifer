//! Project a wire response into the exact, presence-only and typed fields a journey asks to compare.

use super::{Body, Exchange, Reply, View, blob, probe::BASELINE};
use crate::contracts::cassette::{error_message, flat_xml, header_text};
use anyhow::{Context as _, Result};
use quick_xml::{Reader, events::Event};
use reqwest::header::HeaderMap;
use std::collections::BTreeMap;
use uuid::Uuid;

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
    /// A Get Access Control answer: the probe names its identities (see `Probe::access_body`).
    Access,
    /// A Set Access Control Recursive result: the counts and the failed entries.
    Recursive,
}

impl<'a> Show<'a> {
    /// Record presence for the first list, values for the second, and whether the body was empty.
    pub(super) const fn empty_body(present: &'a [&'static str], exact: &'a [&'static str]) -> Self {
        Self {
            present,
            exact,
            body: Expect::Empty,
        }
    }
}

impl Show<'static> {
    pub(super) const XML_LEAVES: Self = Self {
        present: &[],
        exact: &["content-type"],
        body: Expect::Leaves,
    };
    pub(super) const TABLE_ROWS: Self = Self {
        present: &[],
        exact: &[],
        body: Expect::Rows("value"),
    };
    pub(super) const SCOPED_WRITE: Self = Self::empty_body(
        &["etag", "last-modified"],
        &["x-ms-request-server-encrypted", "x-ms-encryption-scope"],
    );
    pub(super) const CPK_WRITE: Self = Self::empty_body(
        &["etag", "last-modified", "x-ms-encryption-key-sha256"],
        &["x-ms-request-server-encrypted"],
    );
    pub(super) const FILE_RANGE_WRITTEN: Self = Self::empty_body(
        &["etag", "last-modified", "x-ms-content-crc64"],
        &["content-length", "x-ms-request-server-encrypted"],
    );
}

pub(super) const SMB_ENTRY_HEADERS: &[&str] = &[
    "etag",
    "last-modified",
    "x-ms-file-change-time",
    "x-ms-file-creation-time",
    "x-ms-file-last-write-time",
    "x-ms-file-permission-key",
    "x-ms-file-id",
    "x-ms-file-parent-id",
];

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
        Expect::Access => Body::Other,
        Expect::Recursive => Body::Leaves {
            leaves: recursive_leaves(&reply.bytes)?,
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
        // The entity's Timestamp changes with every write.
        .filter(|(name, _)| name.as_str() != "Timestamp")
        .map(|(name, value)| {
            Ok((
                name.clone(),
                value.as_str().context("not a string")?.to_owned(),
            ))
        })
        .collect()
}

fn recursive_leaves(bytes: &[u8]) -> Result<Vec<(String, String)>> {
    let json: serde_json::Value = serde_json::from_slice(bytes)?;
    let count = |name: &str| {
        json[name]
            .as_u64()
            .map(|value| (name.to_owned(), value.to_string()))
            .with_context(|| format!("no {name} in a recursive ACL result"))
    };
    let mut leaves = vec![
        count("directoriesSuccessful")?,
        count("filesSuccessful")?,
        count("failureCount")?,
    ];
    let mut failed: Vec<(String, String)> = json["failedEntries"]
        .as_array()
        .context("no failedEntries in a recursive ACL result")?
        .iter()
        .map(|entry| {
            let message = entry["errorMessage"].as_str().unwrap_or_default();
            (
                format!("failed/{}", entry["name"].as_str().unwrap_or_default()),
                format!(
                    "{}: {}",
                    entry["type"].as_str().unwrap_or_default(),
                    message.lines().next().unwrap_or_default()
                ),
            )
        })
        .collect();
    failed.sort();
    leaves.extend(failed);
    Ok(leaves)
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
                childless = false;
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
    match header_text(headers, name) {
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
