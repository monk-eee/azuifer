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
    read_bounded, send, with_local_service,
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
mod files_more;
mod journeys;
mod probe;

use probe::{BASELINE, Store};

/// Response headers whose exact value may be kept: fixed enumerations and numbers.
const EXACT: &[&str] = &[
    "accept-ranges",
    "content-length",
    "content-type",
    "x-ms-content-length",
    "x-ms-blob-committed-block-count",
    "x-ms-blob-sealed",
    "x-ms-blob-type",
    "x-ms-copy-status",
    "x-ms-file-attributes",
    "x-ms-lease-duration",
    "x-ms-lease-state",
    "x-ms-lease-status",
    "x-ms-request-server-encrypted",
    "x-ms-server-encrypted",
    "x-ms-type",
    "x-ms-version",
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
    BlobSealedCopy,
    BlobTags,
    BlobSourceChecksums,
    BlobQuerySql,
}

/// Why Azuifer lets Bearer manage the service and shares at the baseline version.
const MANAGEMENT: &str = "Azure refuses Bearer service and share management before 2024-11-04 (409 FileOAuthManagementApiRestrictedToSrp); Azuifer serves only the 2023-11-03 baseline, where it could not otherwise create shares with Bearer";

/// Why Azuifer refuses `x-ms-seal-blob` on a page blob.
const PAGE_SEAL: &str = "Azure accepts x-ms-seal-blob: true when copying a page blob and reports the copy as sealed; Azuifer follows Learn, which limits the header to append blobs, and answers 400";

/// What Azure adds to a source checksum mismatch that Azuifer leaves out.
const HASH_EXTRAS: &str = "Azure names the user and server hashes in ServerCalculatedMd5/UserSpecifiedMd5 (or ...Crc) on Put Blob and Put Block From URL, and in no element on Put Page and Append Block From URL; Azuifer adds none";

/// Why Azuifer accepts SQL that Azure rejects with a syntax error.
const ACCEPTS_MORE: &str = "Azure answers 400 ErrorProcessingQueryExpression (Syntax error in query); Azuifer's ADR-0056 extension accepts the syntax";

impl Case {
    pub(super) fn service(self) -> Service {
        match self {
            Self::BlobSealedCopy
            | Self::BlobTags
            | Self::BlobSourceChecksums
            | Self::BlobQuerySql => Service::Blob,
            _ => Service::File,
        }
    }

    fn store(self) -> Store {
        match self.service() {
            Service::Blob => Store::Container,
            _ => Store::Share,
        }
    }

    /// Steps where Azuifer knowingly differs from Azure, with why. Replay requires each to
    /// still differ, so closing a gap fails the test until it is removed here and in the plan.
    fn gaps(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Files => &[(
                "List Ranges",
                "Azure reports the whole 16-byte file as allocated after an 8-byte write; Azuifer reports the bytes written",
            )],
            Self::ManagementApis => &[
                ("List Shares at 2023-11-03", MANAGEMENT),
                ("Get Share Properties at 2023-11-03", MANAGEMENT),
                ("Get File Service Properties at 2023-11-03", MANAGEMENT),
                (
                    "Get Share Properties at 2023-11-03 without the intent",
                    MANAGEMENT,
                ),
            ],
            Self::BlobSealedCopy => &[
                ("Copy Blob of a page blob with seal true", PAGE_SEAL),
                ("Get Blob Properties of the page copy", PAGE_SEAL),
            ],
            Self::BlobSourceChecksums => &[
                ("Put Blob From URL with a wrong source MD5", HASH_EXTRAS),
                ("Put Block From URL with a wrong source CRC64", HASH_EXTRAS),
            ],
            Self::BlobQuerySql => &[
                ("Query with IS NULL", ACCEPTS_MORE),
                ("Query with a CASE expression", ACCEPTS_MORE),
                ("Query with a table alias", ACCEPTS_MORE),
                ("Query with SUBSTRING FROM and FOR", ACCEPTS_MORE),
                (
                    "Query with TRIM, SUBSTRING and LIKE with ESCAPE",
                    "Azure's SUBSTRING(str, start, length) counts from 0, as Learn's SUBSTRING('123456789', 1, 5) = '23456' shows; Azuifer counts from 1",
                ),
                (
                    "Query with timestamp functions",
                    "Azure accepts a bare date part such as day in DATE_ADD and DATE_DIFF; Azuifer returns null for it",
                ),
                (
                    "Query with a malformed ESCAPE",
                    "Azure refuses the request with 400 ErrorProcessingQueryExpression; Azuifer answers 200 with error records",
                ),
                (
                    "Query with a TO_TIMESTAMP that is not a timestamp",
                    "Azure sends one fatal ClientError record that names the value; Azuifer sends a non-fatal InvalidTypeConversion per row",
                ),
                (
                    "Query projecting a field some rows lack",
                    "Azure leaves the key out of a row whose field is missing; Azuifer writes null",
                ),
            ],
            Self::Leases => &[("Lease Share acquire", MANAGEMENT)],
            Self::Permissions => &[("Get Share Stats", MANAGEMENT)],
            Self::Copies => &[(
                "Put Range From URL without source authorization",
                "Azure answers 401 CannotVerifyCopySource to a Bearer Put Range From URL that carries no x-ms-copy-source-authorization; Azuifer reads a source on the same instance with the request's own authorization",
            )],
            _ => &[],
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
            Self::BlobSealedCopy => "blob-copy-seal-blob",
            Self::BlobTags => "blob-tags-and-find",
            Self::BlobSourceChecksums => "blob-from-url-source-checksums",
            Self::BlobQuerySql => "blob-query-sql-extensions",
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
                    .all(|b| b.is_ascii_alphanumeric() || b" -_.()=/,".contains(&b))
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
        self.shape(|_| false)
    }

    fn shape(&self, skip: impl Fn(&str) -> bool) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "unsupported FileREST cassette schema"
        );
        ensure!(!self.exchanges.is_empty(), "empty FileREST cassette");
        for exchange in self.exchanges.iter().filter(|e| !skip(&e.step)) {
            exchange.validate()?;
        }
        Ok(())
    }

    pub(super) fn compare(&self, actual: &Self) -> Result<()> {
        self.validate()?;
        // A step that is a documented gap may fail Azure's shape (its error need not carry the
        // request ID); the comparison below still demands that it differ from the recording.
        actual.shape(|step| self.case.gaps().iter().any(|(gap, _)| *gap == step))?;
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
        for (expected, observed) in self.exchanges.iter().zip(&actual.exchanges) {
            let gap = self
                .case
                .gaps()
                .iter()
                .find(|(step, _)| *step == expected.step);
            match gap {
                Some((step, why)) => ensure!(
                    expected != observed,
                    "{:?}/{step}: the documented gap closed ({why}); remove it from the gap list",
                    self.case
                ),
                None => ensure!(
                    expected == observed,
                    "{:?}: expected {expected:#?}, observed {observed:#?}",
                    self.case
                ),
            }
        }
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
    /// An Avro-framed Query Blob Contents result.
    Query,
    /// A body that names resources outside the test: only its status matters.
    Opaque,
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
            leaves: leaves(&reply.bytes).context("unreadable XML listing")?,
        },
        Expect::Query => blob::query_body(&reply.bytes)?,
        Expect::Opaque => Body::Other,
    })
}

fn error_body(reply: &Reply) -> Body {
    let Some(fields) = std::str::from_utf8(&reply.bytes)
        .ok()
        .and_then(|text| flat_xml(text, "Error"))
    else {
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

/// The text leaves of an XML listing as `path -> text`, keeping only allow-listed values.
fn leaves(bytes: &[u8]) -> Result<Vec<(String, String)>> {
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
                childless = true;
            }
            Event::Empty(tag) => {
                let name = tag.name().into_inner();
                out.push((format!("{}/{name}", path.join("/")), "(empty)".to_owned()));
            }
            Event::Text(value) => {
                childless = false;
                let value = value.into_inner().into_owned();
                let name = path.last().cloned().unwrap_or_default();
                let kept = LEAVES.contains(&name.as_str());
                out.push((
                    path.join("/"),
                    if kept { value } else { "(present)".to_owned() },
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

pub(super) fn observe(
    client: &Client,
    endpoint: &Url,
    bearer: &str,
    source: Source,
    case: Case,
) -> Result<Cassette> {
    probe::with_share(client, endpoint, bearer, source, case.store(), |share| {
        let mut probe = probe::Probe::new(client, endpoint, bearer, share);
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
            Case::BlobSealedCopy => probe.sealed_copy()?,
            Case::BlobTags => probe.tags()?,
            Case::BlobSourceChecksums => probe.source_checksums()?,
            Case::BlobQuerySql => probe.query_sql()?,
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

pub(super) fn local(case: Case) -> Result<Cassette> {
    with_local_service(case.service(), |client, endpoint, bearer| {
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
        Case::BlobSealedCopy,
        Case::BlobTags,
        Case::BlobSourceChecksums,
        Case::BlobQuerySql,
    ] {
        std::fs::write(
            directory.join(format!("{}.json", case.file_stem())),
            serde_json::to_vec_pretty(&local(case)?)?,
        )?;
    }
    Ok(())
}
