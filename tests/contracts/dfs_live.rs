use super::{
    ACCOUNT, VERSION,
    cassette::{ErrorCode, Header, Source, error_message, flat_xml, header, header_text, media},
    finish_cleanup, read_bounded, request, require_status, sas_query, send, with_local_hns,
    with_local_hns_admin,
};
use crate::common::server::AdminRequest as _;
use anyhow::{Context as _, Result, anyhow, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use crc::{CRC_64_NVME, Crc};
use hmac::{Hmac, KeyInit as _, Mac as _};
use md5::{Digest as _, Md5};
use reqwest::{
    Method, Url,
    blocking::{Client, RequestBuilder},
    header::HeaderMap,
};
use sha2::Sha256;
use std::fs::File;
use uuid::Uuid;

mod access_and_leases;
mod core;
mod expiry_and_worm;
mod interop_and_checksums;
mod schema;

use schema::{Body, Exchange, PathSummary, Step};
pub(super) use schema::{Case, Cassette};

const CRC64: Crc<u64> = Crc::<u64>::new(&CRC_64_NVME);

struct Reply {
    status: u16,
    headers: HeaderMap,
    bytes: Vec<u8>,
}

impl Reply {
    fn receive(builder: RequestBuilder, phase: &'static str) -> Result<Self> {
        let response = send(builder, phase)?;
        Ok(Self {
            status: response.status().as_u16(),
            headers: response.headers().clone(),
            bytes: read_bounded(response)?,
        })
    }

    fn field(&self, name: &'static str) -> Option<&str> {
        header_text(&self.headers, name)
    }

    fn value(&self, name: &'static str, expected: &str) -> Header {
        header(&self.headers, name, |actual| actual == expected)
    }

    fn etag_value(&self) -> Result<String> {
        self.field("etag")
            .filter(|tag| tag.len() > 2 && tag.starts_with('"') && tag.ends_with('"'))
            .map(str::to_owned)
            .context("missing or malformed ETag header")
    }

    fn dfs_error(&self) -> Body {
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&self.bytes) else {
            return Body::Other;
        };
        let code = ErrorCode::from_value(value["error"]["code"].as_str());
        let (_, correlation) = error_message(
            value["error"]["message"].as_str().unwrap_or_default(),
            self.field("x-ms-request-id"),
        );
        Body::DfsError { code, correlation }
    }

    fn xml_error(&self) -> Body {
        let Some(fields) = std::str::from_utf8(&self.bytes)
            .ok()
            .and_then(|text| flat_xml(text, "Error"))
        else {
            return Body::Other;
        };
        let code = ErrorCode::from_value(fields.get("Code").map(String::as_str));
        let (_, correlation) = error_message(
            fields
                .get("Message")
                .map(String::as_str)
                .unwrap_or_default(),
            self.field("x-ms-request-id"),
        );
        Body::XmlError { code, correlation }
    }

    fn range_error(&self, expected_range: &str) -> Body {
        let Body::DfsError { code, correlation } = self.dfs_error() else {
            return Body::Other;
        };
        Body::RangeError {
            code,
            correlation,
            content_range: self.value("content-range", expected_range),
        }
    }
}

struct Probe<'a> {
    client: &'a Client,
    blob: &'a Url,
    dfs: &'a Url,
    bearer: &'a str,
    fs: String,
    exchanges: Vec<Exchange>,
}

impl<'a> Probe<'a> {
    fn new(client: &'a Client, blob: &'a Url, dfs: &'a Url, bearer: &'a str, fs: String) -> Self {
        Self {
            client,
            blob,
            dfs,
            bearer,
            fs,
            exchanges: Vec::new(),
        }
    }

    fn dfs_url(&self, path: &str) -> Result<Url> {
        Ok(self.dfs.join(path)?)
    }

    fn blob_url(&self, path: &str) -> Result<Url> {
        Ok(self.blob.join(path)?)
    }

    fn dfs_req(&self, method: Method, rel: &str) -> Result<RequestBuilder> {
        Ok(request(self.client, method, self.dfs_url(rel)?).bearer_auth(self.bearer))
    }

    fn blob_req(&self, method: Method, rel: &str) -> Result<RequestBuilder> {
        Ok(request(self.client, method, self.blob_url(rel)?).bearer_auth(self.bearer))
    }

    fn dfs_empty(&self, method: Method, rel: &str) -> Result<RequestBuilder> {
        Ok(self.dfs_req(method, rel)?.header("content-length", "0"))
    }

    fn blob_empty(&self, method: Method, rel: &str) -> Result<RequestBuilder> {
        Ok(self.blob_req(method, rel)?.header("content-length", "0"))
    }

    fn setup(builder: RequestBuilder, expected: u16, phase: &'static str) -> Result<Reply> {
        let reply = Reply::receive(builder, phase)?;
        ensure!(
            reply.status == expected,
            "{phase}: HTTP {}, expected {expected} ({:?})",
            reply.status,
            ErrorCode::from_value(reply.field("x-ms-error-code"))
        );
        Ok(reply)
    }

    fn seed_file(&self, rel: &str, bytes: &[u8]) -> Result<String> {
        Self::setup(
            self.dfs_empty(Method::PUT, &format!("{}/{rel}?resource=file", self.fs))?
                .header("x-ms-content-type", "text/plain"),
            201,
            "seed DFS file",
        )?;
        if bytes.is_empty() {
            return Ok(String::new());
        }
        let flushed = Self::setup(
            self.dfs_req(
                Method::PATCH,
                &format!("{}/{rel}?action=append&position=0&flush=true", self.fs),
            )?
            .header("content-length", bytes.len().to_string())
            .body(bytes.to_vec()),
            202,
            "flush seeded DFS file",
        )?;
        flushed.etag_value()
    }

    fn record(&mut self, step: Step, reply: &Reply, expected_etag: Option<&str>, body: Body) {
        let etag = match expected_etag {
            Some(expected) => reply.value("etag", expected),
            None => header(&reply.headers, "etag", |tag| {
                tag.len() > 2 && tag.starts_with('"') && tag.ends_with('"')
            }),
        };
        let last_modified = header(&reply.headers, "last-modified", |value| {
            httpdate::parse_http_date(value).is_ok()
        });
        self.exchanges.push(Exchange {
            step,
            status: reply.status,
            api_version: reply.value("x-ms-version", VERSION),
            request_id: header(&reply.headers, "x-ms-request-id", |id| {
                Uuid::parse_str(id).is_ok()
            }),
            media: media(&reply.headers),
            etag,
            last_modified,
            error_header: ErrorCode::from_value(reply.field("x-ms-error-code")),
            body,
        });
    }
}

pub(super) fn md5_b64(bytes: &[u8]) -> String {
    STANDARD.encode(Md5::digest(bytes))
}

pub(super) fn crc64_b64(bytes: &[u8]) -> String {
    STANDARD.encode(CRC64.checksum(bytes).to_le_bytes())
}

pub(super) fn sign_directory_sas(
    key_document: &str,
    account: &str,
    filesystem: &str,
    directory: &str,
    permissions: &str,
    expiry: &str,
) -> Result<String> {
    let fields = flat_xml(key_document, "UserDelegationKey")
        .context("invalid user delegation key envelope")?;
    let get = |name| {
        fields
            .get(name)
            .map(String::as_str)
            .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic()))
            .context("missing or malformed user delegation key field")
    };
    let (oid, tid) = (get("SignedOid")?, get("SignedTid")?);
    let (start, end) = (get("SignedStart")?, get("SignedExpiry")?);
    let (service, version) = (get("SignedService")?, get("SignedVersion")?);
    ensure!(service == "b", "the delegation key is not for Blob");
    let depth = directory.split('/').count().to_string();
    let path = format!("/blob/{account}/{filesystem}/{directory}");
    let string_to_sign = format!(
        "{permissions}\n\n{expiry}\n{path}\n{oid}\n{tid}\n{start}\n{end}\n{service}\n{version}\n\n\n\n\nhttps\n{VERSION}\nd\n\n\n\n\n\n\n"
    );
    let value = STANDARD
        .decode(get("Value")?)
        .map_err(|_| anyhow!("invalid user delegation key encoding"))?;
    ensure!(
        (32..=64).contains(&value.len()),
        "invalid user delegation key size"
    );
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&value).map_err(|_| anyhow!("invalid HMAC key"))?;
    mac.update(string_to_sign.as_bytes());
    let signature = STANDARD.encode(mac.finalize().into_bytes());
    Ok(sas_query(&[
        ("sv", VERSION),
        ("sr", "d"),
        ("sdd", &depth),
        ("sp", permissions),
        ("spr", "https"),
        ("se", expiry),
        ("skoid", oid),
        ("sktid", tid),
        ("skt", start),
        ("ske", end),
        ("sks", service),
        ("skv", version),
        ("sig", &signature),
    ]))
}

pub(super) fn with_fresh_filesystem<T>(
    client: &Client,
    dfs: &Url,
    bearer: &str,
    observe: impl FnOnce(String) -> Result<T>,
) -> Result<T> {
    let fs = format!("azuifer-dfs-{}", Uuid::new_v4().simple());
    let url = dfs.join(&format!("{fs}?resource=filesystem"))?;
    let created = send(
        request(client, Method::PUT, url.clone())
            .bearer_auth(bearer)
            .header("content-length", "0"),
        "create test filesystem",
    )?;
    require_status(&created, 201, "create test filesystem")?;
    let outcome = observe(fs);
    let cleanup = remove_filesystem(client, url, bearer);
    finish_cleanup(outcome, cleanup)
}

pub(super) fn remove_filesystem(client: &Client, url: Url, bearer: &str) -> Result<()> {
    let response = send(
        request(client, Method::DELETE, url).bearer_auth(bearer),
        "delete test filesystem",
    )?;
    if response.status().as_u16() == 404
        && matches!(
            header_text(response.headers(), "x-ms-error-code"),
            Some("FilesystemNotFound" | "ContainerNotFound")
        )
    {
        return Ok(());
    }
    require_status(&response, 202, "delete test filesystem")
}

pub(super) fn observe(
    client: &Client,
    account: &str,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
    source: Source,
    case: Case,
) -> Result<Cassette> {
    let exchanges = match case {
        Case::FilesystemLifecycle => core::filesystem_lifecycle(client, blob, dfs, bearer)?,
        Case::PathAppendFlush => core::path_append_flush(client, blob, dfs, bearer)?,
        Case::ListRename => core::list_rename(client, blob, dfs, bearer)?,
        Case::AclRecursive => access_and_leases::acl_recursive(client, blob, dfs, bearer)?,
        Case::LeasePath => access_and_leases::lease_path(client, blob, dfs, bearer)?,
        Case::DirectorySas => access_and_leases::directory_sas(client, account, blob, dfs, bearer)?,
        Case::PathPropertiesRange => {
            access_and_leases::path_properties_range(client, blob, dfs, bearer)?
        }
        Case::BlobInterop => interop_and_checksums::blob_interop(client, blob, dfs, bearer)?,
        Case::ReadRangeChecksums => {
            interop_and_checksums::read_range_checksums(client, blob, dfs, bearer)?
        }
        Case::AppendExistence => {
            interop_and_checksums::append_existence(client, blob, dfs, bearer)?
        }
        Case::AppendFlush => interop_and_checksums::append_flush(client, blob, dfs, bearer)?,
        Case::CreatePathExpiry => expiry_and_worm::create_path_expiry(client, blob, dfs, bearer)?,
        Case::CreatePathExpiryErrors => {
            expiry_and_worm::create_path_expiry_errors(client, blob, dfs, bearer)?
        }
        Case::RenamePreservesExpiry => {
            expiry_and_worm::rename_preserves_expiry(client, blob, dfs, bearer)?
        }
        Case::BlobSetExpiryHns => expiry_and_worm::blob_set_expiry_hns(client, blob, dfs, bearer)?,
        Case::WormImmutability => {
            return Err(anyhow!("WormImmutability must run through observe_worm"));
        }
    };
    Ok(Cassette::new(source, case, exchanges))
}

pub(super) fn observe_worm(
    client: &Client,
    blob: &Url,
    dfs: &Url,
    bearer: &str,
    create_policy: impl FnOnce(&str) -> Result<String>,
    delete_policy: impl FnOnce(&str, &str) -> Result<()>,
) -> Result<Cassette> {
    let exchanges = expiry_and_worm::worm_immutability(
        client,
        blob,
        dfs,
        bearer,
        create_policy,
        delete_policy,
    )?;
    Ok(Cassette::new(
        Source::Azure,
        Case::WormImmutability,
        exchanges,
    ))
}

pub(super) fn local_worm() -> Result<Cassette> {
    with_local_hns_admin(|client, blob, dfs, admin, bearer| {
        let exchanges = expiry_and_worm::worm_immutability(
            client,
            blob,
            dfs,
            bearer,
            |container| {
                let url = admin.join(&format!(
                    "_admin/containers/{ACCOUNT}/{container}/immutability-policy"
                ))?;
                let response = send(
                    client
                        .put(url)
                        .with_admin_token()
                        .header("content-type", "application/json")
                        .body(r#"{"retention_days":1,"locked":false}"#),
                    "D-19 create local container immutability policy",
                )?;
                require_status(&response, 200, "create local container immutability policy")?;
                let etag = header_text(response.headers(), "etag")
                    .context("missing ETag from local container immutability policy")?
                    .to_owned();
                Ok(etag)
            },
            |container, etag| {
                let url = admin.join(&format!(
                    "_admin/containers/{ACCOUNT}/{container}/immutability-policy"
                ))?;
                let response = send(
                    client
                        .delete(url)
                        .with_admin_token()
                        .header("if-match", etag),
                    "D-19 delete local container immutability policy",
                )?;
                require_status(&response, 200, "delete local container immutability policy")
            },
        )?;
        Ok(Cassette::new(
            Source::Synthetic,
            Case::WormImmutability,
            exchanges,
        ))
    })
}

pub(super) fn local(case: Case) -> Result<Cassette> {
    if case == Case::WormImmutability {
        return local_worm();
    }
    with_local_hns(|client, blob, dfs, bearer| {
        observe(client, ACCOUNT, blob, dfs, bearer, Source::Synthetic, case)
    })
}

pub(super) fn reviewed(case: Case) -> Result<Cassette> {
    let path = super::replay::fixture_path(case.file_stem());
    let file = File::open(&path)
        .with_context(|| format!("could not open reviewed cassette {}", path.display()))?;
    let cassette: Cassette = serde_json::from_slice(&read_bounded(file)?)
        .map_err(|error| anyhow!("invalid {:?} cassette at line {}", case, error.line()))?;
    ensure!(
        cassette.source == Source::Azure && cassette.case == case,
        "unexpected cassette provenance or scenario for {:?}",
        case
    );
    cassette.validate()?;
    Ok(cassette)
}

fn replay(case: Case) -> Result<()> {
    reviewed(case)?.compare(&local(case)?)
}

#[test]
fn replay_dfs_filesystem_lifecycle() -> Result<()> {
    replay(Case::FilesystemLifecycle)
}

#[test]
fn replay_dfs_path_append_flush() -> Result<()> {
    replay(Case::PathAppendFlush)
}

#[test]
fn replay_dfs_list_rename() -> Result<()> {
    replay(Case::ListRename)
}

#[test]
fn replay_dfs_acl_recursive() -> Result<()> {
    replay(Case::AclRecursive)
}

#[test]
fn replay_dfs_lease_path() -> Result<()> {
    replay(Case::LeasePath)
}

#[test]
fn replay_dfs_blob_interop() -> Result<()> {
    replay(Case::BlobInterop)
}

#[test]
fn replay_dfs_directory_sas() -> Result<()> {
    replay(Case::DirectorySas)
}

#[test]
fn replay_dfs_path_properties_range() -> Result<()> {
    replay(Case::PathPropertiesRange)
}

#[test]
fn replay_dfs_read_range_checksums() -> Result<()> {
    replay(Case::ReadRangeChecksums)
}

#[test]
fn replay_dfs_create_path_expiry() -> Result<()> {
    replay(Case::CreatePathExpiry)
}

#[test]
fn replay_dfs_create_path_expiry_errors() -> Result<()> {
    replay(Case::CreatePathExpiryErrors)
}

#[test]
fn replay_dfs_rename_preserves_expiry() -> Result<()> {
    replay(Case::RenamePreservesExpiry)
}

#[test]
fn replay_dfs_append_existence() -> Result<()> {
    replay(Case::AppendExistence)
}

#[test]
fn replay_dfs_append_flush() -> Result<()> {
    replay(Case::AppendFlush)
}

#[test]
fn replay_hns_blob_set_expiry() -> Result<()> {
    replay(Case::BlobSetExpiryHns)
}

#[test]
fn replay_dfs_worm_immutability() -> Result<()> {
    replay(Case::WormImmutability)
}
