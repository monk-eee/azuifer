//! DFS response bodies and headers.

use super::{error::JSON, request::View};
use crate::{
    blob_encryption::{ContainerEncryption, insert_encryption_identity, read_response_headers},
    blob_expiry,
    domain::{ContainerInfo, Entity, Metadata, Page, PathEntry, Result},
    posix::{Attributes, PathKind},
    respond::{http_date, lease_headers},
    stamp::Ticks,
    store::{DeletedPathsPage, PathRead, PathView, Undeleted},
    wire::{self, Xml, entity_response, json_response, modified, set},
};
use axum::{
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};

/// `x-ms-properties`: `name=base64(value)` pairs in name order.
pub(super) fn properties_text(metadata: &Metadata) -> String {
    metadata
        .iter()
        .map(|(name, value)| format!("{name}={}", STANDARD.encode(value)))
        .collect::<Vec<_>>()
        .join(",")
}

fn properties_header(headers: &mut HeaderMap, metadata: &Metadata) -> Result<()> {
    if metadata.is_empty() {
        return Ok(());
    }
    set(headers, "x-ms-properties", &properties_text(metadata))
}

fn attribute_headers(
    headers: &mut HeaderMap,
    attributes: &Attributes,
    with_acl: bool,
) -> Result<()> {
    set(headers, "x-ms-owner", &attributes.owner)?;
    set(headers, "x-ms-group", &attributes.group)?;
    set(headers, "x-ms-permissions", &attributes.mode().render())?;
    if with_acl {
        set(headers, "x-ms-acl", &attributes.acl_text())?;
    }
    Ok(())
}

pub(super) fn filesystem(
    status: StatusCode,
    entity: Entity,
    metadata: Option<&Metadata>,
    encryption: &ContainerEncryption,
) -> Result<Response> {
    let mut response = entity_response(status, entity)?;
    let headers = response.headers_mut();
    headers.insert("x-ms-namespace-enabled", HeaderValue::from_static("true"));
    set(
        headers,
        "x-ms-default-encryption-scope",
        encryption.display_scope(),
    )?;
    set(
        headers,
        "x-ms-deny-encryption-scope-override",
        encryption.deny_override_str(),
    )?;
    if let Some(metadata) = metadata {
        properties_header(headers, metadata)?;
    }
    Ok(response)
}

pub(super) fn filesystem_updated(entity: Entity) -> Result<Response> {
    entity_response(StatusCode::OK, entity)
}

pub(super) fn filesystem_properties(info: ContainerInfo) -> Result<Response> {
    filesystem(
        StatusCode::OK,
        info.entity,
        Some(&info.metadata),
        &info.encryption,
    )
}

pub(super) fn list_filesystems(page: Page<ContainerInfo>) -> Result<Response> {
    let filesystems = page
        .items
        .into_iter()
        .map(|(name, info)| {
            Ok(serde_json::json!({
                "name": name,
                "etag": info.entity.etag().as_str().trim_matches('"'),
                "lastModified": modified(info.entity)?,
                "defaultEncryptionScope": info.encryption.display_scope(),
                "denyEncryptionScopeOverride": info.encryption.deny_override_str(),
            }))
        })
        .collect::<Result<Vec<_>>>()?;
    list_response(
        serde_json::json!({ "filesystems": filesystems }),
        &page.next,
    )
}

pub(super) fn list_paths(_entity: Entity, page: Page<(PathEntry, Attributes)>) -> Result<Response> {
    let paths = page
        .items
        .into_iter()
        .map(|(name, (entry, attributes))| {
            let (entity, directory, length, created, expires, encryption_scope) = match entry {
                PathEntry::File {
                    entity,
                    length,
                    created,
                    expires,
                    encryption_scope,
                } => (entity, false, length.0, created, expires, encryption_scope),
                PathEntry::Directory {
                    entity,
                    created,
                    encryption_scope,
                } => (entity, true, 0, created, None, encryption_scope),
            };
            let creation_time = Ticks::from_seconds(created).filetime()?.to_string();
            let expiry_time = match expires {
                Some(expires) => Ticks::from_millis(expires).filetime()?.to_string(),
                None => "0".to_owned(),
            };
            // Azure sends every number and boolean as a string, omits isDirectory for files,
            // sends unquoted ETags, and emits "0" for expiryTime when no expiry is set.
            let mut path = serde_json::json!({
                "name": name,
                "etag": entity.etag().as_str().trim_matches('"'),
                "lastModified": modified(entity)?,
                "contentLength": length.to_string(),
                "owner": attributes.owner,
                "group": attributes.group,
                "permissions": attributes.mode().render(),
                "creationTime": creation_time,
                "expiryTime": expiry_time,
            });
            if directory {
                path["isDirectory"] = serde_json::Value::from("true");
            }
            if let Some(scope) = encryption_scope {
                path["EncryptionScope"] = serde_json::Value::from(scope);
            }
            Ok(path)
        })
        .collect::<Result<Vec<_>>>()?;
    list_response(serde_json::json!({ "paths": paths }), &page.next)
}

pub(super) fn list_deleted_paths_json(page: DeletedPathsPage) -> Result<Response> {
    let paths = page
        .items
        .into_iter()
        .map(|item| {
            let creation_time = Ticks::from_seconds(item.created).filetime()?.to_string();
            let mut path = serde_json::json!({
                "name": item.name,
                "deletionId": item.deletion_id,
                "deletedTime": http_date(item.deleted_at)?,
                "remainingRetentionDays": item.remaining_days.to_string(),
                "etag": item.entity.etag().as_str().trim_matches('"'),
                "lastModified": modified(item.entity)?,
                "contentLength": item.length.0.to_string(),
                "owner": item.attributes.owner,
                "group": item.attributes.group,
                "permissions": item.attributes.mode().render(),
                "creationTime": creation_time,
                "expiryTime": "0",
            });
            if item.is_directory {
                path["isDirectory"] = serde_json::Value::from("true");
            }
            if let Some(scope) = item.encryption.scope {
                path["EncryptionScope"] = serde_json::Value::from(scope);
            }
            Ok(path)
        })
        .collect::<Result<Vec<_>>>()?;
    list_response(serde_json::json!({ "paths": paths }), &page.next)
}

pub(super) struct DeletedXmlMeta<'a> {
    pub(super) endpoint: &'a str,
    pub(super) container: &'a str,
    pub(super) prefix: &'a str,
    pub(super) marker: Option<&'a str>,
    pub(super) limit: Option<u32>,
}

pub(super) fn list_deleted_paths_xml(
    meta: DeletedXmlMeta<'_>,
    page: DeletedPathsPage,
) -> Result<Response> {
    let mut xml = Xml::root(
        "EnumerationResults",
        &[
            ("ServiceEndpoint", meta.endpoint),
            ("ContainerName", meta.container),
        ],
    );
    if !meta.prefix.is_empty() {
        xml.element("Prefix", meta.prefix);
    }
    if let Some(marker) = meta.marker {
        xml.element("Marker", marker);
    }
    if let Some(limit) = meta.limit {
        xml.element("MaxResults", &limit.to_string());
    }
    xml.open("Blobs");
    for item in page.items {
        xml.open("Blob");
        xml.element("Name", &item.name);
        xml.element("Deleted", "true");
        xml.element("DeletionId", &item.deletion_id);
        xml.open("Properties");
        xml.element("Creation-Time", &http_date(item.created)?);
        xml.element("Last-Modified", &http_date(item.entity.modified)?);
        xml.element("Etag", item.entity.etag().as_str().trim_matches('"'));
        xml.element("Content-Length", &item.length.0.to_string());
        xml.element(
            "ResourceType",
            if item.is_directory {
                "directory"
            } else {
                "file"
            },
        );
        xml.element("ServerEncrypted", "true");
        if let Some(sha) = &item.encryption.cpk_sha256 {
            xml.element("CustomerProvidedKeySha256", sha);
        }
        if let Some(scope) = &item.encryption.scope {
            xml.element("EncryptionScope", scope);
        }
        xml.element("DeletedTime", &http_date(item.deleted_at)?);
        xml.element("RemainingRetentionDays", &item.remaining_days.to_string());
        xml.close("Properties");
        xml.close("Blob");
    }
    xml.close("Blobs");
    xml.element("NextMarker", &page.next);
    Ok(xml.finish("EnumerationResults", StatusCode::OK))
}

pub(super) fn undeleted(restored: Undeleted) -> Result<Response> {
    let mut response = entity_response(StatusCode::OK, restored.entity)?;
    let headers = response.headers_mut();
    headers.insert("content-length", HeaderValue::from_static("0"));
    headers.insert(
        "x-ms-resource-type",
        HeaderValue::from_static(if restored.kind == PathKind::Directory {
            "directory"
        } else {
            "file"
        }),
    );
    // Undelete takes no CPK. A key digest here would acknowledge a key the client never sent.
    if !restored.encryption.is_cpk() {
        insert_encryption_identity(headers, &restored.encryption);
    }
    Ok(response)
}

pub(super) fn list_response(body: serde_json::Value, next: &str) -> Result<Response> {
    let mut response = json_response(StatusCode::OK, body, JSON);
    if !next.is_empty() {
        set(response.headers_mut(), "x-ms-continuation", next)?;
    }
    Ok(response)
}

/// The response of Read Path (`body`) or Get Path Properties for a file or directory.
pub(super) fn path_view(view: PathView, body: bool, kind: View) -> Result<Response> {
    let with_acl = kind == View::AccessControl;
    let PathView {
        read,
        attributes,
        directory_properties,
        directory_encryption,
    } = view;
    match read {
        PathRead::Directory(entity, _, _) => {
            let mut response = wire::directory_response(StatusCode::OK, entity)?;
            let headers = response.headers_mut();
            headers.insert("x-ms-resource-type", HeaderValue::from_static("directory"));
            // Clients given a path-style (IP) endpoint cannot move to a `blob` host, so
            // AzCopy asks this listener for the Blob view and tests for a folder by metadata.
            headers.insert("x-ms-meta-hdi_isfolder", HeaderValue::from_static("true"));
            set(headers, "x-ms-creation-time", &http_date(entity.modified)?)?;
            read_response_headers(headers, &directory_encryption);
            properties_header(headers, &directory_properties)?;
            attribute_headers(headers, &attributes, with_acl)?;
            Ok(response)
        }
        PathRead::File(download) => {
            let (lease, content) = (download.info.lease, download.info.headers.clone());
            let (created, expires) = (download.info.created, download.info.lifecycle.expires);
            let encryption = download.info.encryption.clone();
            let range_checksum = download.range_checksum.clone();
            let (mut response, metadata) = wire::download_response(*download)?;
            let headers = response.headers_mut();
            headers.insert("x-ms-resource-type", HeaderValue::from_static("file"));
            read_response_headers(headers, &encryption);
            if let Some((name, value)) = range_checksum {
                set(headers, name, &value)?;
            }
            for (name, value) in [
                ("content-encoding", &content.encoding),
                ("content-language", &content.language),
                ("content-disposition", &content.disposition),
                ("cache-control", &content.cache_control),
            ] {
                if !value.is_empty() {
                    set(headers, name, value)?;
                }
            }
            properties_header(headers, &metadata)?;
            attribute_headers(headers, &attributes, with_acl)?;
            if !body {
                lease_headers(headers, lease)?;
                set(headers, "x-ms-creation-time", &http_date(created)?)?;
                if let Some(expires) = expires {
                    set(
                        headers,
                        "x-ms-expiry-time",
                        &blob_expiry::http_time(expires)?,
                    )?;
                }
                if with_acl {
                    headers.remove("content-type");
                }
            }
            Ok(response)
        }
    }
}
