//! HNS deleted-path listing and restore on the Blob endpoint (D-21).
use crate::{
    blob::encryption::insert_encryption_identity,
    blob::lifecycle::LifecycleError,
    respond::{content_elements, http_date, tier_elements},
    store::{DeletedPathsPage, Undeleted, parse_deleted_cursor},
};
use axum::{
    http::{HeaderMap, HeaderValue, StatusCode},
    response::Response,
};
use azuifer_core::{
    auth::header,
    wire::{Xml, entity_response},
};
use azuifer_core::{
    domain::{BlobKey, Error, PageRequest, Result},
    posix::PathKind,
};

pub(crate) struct DeletedList {
    pub(crate) page: PageRequest,
    marker: Option<String>,
    pub(crate) after: Option<(String, String)>,
}

impl DeletedList {
    pub(crate) fn parse(
        prefix: Option<&str>,
        marker: Option<&str>,
        limit: Option<&str>,
    ) -> Result<Self> {
        let marker = marker.filter(|s| !s.is_empty());
        Ok(Self {
            page: PageRequest::parse(prefix, None, limit)?,
            after: marker.map(parse_deleted_cursor).transpose()?,
            marker: marker.map(str::to_owned),
        })
    }
}

/// An explicit source path must match the request target. SDKs can also send only
/// `?deletionid={id}`; the store still looks up the deletion under the target path.
pub(crate) fn undelete_source(headers: &HeaderMap, target: &BlobKey) -> Result<String> {
    if header(headers, "content-length")?.is_some_and(|n| n.parse::<u64>() != Ok(0))
        || headers.contains_key("transfer-encoding")
    {
        return Err(Error::Ext(LifecycleError::RestoreNonEmptyBody));
    }
    let text = header(headers, "x-ms-undelete-source")?.ok_or(Error::MissingHeader)?;
    let (raw_path, raw_query) = text.split_once('?').ok_or(Error::InvalidHeader)?;
    let decoded = percent_encoding::percent_decode_str(raw_path)
        .decode_utf8()
        .map_err(|_| Error::InvalidHeader)?;
    let candidate = decoded.strip_prefix('/').unwrap_or(&decoded);
    if !raw_path.is_empty() && candidate != target.path.as_str() {
        return Err(Error::InvalidHeader);
    }
    let mut deletion_id: Option<String> = None;
    for pair in raw_query.split('&') {
        let (name, value) = pair.split_once('=').ok_or(Error::InvalidHeader)?;
        if !name.eq_ignore_ascii_case("deletionid") || deletion_id.is_some() {
            return Err(Error::InvalidHeader);
        }
        let decoded_id = percent_encoding::percent_decode_str(value)
            .decode_utf8()
            .map_err(|_| Error::InvalidHeader)?;
        if decoded_id.is_empty() || !azuifer_core::domain::xml_safe(&decoded_id) {
            return Err(Error::InvalidHeader);
        }
        deletion_id = Some(decoded_id.into_owned());
    }
    deletion_id.ok_or(Error::InvalidHeader)
}

pub(crate) fn list_xml(endpoint: &str, container: &str, request: &DeletedList) -> Xml {
    let mut xml = Xml::root(
        "EnumerationResults",
        &[("ServiceEndpoint", endpoint), ("ContainerName", container)],
    );
    if !request.page.prefix.is_empty() {
        xml.element("Prefix", &request.page.prefix);
    }
    if let Some(marker) = &request.marker {
        xml.element("Marker", marker);
    }
    if request.page.limit_given {
        xml.element("MaxResults", &request.page.limit.to_string());
    }
    xml.open("Blobs");
    xml
}

pub(crate) fn listing(mut xml: Xml, page: DeletedPathsPage) -> Result<Response> {
    for item in page.items {
        xml.open("Blob");
        xml.element("Name", &item.name);
        xml.element("DeletionId", &item.deletion_id);
        xml.element("Deleted", "true");
        xml.open("Properties");
        xml.element("Creation-Time", &http_date(item.created)?);
        xml.element("Last-Modified", &http_date(item.entity.modified)?);
        xml.element(
            "Expiry-Time",
            &crate::blob::expiry::http_time(item.expires_at)?,
        );
        xml.element("Etag", item.entity.etag().as_str().trim_matches('"'));
        xml.element(
            "ResourceType",
            if item.is_directory {
                "directory"
            } else {
                "file"
            },
        );
        content_elements(&mut xml, item.length, &item.headers, &item.crc64, &item.md5);
        xml.element("BlobType", item.kind.name());
        tier_elements(&mut xml, item.kind, item.tier)?;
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
        xml.element("OrMetadata", "");
        xml.close("Blob");
    }
    xml.close("Blobs");
    xml.element("NextMarker", &page.next);
    Ok(xml.finish("EnumerationResults", StatusCode::OK))
}

pub(crate) fn undeleted(restored: Undeleted) -> Result<Response> {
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
    // Undelete takes no CPK. A key digest would acknowledge a key the client never sent.
    if !restored.encryption.is_cpk() {
        insert_encryption_identity(headers, &restored.encryption);
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use azuifer_core::domain::{AccountName, BlobPath, ContainerKey, ContainerName};

    fn target(path: &str) -> BlobKey {
        BlobKey {
            container: ContainerKey {
                account: AccountName::parse("acct").unwrap(),
                name: ContainerName::parse("lake").unwrap(),
            },
            path: BlobPath::parse(path.to_owned()).unwrap(),
        }
    }

    fn map(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-ms-undelete-source",
            HeaderValue::from_str(value).unwrap(),
        );
        headers
    }

    #[test]
    fn undelete_source_accepts_leading_slash_bare_path_and_percent_encoding() {
        let key = target("dir/my file.txt");
        assert_eq!(
            undelete_source(&map("/dir/my%20file.txt?deletionid=13300001"), &key),
            Ok("13300001".to_owned())
        );
        assert_eq!(
            undelete_source(&map("dir/my%20file.txt?deletionid=13300002"), &key),
            Ok("13300002".to_owned())
        );
    }

    #[test]
    fn undelete_source_rejects_missing_malformed_or_mismatched_values() {
        let key = target("dir/file.txt");
        assert_eq!(
            undelete_source(&HeaderMap::new(), &key),
            Err(Error::MissingHeader)
        );
        for bad in [
            "dir/file.txt",
            "dir/file.txt?deletionid=",
            "dir/file.txt?other=123",
            "dir/file.txt?deletionid=1&extra=2",
            "/other/file.txt?deletionid=123",
            "//dir/file.txt?deletionid=123",
            "/?deletionid=123",
            "?deletionid=",
            "?deletionid=1&deletionid=2",
        ] {
            assert_eq!(
                undelete_source(&map(bad), &key),
                Err(Error::InvalidHeader),
                "{bad}"
            );
        }
    }
}
