//! Parsing of the path-shaped inputs of DFS requests: positions, directories and rename sources.

use super::error::DfsError;
use crate::{
    auth::{Query, header},
    domain::{BlobKey, BlobPath, ContainerKey, Error, Result},
};
use axum::http::HeaderMap;

pub(super) fn position(query: &Query) -> std::result::Result<u64, DfsError> {
    query
        .get("position")
        .ok_or(DfsError::MissingParameter("position"))?
        .parse()
        .map_err(|_| Error::InvalidQuery.into())
}

pub(super) fn directory_parameter(query: &Query) -> Result<Option<BlobPath>> {
    query
        .get("directory")
        .map(|value| value.trim_matches('/'))
        .filter(|value| !value.is_empty())
        .map(|value| {
            let path = BlobPath::parse(value.to_owned()).map_err(|_| Error::InvalidQuery)?;
            path.check_hns().map_err(|_| Error::InvalidQuery)?;
            Ok(path)
        })
        .transpose()
}

/// `x-ms-rename-source`: a percent-encoded `/{filesystem}/{path}`, optionally with a SAS.
pub(super) fn rename_source(headers: &HeaderMap, target: &ContainerKey) -> Result<BlobKey> {
    let text = header(headers, "x-ms-rename-source")?.ok_or(Error::MissingHeader)?;
    let path_part = text.split('?').next().unwrap_or_default();
    let decoded = percent_encoding::percent_decode_str(path_part)
        .decode_utf8()
        .map_err(|_| Error::InvalidHeader)?;
    // The Go Data Lake client builds the source from the whole URL path, so against a
    // path-style endpoint it names the account too: `/{account}/{filesystem}/{path}`.
    let own = format!("/{}/{}/", target.account.as_str(), target.name.as_str());
    let decoded = match decoded.strip_prefix(&own) {
        Some(rest) => format!("/{}/{rest}", target.name.as_str()),
        None => decoded.into_owned(),
    };
    let (filesystem, path) = decoded
        .strip_prefix('/')
        .and_then(|rest| rest.split_once('/'))
        .ok_or(Error::InvalidHeader)?;
    if filesystem != target.name.as_str() {
        return Err(Error::InvalidInput);
    }
    let path = BlobPath::parse(path.trim_end_matches('/').to_owned())?;
    path.check_hns()?;
    Ok(BlobKey {
        container: target.clone(),
        path,
    })
}

/// An explicit source path must match the request target. SDKs can also send only
/// `?deletionid={id}`; the store still looks up the deletion under the target path.
pub(super) fn undelete_source(headers: &HeaderMap, target: &BlobKey) -> Result<String> {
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
        if decoded_id.is_empty() || !crate::domain::xml_safe(&decoded_id) {
            return Err(Error::InvalidHeader);
        }
        deletion_id = Some(decoded_id.into_owned());
    }
    deletion_id.ok_or(Error::InvalidHeader)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{AccountName, ContainerName};
    use axum::http::HeaderValue;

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
