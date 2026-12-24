//! DFS request authentication: the shared Blob credential checks (Shared Key,
//! account, service and user-delegation SAS, bearer tokens) with DFS addressing
//! and the shared clock (ADR-0011, ADR-0012).

use super::error::DfsError;
use crate::blob;
use crate::{
    blob::auth::{Credentials, Presented, Target},
    config::{Config, Service},
    protocol,
};
use axum::http::request::Parts;
use azuifer_core::auth::{Query, header};
use azuifer_core::{
    address,
    domain::{ApiVersion, BlobKey, BlobPath, Error},
};
use std::time::SystemTime;

pub(super) struct Authenticated {
    pub(super) target: Target,
    /// The request's query parameters, without SAS fields.
    pub(super) query: Query,
    pub(super) credentials: Credentials,
}

pub(super) async fn authenticate(
    parts: &Parts,
    config: &Config,
    now: SystemTime,
    signing_time: SystemTime,
) -> std::result::Result<Authenticated, DfsError> {
    let headers = &parts.headers;
    if headers.len() > 100
        || headers
            .iter()
            .map(|(name, value)| name.as_str().len() + value.len())
            .sum::<usize>()
            > 32768
    {
        return Err(Error::InvalidHeader.into());
    }
    let requested_version = match header(headers, "x-ms-version")? {
        Some(version) => ApiVersion::parse(version)?,
        // SAS and anonymous requests may omit the version; signed requests may not.
        None if !headers.contains_key("authorization") => {
            ApiVersion::parse(config.versions.baseline(Service::Dfs).as_str())?
        }
        None => return Err(Error::InvalidVersion.into()),
    };
    if config
        .versions
        .admit(Service::Dfs, &requested_version)
        .is_none()
    {
        return Err(Error::InvalidVersion.into());
    }
    if header(headers, "authorization")?
        .and_then(|value| value.split_once(' '))
        .is_some_and(|(scheme, _)| scheme == "SharedKeyLite")
    {
        return Err(DfsError::SharedKeyLite);
    }
    let mut query = protocol::parse_query(parts.uri.query())?;
    // DFS accepts `{account}.dfs.{domain}`; the signature covers the path as sent.
    // Azure addresses the filesystem root as `/{filesystem}/?action=...` (trailing slash).
    let (logical, _) = address::resolve("dfs", parts);
    let normalized = logical
        .strip_suffix('/')
        .filter(|trimmed| trimmed.matches('/').count() == 2)
        .unwrap_or(&logical);
    let target = protocol::parse_target(normalized)?;
    let keys = config
        .accounts
        .get(target.account())
        .ok_or(DfsError::AuthorizationFailure)?;
    let signed_target = sas_target(&target, &query);
    let credentials = blob::auth::credentials(&Presented {
        keys,
        oauth: &config.oauth,
        delegation: &config.delegation,
        method: &parts.method,
        signing_path: parts.uri.path(),
        query: &query,
        raw_query: parts.uri.query(),
        headers,
        target: signed_target.as_ref().unwrap_or(&target),
        now,
        signing_time,
    })
    .await?;
    if let Credentials::Sas(ref token) = credentials {
        query.retain(|name, _| {
            !blob::sas::is_sas_param(name) && !token.is_custom_signed_query(name)
        });
    }
    protocol::check_hns_path(&target, config)?;
    Ok(Authenticated {
        target,
        query,
        credentials,
    })
}

/// A directory SAS authorizes listing the directory it names, so a listing is signed
/// against its `directory` parameter as if that path had been addressed.
fn sas_target(target: &Target, query: &Query) -> Option<Target> {
    let Target::Container(key) = target else {
        return None;
    };
    let directory = query
        .get("directory")
        .filter(|value| !matches!(value.as_str(), "" | "/"))?;
    let path = BlobPath::parse(directory.trim_matches('/').to_owned()).ok()?;
    Some(Target::Blob(BlobKey {
        container: key.clone(),
        path,
    }))
}
