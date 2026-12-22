//! The loopback client the exporter reads with: unsigned bearer tokens against a private
//! `--oauth basic` instance of this binary, so every read goes through the services' own handlers.

use crate::error::{Result, bail};
use axum::http::HeaderMap;
use azuifer_core::{
    http_client::{HttpClient, HttpResponse, Uri, client_tokio, encode_query},
    xml_tree::{self, Node},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use futures_util::TryStreamExt as _;
use ohno::IntoAppError as _;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use std::{
    pin::pin,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// The first version at which bearer tokens may list shares (ADR-0059); the reader skips the
/// version check, so every service answers it with the 2023-11-03 behavior otherwise.
const API_VERSION: &str = "2024-11-04";
const TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const OBJECT: &str = "11111111-2222-3333-4444-555555555555";
/// Everything but unreserved characters, and `/`, which separates the segments of a name.
const PATH: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'/')
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

#[derive(Clone, Copy)]
pub(super) enum Service {
    Blob,
    Queue,
    Table,
    File,
}

pub(super) struct Client {
    http: HttpClient,
    token: String,
    blob: String,
    queue: String,
    table: String,
    file: String,
}

/// The path of a resource below an account: each name is percent-encoded and `/` is kept.
pub(super) fn path(segments: &[&str]) -> String {
    segments
        .iter()
        .map(|segment| utf8_percent_encode(segment, PATH).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

fn token() -> Result<String> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let part = |value: serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
    Ok(format!(
        "{}.{}.",
        part(serde_json::json!({ "alg": "none", "typ": "JWT" })),
        part(serde_json::json!({
            "iss": format!("https://sts.windows.net/{TENANT}/"),
            "aud": "https://storage.azure.com",
            "iat": now,
            "nbf": now.saturating_sub(60),
            "exp": now + 3600,
            "oid": OBJECT,
            "tid": TENANT,
        }))
    ))
}

impl Client {
    pub(super) fn new(blob: String, queue: String, table: String, file: String) -> Result<Self> {
        Ok(Self {
            http: client_tokio(),
            token: token()?,
            blob,
            queue,
            table,
            file,
        })
    }

    fn base(&self, service: Service) -> &str {
        match service {
            Service::Blob => &self.blob,
            Service::Queue => &self.queue,
            Service::Table => &self.table,
            Service::File => &self.file,
        }
    }

    pub(super) async fn get(
        &self,
        service: Service,
        account: &str,
        resource: &str,
        query: &[(&str, &str)],
        accept: Option<&str>,
    ) -> Result<HttpResponse> {
        let base = self.base(service);
        let mut url = if resource.is_empty() {
            format!("{base}/{account}")
        } else {
            format!("{base}/{account}/{resource}")
        };
        if !query.is_empty() {
            url.push('?');
            url.push_str(&encode_query(query));
        }
        let uri = Uri::try_from(url.as_str())
            .into_app_err_with(|| format!("invalid request URI for {resource} on {account}"))?;
        let mut request = self
            .http
            .get(uri)
            .header("authorization", format!("Bearer {}", self.token))
            .header("x-ms-version", API_VERSION)
            .timeout(Duration::from_secs(60));
        if matches!(service, Service::File) {
            request = request.header("x-ms-file-request-intent", "backup");
        }
        if let Some(accept) = accept {
            request = request.header("accept", accept);
        }
        let response = request
            .fetch()
            .await
            .into_app_err_with(|| format!("GET {resource} on {account} failed"))?;
        let status = response.status();
        if !status.is_success() {
            let code = response
                .headers()
                .get("x-ms-error-code")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("");
            bail!("GET {resource} on {account} answered {status} {code}");
        }
        Ok(response)
    }

    pub(super) async fn bytes(
        &self,
        service: Service,
        account: &str,
        resource: &str,
        query: &[(&str, &str)],
    ) -> Result<(Vec<u8>, HeaderMap)> {
        let response = self.get(service, account, resource, query, None).await?;
        let headers = response.headers().clone();
        // `into_bytes` stops at 2 GiB and keeps a second copy; the caller already checked the size
        // against its memory budget.
        let mut stream = pin!(response.into_body().into_stream());
        let mut body = Vec::new();
        while let Some(chunk) = stream
            .try_next()
            .await
            .into_app_err("could not read a body")?
        {
            for (piece, _) in chunk.slices() {
                body.extend_from_slice(piece);
            }
        }
        Ok((body, headers))
    }

    pub(super) async fn xml(
        &self,
        service: Service,
        account: &str,
        resource: &str,
        query: &[(&str, &str)],
    ) -> Result<Node> {
        let (body, _) = self.bytes(service, account, resource, query).await?;
        xml_tree::parse(&body).map_err(|_| ohno::app_err!("{resource} returned invalid XML"))
    }

    /// Every page of an XML listing, following `NextMarker`.
    pub(super) async fn xml_pages(
        &self,
        service: Service,
        account: &str,
        resource: &str,
        query: &[(&str, &str)],
    ) -> Result<Vec<Node>> {
        let mut pages = Vec::new();
        let mut marker = String::new();
        loop {
            let mut page_query = query.to_vec();
            page_query.push(("maxresults", "100"));
            if !marker.is_empty() {
                page_query.push(("marker", marker.as_str()));
            }
            let page = self.xml(service, account, resource, &page_query).await?;
            let next = page.text_of("NextMarker").unwrap_or_default().to_owned();
            pages.push(page);
            if next.is_empty() {
                return Ok(pages);
            }
            marker = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_encoded_per_segment_and_keeps_its_separators() {
        assert_eq!(path(&["a b", "dir/x#y.bin"]), "a%20b/dir/x%23y.bin");
        assert_eq!(path(&["plain-1_2.~"]), "plain-1_2.~");
    }

    #[test]
    fn the_token_has_three_dot_separated_parts_and_no_signature() {
        let token = token().unwrap();
        let parts: Vec<_> = token.split('.').collect();
        assert_eq!((parts.len(), parts[2]), (3, ""));
    }
}
