use crate::domain::{Entity, Error, Metadata, Result};
use axum::{
    body::{Body, BodyDataStream, Bytes, HttpBody as _},
    extract::Request,
    http::{HeaderMap, HeaderValue, StatusCode, Version, header},
    middleware::Next,
    response::Response,
};
use futures_util::{Stream, StreamExt as _};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::OwnedSemaphorePermit;

/// Maximum unread request-body bytes drained on an early response to avoid TCP RST while
/// bounding work against oversized or hostile uploads.
const EARLY_ERROR_DRAIN_LIMIT: usize = 1024 * 1024;
/// Total wall-clock budget for draining an unread request body before closing the socket.
const EARLY_ERROR_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

pub fn empty(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}

pub fn set(headers: &mut HeaderMap, name: &'static str, value: &str) -> Result<()> {
    let value = HeaderValue::from_str(value).map_err(|_| {
        crate::observability::record(crate::observability::HeaderEncodeErrorEvent { header: name });
        Error::Internal
    })?;
    headers.insert(name, value);
    Ok(())
}

pub fn request_headers(headers: &mut HeaderMap, request_id: &str, now: SystemTime) -> Result<()> {
    set(headers, "x-ms-request-id", request_id)?;
    set(headers, "date", &httpdate::fmt_http_date(now))
}

pub fn http_date(seconds: u64) -> Result<String> {
    if seconds >= 253_402_300_800 {
        crate::observability::record(crate::observability::TimestampRangeErrorEvent);
        return Err(Error::Internal);
    }
    Ok(httpdate::fmt_http_date(
        UNIX_EPOCH + Duration::from_secs(seconds),
    ))
}

pub fn modified(entity: Entity) -> Result<String> {
    http_date(entity.modified)
}

pub fn entity_headers(headers: &mut HeaderMap, entity: Entity) -> Result<()> {
    set(headers, "etag", entity.etag().as_str())?;
    set(headers, "last-modified", &modified(entity)?)
}

pub fn entity_response(status: StatusCode, entity: Entity) -> Result<Response> {
    let mut response = empty(status);
    entity_headers(response.headers_mut(), entity)?;
    Ok(response)
}

pub fn directory_response(status: StatusCode, entity: Entity) -> Result<Response> {
    let mut response = entity_response(status, entity)?;
    let headers = response.headers_mut();
    headers.insert("x-ms-resource-type", HeaderValue::from_static("directory"));
    headers.insert("content-length", HeaderValue::from_static("0"));
    Ok(response)
}

pub fn retain_download_permit(response: &mut Response, permit: OwnedSemaphorePermit) {
    let body = std::mem::replace(response.body_mut(), Body::empty());
    *response.body_mut() = Body::from_stream(body.into_data_stream().map(move |item| {
        let _permit = &permit;
        item
    }));
}

pub fn unsatisfied_range(headers: &mut HeaderMap, length: u64) -> Result<()> {
    set(headers, "content-range", &format!("bytes */{length}"))
}

/// Minimal XML writer shared by every XML-speaking service.
pub struct Xml(String);

impl Xml {
    pub fn root(name: &str, attributes: &[(&str, &str)]) -> Self {
        let mut xml = Self("<?xml version=\"1.0\" encoding=\"utf-8\"?>".to_owned());
        xml.0.push('<');
        xml.0.push_str(name);
        for (key, value) in attributes {
            xml.0.push(' ');
            xml.0.push_str(key);
            xml.0.push_str("=\"");
            xml.text(value);
            xml.0.push('"');
        }
        xml.0.push('>');
        xml
    }

    pub fn open(&mut self, tag: &str) {
        self.0.push('<');
        self.0.push_str(tag);
        self.0.push('>');
    }

    pub fn close(&mut self, tag: &str) {
        self.0.push_str("</");
        self.0.push_str(tag);
        self.0.push('>');
    }

    pub fn entity(&mut self, entity: Entity) -> Result<()> {
        self.entity_properties(entity.modified, entity.etag().as_str())
    }

    pub fn entity_properties(&mut self, modified: u64, etag: &str) -> Result<()> {
        self.element("Last-Modified", &http_date(modified)?);
        self.element("Etag", etag);
        Ok(())
    }

    pub fn metadata(&mut self, metadata: Metadata) {
        self.open("Metadata");
        for (name, value) in metadata {
            self.element(&name, &value);
        }
        self.close("Metadata");
    }

    pub fn blob_metadata(&mut self, metadata: Metadata, cpk: bool) {
        if cpk && !metadata.is_empty() {
            self.element_with("Metadata", &[("Encrypted", "true")], "");
        } else {
            self.metadata(metadata);
        }
    }

    pub fn text(&mut self, value: &str) {
        for ch in value.chars() {
            match ch {
                '&' => self.0.push_str("&amp;"),
                '<' => self.0.push_str("&lt;"),
                '>' => self.0.push_str("&gt;"),
                '"' => self.0.push_str("&quot;"),
                '\'' => self.0.push_str("&apos;"),
                _ => self.0.push(ch),
            }
        }
    }

    pub fn element(&mut self, tag: &str, value: &str) {
        self.open(tag);
        self.text(value);
        self.close(tag);
    }

    pub fn element_with(&mut self, tag: &str, attributes: &[(&str, &str)], value: &str) {
        self.0.push('<');
        self.0.push_str(tag);
        for (key, attr_value) in attributes {
            self.0.push(' ');
            self.0.push_str(key);
            self.0.push_str("=\"");
            self.text(attr_value);
            self.0.push('"');
        }
        self.0.push('>');
        self.text(value);
        self.close(tag);
    }

    pub fn finish(mut self, root: &str, status: StatusCode) -> Response {
        self.close(root);
        let mut response = Response::new(Body::from(self.0));
        *response.status_mut() = status;
        response.headers_mut().insert(
            "content-type",
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        response
    }
}

/// Azure-shaped XML error with the `x-ms-error-code` header.
pub fn xml_error(status: StatusCode, code: &'static str, message: &str) -> Response {
    xml_error_with_details(status, code, message, &[])
}

pub fn correlated_error_message(message: &str, request_id: &str, now: SystemTime) -> String {
    let timestamp = crate::sas::format_time(now);
    let fraction = now
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos() / 100);
    format!(
        "{message}\nRequestId:{request_id}\nTime:{}.{fraction:07}Z",
        timestamp.trim_end_matches('Z')
    )
}

pub fn xml_error_with_details(
    status: StatusCode,
    code: &'static str,
    message: &str,
    details: &[(&str, &str)],
) -> Response {
    let mut xml = Xml::root("Error", &[]);
    xml.element("Code", code);
    xml.element("Message", message);
    for (name, value) in details {
        xml.element(name, value);
    }
    let mut response = xml.finish("Error", status);
    response
        .headers_mut()
        .insert("x-ms-error-code", HeaderValue::from_static(code));
    response
}

fn json_error_value(code: &str, message: &str) -> serde_json::Value {
    serde_json::json!({
        "odata.error": { "code": code, "message": { "lang": "en-US", "value": message } }
    })
}

/// The JSON error document shared by top-level and batch-part Table errors.
pub fn json_error_body(code: &str, message: &str) -> String {
    json_error_value(code, message).to_string()
}

pub fn json_response(
    status: StatusCode,
    body: serde_json::Value,
    content_type: &'static str,
) -> Response {
    let mut response = Response::new(Body::from(body.to_string()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static(content_type));
    response
}

struct UnreadBody {
    stream: BodyDataStream,
    polled: bool,
    read: usize,
}

/// Forwards chunks without locking; if dropped before EOF, hands the remaining stream back so
/// the HTTP edge middleware can perform a bounded drain before Hyper closes the socket.
struct WatchStream {
    stream: Option<BodyDataStream>,
    polled: bool,
    read: usize,
    returned: Arc<Mutex<Option<UnreadBody>>>,
}

impl Stream for WatchStream {
    type Item = std::result::Result<Bytes, axum::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        this.polled = true;
        let Some(stream) = this.stream.as_mut() else {
            return Poll::Ready(None);
        };
        match Pin::new(stream).poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                this.read = this.read.saturating_add(chunk.len());
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(error))) => {
                this.stream = None;
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                this.stream = None;
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for WatchStream {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take()
            && let Ok(mut slot) = self.returned.lock()
        {
            *slot = Some(UnreadBody {
                stream,
                polled: self.polled,
                read: self.read,
            });
        }
    }
}

/// Drains bounded unread request bodies when a handler returns early (RFC 9112 §9.6) so
/// HTTP/1.1 clients receive the error response instead of a TCP reset and can reuse healthy
/// keep-alive sockets; falls back to `Connection: close` if the body exceeds the cap or stalls.
pub async fn drain_unread_body(request: Request, next: Next) -> Response {
    drain_unread_body_with(
        EARLY_ERROR_DRAIN_LIMIT,
        EARLY_ERROR_DRAIN_TIMEOUT,
        request,
        |request| next.run(request),
    )
    .await
}

async fn drain_unread_body_with<F, Fut>(
    limit: usize,
    timeout: Duration,
    request: Request,
    run: F,
) -> Response
where
    F: FnOnce(Request) -> Fut,
    Fut: Future<Output = Response>,
{
    if request.body().is_end_stream() {
        return run(request).await;
    }

    let version = request.version();
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok());
    let expect_100_continue = request
        .headers()
        .get_all(header::EXPECT)
        .iter()
        .any(|value| {
            value.to_str().is_ok_and(|text| {
                text.split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("100-continue"))
            })
        });

    // Skip wrapping bodies declared above the drain cap so large uploads keep Hyper's native
    // Body (and exact size_hint) with zero hot-path overhead.
    if declared.is_some_and(|length| length > limit as u64) {
        let mut response = run(request).await;
        if response.status().is_client_error() || response.status().is_server_error() {
            mark_connection_close(version, &mut response);
        }
        return response;
    }

    let returned = Arc::new(Mutex::new(None));
    let (parts, body) = request.into_parts();
    let wrapped = Body::from_stream(WatchStream {
        stream: Some(body.into_data_stream()),
        polled: false,
        read: 0,
        returned: Arc::clone(&returned),
    });
    let mut response = run(Request::from_parts(parts, wrapped)).await;

    let unread = returned.lock().ok().and_then(|mut slot| slot.take());
    let Some(unread) = unread else {
        return response;
    };
    if response.status().is_informational() {
        return response;
    }

    let should_drain = !(expect_100_continue && !unread.polled) && !is_timeout_response(&response);
    let drained_cleanly = if should_drain {
        let budget = limit.saturating_sub(unread.read);
        tokio::time::timeout(timeout, drain_stream(unread.stream, budget))
            .await
            .unwrap_or(false)
    } else {
        false
    };
    if !drained_cleanly {
        mark_connection_close(version, &mut response);
    }
    response
}

async fn drain_stream(mut stream: BodyDataStream, budget: usize) -> bool {
    let mut drained = 0usize;
    while let Some(chunk) = stream.next().await {
        let Ok(chunk) = chunk else {
            return false;
        };
        drained = drained.saturating_add(chunk.len());
        if drained > budget {
            return false;
        }
    }
    true
}

fn is_timeout_response(response: &Response) -> bool {
    response.status() == StatusCode::REQUEST_TIMEOUT
        || response
            .headers()
            .get("x-ms-error-code")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|code| code.eq_ignore_ascii_case("OperationTimedOut"))
}

fn mark_connection_close(version: Version, response: &mut Response) {
    if version < Version::HTTP_2 {
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use future_assert::FutureTestExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn error_correlation_keeps_seven_fractional_timestamp_digits() {
        for (nanos, expected) in [(0, "0000000"), (123_456_789, "1234567")] {
            let now = UNIX_EPOCH + Duration::new(0, nanos);
            assert_eq!(
                correlated_error_message("failure", "request", now),
                format!("failure\nRequestId:request\nTime:1970-01-01T00:00:00.{expected}Z")
            );
        }
    }

    #[test]
    fn download_permit_is_released_when_a_pending_body_is_cancelled() {
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = permits.clone().acquire_owned().unwrap_ready().unwrap();
        let body = Body::from_stream(futures_util::stream::pending::<
            std::result::Result<Bytes, std::io::Error>,
        >());
        let mut response = Response::new(body);
        retain_download_permit(&mut response, permit);
        let mut waiting = Box::pin(permits.acquire_owned());
        let mut download = Box::pin(axum::body::to_bytes(response.into_body(), 1024));
        download.as_mut().unwrap_pending();
        waiting.as_mut().unwrap_pending();
        drop(download);
        assert!(waiting.as_mut().unwrap_ready().is_ok());
    }

    #[test]
    fn download_permit_is_released_after_the_complete_body() {
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        let permit = permits.clone().acquire_owned().unwrap_ready().unwrap();
        let mut response = Response::new(Body::from("downloaded bytes"));
        retain_download_permit(&mut response, permit);
        let mut waiting = Box::pin(permits.acquire_owned());
        waiting.as_mut().unwrap_pending();
        let bytes = axum::body::to_bytes(response.into_body(), 1024)
            .unwrap_ready()
            .unwrap();
        assert_eq!(bytes, "downloaded bytes");
        assert!(waiting.as_mut().unwrap_ready().is_ok());
    }

    struct CountingStream {
        chunks: Vec<std::result::Result<Bytes, std::io::Error>>,
        polled: Arc<AtomicUsize>,
        pending_after_chunks: bool,
    }

    impl Stream for CountingStream {
        type Item = std::result::Result<Bytes, std::io::Error>;

        fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let this = self.get_mut();
            this.polled.fetch_add(1, Ordering::SeqCst);
            if this.chunks.is_empty() {
                if this.pending_after_chunks {
                    Poll::Pending
                } else {
                    Poll::Ready(None)
                }
            } else {
                Poll::Ready(Some(this.chunks.remove(0)))
            }
        }
    }

    fn stream_request(
        chunks: Vec<Bytes>,
        pending_after_chunks: bool,
    ) -> (Request, Arc<AtomicUsize>) {
        let polled = Arc::new(AtomicUsize::new(0));
        let body = Body::from_stream(CountingStream {
            chunks: chunks.into_iter().map(Ok).collect(),
            polled: Arc::clone(&polled),
            pending_after_chunks,
        });
        let request = Request::builder().method("PUT").uri("/test").body(body);
        (request.unwrap(), polled)
    }

    #[tokio::test]
    async fn drains_unread_body_within_cap_without_closing_connection() {
        let (request, polled) = stream_request(
            vec![Bytes::from_static(b"abcd"), Bytes::from_static(b"efgh")],
            false,
        );
        let response =
            drain_unread_body_with(64, Duration::from_millis(200), request, |_req| async {
                empty(StatusCode::BAD_REQUEST)
            })
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.headers().get(header::CONNECTION).is_none());
        assert_eq!(polled.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn stops_draining_and_sets_connection_close_when_stream_exceeds_cap() {
        let (request, polled) = stream_request(
            vec![
                Bytes::from(vec![b'a'; 16]),
                Bytes::from(vec![b'b'; 16]),
                Bytes::from(vec![b'c'; 16]),
            ],
            false,
        );
        let response =
            drain_unread_body_with(20, Duration::from_millis(200), request, |_req| async {
                empty(StatusCode::BAD_REQUEST)
            })
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(header::CONNECTION)
                .and_then(|value| value.to_str().ok()),
            Some("close")
        );
        // Stopped as soon as cumulative drained bytes (32) exceeded the 20-byte cap.
        assert_eq!(polled.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn skips_draining_and_sets_connection_close_when_content_length_exceeds_cap() {
        let (mut request, polled) = stream_request(vec![Bytes::from(vec![b'a'; 128])], false);
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("128"));
        let response =
            drain_unread_body_with(64, Duration::from_millis(200), request, |_req| async {
                empty(StatusCode::PAYLOAD_TOO_LARGE)
            })
            .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            response
                .headers()
                .get(header::CONNECTION)
                .and_then(|value| value.to_str().ok()),
            Some("close")
        );
        assert_eq!(polled.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn does_not_close_connection_on_large_successful_upload() {
        let (mut request, polled) = stream_request(vec![Bytes::from(vec![b'a'; 128])], false);
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("128"));
        let response =
            drain_unread_body_with(64, Duration::from_millis(200), request, |req| async move {
                let mut stream = req.into_body().into_data_stream();
                while stream.next().await.is_some() {}
                empty(StatusCode::CREATED)
            })
            .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        assert!(response.headers().get(header::CONNECTION).is_none());
        assert_eq!(polled.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn closes_promptly_when_stalled_unread_body_hits_timeout() {
        let (request, _polled) = stream_request(vec![Bytes::from_static(b"partial")], true);
        let started = std::time::Instant::now();
        let response =
            drain_unread_body_with(64, Duration::from_millis(40), request, |_req| async {
                empty(StatusCode::FORBIDDEN)
            })
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            response
                .headers()
                .get(header::CONNECTION)
                .and_then(|value| value.to_str().ok()),
            Some("close")
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn does_not_poll_unpolled_expect_100_continue_on_early_rejection() {
        let (mut request, polled) = stream_request(vec![Bytes::from_static(b"never-sent")], false);
        request
            .headers_mut()
            .insert(header::EXPECT, HeaderValue::from_static("100-continue"));
        let response =
            drain_unread_body_with(64, Duration::from_millis(200), request, |_req| async {
                empty(StatusCode::FORBIDDEN)
            })
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(polled.load(Ordering::SeqCst), 0);
        assert_eq!(
            response
                .headers()
                .get(header::CONNECTION)
                .and_then(|value| value.to_str().ok()),
            Some("close")
        );
    }

    #[tokio::test]
    async fn skips_draining_timeout_responses_immediately() {
        let (request, polled) = stream_request(vec![], true);
        let started = std::time::Instant::now();
        let response = drain_unread_body_with(64, Duration::from_secs(5), request, |_req| async {
            xml_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "OperationTimedOut",
                "timed out",
            )
        })
        .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(polled.load(Ordering::SeqCst), 0);
        assert_eq!(
            response
                .headers()
                .get(header::CONNECTION)
                .and_then(|value| value.to_str().ok()),
            Some("close")
        );
        assert!(started.elapsed() < Duration::from_millis(200));
    }

    #[tokio::test]
    async fn accounts_for_bytes_already_read_when_handler_stops_mid_stream() {
        let (request, polled) = stream_request(
            vec![Bytes::from(vec![b'a'; 12]), Bytes::from(vec![b'b'; 12])],
            false,
        );
        let response =
            drain_unread_body_with(20, Duration::from_millis(200), request, |req| async move {
                let mut stream = req.into_body().into_data_stream();
                let first = stream.next().await.unwrap().unwrap();
                assert_eq!(first.len(), 12);
                empty(StatusCode::PAYLOAD_TOO_LARGE)
            })
            .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        // 12 bytes read by handler + 12 bytes drained = 24 > 20 cap -> close connection.
        assert_eq!(polled.load(Ordering::SeqCst), 2);
        assert_eq!(
            response
                .headers()
                .get(header::CONNECTION)
                .and_then(|value| value.to_str().ok()),
            Some("close")
        );
    }

    #[tokio::test]
    async fn omits_connection_close_header_on_http2_responses() {
        let (mut request, _polled) = stream_request(vec![Bytes::from(vec![b'a'; 128])], false);
        *request.version_mut() = Version::HTTP_2;
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("128"));
        let response =
            drain_unread_body_with(64, Duration::from_millis(200), request, |_req| async {
                empty(StatusCode::FORBIDDEN)
            })
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(response.headers().get(header::CONNECTION).is_none());
    }
}
