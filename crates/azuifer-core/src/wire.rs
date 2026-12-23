use crate::{
    domain::{Entity, Error, Metadata, Result},
    exec,
};
use axum::{
    body::{Body, BodyDataStream, Bytes, HttpBody as _},
    extract::Request,
    http::{HeaderMap, HeaderValue, StatusCode, Version, header},
    response::Response,
};
use futures_util::{Stream, StreamExt as _};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, Once},
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Up to this much of an unread body is read before the answer, so that the connection can be used
/// again. Longer bodies are answered first.
const EARLY_ERROR_DRAIN_LIMIT: usize = 1024 * 1024;
/// How long that may delay the answer.
const EARLY_ERROR_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);
/// After the answer the rest is thrown away for as long as it keeps arriving, because closing a
/// socket with unread bytes resets it and the client may never see the answer (RFC 9112, 9.6).
const DISCARD_IDLE: Duration = Duration::from_secs(5);
/// The largest body of any request in Azure (Put Blob, 5,000 MiB). Nobody who sends more than this
/// is waiting for the answer.
const DISCARD_LIMIT: usize = 5000 << 20;

/// Lets an accepted connection send each part of an answer at once. Otherwise the system holds a
/// short part back until the client confirms the one before, which clients delay by about 40 ms.
pub fn send_at_once(stream: &tokio::net::TcpStream) {
    if let Err(error) = stream.set_nodelay(true) {
        // The connection works without it, only slower.
        static LOGGED: Once = Once::new();
        LOGGED.call_once(|| {
            crate::observability::record(crate::observability::NoDelayFailedEvent {
                error: error.to_string(),
            });
        });
    }
}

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

pub fn unsatisfied_range(headers: &mut HeaderMap, length: u64) -> Result<()> {
    set(headers, "content-range", &format!("bytes */{length}"))
}

/// Minimal XML writer shared by every XML-speaking service.
pub struct Xml(String);

impl Xml {
    pub fn root(name: &str, attributes: &[(&str, &str)]) -> Self {
        let mut xml = Self("<?xml version=\"1.0\" encoding=\"utf-8\"?>".to_owned());
        xml.start(name, attributes);
        xml
    }

    fn start(&mut self, tag: &str, attributes: &[(&str, &str)]) {
        self.0.push('<');
        self.0.push_str(tag);
        for (key, value) in attributes {
            self.0.push(' ');
            self.0.push_str(key);
            self.0.push_str("=\"");
            self.text(value);
            self.0.push('"');
        }
        self.0.push('>');
    }

    pub fn open(&mut self, tag: &str) {
        self.start(tag, &[]);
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
        self.start(tag, attributes);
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
/// [`drain_unread_body`] can deal with it before Hyper closes the socket.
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

/// Makes sure that HTTP/1.1 clients see an answer given before their whole body was read, such as an
/// error. A short rest is read first and the connection stays usable; otherwise the answer goes out
/// with `Connection: close` and the rest is discarded behind it. `run` gives the answer.
pub async fn drain_unread_body<F, Fut>(request: Request, run: F) -> Response
where
    F: FnOnce(Request) -> Fut,
    Fut: Future<Output = Response>,
{
    drain_unread_body_with(
        EARLY_ERROR_DRAIN_LIMIT,
        EARLY_ERROR_DRAIN_TIMEOUT,
        request,
        run,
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

    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);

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
    let Some(mut unread) = unread else {
        return response;
    };
    if response.status().is_informational() {
        return response;
    }
    // Neither of these clients is sending: one waits to be told to, the other fell silent.
    let silent = (expect_100_continue && !unread.polled) || is_timeout_response(&response);
    if !silent && declared <= limit {
        let budget = limit.saturating_sub(unread.read);
        let drained = tokio::time::timeout(timeout, drain_stream(&mut unread.stream, budget));
        if matches!(drained.await, Ok(true)) {
            return response;
        }
    }
    mark_connection_close(version, &mut response);
    // HTTP/2 can end one stream without closing the connection.
    if !silent && version < Version::HTTP_2 {
        exec::spawn(discard(unread.stream));
    }
    response
}

/// Hyper keeps the connection open while somebody still reads the body.
async fn discard(mut stream: BodyDataStream) {
    let mut discarded = 0usize;
    while let Ok(Some(Ok(chunk))) = tokio::time::timeout(DISCARD_IDLE, stream.next()).await {
        discarded = discarded.saturating_add(chunk.len());
        if discarded > DISCARD_LIMIT {
            return;
        }
    }
}

async fn drain_stream(stream: &mut BodyDataStream, budget: usize) -> bool {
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

    fn connection(response: &Response) -> Option<&str> {
        response
            .headers()
            .get(header::CONNECTION)
            .and_then(|value| value.to_str().ok())
    }

    /// Runs a handler that rejects with `status` without reading the body.
    async fn reject(request: Request, limit: usize, status: StatusCode) -> Response {
        let handler = |_req| async move { empty(status) };
        drain_unread_body_with(limit, Duration::from_millis(200), request, handler).await
    }

    #[tokio::test]
    async fn drains_unread_body_within_cap_without_closing_connection() {
        let (request, polled) = stream_request(
            vec![Bytes::from_static(b"abcd"), Bytes::from_static(b"efgh")],
            false,
        );
        let response = reject(request, 64, StatusCode::BAD_REQUEST).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(connection(&response), None);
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
        let response = reject(request, 20, StatusCode::BAD_REQUEST).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(connection(&response), Some("close"));
        // Stopped as soon as cumulative drained bytes (32) exceeded the 20-byte cap.
        assert_eq!(polled.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn skips_draining_and_sets_connection_close_when_content_length_exceeds_cap() {
        let (mut request, polled) = stream_request(vec![Bytes::from(vec![b'a'; 128])], false);
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("128"));
        let response = reject(request, 64, StatusCode::PAYLOAD_TOO_LARGE).await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(connection(&response), Some("close"));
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
        assert_eq!(connection(&response), None);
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
        assert_eq!(connection(&response), Some("close"));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn does_not_poll_unpolled_expect_100_continue_on_early_rejection() {
        let (mut request, polled) = stream_request(vec![Bytes::from_static(b"never-sent")], false);
        request
            .headers_mut()
            .insert(header::EXPECT, HeaderValue::from_static("100-continue"));
        let response = reject(request, 64, StatusCode::FORBIDDEN).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(polled.load(Ordering::SeqCst), 0);
        assert_eq!(connection(&response), Some("close"));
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
        assert_eq!(connection(&response), Some("close"));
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
        assert_eq!(connection(&response), Some("close"));
    }

    #[tokio::test]
    async fn omits_connection_close_header_on_http2_responses() {
        let (mut request, _polled) = stream_request(vec![Bytes::from(vec![b'a'; 128])], false);
        *request.version_mut() = Version::HTTP_2;
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("128"));
        let response = reject(request, 64, StatusCode::FORBIDDEN).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(connection(&response), None);
    }
}
