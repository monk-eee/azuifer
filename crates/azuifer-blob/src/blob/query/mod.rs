//! Query Blob Contents (ADR-0027): a SQL subset over delimited or JSON blobs, answered as the
//! Avro stream the SDKs decode.

mod avro;
mod format;
mod sql;

use crate::blob;
use crate::{
    blob::app::App, blob::exec::Context, blob::snapshot::Selector, domain::BlobRead,
    protocol::Operation, respond, store::PathRead,
};
use axum::{
    body::{Body, BodyDataStream, Bytes},
    http::{HeaderValue, StatusCode},
    response::Response,
};
use azuifer_core::wire::{correlated_error_message, xml_error};
use azuifer_core::{
    domain::{Error, Result, xml_safe},
    xml_tree,
};
use format::Format;
use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use sql::{Query, Scope, SqlError};
use std::io;

/// Output is split into data records of about this size.
const CHUNK_BYTES: usize = 1 << 20;

struct Request {
    query: Query,
    input: Format,
    output: Format,
}

fn parse_request(
    root: &xml_tree::Node,
    expression: &str,
) -> Result<std::result::Result<Request, SqlError>> {
    if root.name != "QueryRequest" || root.text_of("QueryType").is_some_and(|t| t != "SQL") {
        return Err(Error::InvalidXml);
    }
    let input = format::serialization(root.child("InputSerialization"))?
        .unwrap_or_else(|| Format::Delimited(format::Delimited::default()));
    let output =
        format::serialization(root.child("OutputSerialization"))?.unwrap_or_else(|| match input {
            Format::Delimited(_) => Format::Delimited(format::Delimited::default()),
            Format::Json { .. } => Format::Json {
                record: "\n".to_owned(),
            },
        });
    Ok(Query::parse(expression).map(|query| Request {
        query,
        input,
        output,
    }))
}

struct Output {
    avro: avro::Writer,
    pending: String,
    separator: String,
    wrote_data: bool,
}

impl Output {
    fn record(&mut self, columns: &[(String, sql::Value)], format: &Format) {
        self.pending.push_str(&format::write(columns, format));
        self.pending.push_str(&self.separator);
        if self.pending.len() >= CHUNK_BYTES {
            self.flush();
        }
    }

    fn flush(&mut self) {
        if !self.pending.is_empty() || !self.wrote_data {
            self.avro.data(self.pending.as_bytes());
            self.pending.clear();
            self.wrote_data = true;
        }
    }

    fn error(&mut self, fatal: bool, name: &str, message: &str, position: u64) {
        // The SDK starts decoding before installing its error handler.
        self.flush();
        self.avro.error(fatal, name, message, position);
    }
}

/// A query part-way through its blob. Each piece of the blob is evaluated on the blocking pool and
/// its output sent before the next is read, so memory does not grow with the blob or the result.
struct Scan {
    request: Request,
    headers: Option<Vec<String>>,
    accumulators: Vec<sql::Accumulator>,
    emitted: u64,
    /// Blob offset of the first byte in `text`.
    base: u64,
    /// Bytes read from the blob that no complete record has used yet.
    text: Vec<u8>,
    out: Output,
    total: u64,
    now_ms: i64,
    done: bool,
}

impl Scan {
    fn new(request: Request, total: u64, now_ms: i64) -> Self {
        Self {
            headers: None,
            accumulators: request.query.accumulators(),
            emitted: 0,
            base: 0,
            text: Vec::new(),
            out: Output {
                avro: avro::Writer::new(),
                pending: String::new(),
                separator: format::separator(&request.output).to_owned(),
                wrote_data: false,
            },
            request,
            total,
            now_ms,
            done: false,
        }
    }

    /// How much text to hold before the next step. A record longer than a piece doubles it, so
    /// rereading that record stays cheap.
    fn wanted(&self) -> usize {
        CHUNK_BYTES.max(self.text.len() * 2)
    }

    /// Evaluates the complete records held, or all of them when nothing follows, and returns the
    /// Avro bytes they produced.
    fn step(&mut self, last: bool) -> Vec<u8> {
        let whole = if last {
            self.text.len()
        } else {
            complete_characters(&self.text)
        };
        let mut text = std::mem::take(&mut self.text);
        let mut rest = text.split_off(whole);
        let text = String::from_utf8(text)
            .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned());
        let records = format::read(&text, &self.request.input, last);
        let mut rows = records.rows;
        if self.headers.is_none()
            && matches!(&self.request.input, Format::Delimited(config) if config.headers)
            && !rows.is_empty()
            && let (_, sql::Row::Csv(names)) = rows.remove(0)
        {
            self.headers = Some(names);
        }
        let mut failed = self.evaluate(&rows);
        if let Some(error) = records.error.filter(|_| !failed) {
            let position = self.base + error.position;
            self.out
                .error(true, "InvalidInput", &error.message, position);
            failed = true;
        }
        let query = &self.request.query;
        let enough = !query.is_aggregate() && query.limit.is_some_and(|n| self.emitted >= n);
        self.done = last || failed || enough;
        if self.done {
            self.finish(failed);
        } else {
            self.base += records.consumed as u64;
            self.text = text.into_bytes().split_off(records.consumed);
            self.text.append(&mut rest);
        }
        self.out.avro.take()
    }

    /// Returns whether a fatal error ended the scan.
    fn evaluate(&mut self, rows: &[(u64, sql::Row)]) -> bool {
        let query = &self.request.query;
        let aggregate = query.is_aggregate();
        let scope = Scope {
            headers: self.headers.as_deref(),
            now_ms: self.now_ms,
        };
        for (position, row) in rows {
            if !aggregate && query.limit.is_some_and(|limit| self.emitted >= limit) {
                break;
            }
            let mut evaluate = || {
                if query.matches(row, &scope)? {
                    if aggregate {
                        query.accumulate(&mut self.accumulators, row, &scope)?;
                    } else {
                        let columns = query.project(row, &scope)?;
                        self.out.record(&columns, &self.request.output);
                        self.emitted += 1;
                    }
                }
                Ok::<_, SqlError>(())
            };
            if let Err(error) = evaluate() {
                let fatal = error.fatal || aggregate;
                let position = self.base + position;
                self.out.error(fatal, error.name, &error.message, position);
                if fatal {
                    return true;
                }
            }
        }
        false
    }

    fn finish(&mut self, failed: bool) {
        let query = &self.request.query;
        if !failed && query.is_aggregate() && query.limit != Some(0) {
            let columns: Vec<_> = query
                .aggregate_names()
                .into_iter()
                .zip(self.accumulators.drain(..).map(sql::Accumulator::finish))
                .collect();
            self.out.record(&columns, &self.request.output);
        }
        self.out.flush();
        self.out.avro.progress(self.total, self.total);
        self.out.avro.end(self.total);
    }
}

/// The length of `bytes` without a UTF-8 character that is cut off at the end.
fn complete_characters(bytes: &[u8]) -> usize {
    for back in 1..=bytes.len().min(3) {
        let byte = bytes[bytes.len() - back];
        if byte & 0xC0 != 0x80 {
            let cut_off = byte.leading_ones() as usize > back;
            return bytes.len() - if cut_off { back } else { 0 };
        }
    }
    bytes.len()
}

/// The next piece of the answer, read and evaluated when the client asks for it.
async fn next_piece(
    (mut scan, mut blob): (Scan, BodyDataStream),
) -> io::Result<Option<(Bytes, (Scan, BodyDataStream))>> {
    while !scan.done {
        let wanted = scan.wanted();
        let mut last = false;
        while scan.text.len() < wanted && !last {
            match blob.try_next().await.map_err(io::Error::other)? {
                Some(chunk) => scan.text.extend_from_slice(&chunk),
                None => last = true,
            }
        }
        let (output, stepped) = azuifer_core::exec::spawn_blocking(move || {
            let output = scan.step(last);
            (output, scan)
        })
        .await
        .map_err(io::Error::other)?;
        scan = stepped;
        if !output.is_empty() {
            return Ok(Some((Bytes::from(output), (scan, blob))));
        }
    }
    Ok(None)
}

/// Runs `scan` over the blob. The first piece is ready when the headers are sent, so a short answer
/// leaves in one write, and content that cannot be read is still answered with an error.
async fn answer(scan: Scan, blob: Body) -> Result<Body> {
    let first = next_piece((scan, blob.into_data_stream()));
    Ok(
        match first.await.map_err(|error| {
            tracing::error!(%error, "could not read the content of a query");
            Error::Internal
        })? {
            None => Body::empty(),
            Some((first, rest)) => Body::from_stream(
                stream::once(async { Ok(first) }).chain(stream::try_unfold(rest, next_piece)),
            ),
        },
    )
}

pub(crate) async fn execute(
    app: &App,
    op: Operation,
    body: Body,
    ctx: &Context<'_>,
) -> Result<Response> {
    let Operation::QueryBlob(key, selector, options, guard) = op else {
        return Err(Error::Unsupported);
    };
    let (bytes, _) = blob::exec::read_bounded(app, body, &options).await?;
    let root = match xml_tree::parse(&bytes) {
        Ok(root) => root,
        Err(Error::InvalidXml) => {
            let message = correlated_error_message(
                "XML specified is not syntactically valid.",
                ctx.request_id,
                app.clock.now(),
            );
            return Ok(xml_error(
                StatusCode::BAD_REQUEST,
                "InvalidXmlDocument",
                &message,
            ));
        }
        Err(error) => return Err(error),
    };
    let expression = root.text_of("Expression").ok_or(Error::InvalidXml)?;
    let request = match parse_request(&root, expression)? {
        Ok(request) => request,
        Err(error) => {
            if !xml_safe(expression) {
                return Err(Error::InvalidXml);
            }
            let detail = if error.name == "InvalidEscape" {
                error.message
            } else {
                format!("Syntax error in query: {expression}")
            };
            let message = correlated_error_message(&detail, ctx.request_id, app.clock.now());
            return Ok(xml_error(
                StatusCode::BAD_REQUEST,
                "ErrorProcessingQueryExpression",
                &message,
            ));
        }
    };
    let read = BlobRead {
        guard,
        range: None,
        with_body: true,
        range_checksum: None,
        customer_key: None,
    };
    let download = match selector {
        Some(selector) => {
            let _: Selector = selector;
            app.store.read_selected(key, selector, read).await?.download
        }
        None => match app.store.read_path(key, read).await? {
            PathRead::File(download) => *download,
            PathRead::Directory(..) => return Err(Error::Unsupported),
        },
    };
    let total = download.info.length.0;
    let mut response = respond::download_response(download, ctx.credentials.overrides())?;
    let content = std::mem::take(response.body_mut());
    let scan = Scan::new(request, total, app.clock.now_millis());
    let headers = response.headers_mut();
    for name in [
        "content-length",
        "content-md5",
        "content-range",
        "x-ms-blob-content-md5",
    ] {
        headers.remove(name);
    }
    headers.insert("content-type", HeaderValue::from_static("avro/binary"));
    *response.body_mut() = answer(scan, content).await?;
    Ok(response)
}

/// Test-only entry point for Bolero fuzzing of Query Blob Contents SQL (ADR-0069).
#[cfg(any(test, feature = "test-util"))]
pub fn fuzz_sql(text: &str) {
    if let Ok(query) = Query::parse(text) {
        let row = sql::Row::Csv(vec!["7".to_owned(), "alpha".to_owned(), "".to_owned()]);
        let scope = Scope {
            headers: None,
            now_ms: 1_700_000_000_000,
        };
        let _ = query.matches(&row, &scope);
        let _ = query.project(&row, &scope);
    }
}

#[cfg(test)]
mod tests_cov;
