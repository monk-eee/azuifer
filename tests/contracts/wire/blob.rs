//! The Blob journeys behind recording-plan rows B-28 (tags), B-47 (source checksums on the
//! from-URL writes), B-48 (sealed copies) and B-57 (Query Blob Contents SQL).

use super::{
    Body, Expect, Show,
    probe::{Call, Probe},
};
use crate::contracts::query::avro;
use anyhow::{Context as _, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use crc::{CRC_64_NVME, Crc};
use md5::{Digest as _, Md5};
use reqwest::Method;
use std::{thread::sleep, time::Duration};

const PUT: Method = Method::PUT;
const GET: Method = Method::GET;
const HEAD: Method = Method::HEAD;

const COPIED: Show<'static> = Show {
    present: &["etag", "last-modified", "x-ms-copy-id"],
    exact: &["x-ms-copy-status", "content-length"],
    body: Expect::Empty,
};
const PROPERTIES: Show<'static> = Show {
    present: &[
        "etag",
        "last-modified",
        "x-ms-copy-id",
        "x-ms-copy-progress",
        "x-ms-copy-source",
    ],
    exact: &[
        "content-length",
        "x-ms-blob-type",
        "x-ms-blob-sealed",
        "x-ms-blob-committed-block-count",
        "x-ms-copy-status",
    ],
    body: Expect::Empty,
};
const LISTING: Show<'static> = Show {
    present: &[],
    exact: &["content-type"],
    body: Expect::Leaves,
};
const TAGS: &str =
    "<Tags><TagSet><Tag><Key>purpose</Key><Value>contract</Value></Tag></TagSet></Tags>";
const STALE: &str =
    "<Tags><TagSet><Tag><Key>purpose</Key><Value>stale</Value></Tag></TagSet></Tags>";
const MATCH: &str = "%22purpose%22%3D%27contract%27";
const NO_MATCH: &str = "%22purpose%22%3D%27nothing-has-this%27";

impl Probe<'_> {
    fn blob_put(&self, path: &str, kind: &str, phase: &'static str) -> Result<()> {
        let mut call = Call::blob(PUT, path).header("x-ms-blob-type", kind);
        match kind {
            "AppendBlob" => {}
            "PageBlob" => call = call.header("x-ms-blob-content-length", "512"),
            _ => call = call.body(b"AZUIFER-"),
        }
        self.setup(call, 201, phase)
    }

    fn copy_call(&self, from: &str, to: &str, seal: &str) -> Call {
        Call::blob(PUT, &format!("/{to}"))
            .header(
                "x-ms-copy-source",
                &format!("{}{}/{from}", self.endpoint(), self.share()),
            )
            .header("x-ms-seal-blob", seal)
    }

    /// Row B-48. On Azure a page blob copied with `x-ms-seal-blob: true` succeeds (the header
    /// is ignored), which is why the last step reads the destination rather than a refusal.
    pub(super) fn sealed_copy(&mut self) -> Result<()> {
        self.blob_put("/append", "AppendBlob", "create the append blob")?;
        self.setup(
            Call::blob(PUT, "/append?comp=appendblock").body(b"AZUIFER-"),
            201,
            "append a block",
        )?;
        self.blob_put("/page", "PageBlob", "create the page blob")?;
        self.step(
            "Copy Blob of an append blob with seal true",
            self.copy_call("append", "sealed", "true"),
            COPIED,
        )?;
        self.step(
            "Get Blob Properties of the sealed copy",
            Call::blob(HEAD, "/sealed"),
            PROPERTIES,
        )?;
        self.step(
            "Append Block to the sealed copy",
            Call::blob(PUT, "/sealed?comp=appendblock").body(b"MORE"),
            Show::default(),
        )?;
        self.step(
            "Copy Blob of the sealed copy with seal false",
            self.copy_call("sealed", "unsealed", "false"),
            COPIED,
        )?;
        self.step(
            "Get Blob Properties of the unsealed copy",
            Call::blob(HEAD, "/unsealed"),
            PROPERTIES,
        )?;
        self.step(
            "Copy Blob of a page blob with seal true",
            self.copy_call("page", "page-copy", "true"),
            COPIED,
        )?;
        self.step(
            "Get Blob Properties of the page copy",
            Call::blob(HEAD, "/page-copy"),
            PROPERTIES,
        )?;
        Ok(())
    }

    /// Polls, unrecorded, until the tag index lists `count` blobs for `condition`.
    fn indexed(&self, condition: &str, count: usize) -> Result<()> {
        let path = format!("?restype=container&comp=blobs&where={condition}");
        for _ in 0..40 {
            let reply = self.fetch(Call::blob(GET, &path))?;
            let text = String::from_utf8_lossy(&reply.bytes);
            if reply.status == 200 && text.matches("<Blob>").count() >= count {
                return Ok(());
            }
            sleep(Duration::from_secs(3));
        }
        bail!("the blob index never listed {count} blobs");
    }

    /// Row B-28. Two tagged blobs, so that a page size of one yields a continuation.
    pub(super) fn tags(&mut self) -> Result<()> {
        self.blob_put("/tagged-a", "BlockBlob", "create the first blob")?;
        self.setup(
            Call::blob(PUT, "/tagged-b")
                .header("x-ms-blob-type", "BlockBlob")
                .header("x-ms-tags", "purpose=contract")
                .body(b"AZUIFER-"),
            201,
            "create the second tagged blob",
        )?;
        self.step(
            "Set Blob Tags",
            Call::blob(PUT, "/tagged-a?comp=tags").body(TAGS.as_bytes()),
            Show::default(),
        )?;
        self.step(
            "Get Blob Tags",
            Call::blob(GET, "/tagged-a?comp=tags"),
            LISTING,
        )?;
        self.step(
            "List Blobs including tags",
            Call::blob(
                GET,
                "?restype=container&comp=list&include=tags&prefix=tagged-a",
            ),
            LISTING,
        )?;
        self.indexed(MATCH, 2)?;
        let first = self.step(
            "Find Blobs by Tags with a page size of one",
            Call::blob(
                GET,
                &format!("?restype=container&comp=blobs&where={MATCH}&maxresults=1"),
            ),
            LISTING,
        )?;
        self.step(
            "Find Blobs by Tags that matches nothing",
            Call::blob(
                GET,
                &format!("?restype=container&comp=blobs&where={NO_MATCH}"),
            ),
            LISTING,
        )?;
        self.step(
            "Set Blob Tags with a stale tag condition",
            Call::blob(PUT, "/tagged-a?comp=tags")
                .header("x-ms-if-tags", "\"purpose\" = 'stale'")
                .body(STALE.as_bytes()),
            Show::default(),
        )?;
        self.step(
            "Get Blob Tags is unchanged",
            Call::blob(GET, "/tagged-a?comp=tags"),
            LISTING,
        )?;
        let marker = element(&first.bytes, "NextMarker").context("no continuation marker")?;
        self.step(
            "Find Blobs by Tags resumes at the marker",
            Call::blob(
                GET,
                &format!(
                    "?restype=container&comp=blobs&where={MATCH}&maxresults=1&marker={marker}"
                ),
            ),
            LISTING,
        )?;
        Ok(())
    }
}

const FROM_URL: Show<'static> = Show {
    present: &[
        "content-md5",
        "etag",
        "last-modified",
        "x-ms-content-crc64",
        "x-ms-blob-sequence-number",
        "x-ms-blob-append-offset",
    ],
    exact: &["content-length", "x-ms-request-server-encrypted"],
    body: Expect::Empty,
};
const BLOCK: &str = "?comp=block&blockid=MDAwMQ%3D%3D";
/// 16 and 8 bytes of base64 that no 512-byte source hashes to.
const WRONG_MD5: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const WRONG_CRC64: &str = "AAAAAAAAAAA=";
const SOURCE_BYTES: &[u8] = &[b'A'; 512];

impl Probe<'_> {
    /// Row B-47: the source checksum headers on the from-URL writes, against a 512-byte source
    /// whose own MD5 and CRC64 Azure reports when it is written.
    pub(super) fn source_checksums(&mut self) -> Result<()> {
        self.setup(
            Call::blob(PUT, "/source")
                .header("x-ms-blob-type", "BlockBlob")
                .body(SOURCE_BYTES),
            201,
            "create the source blob",
        )?;
        let md5 = STANDARD.encode(Md5::digest(SOURCE_BYTES));
        let crc = STANDARD.encode(
            Crc::<u64>::new(&CRC_64_NVME)
                .checksum(SOURCE_BYTES)
                .to_le_bytes(),
        );
        let url = format!("{}{}/source", self.endpoint(), self.share());
        let from = |call: Call| call.header("x-ms-copy-source", &url);
        self.blob_put("/page", "PageBlob", "create the page blob")?;
        self.blob_put("/append", "AppendBlob", "create the append blob")?;
        self.step(
            "Put Blob From URL with a matching source MD5",
            from(Call::blob(PUT, "/whole").header("x-ms-blob-type", "BlockBlob"))
                .header("x-ms-source-content-md5", &md5),
            FROM_URL,
        )?;
        self.step(
            "Put Blob From URL with a wrong source MD5",
            from(Call::blob(PUT, "/never").header("x-ms-blob-type", "BlockBlob"))
                .header("x-ms-source-content-md5", WRONG_MD5),
            Show::default(),
        )?;
        self.step(
            "Get Blob of the refused destination",
            Call::blob(GET, "/never"),
            Show::default(),
        )?;
        self.step(
            "Put Block From URL with a matching source MD5",
            from(Call::blob(PUT, &format!("/staged{BLOCK}")))
                .header("x-ms-source-content-md5", &md5),
            FROM_URL,
        )?;
        self.step(
            "Put Block From URL with a matching source CRC64",
            from(Call::blob(PUT, &format!("/staged{BLOCK}")))
                .header("x-ms-source-content-crc64", &crc),
            FROM_URL,
        )?;
        self.step(
            "Put Block From URL with a wrong source CRC64",
            from(Call::blob(PUT, &format!("/staged{BLOCK}")))
                .header("x-ms-source-content-crc64", WRONG_CRC64),
            Show::default(),
        )?;
        self.step(
            "Get Block List of the uncommitted blocks",
            Call::blob(GET, "/staged?comp=blocklist&blocklisttype=uncommitted"),
            LISTING,
        )?;
        let page = |call: Call| {
            from(call)
                .header("x-ms-page-write", "update")
                .header("x-ms-range", "bytes=0-511")
                .header("x-ms-source-range", "bytes=0-511")
        };
        self.step(
            "Put Page From URL with a matching source MD5",
            page(Call::blob(PUT, "/page?comp=page")).header("x-ms-source-content-md5", &md5),
            FROM_URL,
        )?;
        self.step(
            "Put Page From URL with a wrong source MD5",
            page(Call::blob(PUT, "/page?comp=page")).header("x-ms-source-content-md5", WRONG_MD5),
            Show::default(),
        )?;
        self.step(
            "Put Page From URL with both source hash headers",
            page(Call::blob(PUT, "/page?comp=page"))
                .header("x-ms-source-content-md5", &md5)
                .header("x-ms-source-content-crc64", &crc),
            Show::default(),
        )?;
        self.step(
            "Get Page Ranges",
            Call::blob(GET, "/page?comp=pagelist"),
            LISTING,
        )?;
        self.step(
            "Append Block From URL with a matching source CRC64",
            from(Call::blob(PUT, "/append?comp=appendblock"))
                .header("x-ms-source-content-crc64", &crc),
            FROM_URL,
        )?;
        self.step(
            "Append Block From URL with a wrong source MD5",
            from(Call::blob(PUT, "/append?comp=appendblock"))
                .header("x-ms-source-content-md5", WRONG_MD5),
            Show::default(),
        )?;
        self.step(
            "Get Blob of the append blob",
            Call::blob(GET, "/append"),
            Show {
                body: Expect::Bytes(SOURCE_BYTES),
                exact: &["content-length", "x-ms-blob-type"],
                ..Show::default()
            },
        )?;
        Ok(())
    }
}

const QUERY_BLOB: &[u8] = b"{\"id\":1,\"name\":\"  Ann  \",\"tag\":null,\"ts\":\"2024-01-15T10:30:00+05:30\",\"code\":\"a_b\"}\n{\"id\":2,\"name\":\"Bob\",\"ts\":\"2024-03-01T00:00:00Z\",\"code\":\"a%b\"}\n{\"id\":3,\"name\":\"cy\",\"tag\":\"x\",\"ts\":\"2023-12-31T23:59:59Z\",\"code\":\"axb\"}\n";
const JSON_FORMAT: &str = "<Format><Type>json</Type><JsonTextConfiguration><RecordSeparator>&#10;</RecordSeparator></JsonTextConfiguration></Format>";
const QUERIES: [(&str, &str); 11] = [
    (
        "Query with IS MISSING",
        "SELECT id FROM BlobStorage WHERE tag IS MISSING",
    ),
    (
        "Query with IS NULL",
        "SELECT id FROM BlobStorage WHERE tag IS NULL",
    ),
    (
        "Query with a CASE expression",
        "SELECT CASE WHEN id = 1 THEN 'one' ELSE 'other' END AS kind FROM BlobStorage",
    ),
    (
        "Query with a table alias",
        "SELECT s.tag FROM BlobStorage s",
    ),
    (
        "Query with TRIM, SUBSTRING and LIKE with ESCAPE",
        "SELECT TRIM(BOTH ' ' FROM name) AS t, SUBSTRING(code, 1, 2) AS sub FROM BlobStorage WHERE code LIKE 'a\\%b' ESCAPE '\\'",
    ),
    (
        "Query with SUBSTRING FROM and FOR",
        "SELECT SUBSTRING(code FROM 1 FOR 2) AS sub FROM BlobStorage",
    ),
    (
        "Query with timestamp functions",
        "SELECT CAST(ts AS TIMESTAMP) AS c, EXTRACT(YEAR FROM TO_TIMESTAMP(ts)) AS y, EXTRACT(TIMEZONE_HOUR FROM TO_TIMESTAMP(ts)) AS h, EXTRACT(TIMEZONE_MINUTE FROM TO_TIMESTAMP(ts)) AS m, DATE_ADD(day, 1, TO_TIMESTAMP(ts)) AS a, DATE_DIFF(day, TO_TIMESTAMP(ts), TO_TIMESTAMP('2024-12-31T00:00:00Z')) AS d, TO_STRING(TO_TIMESTAMP(ts), 'yyyy-MM-dd') AS s FROM BlobStorage WHERE id = 1",
    ),
    (
        "Query comparing a timestamp with UTCNOW",
        "SELECT id FROM BlobStorage WHERE TO_TIMESTAMP(ts) &lt; UTCNOW()",
    ),
    (
        "Query with a malformed ESCAPE",
        "SELECT id FROM BlobStorage WHERE code LIKE 'a' ESCAPE 'ab'",
    ),
    (
        "Query with a TO_TIMESTAMP that is not a timestamp",
        "SELECT TO_TIMESTAMP('not a date') AS t FROM BlobStorage",
    ),
    (
        "Query projecting a field some rows lack",
        "SELECT tag FROM BlobStorage",
    ),
];

/// The text, byte count and error records of an Avro query result. Progress records vary with
/// timing and are left out.
pub(super) fn query_body(bytes: &[u8]) -> Result<Body> {
    let stream = avro::decode(bytes)?;
    let (mut data, mut scanned, mut errors) = (Vec::new(), None, Vec::new());
    for record in stream.records {
        match record {
            avro::Record::Data(chunk) => data.extend_from_slice(chunk),
            avro::Record::End(total) => scanned = Some(total),
            avro::Record::Error {
                fatal,
                name,
                description,
                position,
            } => errors.push((fatal, name.to_owned(), description.to_owned(), position)),
            avro::Record::Progress { .. } => {}
        }
    }
    Ok(Body::Query {
        data: String::from_utf8(data)?,
        scanned,
        errors,
    })
}

impl Probe<'_> {
    /// Row B-57: the SQL surface of Query Blob Contents over JSON.
    pub(super) fn query_sql(&mut self) -> Result<()> {
        self.setup(
            Call::blob(PUT, "/data")
                .header("x-ms-blob-type", "BlockBlob")
                .header("content-type", "application/json")
                .body(QUERY_BLOB),
            201,
            "create the JSON blob",
        )?;
        for (step, sql) in QUERIES {
            let request = format!(
                "<QueryRequest><QueryType>SQL</QueryType><Expression>{sql}</Expression><InputSerialization>{JSON_FORMAT}</InputSerialization><OutputSerialization>{JSON_FORMAT}</OutputSerialization></QueryRequest>"
            );
            self.step(
                step,
                Call::blob(Method::POST, "/data?comp=query")
                    .header("content-type", "application/xml; charset=UTF-8")
                    .body(request.as_bytes()),
                Show {
                    body: Expect::Query,
                    exact: &["content-type"],
                    ..Show::default()
                },
            )?;
        }
        Ok(())
    }
}

fn element(bytes: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let start = text.find(&format!("<{name}>"))? + name.len() + 2;
    let end = text[start..].find(&format!("</{name}>"))?;
    Some(text[start..start + end].to_owned())
}
