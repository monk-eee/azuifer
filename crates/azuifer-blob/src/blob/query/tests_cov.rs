//! Serialization parsing, chunked output, and per-row error handling of Query Blob Contents
//! that the HTTP tests reach only through well-formed requests.

use super::*;
use azuifer_core::xml_tree;

fn node(xml: &str) -> xml_tree::Node {
    xml_tree::parse(xml.as_bytes()).unwrap()
}

fn delimited_request(sql: &str) -> Request {
    Request {
        query: Query::parse(sql).unwrap(),
        input: Format::Delimited(format::Delimited::default()),
        output: Format::Delimited(format::Delimited::default()),
    }
}

/// The result data concatenated across records, and every error record, in stream order.
fn decode(stream: &[u8]) -> (String, Vec<(bool, String)>) {
    let mut data = String::new();
    let mut errors = Vec::new();
    for record in avro::records(stream) {
        match record {
            avro::Record::Data(chunk) => data.push_str(&chunk),
            avro::Record::Error { fatal, name, .. } => errors.push((fatal, name)),
            avro::Record::Progress { .. } | avro::Record::End(_) => {}
        }
    }
    (data, errors)
}

#[test]
fn an_absent_serialization_is_none_and_unknown_or_columnar_types_are_refused() {
    assert!(matches!(format::serialization(None), Ok(None)));
    let kind = |text: &str| {
        let xml = format!(
            "<InputSerialization><Format><Type>{text}</Type></Format></InputSerialization>"
        );
        format::serialization(Some(&node(&xml))).map(|format| format.is_some())
    };
    assert_eq!(kind("delimited"), Ok(true));
    assert_eq!(kind("json"), Ok(true));
    assert_eq!(kind("arrow"), Err(Error::Unsupported));
    assert_eq!(kind("parquet"), Err(Error::Unsupported));
    assert_eq!(kind("xml"), Err(Error::InvalidXml));
    assert_eq!(
        format::serialization(Some(&node("<InputSerialization />"))).map(|_| ()),
        Err(Error::InvalidXml)
    );
}

#[test]
fn delimited_settings_must_be_single_characters() {
    let with = |inner: &str| {
        let xml = format!(
            "<S><Format><Type>delimited</Type><DelimitedTextConfiguration>{inner}</DelimitedTextConfiguration></Format></S>"
        );
        format::serialization(Some(&node(&xml))).map(|_| ())
    };
    assert_eq!(with("<ColumnSeparator>|</ColumnSeparator>"), Ok(()));
    assert_eq!(
        with("<FieldQuote>\"</FieldQuote><EscapeChar>\\</EscapeChar>"),
        Ok(())
    );
    assert_eq!(
        with("<FieldQuote></FieldQuote><EscapeChar></EscapeChar>"),
        Ok(())
    );
    assert_eq!(
        with("<ColumnSeparator>ab</ColumnSeparator>"),
        Err(Error::InvalidXml)
    );
    assert_eq!(with("<FieldQuote>ab</FieldQuote>"), Err(Error::InvalidXml));
    assert_eq!(with("<EscapeChar>ab</EscapeChar>"), Err(Error::InvalidXml));
}

#[test]
fn without_a_quote_character_fields_are_written_as_they_are() {
    let xml = "<S><Format><Type>delimited</Type><DelimitedTextConfiguration><FieldQuote></FieldQuote></DelimitedTextConfiguration></Format></S>";
    let format = format::serialization(Some(&node(xml))).unwrap().unwrap();
    let columns = [("_1".to_owned(), sql::Value::Str("a,b\"c".into()))];
    assert_eq!(format::write(&columns, &format), "a,b\"c");
    let quoted = format::write(&columns, &Format::Delimited(format::Delimited::default()));
    assert_eq!(quoted, "\"a,b\"\"c\"");
}

#[test]
fn output_larger_than_one_chunk_is_flushed_before_the_end_and_stays_in_order() {
    let request = delimited_request("SELECT _1 FROM BlobStorage");
    let data = "0123456789abcdef\n".repeat(80_000);
    assert!(data.len() > CHUNK_BYTES);
    let stream = run(request, &data);
    assert!(stream.len() > CHUNK_BYTES);
    let records = avro::records(&stream);
    let chunks = records
        .iter()
        .filter(|record| matches!(record, avro::Record::Data(_)))
        .count();
    assert!(chunks > 1, "{chunks} data records");
    assert_eq!(decode(&stream), (data.clone(), vec![]));
    let total = data.len() as u64;
    assert_eq!(
        records[records.len() - 2..],
        [
            avro::Record::Progress {
                scanned: total,
                total
            },
            avro::Record::End(total)
        ]
    );
}

#[test]
fn a_row_error_is_reported_and_the_scan_goes_on_but_an_aggregate_error_stops_it() {
    let rows = "1\nx\n3\n";
    let per_row = run(
        delimited_request("SELECT CAST(_1 AS INT) FROM BlobStorage"),
        rows,
    );
    assert_eq!(
        decode(&per_row),
        (
            "1\n3\n".to_owned(),
            vec![(false, "InvalidTypeConversion".to_owned())]
        )
    );
    let aggregate = run(
        delimited_request("SELECT SUM(CAST(_1 AS INT)) FROM BlobStorage"),
        rows,
    );
    assert_eq!(
        decode(&aggregate),
        (
            String::new(),
            vec![(true, "InvalidTypeConversion".to_owned())]
        )
    );
}

#[test]
fn a_zero_limit_emits_no_rows_and_no_aggregate_row() {
    for sql in [
        "SELECT _1 FROM BlobStorage LIMIT 0",
        "SELECT COUNT(*) FROM BlobStorage LIMIT 0",
    ] {
        let stream = run(delimited_request(sql), "1\n2\n");
        assert_eq!(
            avro::records(&stream),
            [
                avro::Record::Data(String::new()),
                avro::Record::Progress {
                    scanned: 4,
                    total: 4
                },
                avro::Record::End(4)
            ],
            "{sql}"
        );
    }
}

#[test]
fn assertions_read_decoded_records_so_a_sync_marker_resembling_a_row_cannot_fail_them() {
    // Regression: the random 16-byte sync marker once matched a raw `1\n` substring check.
    let stream = run(
        delimited_request("SELECT _1 FROM BlobStorage LIMIT 0"),
        "1\n2\n",
    );
    let sync = stream[stream.len() - 16..].to_vec();
    let colliding = *b"1\n2\n1\n2\n1\n2\n1\n2\n";
    let mut forged = Vec::with_capacity(stream.len());
    let mut rest = stream.as_slice();
    while let Some(at) = rest.windows(16).position(|window| window == sync) {
        forged.extend_from_slice(&rest[..at]);
        forged.extend_from_slice(&colliding);
        rest = &rest[at + 16..];
    }
    forged.extend_from_slice(rest);
    assert!(forged.windows(2).any(|window| window == b"1\n"));
    assert_eq!(decode(&forged), (String::new(), vec![]));
}

#[test]
fn malformed_json_input_becomes_a_fatal_error_record_not_a_failed_request() {
    let request = Request {
        query: Query::parse("SELECT * FROM BlobStorage").unwrap(),
        input: Format::Json {
            record: "\n".into(),
        },
        output: Format::Json {
            record: "\n".into(),
        },
    };
    let text = "{\"a\":1}\n{broken\n";
    let stream = run(request, text);
    assert_eq!(
        decode(&stream),
        (
            "{\"a\":1}\n".to_owned(),
            vec![(true, "InvalidInput".to_owned())]
        ),
        "the rows before the bad one were already sent"
    );
}

/// Feeds the blob in pieces of `size` bytes, as the HTTP path does with larger ones.
fn run_in_pieces(request: Request, blob: &[u8], size: usize) -> Vec<u8> {
    let mut scan = Scan::new(request, blob.len() as u64, 0);
    let mut stream = Vec::new();
    let mut pieces = blob.chunks(size);
    while !scan.done {
        let piece = pieces.next();
        scan.text.extend_from_slice(piece.unwrap_or_default());
        stream.extend(scan.step(piece.is_none()));
    }
    stream
}

fn run(request: Request, text: &str) -> Vec<u8> {
    run_in_pieces(request, text.as_bytes(), text.len().max(1))
}

#[test]
fn the_answer_does_not_depend_on_the_size_of_the_pieces_read() {
    let mut blob = "name,n\n\u{e9}t\u{e9},1\n\"a\nb\",x\nz,3"
        .as_bytes()
        .to_vec();
    blob.splice(8..8, *b"\xff,7\n");
    for sql in [
        "SELECT name, CAST(n AS INT) FROM BlobStorage",
        "SELECT name FROM BlobStorage LIMIT 2",
        "SELECT COUNT(*) FROM BlobStorage",
    ] {
        let request = || {
            let mut request = delimited_request(sql);
            request.input = Format::Delimited(format::Delimited {
                headers: true,
                ..Default::default()
            });
            request
        };
        let whole = avro::records(&run_in_pieces(request(), &blob, blob.len()));
        let (data, errors) = decode(&run_in_pieces(request(), &blob, blob.len()));
        assert!(!data.is_empty(), "{sql}");
        for size in 1..blob.len() {
            let stream = run_in_pieces(request(), &blob, size);
            assert_eq!(
                decode(&stream),
                (data.clone(), errors.clone()),
                "{sql}: {size}"
            );
            assert_eq!(avro::records(&stream).last(), whole.last(), "{sql}: {size}");
        }
    }
}
