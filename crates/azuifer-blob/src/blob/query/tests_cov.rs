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
    let stream = run(&request, &data, data.len() as u64, 16 << 20, 0).unwrap();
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
        &delimited_request("SELECT CAST(_1 AS INT) FROM BlobStorage"),
        rows,
        rows.len() as u64,
        1 << 20,
        0,
    )
    .unwrap();
    assert_eq!(
        decode(&per_row),
        (
            "1\n3\n".to_owned(),
            vec![(false, "InvalidTypeConversion".to_owned())]
        )
    );
    let aggregate = run(
        &delimited_request("SELECT SUM(CAST(_1 AS INT)) FROM BlobStorage"),
        rows,
        rows.len() as u64,
        1 << 20,
        0,
    )
    .unwrap();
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
        let stream = run(&delimited_request(sql), "1\n2\n", 4, 1 << 20, 0).unwrap();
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
        &delimited_request("SELECT _1 FROM BlobStorage LIMIT 0"),
        "1\n2\n",
        4,
        1 << 20,
        0,
    )
    .unwrap();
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
    let stream = run(&request, text, text.len() as u64, 1 << 20, 0).unwrap();
    assert_eq!(
        decode(&stream),
        (String::new(), vec![(true, "InvalidInput".to_owned())])
    );
}

#[test]
fn a_tiny_budget_refuses_the_output_instead_of_growing_without_bound() {
    let request = delimited_request("SELECT _1 FROM BlobStorage");
    let data = "abcdefgh\n".repeat(64);
    assert_eq!(
        run(&request, &data, data.len() as u64, 64, 0),
        Err(Error::TooLarge)
    );
}
