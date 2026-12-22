//! Delimited text and JSON lines: the query request's serialization settings, the input
//! readers, and the output writers.

use super::sql::{Row, Value};
use azuifer_core::{
    domain::{Error, Result},
    xml_tree::Node,
};
use serde_json::Value as Json;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Delimited {
    pub(super) column: char,
    pub(super) quote: Option<char>,
    pub(super) escape: Option<char>,
    pub(super) record: String,
    pub(super) headers: bool,
}

impl Default for Delimited {
    fn default() -> Self {
        Self {
            column: ',',
            quote: Some('"'),
            escape: None,
            record: "\n".to_owned(),
            headers: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) enum Format {
    Delimited(Delimited),
    Json { record: String },
}

fn single(text: &str) -> Result<Option<char>> {
    let mut chars = text.chars();
    match (chars.next(), chars.next()) {
        (None, _) => Ok(None),
        (Some(c), None) => Ok(Some(c)),
        _ => Err(Error::InvalidXml),
    }
}

fn delimited(node: &Node) -> Result<Delimited> {
    let mut config = Delimited::default();
    if let Some(column) = node.child("ColumnSeparator")
        && let Some(c) = single(&column.raw)?
    {
        config.column = c;
    }
    if let Some(quote) = node.child("FieldQuote") {
        config.quote = single(&quote.raw)?;
    }
    if let Some(escape) = node.child("EscapeChar") {
        config.escape = single(&escape.raw)?;
    }
    if let Some(record) = node.child("RecordSeparator")
        && !record.raw.is_empty()
    {
        config.record.clone_from(&record.raw);
    }
    config.headers = node.flag("HasHeaders")?.unwrap_or(false);
    Ok(config)
}

/// The serialization named by an `InputSerialization` or `OutputSerialization` element.
/// `Ok(None)` is an absent element; `Err(Unsupported)` is Arrow or Parquet.
pub(super) fn serialization(node: Option<&Node>) -> Result<Option<Format>> {
    let Some(node) = node else {
        return Ok(None);
    };
    let format = node.child("Format").ok_or(Error::InvalidXml)?;
    Ok(Some(
        match format.text_of("Type").ok_or(Error::InvalidXml)? {
            "delimited" => Format::Delimited(
                format
                    .child("DelimitedTextConfiguration")
                    .map_or_else(|| Ok(Delimited::default()), delimited)?,
            ),
            "json" => {
                let record = format
                    .child("JsonTextConfiguration")
                    .and_then(|config| config.child("RecordSeparator"))
                    .filter(|record| !record.raw.is_empty())
                    .map_or_else(|| "\n".to_owned(), |record| record.raw.clone());
                Format::Json { record }
            }
            "arrow" | "parquet" => return Err(Error::Unsupported),
            _ => return Err(Error::InvalidXml),
        },
    ))
}

/// The complete records at the start of a piece of the blob. Offsets count from the piece.
#[derive(Default)]
pub(super) struct Records {
    pub(super) rows: Vec<(u64, Row)>,
    /// Where the first incomplete record starts; the next piece begins there.
    pub(super) consumed: usize,
    pub(super) error: Option<ReadError>,
}

/// A malformed record: the message and its byte offset.
pub(super) struct ReadError {
    pub(super) message: String,
    pub(super) position: u64,
}

/// Reads the records that are certainly complete in `text`. `last` says nothing follows it, so
/// what is left at the end is a record too.
pub(super) fn read(text: &str, format: &Format, last: bool) -> Records {
    match format {
        Format::Delimited(config) => read_delimited(text, config, last),
        Format::Json { .. } => read_json(text, last),
    }
}

fn read_json(text: &str, last: bool) -> Records {
    let mut stream = serde_json::Deserializer::from_str(text).into_iter::<Json>();
    let mut records = Records::default();
    loop {
        let scanned = stream.byte_offset();
        let start = text.len()
            - text
                .get(scanned..)
                .unwrap_or_default()
                .trim_start_matches(|c: char| c.is_ascii_whitespace())
                .len();
        match stream.next() {
            None => records.consumed = text.len(),
            // A number that ends with the piece may go on in the next one.
            Some(Ok(_)) if !last && stream.byte_offset() == text.len() => records.consumed = start,
            Some(Ok(value)) => {
                records.rows.push((start as u64, Row::Json(value)));
                continue;
            }
            Some(Err(error)) if !last && error.is_eof() => records.consumed = start,
            Some(Err(error)) => {
                records.error = Some(ReadError {
                    message: format!("invalid JSON: {error}"),
                    position: stream.byte_offset() as u64,
                });
            }
        }
        return records;
    }
}

fn read_delimited(text: &str, config: &Delimited, last: bool) -> Records {
    let mut records = Records::default();
    let mut fields: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut in_quote = false;
    let mut quoted = false;
    let mut at = 0;
    let mut record_started = false;
    while let Some(c) = text[at..].chars().next() {
        let next = at + c.len_utf8();
        if in_quote {
            let following = text[next..].chars().next();
            at = next;
            if let Some(escaped) = following
                && Some(c) == config.escape
                && config.escape != config.quote
            {
                field.push(escaped);
                at += escaped.len_utf8();
            } else if Some(c) != config.quote {
                field.push(c);
            } else if following == Some(c) {
                field.push(c);
                at += c.len_utf8();
            } else {
                in_quote = false;
            }
            continue;
        }
        if !config.record.is_empty() && text[at..].starts_with(&config.record) {
            if config.record == "\n" && text[..at].ends_with('\r') {
                field.pop();
            }
            fields.push(std::mem::take(&mut field));
            let row = Row::Csv(std::mem::take(&mut fields));
            records.rows.push((records.consumed as u64, row));
            quoted = false;
            record_started = false;
            at += config.record.len();
            records.consumed = at;
            continue;
        }
        record_started = true;
        if c == config.column {
            fields.push(std::mem::take(&mut field));
            quoted = false;
        } else if Some(c) == config.quote && field.is_empty() && !quoted {
            in_quote = true;
            quoted = true;
        } else {
            field.push(c);
        }
        at = next;
    }
    if last && (record_started || !field.is_empty() || !fields.is_empty()) {
        fields.push(field);
        let row = Row::Csv(fields);
        records.rows.push((records.consumed as u64, row));
        records.consumed = text.len();
    }
    records
}

/// One output record, without its separator.
pub(super) fn write(columns: &[(String, Value)], format: &Format) -> String {
    match format {
        Format::Delimited(config) => columns
            .iter()
            .map(|(_, value)| quote_field(&value.to_text(), config))
            .collect::<Vec<_>>()
            .join(&config.column.to_string()),
        Format::Json { .. } => {
            let mut out = String::from("{");
            let mut wrote = false;
            for (name, value) in columns {
                if matches!(value, Value::Missing) {
                    continue;
                }
                if wrote {
                    out.push(',');
                }
                wrote = true;
                out.push_str(&Json::String(name.clone()).to_string());
                out.push(':');
                out.push_str(&value.to_json().to_string());
            }
            out.push('}');
            out
        }
    }
}

pub(super) fn separator(format: &Format) -> &str {
    match format {
        Format::Delimited(config) => &config.record,
        Format::Json { record } => record,
    }
}

fn quote_field(text: &str, config: &Delimited) -> String {
    let Some(quote) = config.quote else {
        return text.to_owned();
    };
    let needs = text.contains(config.column)
        || text.contains(quote)
        || text.contains('\n')
        || text.contains('\r')
        || (!config.record.is_empty() && text.contains(config.record.as_str()));
    if !needs {
        return text.to_owned();
    }
    let mut out = String::new();
    out.push(quote);
    for c in text.chars() {
        if c == quote {
            out.push(config.escape.unwrap_or(quote));
        }
        out.push(c);
    }
    out.push(quote);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use azuifer_core::xml_tree;

    fn rows(records: &Records) -> Vec<Vec<&str>> {
        records
            .rows
            .iter()
            .map(|(_, row)| match row {
                Row::Csv(fields) => fields.iter().map(String::as_str).collect(),
                Row::Json(_) => unreachable!(),
            })
            .collect()
    }

    #[test]
    fn delimited_text_handles_quotes_embedded_separators_and_crlf() {
        let config = Delimited::default();
        let text = "a,b\r\n1,\"x,\"\"y\"\"\nz\"\r\n,\n";
        let records = read_delimited(text, &config, true);
        assert_eq!(
            rows(&records),
            [vec!["a", "b"], vec!["1", "x,\"y\"\nz"], vec!["", ""]]
        );
        assert!(read_delimited("", &config, true).rows.is_empty());
    }

    #[test]
    fn custom_separators_and_escape_characters_apply() {
        let config = Delimited {
            column: '|',
            record: ";".into(),
            escape: Some('\\'),
            ..Delimited::default()
        };
        let records = read_delimited(r#"a|"b\"c";d|e"#, &config, true);
        assert_eq!(rows(&records), [vec!["a", "b\"c"], vec!["d", "e"]]);
    }

    /// Reads `text` cut in two at every character: the pieces must give the records of the whole.
    fn check_every_cut(text: &str, format: &Format) {
        let whole = read(text, format, true).rows;
        for (cut, _) in text.char_indices() {
            let first = read(&text[..cut], format, false);
            assert!(first.error.is_none(), "cut at {cut}");
            let base = first.consumed as u64;
            let rest = read(&text[first.consumed..], format, true);
            let joined: Vec<_> = first
                .rows
                .into_iter()
                .chain(rest.rows.into_iter().map(|(at, row)| (at + base, row)))
                .collect();
            assert_eq!(joined, whole, "cut at {cut}");
        }
    }

    #[test]
    fn records_do_not_depend_on_where_the_blob_is_cut() {
        let csv = |record: &str, escape| {
            Format::Delimited(Delimited {
                record: record.into(),
                escape,
                ..Delimited::default()
            })
        };
        check_every_cut(
            "a,b\r\n1,\"x,\"\"y\"\"\nz\"\r\n\u{e9},\n,tail",
            &csv("\n", None),
        );
        check_every_cut("a,b\r\n\"q\r\n\\\"\",2\r\n", &csv("\r\n", Some('\\')));
        let json = Format::Json {
            record: "\n".into(),
        };
        check_every_cut(
            "{\"a\":\"\u{e9}\"}\n123 4.5 true [1,2]\n{\"b\":{}} 67",
            &json,
        );
    }

    #[test]
    fn output_quotes_only_what_needs_it() {
        let config = Delimited::default();
        let columns = [
            ("_1".to_owned(), Value::Str("a,b".into())),
            ("_2".to_owned(), Value::Str("say \"hi\"".into())),
            ("_3".to_owned(), Value::Int(3)),
        ];
        assert_eq!(
            write(&columns, &Format::Delimited(config)),
            r#""a,b","say ""hi""",3"#
        );
        assert_eq!(
            write(
                &columns[2..],
                &Format::Json {
                    record: "\n".into()
                }
            ),
            r#"{"_3":3}"#
        );
    }

    #[test]
    fn json_input_is_separator_agnostic_and_reports_bad_text() {
        let records = read_json("{\"a\":1}\n{\"a\":2} {\"a\":3}", true);
        assert_eq!(records.rows.len(), 3);
        let broken = read_json("{\"a\":1}\n{oops", true);
        assert_eq!(
            broken.rows.len(),
            1,
            "the records before the bad one are kept"
        );
        assert!(broken.error.is_some());
    }

    #[test]
    fn serialization_reads_formats_and_refuses_columnar_ones() {
        let parse = |body: &str| {
            let tree = xml_tree::parse(body.as_bytes()).unwrap();
            serialization(tree.child("InputSerialization"))
        };
        let csv = parse(
            "<Q><InputSerialization><Format><Type>delimited</Type><DelimitedTextConfiguration><ColumnSeparator>\t</ColumnSeparator><RecordSeparator>\n</RecordSeparator><FieldQuote/><HasHeaders>true</HasHeaders></DelimitedTextConfiguration></Format></InputSerialization></Q>",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            csv,
            Format::Delimited(Delimited {
                column: '\t',
                quote: None,
                headers: true,
                ..Delimited::default()
            })
        );
        assert!(parse("<Q/>").unwrap().is_none());
        assert_eq!(
            parse("<Q><InputSerialization><Format><Type>parquet</Type></Format></InputSerialization></Q>")
                .unwrap_err(),
            Error::Unsupported
        );
    }
}
