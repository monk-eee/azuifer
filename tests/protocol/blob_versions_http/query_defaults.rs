//! Query Blob Contents request defaults and failure framing.

use super::*;

fn query(server: &Emulator, name: &str, body: &str) -> Response {
    server.send(
        Method::POST,
        &format!("{}?comp=query", blob(name)),
        &[],
        body.as_bytes(),
    )
}

fn request(query_type: &str, input: &str, output: &str) -> String {
    format!(
        "<QueryRequest><QueryType>{query_type}</QueryType>\
         <Expression>SELECT * FROM BlobStorage</Expression>{input}{output}</QueryRequest>"
    )
}

#[test]
fn omitted_serializations_default_to_delimited_and_output_follows_the_input_format() {
    let server = Emulator::memory();
    server.create_container();
    assert_eq!(server.put("rows.csv", &[], b"a,b\n1,2\n").status(), 201);
    assert_eq!(server.put("rows.json", &[], b"{\"a\":1}\n").status(), 201);

    let input = |format: &str| format!("<InputSerialization>{format}</InputSerialization>");
    let cases = [
        // No serialization at all: delimited in, delimited out.
        ("rows.csv", request("SQL", "", ""), "a,b\n1,2\n"),
        // Input given, output omitted: the output mirrors the input format.
        (
            "rows.csv",
            request("SQL", &input(CSV_PLAIN), ""),
            "a,b\n1,2\n",
        ),
        (
            "rows.json",
            request("SQL", &input(JSON_LINES), ""),
            "{\"a\":1}\n",
        ),
    ];
    for (name, body, expected) in cases {
        let response = query(&server, name, &body);
        assert_eq!(response.status(), 200, "{name}");
        let decoded = decode_query(&response.bytes().unwrap());
        assert!(decoded.errors.is_empty(), "{name}: {:?}", decoded.errors);
        assert_eq!(decoded.data, expected, "{name}");
    }
}

#[test]
fn a_request_that_is_not_a_sql_query_request_is_a_400_invalid_xml() {
    let server = Emulator::memory();
    server.create_container();
    assert_eq!(server.put("rows.csv", &[], b"a,b\n").status(), 201);

    for body in [
        request("Regex", "", ""),
        "<Other><Expression>SELECT * FROM BlobStorage</Expression></Other>".to_owned(),
        "<QueryRequest><QueryType>SQL</QueryType></QueryRequest>".to_owned(),
    ] {
        let response = query(&server, "rows.csv", &body);
        assert_eq!(response.status(), 400, "{body}");
        assert_eq!(error_code(response), "InvalidXmlDocument", "{body}");
    }
}

#[test]
fn input_that_does_not_parse_as_the_declared_format_ends_the_stream_with_a_fatal_record() {
    let server = Emulator::memory();
    server.create_container();
    assert_eq!(
        server
            .put("broken.json", &[], b"{\"a\":1}\n{not json\n")
            .status(),
        201
    );
    let body = request(
        "SQL",
        &format!("<InputSerialization>{JSON_LINES}</InputSerialization>"),
        "",
    );
    let response = query(&server, "broken.json", &body);
    assert_eq!(response.status(), 200);
    let decoded = decode_query(&response.bytes().unwrap());
    assert_eq!(decoded.errors.len(), 1, "{:?}", decoded.errors);
    assert!(decoded.errors[0].0, "the error must be fatal");
}
