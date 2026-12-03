//! Copy Blob source validation: source conditions and malformed source URLs.

use super::*;

fn copy(server: &Emulator, source: &str, extra: &[(&str, &str)]) -> Response {
    let mut headers = vec![("x-ms-copy-source", source)];
    headers.extend_from_slice(extra);
    server.send(Method::PUT, &blob("copy"), &headers, b"")
}

#[test]
fn source_conditions_that_fail_are_a_412_source_condition_not_met_and_leave_no_copy() {
    let server = Emulator::memory();
    server.create_container();
    let created = server.put("source", &[], b"payload");
    let etag = created.headers()["etag"].to_str().unwrap().to_owned();
    let source = format!("{}{}", server.blob, blob("source"));

    for (condition, value) in [
        ("x-ms-source-if-match", "\"0x0\"".to_owned()),
        ("x-ms-source-if-none-match", etag.clone()),
        (
            "x-ms-source-if-unmodified-since",
            "Mon, 01 Jan 1990 00:00:00 GMT".to_owned(),
        ),
        (
            "x-ms-source-if-modified-since",
            "Fri, 01 Jan 2100 00:00:00 GMT".to_owned(),
        ),
    ] {
        let response = copy(&server, &source, &[(condition, &value)]);
        assert_eq!(response.status(), 412, "{condition}");
        assert_eq!(error_code(response), "SourceConditionNotMet", "{condition}");
        assert_eq!(
            server.get(&blob("copy")).status(),
            404,
            "{condition} must not create the destination"
        );
    }

    let allowed = copy(&server, &source, &[("x-ms-source-if-match", &etag)]);
    assert_eq!(allowed.status(), 202);
    assert_eq!(
        server.get(&blob("copy")).bytes().unwrap().as_ref(),
        b"payload"
    );
}

#[test]
fn a_copy_source_that_does_not_name_an_account_container_and_blob_is_a_400() {
    let server = Emulator::memory();
    server.create_container();
    server.put("source", &[], b"payload");

    for tail in [
        "/testaccount",
        "/testaccount/container",
        "/testaccount/container/",
        "/testaccount/Bad_Container/source",
        "/BAD ACCOUNT/container/source",
    ] {
        let source = format!("{}{tail}", server.blob);
        let response = copy(&server, &source, &[]);
        assert_eq!(response.status(), 400, "{tail}");
        assert_eq!(error_code(response), "InvalidHeaderValue", "{tail}");
    }
}
