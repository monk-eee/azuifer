//! Sub-request parsing and rendering edges of `$batch`: duplicated headers, stray body
//! lines, envelope headers, boundary handling, and responses too large to embed.

use super::*;

fn part(envelope: &str, request: &str) -> String {
    format!("--b1\r\n{envelope}\r\n\r\n{request}\r\n--b1--\r\n")
}

const ENVELOPE: &str =
    "Content-Type: application/http\r\nContent-Transfer-Encoding: binary\r\nContent-ID: 3";

fn parse(request: &str) -> Result<Vec<Subrequest>> {
    parse_body(part(ENVELOPE, request).as_bytes(), "b1")
}

#[test]
fn a_header_sent_twice_or_text_after_the_headers_makes_the_item_invalid() {
    assert_eq!(
        parse("DELETE /a/b/c HTTP/1.1\r\nx-ms-date: a\r\nX-MS-Date: b\r\n\r\n").map(|_| ()),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        parse("DELETE /a/b/c HTTP/1.1\r\nx-ms-date: a\r\n\r\nstray body\r\n").map(|_| ()),
        Err(Error::InvalidInput)
    );
    assert!(parse("DELETE /a/b/c HTTP/1.1\r\nx-ms-date: a\r\n\r\n").is_ok());
}

#[test]
fn the_request_line_needs_exactly_a_method_a_target_and_an_http_1_version() {
    for bad in [
        "DELETE /a/b/c\r\n\r\n",
        "DELETE /a/b/c HTTP/1.1 extra\r\n\r\n",
        "DELETE /a/b/c HTTP/2\r\n\r\n",
        "DELETE //evil/b/c HTTP/1.1\r\n\r\n",
        "DELETE https://host/a/b/c HTTP/1.1\r\n\r\n",
        "DEL ETE /a HTTP/1.1\r\n\r\n",
        "\r\n\r\n",
    ] {
        assert_eq!(parse(bad).map(|_| ()), Err(Error::InvalidInput), "{bad:?}");
    }
}

#[test]
fn a_target_without_its_leading_slash_is_accepted_as_the_dotnet_sdk_sends_it() {
    let requests = parse("DELETE a/b/c HTTP/1.1\r\n\r\n").unwrap();
    assert_eq!(requests[0].target, "/a/b/c");
    assert_eq!(requests[0].content_id.as_deref(), Some("3"));
}

#[test]
fn a_sub_request_envelope_needs_the_http_content_type_and_binary_encoding() {
    for envelope in [
        "Content-Type: text/plain\r\nContent-Transfer-Encoding: binary",
        "Content-Type: application/http\r\nContent-Transfer-Encoding: base64",
        "Content-Transfer-Encoding: binary",
        "Content-Type: application/http",
    ] {
        let body = part(envelope, "DELETE /a/b/c HTTP/1.1\r\n\r\n");
        assert_eq!(
            parse_body(body.as_bytes(), "b1").map(|_| ()),
            Err(Error::InvalidInput),
            "{envelope}"
        );
    }
    let loose = "content-type: Application/HTTP\r\ncontent-transfer-encoding: BINARY";
    let body = part(loose, "DELETE /a/b/c HTTP/1.1\r\n\r\n");
    let requests = parse_body(body.as_bytes(), "b1").unwrap();
    assert_eq!(requests[0].content_id, None);
}

#[test]
fn an_envelope_header_that_is_not_a_header_line_is_invalid() {
    let body = part(
        "Content-Type: application/http\r\nnot a header line",
        "DELETE /a/b/c HTTP/1.1\r\n\r\n",
    );
    assert_eq!(
        parse_body(body.as_bytes(), "b1").map(|_| ()),
        Err(Error::InvalidInput)
    );
    let bad_name = part(
        "Content-Type: application/http\r\nbad name: x",
        "DELETE /a/b/c HTTP/1.1\r\n\r\n",
    );
    assert_eq!(
        parse_body(bad_name.as_bytes(), "b1").map(|_| ()),
        Err(Error::InvalidInput)
    );
}

#[test]
fn a_section_that_does_not_start_on_its_own_line_or_lacks_a_blank_line_is_refused() {
    assert_eq!(
        parse_body(b"--b1 Content-Type: x\r\n--b1--\r\n", "b1").map(|_| ()),
        Err(Error::InvalidInput)
    );
    assert_eq!(
        parse_body(
            b"--b1\r\nContent-Type: application/http\r\n--b1--\r\n",
            "b1"
        )
        .map(|_| ()),
        Err(Error::InvalidBatchEnvelope)
    );
    assert_eq!(
        parse_body(&[0xff, 0xfe], "b1").map(|_| ()),
        Err(Error::InvalidInput)
    );
    // Text before the first boundary is ignored, and bare line feeds are accepted.
    let lf = "preamble\n--b1\nContent-Type: application/http\nContent-Transfer-Encoding: binary\n\nDELETE /a/b/c HTTP/1.1\n\n--b1--\n";
    assert_eq!(parse_body(lf.as_bytes(), "b1").unwrap().len(), 1);
}

#[test]
fn a_closing_boundary_alone_is_an_empty_envelope_and_a_missing_one_still_parses() {
    assert_eq!(
        parse_body(b"--b1--\r\n", "b1").map(|_| ()),
        Err(Error::InvalidBatchEnvelope)
    );
    let unterminated = format!("--b1\r\n{ENVELOPE}\r\n\r\nDELETE /a/b/c HTTP/1.1\r\n\r\n\r\n");
    assert_eq!(parse_body(unterminated.as_bytes(), "b1").unwrap().len(), 1);
}

#[test]
fn only_deletes_without_comp_and_tier_puts_have_a_kind() {
    let kind_of = |request: &str| {
        let requests = parse(request).unwrap();
        kind(&requests[0])
    };
    assert_eq!(
        kind_of("DELETE /a/b/c?snapshot=s HTTP/1.1\r\n\r\n"),
        Ok("delete")
    );
    assert_eq!(
        kind_of("PUT /a/b/c?x=1&comp=tier HTTP/1.1\r\n\r\n"),
        Ok("tier")
    );
    for bad in [
        "GET /a/b/c HTTP/1.1\r\n\r\n",
        "PUT /a/b/c HTTP/1.1\r\n\r\n",
        "PUT /a/b/c?comp=lease HTTP/1.1\r\n\r\n",
        "DELETE /a/b/c?comp=tier HTTP/1.1\r\n\r\n",
    ] {
        assert_eq!(kind_of(bad), Err(Error::InvalidInput), "{bad:?}");
    }
}

#[test]
fn check_kinds_refuses_an_empty_batch_and_mixed_kinds() {
    assert_eq!(check_kinds(&[]), Err(Error::InvalidBatchEnvelope));
    let delete = parse("DELETE /a/b/c HTTP/1.1\r\n\r\n").unwrap();
    let tier = parse("PUT /a/b/c?comp=tier HTTP/1.1\r\n\r\n").unwrap();
    let mixed: Vec<Subrequest> = delete.into_iter().chain(tier).collect();
    assert_eq!(check_kinds(&mixed), Err(Error::MixedBatchOperations));
}

#[tokio::test]
async fn a_response_too_large_to_embed_is_an_internal_error_not_a_truncated_part() {
    let mut response = crate::respond::empty(StatusCode::OK);
    *response.body_mut() = Body::from(vec![b'x'; MAX_RESPONSE_PART_BYTES + 1]);
    let rendered = render_part(
        None,
        "00000000-0000-0000-0000-000000000001",
        Ok(response),
        "2023-11-03",
        "resp",
        SystemTime::UNIX_EPOCH,
    )
    .await;
    assert_eq!(rendered, Err(Error::Internal));
}

#[tokio::test]
async fn an_item_with_a_body_gets_a_content_length_and_status_lines_are_canonical() {
    let mut response = crate::respond::empty(StatusCode::BAD_REQUEST);
    *response.body_mut() = Body::from("oops");
    let rendered = render_part(
        Some("9"),
        "00000000-0000-0000-0000-000000000001",
        Ok(response),
        "2023-11-03",
        "resp",
        SystemTime::UNIX_EPOCH,
    )
    .await
    .unwrap();
    assert!(rendered.contains("content-length: 4\r\n"));
    assert!(rendered.ends_with("oops\r\n"));
    assert_eq!(status_line(StatusCode::ACCEPTED), "HTTP/1.1 202 Accepted");
    assert_eq!(
        status_line(StatusCode::from_u16(599).unwrap()),
        "HTTP/1.1 599 "
    );
}
