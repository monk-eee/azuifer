//! Protocol-boundary rejections that must map to the documented Azure answer.

use super::{Server, client};

/// Blob, Queue and FileREST refuse a header block over 32 KiB before authenticating.
/// (Table has no such bound today; real Azure's answer there is unrecorded.)
#[test]
fn an_oversized_header_block_is_a_400_before_authentication() {
    let server = Server::start(&[], &[]);
    let client = client();
    for service in ["blob", "queue", "file"] {
        let response = client
            .get(format!("{}/devstoreaccount1/probe", server.url(service)))
            .header("x-ms-meta-big", "v".repeat(33 * 1024))
            .send()
            .unwrap();
        let status = response.status().as_u16();
        let code = response
            .headers()
            .get("x-ms-error-code")
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert_eq!(
            (status, code.as_str()),
            (400, "InvalidHeaderValue"),
            "{service}"
        );
    }
}

#[test]
fn table_refuses_an_authorization_scheme_it_does_not_speak() {
    let server = Server::start(&[], &[]);
    let client = client();
    for authorization in ["Basic dXNlcjpwYXNz", "SharedKey", "Negotiate abc"] {
        let response = client
            .get(format!("{}/devstoreaccount1/Tables", server.url("table")))
            .header("authorization", authorization)
            .header("x-ms-version", "2023-11-03")
            .send()
            .unwrap();
        assert_eq!(response.status().as_u16(), 403, "{authorization}");
        let body = response.text().unwrap();
        assert!(
            body.contains("AuthenticationFailed"),
            "{authorization}: {body}"
        );
    }
}
