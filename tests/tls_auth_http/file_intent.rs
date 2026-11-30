//! `x-ms-file-request-intent` on bearer-token FileREST requests (ADR-0057).

use super::*;

const INTENT: &str = "x-ms-file-request-intent";

fn call_with(
    client: &Client,
    method: Method,
    url: &str,
    token: &str,
    headers: &[(&str, &str)],
) -> Response {
    let mut request = client
        .request(method, url)
        .header("x-ms-version", VERSION)
        .header("authorization", format!("Bearer {token}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.send().expect("a response")
}

#[test]
fn a_bearer_file_request_must_carry_the_backup_intent() {
    let server = Server::start(&["--in-memory", "--tls-generate", "--oauth", "basic"], &[]);
    let trusting = client(Some(&server.generated_certificate()));
    let token = basic_token();
    let base = format!("{}/{ACCOUNT}", server.url("file"));
    let list = format!("{base}?comp=list");
    let share = format!("{base}/intent?restype=share");
    let file = format!("{base}/intent/a.txt");
    let file_headers = [("x-ms-type", "file"), ("x-ms-content-length", "5")];

    for (method, url) in [(Method::GET, &list), (Method::PUT, &share)] {
        let missing = call_with(&trusting, method.clone(), url, &token, &[]);
        assert_eq!(missing.status(), 400, "{method} {url}");
        assert_eq!(error_code(&missing), "MissingRequiredHeader");
        // An empty intent counts as absent, as Azure counts it.
        let empty = call_with(&trusting, method.clone(), url, &token, &[(INTENT, "")]);
        assert_eq!(empty.status(), 400, "{method} {url} with an empty intent");
        assert_eq!(error_code(&empty), "MissingRequiredHeader");
        for bogus in ["bogus", "restore"] {
            let refused = call_with(&trusting, method.clone(), url, &token, &[(INTENT, bogus)]);
            assert_eq!(refused.status(), 400, "{method} {url} with `{bogus}`");
            assert_eq!(error_code(&refused), "InvalidHeaderValue");
        }
    }
    // Refused requests changed nothing.
    let listed = call_with(&trusting, Method::GET, &list, &token, &[(INTENT, "backup")]);
    assert_eq!(listed.status(), 200);
    assert!(!listed.text().unwrap().contains("intent"));

    let backup = [(INTENT, "backup")];
    assert_eq!(
        call_with(&trusting, Method::PUT, &share, &token, &backup).status(),
        201
    );
    let created = call_with(
        &trusting,
        Method::PUT,
        &file,
        &token,
        &[file_headers[0], file_headers[1], backup[0]],
    );
    assert_eq!(created.status(), 201);
    let without = call_with(&trusting, Method::GET, &file, &token, &[]);
    assert_eq!(without.status(), 400);
    assert_eq!(error_code(&without), "MissingRequiredHeader");
    let with = call_with(&trusting, Method::HEAD, &file, &token, &backup);
    assert_eq!(with.status(), 200);

    // Authentication comes first: a bad token is a 401, whatever the intent.
    let unauthenticated = call_with(&trusting, Method::GET, &list, "not-a-jwt", &[]);
    assert_eq!(unauthenticated.status(), 401);
}

#[test]
fn a_bearer_token_is_refused_before_2022_11_02() {
    let server = Server::start(&["--in-memory", "--tls-generate", "--oauth", "basic"], &[]);
    let trusting = client(Some(&server.generated_certificate()));
    let response = trusting
        .get(format!("{}/{ACCOUNT}?comp=list", server.url("file")))
        .header("x-ms-version", "2021-10-04")
        .header("authorization", format!("Bearer {}", basic_token()))
        .send()
        .unwrap();
    // Azure answers 403 AuthenticationFailed: OAuth for Files starts at 2022-11-02 (live, F-33).
    assert_eq!(response.status(), 403);
    assert_eq!(error_code(&response), "AuthenticationFailed");
}
