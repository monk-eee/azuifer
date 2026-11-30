//! `x-ms-file-request-intent` on bearer-token FileREST requests (ADR-0057). Share and service\n//! management runs at 2024-11-04, the first version a bearer token may call it at (ADR-0059).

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
        .header("x-ms-version", "2024-11-04")
        .header("authorization", format!("Bearer {token}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    request.send().expect("a response")
}

#[test]
fn a_bearer_file_request_must_carry_the_backup_intent() {
    let server = Server::start(
        &[
            "--in-memory",
            "--tls-generate",
            "--oauth",
            "basic",
            "--skip-api-version-check",
        ],
        &[],
    );
    let trusting = client(Some(&server.generated_certificate()));
    let token = basic_token();
    let base = format!("{}/{ACCOUNT}", server.url("file"));
    let list = format!("{base}?comp=list");
    let share = format!("{base}/intent?restype=share");
    let directory = format!("{base}/intent?restype=directory&comp=list");
    let file = format!("{base}/intent/a.txt");
    let file_headers = [("x-ms-type", "file"), ("x-ms-content-length", "5")];

    // Share and service management takes no intent, and ignores a bogus one: Azure answers 200
    // for Get Share Properties with none and with `bogus` (live, F-37).
    assert_eq!(
        call_with(&trusting, Method::PUT, &share, &token, &[]).status(),
        201
    );
    for headers in [&[][..], &[(INTENT, "bogus")][..]] {
        let listed = call_with(&trusting, Method::GET, &list, &token, headers);
        assert_eq!(listed.status(), 200);
        assert!(listed.text().unwrap().contains("intent"));
    }

    for (method, url, extra) in [
        (Method::GET, &directory, &[][..]),
        (Method::PUT, &file, &file_headers[..]),
    ] {
        let sent = |intent: &[(&str, &str)]| {
            let mut headers = extra.to_vec();
            headers.extend_from_slice(intent);
            call_with(&trusting, method.clone(), url, &token, &headers)
        };
        let missing = sent(&[]);
        assert_eq!(missing.status(), 400, "{method} {url}");
        assert_eq!(error_code(&missing), "MissingRequiredHeader");
        // An empty intent counts as absent, as Azure counts it.
        let empty = sent(&[(INTENT, "")]);
        assert_eq!(empty.status(), 400, "{method} {url} with an empty intent");
        assert_eq!(error_code(&empty), "MissingRequiredHeader");
        for bogus in ["bogus", "restore"] {
            let refused = sent(&[(INTENT, bogus)]);
            assert_eq!(refused.status(), 400, "{method} {url} with `{bogus}`");
            assert_eq!(error_code(&refused), "InvalidHeaderValue");
        }
    }
    // Refused requests changed nothing.
    let backup = [(INTENT, "backup")];
    let created = call_with(&trusting, Method::GET, &directory, &token, &backup);
    assert_eq!(created.status(), 200);
    assert!(!created.text().unwrap().contains("a.txt"));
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

/// Bearer tokens may manage the file service and shares only from 2024-11-04 (live, F-36).
#[test]
fn bearer_share_and_service_management_needs_2024_11_04() {
    const NEW: &str = "2024-11-04";
    let server = Server::start(
        &[
            "--in-memory",
            "--tls-generate",
            "--oauth",
            "basic",
            "--skip-api-version-check",
        ],
        &[],
    );
    let trusting = client(Some(&server.generated_certificate()));
    let token = basic_token();
    let base = format!("{}/{ACCOUNT}", server.url("file"));
    let at = |method: Method, path: &str, version: &str, extra: &[(&str, &str)]| {
        let mut headers = vec![(INTENT, "backup")];
        headers.extend_from_slice(extra);
        let mut request = trusting
            .request(method, format!("{base}{path}"))
            .header("x-ms-version", version)
            .header("authorization", format!("Bearer {token}"));
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request.send().expect("a response")
    };
    // The newer version may create the share and the permission store, which are data-plane at
    // every version.
    let made = at(Method::PUT, "/sh1?restype=share", NEW, &[]);
    assert_eq!(made.status(), 201, "{}", made.text().unwrap());
    type Managed<'a> = (Method, &'a str, &'a [(&'a str, &'a str)]);
    let managed: [Managed; 14] = [
        (Method::GET, "?comp=list", &[]),
        (Method::GET, "?restype=service&comp=properties", &[]),
        (Method::PUT, "?restype=service&comp=properties", &[]),
        (Method::PUT, "/sh2?restype=share", &[]),
        (Method::GET, "/sh1?restype=share", &[]),
        (Method::PUT, "/sh1?restype=share&comp=properties", &[]),
        (Method::GET, "/sh1?restype=share&comp=metadata", &[]),
        (Method::PUT, "/sh1?restype=share&comp=metadata", &[]),
        (Method::GET, "/sh1?restype=share&comp=acl", &[]),
        (Method::PUT, "/sh1?restype=share&comp=acl", &[]),
        (Method::GET, "/sh1?restype=share&comp=stats", &[]),
        (
            Method::PUT,
            "/sh1?restype=share&comp=lease",
            &[
                ("x-ms-lease-action", "acquire"),
                ("x-ms-lease-duration", "-1"),
            ],
        ),
        (Method::PUT, "/sh1?restype=share&comp=snapshot", &[]),
        (Method::DELETE, "/sh1?restype=share", &[]),
    ];
    for (method, path, extra) in managed {
        let refused = at(method.clone(), path, VERSION, extra);
        assert_eq!(refused.status(), 409, "{method} {path} at the baseline");
        assert_eq!(
            error_code(&refused),
            "FileOAuthManagementApiRestrictedToSrp"
        );
    }
    // The restriction comes before the intent check.
    let no_intent = trusting
        .get(format!("{base}?comp=list"))
        .header("x-ms-version", VERSION)
        .header("authorization", format!("Bearer {token}"))
        .send()
        .unwrap();
    assert_eq!(
        error_code(&no_intent),
        "FileOAuthManagementApiRestrictedToSrp"
    );
    // Nothing the refused requests asked for happened.
    assert_eq!(
        at(Method::GET, "/sh2?restype=share", NEW, &[]).status(),
        404
    );
    assert_eq!(at(Method::GET, "?comp=list", NEW, &[]).status(), 200);
    // Directory, file and permission operations are data-plane at the baseline.
    let permission = r#"{"permission":"O:SYG:SYD:"}"#;
    let created = trusting
        .put(format!("{base}/sh1?restype=share&comp=filepermission"))
        .header("x-ms-version", VERSION)
        .header("authorization", format!("Bearer {token}"))
        .header(INTENT, "backup")
        .header("content-type", "application/json")
        .body(permission)
        .send()
        .unwrap();
    assert_eq!(created.status(), 201, "{}", created.text().unwrap());
    let file = [("x-ms-type", "file"), ("x-ms-content-length", "1")];
    assert_eq!(at(Method::PUT, "/sh1/f.txt", VERSION, &file).status(), 201);
    assert_eq!(at(Method::HEAD, "/sh1/f.txt", VERSION, &[]).status(), 200);
    assert_eq!(
        at(
            Method::GET,
            "/sh1?restype=directory&comp=list",
            VERSION,
            &[]
        )
        .status(),
        200
    );
}

/// A bearer Put Range From URL must carry `x-ms-copy-source-authorization` unless the source URL
/// has a SAS; Copy File does not (live, F-10).
#[test]
fn bearer_put_range_from_url_needs_source_authorization() {
    const SOURCE_AUTH: &str = "x-ms-copy-source-authorization";
    let server = Server::start(
        &[
            "--in-memory",
            "--tls-generate",
            "--oauth",
            "basic",
            "--skip-api-version-check",
        ],
        &[],
    );
    let trusting = client(Some(&server.generated_certificate()));
    let token = basic_token();
    let base = format!("{}/{ACCOUNT}", server.url("file"));
    let send = |method: Method, path: &str, version: &str, extra: &[(&str, &str)], body: &str| {
        let mut request = trusting
            .request(method, format!("{base}{path}"))
            .header("x-ms-version", version)
            .header("authorization", format!("Bearer {token}"))
            .header(INTENT, "backup");
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        request.body(body.to_owned()).send().expect("a response")
    };
    assert_eq!(
        send(Method::PUT, "/rng?restype=share", "2024-11-04", &[], "").status(),
        201
    );
    let file = |length: &'static str| [("x-ms-type", "file"), ("x-ms-content-length", length)];
    for name in ["src", "dst"] {
        let path = format!("/rng/{name}");
        assert_eq!(
            send(Method::PUT, &path, VERSION, &file("8"), "").status(),
            201
        );
    }
    let write = [("x-ms-write", "update"), ("x-ms-range", "bytes=0-7")];
    assert_eq!(
        send(
            Method::PUT,
            "/rng/src?comp=range",
            VERSION,
            &write,
            "AZUIFER-"
        )
        .status(),
        201
    );
    let source = format!("{base}/rng/src");
    let from = |extra: &[(&str, &str)]| {
        let mut headers = vec![
            ("x-ms-write", "update"),
            ("x-ms-range", "bytes=0-7"),
            ("x-ms-source-range", "bytes=0-7"),
            ("x-ms-copy-source", source.as_str()),
        ];
        headers.extend_from_slice(extra);
        send(Method::PUT, "/rng/dst?comp=range", VERSION, &headers, "")
    };
    let refused = from(&[]);
    assert_eq!(refused.status(), 401);
    assert_eq!(error_code(&refused), "CannotVerifyCopySource");
    assert!(refused.headers().contains_key("www-authenticate"));
    let untouched = send(Method::GET, "/rng/dst", VERSION, &[], "");
    assert_eq!(untouched.bytes().unwrap().as_ref(), &[0u8; 8]);
    let bearer = format!("Bearer {token}");
    for bad in ["", "Basic abc", "Bearer not-a-jwt"] {
        let wrong = from(&[(SOURCE_AUTH, bad)]);
        assert_eq!(wrong.status(), 401, "`{bad}`");
        assert_eq!(error_code(&wrong), "CannotVerifyCopySource");
    }
    assert_eq!(from(&[(SOURCE_AUTH, bearer.as_str())]).status(), 201);
    let copied = send(Method::GET, "/rng/dst", VERSION, &[], "");
    assert_eq!(copied.text().unwrap(), "AZUIFER-");
    // Copy File takes the same-account source with no source authorization.
    let copy = [("x-ms-copy-source", source.as_str())];
    assert_eq!(
        send(Method::PUT, "/rng/copy", VERSION, &copy, "").status(),
        202
    );
}
