//! FileREST, JWKS delegator RBAC, TLS `spr=https`, and `--oauth off` User Delegation SAS tests
//! (ADR-0066).

use super::{
    ACCOUNT, DELEGATION_VERSION, ISSUER_V1, SasOpts, TEST_OID, TEST_TID, Window, advance_clock,
    fixed_claims, issue_key, key_info_body, request_key, shared_key_header, sign_file, sign_queue,
    sign_table, start_basic_clock_server,
};
use crate::{Server, client, error_code, jwks, signed, unsigned, with_roles};
use reqwest::Method;
use serde_json::json;

#[test]
fn file_user_delegation_sas_end_to_end_and_security_boundaries() {
    let (server, http, w, token) = start_basic_clock_server();
    let furl = server.url("file");

    let sk = http
        .post(format!(
            "{furl}/{ACCOUNT}?restype=service&comp=userdelegationkey"
        ))
        .header("x-ms-version", DELEGATION_VERSION)
        .header("x-ms-date", &w.http_date)
        .header(
            "authorization",
            shared_key_header(&format!("/{ACCOUNT}"), &w.http_date),
        )
        .body(key_info_body(&w.key_start, &w.key_expiry, None))
        .send()
        .unwrap();
    assert_eq!(
        (sk.status().as_u16(), error_code(&sk).as_str()),
        (403, "AuthenticationFailed")
    );
    assert_eq!(
        http.get(format!(
            "{furl}/{ACCOUNT}?restype=service&comp=userdelegationkey"
        ))
        .header("x-ms-version", DELEGATION_VERSION)
        .header("authorization", format!("Bearer {token}"))
        .send()
        .unwrap()
        .status(),
        405
    );

    // Works at 2023-11-03 without x-ms-file-request-intent and is not SRP-blocked.
    let (_, fkey) = issue_key(&http, furl, "2023-11-03", &token, &w, None);
    assert_eq!(fkey.service, "f");
    let (_, bkey) = issue_key(
        &http,
        server.url("blob"),
        DELEGATION_VERSION,
        &token,
        &w,
        None,
    );

    assert_eq!(
        http.put(format!("{furl}/{ACCOUNT}/docs?restype=share"))
            .header("x-ms-version", "2024-11-04")
            .header("authorization", format!("Bearer {token}"))
            .send()
            .unwrap()
            .status(),
        201
    );

    let share_sas = sign_file(&fkey, "s", "docs", None, "rcwdl", &w, &SasOpts::default());
    assert_eq!(
        http.put(format!(
            "{furl}/{ACCOUNT}/docs/sub?restype=directory&{share_sas}"
        ))
        .send()
        .unwrap()
        .status(),
        201
    );
    assert_eq!(
        http.put(format!("{furl}/{ACCOUNT}/docs/sub/note.txt?{share_sas}"))
            .header("x-ms-type", "file")
            .header("x-ms-content-length", "11")
            .send()
            .unwrap()
            .status(),
        201
    );
    assert_eq!(
        http.put(format!(
            "{furl}/{ACCOUNT}/docs/sub/note.txt?comp=range&{share_sas}"
        ))
        .header("x-ms-write", "update")
        .header("x-ms-range", "bytes=0-10")
        .body("hello files")
        .send()
        .unwrap()
        .status(),
        201
    );
    let list = http
        .get(format!(
            "{furl}/{ACCOUNT}/docs/sub?restype=directory&comp=list&{share_sas}"
        ))
        .send()
        .unwrap();
    assert_eq!(list.status(), 200);
    assert!(list.text().unwrap().contains("<Name>note.txt</Name>"));

    let share_props = http
        .get(format!("{furl}/{ACCOUNT}/docs?restype=share&{share_sas}"))
        .send()
        .unwrap();
    assert_eq!(
        (
            share_props.status().as_u16(),
            error_code(&share_props).as_str()
        ),
        (403, "AuthorizationPermissionMismatch")
    );

    // File-scoped UDSAS with rsct/rscd overrides and Copy File source SAS.
    let file_sas = sign_file(
        &fkey,
        "f",
        "docs",
        Some("sub/note.txt"),
        "r",
        &w,
        &SasOpts {
            rscd: "inline",
            rsct: "text/custom",
            ..Default::default()
        },
    );
    let get = http
        .get(format!("{furl}/{ACCOUNT}/docs/sub/note.txt?{file_sas}"))
        .send()
        .unwrap();
    assert_eq!(get.status(), 200);
    assert_eq!(get.headers()["content-type"], "text/custom");
    assert_eq!(get.headers()["content-disposition"], "inline");
    assert_eq!(get.text().unwrap(), "hello files");

    // Non-sduoid FileREST UDSAS rejects extraneous Authorization: Bearer header.
    assert_eq!(
        http.get(format!("{furl}/{ACCOUNT}/docs/sub/note.txt?{file_sas}"))
            .header("authorization", format!("Bearer {token}"))
            .send()
            .unwrap()
            .status(),
        403
    );

    assert_eq!(
        http.put(format!(
            "{furl}/{ACCOUNT}/docs/sub/note.txt?comp=range&{file_sas}"
        ))
        .header("x-ms-write", "update")
        .header("x-ms-range", "bytes=0-4")
        .body("nope!")
        .send()
        .unwrap()
        .status(),
        403
    );

    let copy_src = format!("{furl}/{ACCOUNT}/docs/sub/note.txt?{file_sas}");
    assert_eq!(
        http.put(format!("{furl}/{ACCOUNT}/docs/sub/copy.txt?{share_sas}"))
            .header("x-ms-copy-source", &copy_src)
            .send()
            .unwrap()
            .status(),
        202
    );
    assert_eq!(
        http.get(format!("{furl}/{ACCOUNT}/docs/sub/copy.txt?{share_sas}"))
            .send()
            .unwrap()
            .text()
            .unwrap(),
        "hello files"
    );

    let cases = [
        (
            sign_file(
                &bkey,
                "f",
                "docs",
                Some("sub/note.txt"),
                "r",
                &w,
                &SasOpts {
                    sks: Some("b"),
                    ..Default::default()
                },
            ),
            "AuthorizationServiceMismatch",
        ),
        (
            sign_file(
                &bkey,
                "f",
                "docs",
                Some("sub/note.txt"),
                "r",
                &w,
                &SasOpts {
                    sks: Some("f"),
                    ..Default::default()
                },
            ),
            "AuthenticationFailed",
        ),
        (
            sign_file(
                &fkey,
                "f",
                "docs",
                Some("sub/note.txt"),
                "r",
                &w,
                &SasOpts {
                    spr: "https",
                    ..Default::default()
                },
            ),
            "AuthorizationProtocolMismatch",
        ),
    ];
    for (sas, expected_code) in cases {
        let resp = http
            .get(format!("{furl}/{ACCOUNT}/docs/sub/note.txt?{sas}"))
            .send()
            .unwrap();
        assert_eq!(
            (resp.status().as_u16(), error_code(&resp).as_str()),
            (403, expected_code)
        );
    }

    let (dutid, bound_oid) = (
        "22222222-3333-4444-5555-666666666666",
        "77777777-8888-9999-aaaa-bbbbbbbbbbbb",
    );
    let (_, bound_key) = issue_key(&http, furl, DELEGATION_VERSION, &token, &w, Some(dutid));
    let bound = sign_file(
        &bound_key,
        "f",
        "docs",
        Some("sub/note.txt"),
        "r",
        &w,
        &SasOpts {
            sduoid: bound_oid,
            ..Default::default()
        },
    );
    let url = format!("{furl}/{ACCOUNT}/docs/sub/note.txt?{bound}");
    assert_eq!(http.get(&url).send().unwrap().status(), 403);
    let right = unsigned(&fixed_claims(w.now_secs, bound_oid, dutid));
    assert_eq!(
        http.get(&url)
            .header("authorization", format!("Bearer {right}"))
            .send()
            .unwrap()
            .status(),
        200
    );

    let long = sign_file(
        &fkey,
        "f",
        "docs",
        Some("sub/note.txt"),
        "r",
        &w,
        &SasOpts {
            se: &w.far_expiry,
            ..Default::default()
        },
    );
    advance_clock(&http, &server, 4000);
    let expired = http
        .get(format!("{furl}/{ACCOUNT}/docs/sub/note.txt?{long}"))
        .send()
        .unwrap();
    assert_eq!(
        (expired.status().as_u16(), error_code(&expired).as_str()),
        (403, "AuthenticationFailed")
    );
}

#[test]
fn jwks_delegator_rbac_roles_are_enforced_per_service() {
    let dir = tempfile::tempdir().unwrap();
    let jwks_path = dir.path().join("jwks.json");
    std::fs::write(&jwks_path, jwks("test-key")).unwrap();
    let server = Server::start(
        &[
            "--in-memory",
            "--oauth",
            "jwks",
            "--oauth-jwks",
            jwks_path.to_str().unwrap(),
            "--oauth-issuer",
            ISSUER_V1,
            "--skip-api-version-check",
        ],
        &[],
    );
    let http = client(None);
    let w = Window::current();
    let token_for = |roles: &[&str]| {
        signed(&with_roles(
            fixed_claims(w.now_secs, TEST_OID, TEST_TID),
            roles,
        ))
    };

    let b_del = token_for(&["Storage Blob Delegator"]);
    assert_eq!(
        request_key(
            &http,
            server.url("blob"),
            DELEGATION_VERSION,
            &b_del,
            &w.key_start,
            &w.key_expiry,
            None,
        )
        .0,
        200
    );
    assert_eq!(
        request_key(
            &http,
            server.url("queue"),
            DELEGATION_VERSION,
            &b_del,
            &w.key_start,
            &w.key_expiry,
            None,
        )
        .0,
        403
    );

    let q_del = token_for(&["Storage Queue Delegator"]);
    assert_eq!(
        request_key(
            &http,
            server.url("queue"),
            DELEGATION_VERSION,
            &q_del,
            &w.key_start,
            &w.key_expiry,
            None,
        )
        .0,
        200
    );
    assert_eq!(
        request_key(
            &http,
            server.url("table"),
            DELEGATION_VERSION,
            &q_del,
            &w.key_start,
            &w.key_expiry,
            None,
        )
        .0,
        403
    );
    assert_eq!(
        request_key(
            &http,
            server.url("file"),
            DELEGATION_VERSION,
            &q_del,
            &w.key_start,
            &w.key_expiry,
            None,
        )
        .0,
        403
    );
    assert_eq!(
        http.request(
            Method::GET,
            format!("{}/{ACCOUNT}?comp=list", server.url("queue"))
        )
        .header("x-ms-version", DELEGATION_VERSION)
        .header("authorization", format!("Bearer {q_del}"))
        .send()
        .unwrap()
        .status(),
        403
    );

    let t_del = token_for(&["Storage Table Delegator"]);
    assert_eq!(
        request_key(
            &http,
            server.url("table"),
            DELEGATION_VERSION,
            &t_del,
            &w.key_start,
            &w.key_expiry,
            None,
        )
        .0,
        200
    );
    assert_eq!(
        request_key(
            &http,
            server.url("queue"),
            DELEGATION_VERSION,
            &t_del,
            &w.key_start,
            &w.key_expiry,
            None,
        )
        .0,
        403
    );

    let f_del = token_for(&["Storage File Delegator"]);
    assert_eq!(
        request_key(
            &http,
            server.url("file"),
            DELEGATION_VERSION,
            &f_del,
            &w.key_start,
            &w.key_expiry,
            None,
        )
        .0,
        200
    );
    assert_eq!(
        request_key(
            &http,
            server.url("table"),
            DELEGATION_VERSION,
            &f_del,
            &w.key_start,
            &w.key_expiry,
            None,
        )
        .0,
        403
    );

    let acct = token_for(&["Storage Account Contributor"]);
    for svc in ["blob", "queue", "table", "file"] {
        assert_eq!(
            request_key(
                &http,
                server.url(svc),
                DELEGATION_VERSION,
                &acct,
                &w.key_start,
                &w.key_expiry,
                None,
            )
            .0,
            200,
            "{svc}"
        );
    }

    let reader = token_for(&["Reader"]);
    for svc in ["blob", "queue", "table", "file"] {
        assert_eq!(
            request_key(
                &http,
                server.url(svc),
                DELEGATION_VERSION,
                &reader,
                &w.key_start,
                &w.key_expiry,
                None,
            )
            .0,
            403,
            "{svc}"
        );
    }
}

#[test]
fn tls_accepts_https_only_user_delegation_sas_and_oauth_off_returns_401() {
    let tls_server = Server::start(
        &[
            "--in-memory",
            "--tls-generate",
            "--oauth",
            "basic",
            "--skip-api-version-check",
        ],
        &[],
    );
    let cert = tls_server.generated_certificate();
    let https = client(Some(&cert));
    let w = Window::current();
    let token = unsigned(&fixed_claims(w.now_secs, TEST_OID, TEST_TID));

    // Queue over TLS with spr=https.
    let qurl = tls_server.url("queue");
    let (_, qkey) = issue_key(&https, qurl, DELEGATION_VERSION, &token, &w, None);
    assert_eq!(
        https
            .put(format!("{qurl}/{ACCOUNT}/tlsq"))
            .header("x-ms-version", DELEGATION_VERSION)
            .header("authorization", format!("Bearer {token}"))
            .send()
            .unwrap()
            .status(),
        201
    );
    let qsas = sign_queue(
        &qkey,
        "tlsq",
        "r",
        &w,
        &SasOpts {
            spr: "https",
            ..Default::default()
        },
    );
    assert_eq!(
        https
            .head(format!("{qurl}/{ACCOUNT}/tlsq?comp=metadata&{qsas}"))
            .send()
            .unwrap()
            .status(),
        200
    );

    // Table over TLS with spr=https.
    let turl = tls_server.url("table");
    let (_, tkey) = issue_key(&https, turl, DELEGATION_VERSION, &token, &w, None);
    assert_eq!(
        https
            .post(format!("{turl}/{ACCOUNT}/Tables"))
            .header("x-ms-version", DELEGATION_VERSION)
            .header("accept", "application/json;odata=nometadata")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(json!({ "TableName": "TlsTbl" }).to_string())
            .send()
            .unwrap()
            .status(),
        201
    );
    let tsas = sign_table(
        &tkey,
        "TlsTbl",
        "r",
        &w,
        &SasOpts {
            spr: "https",
            ..Default::default()
        },
    );
    assert_eq!(
        https
            .get(format!("{turl}/{ACCOUNT}/TlsTbl()?{tsas}"))
            .header("accept", "application/json;odata=nometadata")
            .send()
            .unwrap()
            .status(),
        200
    );

    // FileREST over TLS with spr=https.
    let furl = tls_server.url("file");
    let (_, fkey) = issue_key(&https, furl, DELEGATION_VERSION, &token, &w, None);
    assert_eq!(
        https
            .put(format!("{furl}/{ACCOUNT}/tlsshare?restype=share"))
            .header("x-ms-version", "2024-11-04")
            .header("authorization", format!("Bearer {token}"))
            .send()
            .unwrap()
            .status(),
        201
    );
    let fsas = sign_file(
        &fkey,
        "s",
        "tlsshare",
        None,
        "l",
        &w,
        &SasOpts {
            spr: "https",
            ..Default::default()
        },
    );
    assert_eq!(
        https
            .get(format!(
                "{furl}/{ACCOUNT}/tlsshare?restype=directory&comp=list&{fsas}"
            ))
            .send()
            .unwrap()
            .status(),
        200
    );

    // Default --oauth off rejects Get User Delegation Key with 401 InvalidAuthenticationInfo + WWW-Authenticate.
    let off_server = Server::start(&["--in-memory", "--skip-api-version-check"], &[]);
    let plain = client(None);
    for svc in ["queue", "table", "file"] {
        let (status, headers, _) = request_key(
            &plain,
            off_server.url(svc),
            DELEGATION_VERSION,
            &token,
            &w.key_start,
            &w.key_expiry,
            None,
        );
        assert_eq!(status, 401, "{svc}");
        assert!(headers.contains_key("www-authenticate"), "{svc}");
        assert_eq!(
            headers.get("x-ms-error-code").and_then(|v| v.to_str().ok()),
            Some("InvalidAuthenticationInfo"),
            "{svc}"
        );
    }
}
