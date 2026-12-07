//! Error and boundary paths of the JWKS fetch and of bearer-token validation that the
//! coalescing tests in `remote` do not reach.

use super::*;
use crate::jwt::test_helpers::{jwks, sign};
use axum::{Router, http::StatusCode, routing::get};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::task::JoinHandle;

struct Fixed {
    url: crate::http_client::Uri,
    calls: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Fixed {
    /// A server that answers every request with `status` and `body`.
    async fn start(status: StatusCode, body: Vec<u8>) -> Self {
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let app = Router::new().route(
            "/keys",
            get(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                let body = body.clone();
                async move { (status, body) }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = crate::http_client::Uri::try_from(format!(
            "http://{}/keys",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { url, calls, task }
    }
}

impl Drop for Fixed {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[test]
fn fetch_errors_describe_themselves_and_only_transport_errors_have_a_source() {
    use std::error::Error as _;
    for (error, text) in [
        (jwks::FetchError::Timeout, "the JWKS fetch timed out"),
        (jwks::FetchError::TooLarge, "the JWKS is too large"),
        (jwks::FetchError::InvalidDocument("no keys"), "no keys"),
    ] {
        assert_eq!(error.to_string(), text);
        assert!(error.source().is_none());
    }
}

#[tokio::test]
async fn an_unreachable_server_is_a_retried_transport_error_with_a_source() {
    use std::error::Error as _;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = crate::http_client::Uri::try_from(format!(
        "http://{}/keys",
        listener.local_addr().unwrap()
    ))
    .unwrap();
    drop(listener);
    let error = jwks::fetch(&url).await.expect_err("fetch fails");
    assert!(matches!(error, jwks::FetchError::Transport(_)), "{error}");
    assert!(error.to_string().starts_with("could not fetch the JWKS"));
    assert!(error.source().is_some());
}

#[tokio::test]
async fn a_non_error_status_that_is_not_success_is_an_invalid_document_and_is_not_retried() {
    let upstream = Fixed::start(StatusCode::NOT_MODIFIED, Vec::new()).await;
    let error = jwks::fetch(&upstream.url).await.expect_err("fetch fails");
    assert!(
        matches!(&error, jwks::FetchError::InvalidDocument(reason) if reason.contains("not successful")),
        "{error}"
    );
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_declared_length_above_the_limit_is_refused_without_reading_the_body() {
    let upstream = Fixed::start(StatusCode::OK, vec![b'x'; MAX_BYTES_FOR_TESTS + 1]).await;
    let error = jwks::fetch(&upstream.url).await.expect_err("fetch fails");
    assert!(matches!(error, jwks::FetchError::TooLarge), "{error}");
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
}

/// One byte over the JWKS size limit.
const MAX_BYTES_FOR_TESTS: usize = 1024 * 1024;

#[tokio::test]
async fn a_well_formed_document_installs_and_verifies_a_token() {
    let upstream = Fixed::start(StatusCode::OK, jwks("k9").into_bytes()).await;
    let keys = jwks::fetch(&upstream.url).await.unwrap();
    let token = sign(
        r#"{"alg":"RS256","kid":"k9"}"#,
        &claims(
            "https://issuer.test/",
            r#""https://storage.azure.com""#,
            60,
            "",
        ),
    );
    let oauth = super::jwks_mode(&[]);
    assert!(oauth.authenticate(&token, &request(at(0))).await.is_err());
    oauth.install(keys);
    assert!(oauth.authenticate(&token, &request(at(0))).await.is_ok());
}

/// `azuniverse-identity` reads `appid` and the EC fields `crv`, `x` and `y` as
/// strings, so a token or JWKS that gives one another JSON type is refused rather
/// than having the field ignored (ADR-0083 Track F, 0.2.0). Entra emits neither.
#[tokio::test]
async fn non_string_appid_or_jwk_coordinates_fail_closed() {
    let oauth = super::jwks_mode(&[]);
    let token = |extra| {
        sign(
            r#"{"alg":"RS256","kid":"k1"}"#,
            &claims(
                "https://issuer.test/",
                r#""https://storage.azure.com""#,
                60,
                extra,
            ),
        )
    };
    assert!(
        oauth
            .authenticate(&token(r#","appid":"a""#), &request(at(0)))
            .await
            .is_ok()
    );
    assert_eq!(
        oauth
            .authenticate(&token(r#","appid":5"#), &request(at(0)))
            .await
            .unwrap_err(),
        Rejected("the token is not a well-formed JWT")
    );
    let with_ec = jwks("k1").replacen("]}", r#",{"kty":"EC","crv":7}]}"#, 1);
    assert_eq!(
        crate::jwt::parse_jwks(with_ec.as_bytes()).err(),
        Some("invalid JWKS document")
    );
}

#[tokio::test]
async fn loading_keys_is_a_no_op_without_a_key_source() {
    assert!(basic().load_keys().await.is_ok());
    assert!(!basic().refreshes());
}

#[tokio::test]
async fn a_clock_before_1970_is_a_rejection_not_a_panic() {
    let rejected = basic()
        .authenticate(
            &unsigned(&claims(V1, r#""https://storage.azure.com""#, 60, "")),
            &request(UNIX_EPOCH - Duration::from_secs(1)),
        )
        .await
        .unwrap_err();
    assert_eq!(rejected, Rejected("the clock is before 1970"));
}

#[tokio::test]
async fn a_token_without_exp_or_with_a_future_start_is_rejected_at_the_tolerance_edges() {
    let oauth = basic();
    let good = r#""https://storage.azure.com""#;
    let no_exp = format!(r#"{{"iss":"{V1}","aud":{good}}}"#);
    let reason = oauth
        .authenticate(&unsigned(&no_exp), &request(at(0)))
        .await
        .unwrap_err();
    assert_eq!(reason, Rejected("the token has no exp claim"));
    // Entra tolerates five minutes of skew either way: the edge itself is accepted.
    let edge = claims(V1, good, -300, "");
    assert!(
        oauth
            .authenticate(&unsigned(&edge), &request(at(0)))
            .await
            .is_ok()
    );
    let over = claims(V1, good, -301, "");
    assert!(
        oauth
            .authenticate(&unsigned(&over), &request(at(0)))
            .await
            .is_err()
    );
    let starts_at_edge = claims(V1, good, 60, &format!(r#","nbf":{}"#, NOW + 300));
    assert!(
        oauth
            .authenticate(&unsigned(&starts_at_edge), &request(at(0)))
            .await
            .is_ok()
    );
    let starts_late = claims(V1, good, 60, &format!(r#","nbf":{}"#, NOW + 301));
    assert_eq!(
        oauth
            .authenticate(&unsigned(&starts_late), &request(at(0)))
            .await
            .unwrap_err(),
        Rejected("the token is not valid yet")
    );
}

#[test]
fn unknown_and_cross_service_roles_grant_nothing() {
    let principal = |roles: &[&str]| Principal {
        roles: Some(roles.iter().map(|role| (*role).to_owned()).collect()),
        ..Principal::default()
    };
    let unknown = principal(&["Storage Blob Data Banana", "Storage Blob Data "]);
    assert!(!unknown.permits(Service::Blob, false));
    let queue_only = principal(&["Storage Queue Data Reader"]);
    assert!(queue_only.permits(Service::Queue, false));
    assert!(!queue_only.permits(Service::Queue, true));
    assert!(!queue_only.permits(Service::Blob, false));
    // A file-only role name on another service is not a grant.
    let misplaced = principal(&["Storage Blob Data Privileged Contributor"]);
    assert!(!misplaced.permits(Service::Blob, true));
    assert!(!misplaced.permits_delegation(Service::Table));
    let delegator = principal(&["Storage Table Delegator"]);
    assert!(delegator.permits_delegation(Service::Table));
    assert!(!delegator.permits_delegation(Service::Queue));
    assert!(principal(&["Contributor"]).permits_delegation(Service::File));
}

#[test]
fn bearer_headers_need_the_scheme_and_a_non_empty_token() {
    assert_eq!(bearer("Bearer abc"), Some("abc"));
    assert_eq!(bearer("bEaReR   abc  "), Some("abc"));
    for header in ["Bearer", "Bearer ", "Bearer    ", "Basic abc", "abc", ""] {
        assert_eq!(bearer(header), None, "{header:?}");
    }
}
