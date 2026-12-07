use super::*;
use crate::jwt::test_helpers::{jwks, sign};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use std::time::UNIX_EPOCH;

mod remote;
mod remote_errors;

const NOW: u64 = 1_900_000_000;

fn at(offset: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(NOW.saturating_add_signed(offset))
}

fn request(now: SystemTime) -> Request<'static> {
    Request {
        account: "devstoreaccount1",
        host: Some("127.0.0.1:10000"),
        now,
    }
}

fn claims(iss: &str, aud: &str, exp_offset: i64, extra: &str) -> String {
    format!(
        r#"{{"iss":"{iss}","aud":{aud},"exp":{},"oid":"oid-1","tid":"tid-1"{extra}}}"#,
        NOW.saturating_add_signed(exp_offset)
    )
}

fn unsigned(claims: &str) -> String {
    format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
        URL_SAFE_NO_PAD.encode(claims)
    )
}

fn basic() -> OAuth {
    OAuth {
        mode: Mode::Basic,
        validator: Some(jwt::validator(false, &[]).unwrap()),
        ..OAuth::default()
    }
}

const V1: &str = "https://sts.windows.net/72f988bf-86f1-41af-91ab-2d7cd011db47/";
const V2: &str = "https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0";

#[tokio::test]
async fn basic_mode_accepts_entra_issuers_and_storage_audiences() {
    let oauth = basic();
    for (iss, aud) in [
        (V1, r#""https://storage.azure.com""#),
        (V2, r#""https://storage.azure.com/""#),
        (V1, r#""https://devstoreaccount1.blob.core.windows.net""#),
        (V1, r#""https://devstoreaccount1.queue.core.windows.net/""#),
        (V1, r#""https://127.0.0.1:10000/devstoreaccount1""#),
        (V1, r#"["other","https://storage.azure.com"]"#),
    ] {
        let token = unsigned(&claims(iss, aud, 3600, ""));
        let principal = oauth.authenticate(&token, &request(at(0))).await.unwrap();
        assert_eq!(principal.oid.as_deref(), Some("oid-1"), "{iss} {aud}");
        assert!(principal.permits(Service::Queue, true));
    }
}

#[tokio::test]
async fn basic_mode_rejects_bad_issuers_audiences_and_windows() {
    let oauth = basic();
    let rejected = async |claims: String, now| {
        oauth
            .authenticate(&unsigned(&claims), &request(now))
            .await
            .unwrap_err()
            .0
    };
    let good = r#""https://storage.azure.com""#;
    assert!(
        rejected(claims("https://evil.test/t/", good, 60, ""), at(0))
            .await
            .contains("issuer")
    );
    assert!(
        rejected(claims("https://sts.windows.net//", good, 60, ""), at(0))
            .await
            .contains("issuer")
    );
    assert!(
        rejected(claims(V1, r#""https://other.test""#, 60, ""), at(0))
            .await
            .contains("audience")
    );
    assert!(
        rejected(
            claims(V1, r#""https://other.blob.core.windows.net""#, 60, ""),
            at(0)
        )
        .await
        .contains("audience")
    );
    assert!(
        rejected(claims(V1, good, -600, ""), at(0))
            .await
            .contains("expired")
    );
    assert!(
        rejected(claims(V1, good, 60, r#","nbf":2000000000"#), at(0))
            .await
            .contains("valid yet")
    );
    assert!(
        rejected(r#"{"iss":"x"}"#.into(), at(0))
            .await
            .contains("issuer")
    );
    let no_exp = format!(r#"{{"iss":"{V1}","aud":{good}}}"#);
    assert!(rejected(no_exp, at(0)).await.contains("exp"));
    assert!(
        basic()
            .authenticate("garbage", &request(at(0)))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn expiry_and_not_before_use_a_five_minute_tolerance_on_the_given_clock() {
    let oauth = basic();
    let token = unsigned(&claims(
        V1,
        r#""https://storage.azure.com""#,
        0,
        r#","nbf":1900000000"#,
    ));
    assert!(oauth.authenticate(&token, &request(at(299))).await.is_ok());
    assert!(oauth.authenticate(&token, &request(at(301))).await.is_err());
    assert!(oauth.authenticate(&token, &request(at(-299))).await.is_ok());
    assert!(
        oauth
            .authenticate(&token, &request(at(-301)))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn off_mode_rejects_every_token() {
    let oauth = OAuth {
        mode: Mode::Off,
        ..basic()
    };
    let token = unsigned(&claims(V1, r#""https://storage.azure.com""#, 60, ""));
    assert!(oauth.authenticate(&token, &request(at(0))).await.is_err());
}

fn jwks_mode(audiences: &[&str]) -> OAuth {
    let oauth = OAuth {
        mode: Mode::Jwks,
        audiences: audiences.iter().map(|value| (*value).to_owned()).collect(),
        validator: Some(jwt::validator(true, &["https://issuer.test/".into()]).unwrap()),
        ..OAuth::default()
    };
    oauth.install(jwt::parse_jwks(jwks("k1").as_bytes()).unwrap());
    oauth
}

const HEADER: &str = r#"{"alg":"RS256","kid":"k1"}"#;

#[tokio::test]
async fn jwks_mode_verifies_signature_issuer_and_configured_audience() {
    let oauth = jwks_mode(&["api://azuifer"]);
    let token = sign(
        HEADER,
        &claims("https://issuer.test", r#""api://azuifer/""#, 60, ""),
    );
    assert!(oauth.authenticate(&token, &request(at(0))).await.is_ok());
    let wrong_issuer = sign(HEADER, &claims(V1, r#""api://azuifer""#, 60, ""));
    assert!(
        oauth
            .authenticate(&wrong_issuer, &request(at(0)))
            .await
            .is_err()
    );
    let default_audience = sign(
        HEADER,
        &claims(
            "https://issuer.test",
            r#""https://storage.azure.com""#,
            60,
            "",
        ),
    );
    assert!(
        oauth
            .authenticate(&default_audience, &request(at(0)))
            .await
            .is_err()
    );
    let unsigned = unsigned(&claims("https://issuer.test", r#""api://azuifer""#, 60, ""));
    assert!(
        oauth
            .authenticate(&unsigned, &request(at(0)))
            .await
            .is_err()
    );
    let (head, rest) = token.split_once('.').unwrap();
    let (_, signature) = rest.split_once('.').unwrap();
    let forged_claims = claims("https://issuer.test", r#""api://azuifer""#, 99_999, "");
    let forged = format!(
        "{head}.{}.{signature}",
        URL_SAFE_NO_PAD.encode(forged_claims)
    );
    assert!(oauth.authenticate(&forged, &request(at(0))).await.is_err());
}

#[tokio::test]
async fn jwks_mode_without_configured_audience_uses_the_storage_defaults() {
    let oauth = jwks_mode(&[]);
    let token = sign(
        HEADER,
        &claims(
            "https://issuer.test/",
            r#""https://storage.azure.com""#,
            60,
            "",
        ),
    );
    assert!(oauth.authenticate(&token, &request(at(0))).await.is_ok());
}

#[tokio::test]
async fn a_remote_jwks_refresh_replaces_keys_only_after_success() {
    use axum::{Router, http::StatusCode, routing::get};
    use std::{collections::VecDeque, sync::Mutex};

    let replies = Arc::new(Mutex::new(VecDeque::from([
        (StatusCode::OK, jwks("k1")),
        (StatusCode::SERVICE_UNAVAILABLE, String::new()),
        (StatusCode::SERVICE_UNAVAILABLE, String::new()),
        (StatusCode::SERVICE_UNAVAILABLE, String::new()),
        (StatusCode::OK, r#"{"keys":[]}"#.to_owned()),
        (StatusCode::OK, jwks("k2")),
    ])));
    let app = Router::new().route(
        "/keys",
        get(move || {
            let replies = replies.clone();
            async move { replies.lock().unwrap().pop_front().unwrap() }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/keys", listener.local_addr().unwrap());
    let stop = CancellationToken::new();
    let shutdown = stop.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown.cancelled_owned())
            .await
            .unwrap();
    });
    let oauth = OAuth::resolve(
        OAuthOptions {
            mode: Some(Mode::Jwks),
            jwks: Some(url),
            issuer: Some("https://issuer.test/".into()),
            ..OAuthOptions::default()
        },
        FileSettings::default(),
        true,
    )
    .unwrap();
    let claims = claims(
        "https://issuer.test/",
        r#""https://storage.azure.com""#,
        60,
        "",
    );
    let old = sign(HEADER, &claims);
    let new = sign(r#"{"alg":"RS256","kid":"k2"}"#, &claims);
    // Checks the installed keys without the key-miss refresh `authenticate` makes.
    let accepted = |token: &str| {
        oauth
            .validator
            .as_ref()
            .unwrap()
            .validate_at_with(token, at(0), |_| true)
            .is_ok()
    };

    oauth.load_keys().await.unwrap();
    assert!(accepted(&old));
    assert!(!accepted(&new));
    for _ in 0..2 {
        assert!(oauth.load_keys().await.is_err());
        assert!(accepted(&old));
        assert!(!accepted(&new));
    }
    oauth.load_keys().await.unwrap();
    assert!(accepted(&new));
    assert!(!accepted(&old));

    stop.cancel();
    server.await.unwrap();
}

#[tokio::test]
async fn roles_limit_jwks_tokens_by_service_and_access() {
    let oauth = jwks_mode(&[]);
    let token = |roles: &str| {
        sign(
            HEADER,
            &claims(
                "https://issuer.test/",
                r#""https://storage.azure.com""#,
                60,
                &format!(r#","roles":{roles}"#),
            ),
        )
    };
    let principal = async |roles: &str| {
        oauth
            .authenticate(&token(roles), &request(at(0)))
            .await
            .unwrap()
    };
    let reader = principal(r#"["Storage Blob Data Reader"]"#).await;
    assert!(reader.permits(Service::Blob, false));
    assert!(reader.permits(Service::Dfs, false));
    assert!(!reader.permits(Service::Blob, true));
    assert!(!reader.permits(Service::Queue, false));
    let owner = principal(r#"["storage blob data owner","Storage Queue Data Reader"]"#).await;
    assert!(owner.permits(Service::Blob, true));
    assert!(owner.permits(Service::Queue, false));
    assert!(!owner.permits(Service::Queue, true));
    let unrelated = principal(r#"["Reader"]"#).await;
    assert!(!unrelated.permits(Service::Blob, false));
    let file = principal(r#"["Storage File Data SMB Share Contributor"]"#).await;
    assert!(file.permits(Service::File, true));
    assert!(!file.permits(Service::Table, false));
    let unrestricted = oauth
        .authenticate(
            &sign(
                HEADER,
                &claims(
                    "https://issuer.test/",
                    r#""https://storage.azure.com""#,
                    60,
                    "",
                ),
            ),
            &request(at(0)),
        )
        .await
        .unwrap();
    assert!(unrestricted.permits(Service::Table, true));
}

fn resolve(
    mode: Option<Mode>,
    jwks: Option<&str>,
    issuer: Option<&str>,
    loopback: bool,
) -> Result<OAuth> {
    OAuth::resolve(
        OAuthOptions {
            mode,
            jwks: jwks.map(str::to_owned),
            issuer: issuer.map(str::to_owned),
            audience: None,
        },
        FileSettings::default(),
        loopback,
    )
}

#[test]
fn configuration_is_validated() {
    assert_eq!(resolve(None, None, None, false).unwrap().mode, Mode::Off);
    assert_eq!(
        resolve(Some(Mode::Basic), None, None, true).unwrap().mode,
        Mode::Basic
    );
    assert!(resolve(Some(Mode::Basic), None, None, false).is_err());
    assert!(resolve(Some(Mode::Off), Some("keys.json"), None, true).is_err());
    assert!(resolve(Some(Mode::Jwks), None, Some("i"), true).is_err());
    assert!(resolve(Some(Mode::Jwks), Some("keys.json"), None, true).is_err());
    assert!(resolve(Some(Mode::Jwks), Some("keys.json"), Some("i"), false).is_ok());
    assert!(
        resolve(
            Some(Mode::Jwks),
            Some("http://example.test/k"),
            Some("i"),
            true
        )
        .is_err()
    );
    assert!(
        resolve(
            Some(Mode::Jwks),
            Some("https://example.test/k"),
            Some("i"),
            true
        )
        .is_ok()
    );
    assert!(
        resolve(
            Some(Mode::Jwks),
            Some("http://127.0.0.1:9/k"),
            Some("i"),
            true
        )
        .is_ok()
    );
}

#[test]
fn bearer_header_parsing() {
    assert_eq!(bearer("Bearer abc"), Some("abc"));
    assert_eq!(bearer("bearer abc"), Some("abc"));
    assert_eq!(bearer("Bearer "), None);
    assert_eq!(bearer("SharedKey a:b"), None);
    assert_eq!(bearer("Bearer"), None);
}

#[test]
fn delegation_roles_are_scoped_per_service_and_honor_account_contributors() {
    let with_roles = |roles: &[&str]| Principal {
        oid: Some("oid".into()),
        tid: Some("tid".into()),
        roles: Some(roles.iter().map(|r| (*r).to_owned()).collect()),
    };

    let queue_delegator = with_roles(&["Storage Queue Delegator"]);
    assert!(queue_delegator.permits_delegation(Service::Queue));
    assert!(!queue_delegator.permits_delegation(Service::Table));
    assert!(!queue_delegator.permits_delegation(Service::File));
    assert!(!queue_delegator.permits(Service::Queue, false));

    let table_delegator = with_roles(&["Storage Table Delegator"]);
    assert!(table_delegator.permits_delegation(Service::Table));
    assert!(!table_delegator.permits_delegation(Service::Queue));

    let file_delegator = with_roles(&["Storage File Delegator"]);
    assert!(file_delegator.permits_delegation(Service::File));
    assert!(!file_delegator.permits_delegation(Service::Table));

    let queue_reader = with_roles(&["Storage Queue Data Reader"]);
    assert!(queue_reader.permits_delegation(Service::Queue));
    assert!(!queue_reader.permits_delegation(Service::File));

    let acct_contrib = with_roles(&["Storage Account Contributor"]);
    for service in [Service::Blob, Service::Queue, Service::Table, Service::File] {
        assert!(acct_contrib.permits_delegation(service));
    }

    let unrelated = with_roles(&["Reader"]);
    for service in [Service::Queue, Service::Table, Service::File] {
        assert!(!unrelated.permits_delegation(service));
    }

    // Tokens without a `roles` claim (e.g. --oauth basic) remain allowed.
    let basic = Principal::default();
    for service in [Service::Queue, Service::Table, Service::File] {
        assert!(basic.permits_delegation(service));
    }
}
