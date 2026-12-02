use super::*;
use axum::{body::to_bytes, http::StatusCode};
use base64::{Engine as _, engine::general_purpose::STANDARD};

fn config() -> Config {
    let mut options = crate::config::Options::default();
    options.in_memory = Some(true);
    Config::load_with_env(options, |_| Ok(None)).unwrap()
}

fn app() -> Arc<App> {
    let config = Arc::new(config());
    let clock = Clock::new();
    Arc::new(App {
        version: HeaderValue::from_str(config.versions.baseline(Service::File).as_str()).unwrap(),
        config,
        store: Store::open(None, 65536, clock.clone()).unwrap(),
        clock,
        address: "127.0.0.1:0".parse().unwrap(),
        permits: Arc::new(Semaphore::new(16)),
    })
}

#[tokio::test]
async fn closed_request_admission_returns_correlated_server_busy_for_head() {
    let app = app();
    app.permits.close();
    let response = dispatch(
        State(app.clone()),
        Request::builder()
            .method(Method::HEAD)
            .uri("/devstoreaccount1/share/file")
            .header("x-ms-client-request-id", "admission-test")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()["x-ms-error-code"], "ServerBusy");
    assert_eq!(
        response.headers()["x-ms-client-request-id"],
        "admission-test"
    );
    assert_eq!(response.headers()["x-ms-version"], app.version);
    assert!(Uuid::parse_str(response.headers()["x-ms-request-id"].to_str().unwrap()).is_ok());
    assert!(httpdate::parse_http_date(response.headers()["date"].to_str().unwrap()).is_ok());
    assert!(!response.headers().contains_key("content-length"));
    assert!(
        to_bytes(response.into_body(), 8192)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn excessive_header_count_and_bytes_are_rejected_before_authentication() {
    let app = app();
    for many_headers in [true, false] {
        let mut request = Request::builder().uri("/devstoreaccount1/share/file");
        if many_headers {
            for index in 0..=MAX_HEADER_COUNT {
                request = request.header(format!("x-test-{index}"), "x");
            }
        } else {
            request = request.header("x-test", "x".repeat(MAX_HEADER_BYTES));
        }
        let response = dispatch(State(app.clone()), request.body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()["x-ms-error-code"], "InvalidHeaderValue");
        let body = to_bytes(response.into_body(), 8192).await.unwrap();
        let error = azuifer_core::xml_tree::parse(&body).unwrap();
        assert_eq!(error.name, "Error");
        assert_eq!(error.text_of("Code"), Some("InvalidHeaderValue"));
    }
}

#[tokio::test]
async fn delegation_key_bearer_requests_before_the_feature_version_are_authentication_errors() {
    let response = dispatch(
        State(app()),
        Request::builder()
            .method(Method::POST)
            .uri("/devstoreaccount1?restype=service&comp=userdelegationkey")
            .header("x-ms-version", "2021-12-02")
            .header("authorization", "Bearer synthetic-token")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        response.headers()["x-ms-error-code"],
        "AuthenticationFailed"
    );
    let body = to_bytes(response.into_body(), 8192).await.unwrap();
    assert_eq!(
        azuifer_core::xml_tree::parse(&body)
            .unwrap()
            .text_of("Code"),
        Some("AuthenticationFailed")
    );
}

#[tokio::test]
async fn a_missing_share_policy_is_an_authentication_failure_not_a_share_disclosure() {
    let target = RawTarget::parse("/devstoreaccount1/missing/file").unwrap();
    let query = Query::parse(Some("si=private-policy")).unwrap();
    assert!(matches!(
        stored_policy(&app(), &target, &query).await,
        Err(Error::AuthenticationFailed)
    ));
}

#[tokio::test]
async fn seeding_propagates_parent_and_storage_errors_without_publishing_a_file() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("azuifer.toml");
    std::fs::write(
        &path,
        format!(
            "[[accounts]]\nname = \"testaccount\"\nkeys = [\"{}\"]\n\
             [[accounts.shares]]\nname = \"seeded\"\n\
             files = [{{ path = \"parent/file.txt\", content = \"data\" }}]\n",
            STANDARD.encode([7; 32])
        ),
    )
    .unwrap();
    let mut options = crate::config::Options::default();
    options.config = Some(path);
    options.in_memory = Some(true);
    let config = Config::load_with_env(options, |_| Ok(None)).unwrap();
    let (account, seeds) = config.seeds.accounts().first().unwrap();
    let share = ShareRef {
        account: account.clone(),
        share: seeds.shares[0].name.clone(),
        snapshot: None,
    };
    let store = Store::open(None, 1, Clock::new()).unwrap();
    assert_eq!(
        seed_file(&store, &share, seeds.shares[0].files[0].as_seed_file()).await,
        Err(Error::ShareNotFound)
    );
    let error = seed_shares(&store, &config).await.unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("parent/file.txt"), "{message}");
    assert!(message.contains("seeded"), "{message}");
    assert!(message.contains("InsufficientStorage"), "{message}");
    assert!(matches!(
        store
            .read_file(
                share,
                EntryPath::parse("parent/file.txt", false).unwrap(),
                store::ReadOptions {
                    lease_id: None,
                    conditions: Default::default(),
                    range: None,
                    want_md5: false,
                    with_body: false,
                },
            )
            .await,
        Err(Error::ResourceNotFound)
    ));
}
