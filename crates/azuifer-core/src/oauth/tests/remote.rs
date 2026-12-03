use super::*;
use axum::{Router, http::StatusCode, routing::get};
use future_assert::FutureTestExt as _;
use recoverable::Recovery as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::{
    sync::{Notify, Semaphore},
    task::JoinHandle,
};

struct Upstream {
    url: String,
    calls: Arc<AtomicUsize>,
    entered: Arc<Notify>,
    release: Arc<Semaphore>,
    stop: CancellationToken,
    task: JoinHandle<()>,
}

impl Upstream {
    async fn start(replies: Vec<(StatusCode, String)>, held: bool) -> Self {
        let calls = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Semaphore::new(0));
        let app = Router::new().route(
            "/keys",
            get({
                let calls = calls.clone();
                let entered = entered.clone();
                let release = release.clone();
                move || {
                    let index = calls.fetch_add(1, Ordering::SeqCst);
                    let reply = replies[index.min(replies.len() - 1)].clone();
                    let entered = entered.clone();
                    let release = release.clone();
                    async move {
                        entered.notify_one();
                        if held {
                            release.acquire().await.unwrap().forget();
                        }
                        let body = axum::body::Body::from_stream(futures_util::stream::once(
                            std::future::ready(Ok::<_, std::convert::Infallible>(reply.1)),
                        ));
                        (reply.0, body)
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/keys", listener.local_addr().unwrap());
        let stop = CancellationToken::new();
        let shutdown = stop.clone();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(shutdown.cancelled_owned())
                .await
                .unwrap();
        });
        Self {
            url,
            calls,
            entered,
            release,
            stop,
            task,
        }
    }

    fn oauth(&self) -> OAuth {
        resolve(
            Some(Mode::Jwks),
            Some(&self.url),
            Some("https://issuer.test/"),
            true,
        )
        .unwrap()
    }

    async fn wait_for(&self, count: usize) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while self.calls.load(Ordering::SeqCst) < count {
                self.entered.notified().await;
            }
        })
        .await
        .unwrap();
    }

    async fn finish(self) {
        self.release.add_permits(32);
        self.stop.cancel();
        self.task.await.unwrap();
    }
}

fn token(kid: &str) -> String {
    sign(
        &format!(r#"{{"alg":"RS256","kid":"{kid}"}}"#),
        &claims(
            "https://issuer.test/",
            r#""https://storage.azure.com""#,
            60,
            "",
        ),
    )
}

#[tokio::test]
async fn malformed_tokens_and_known_key_signature_failures_do_not_fetch() {
    let upstream = Upstream::start(vec![(StatusCode::OK, jwks("k1"))], false).await;
    let oauth = upstream.oauth();
    *oauth.keys.write().unwrap() = Arc::new(KeySet::parse(jwks("k1").as_bytes()).unwrap());
    for token in [
        "not-a-jwt".to_owned(),
        unsigned(&claims(V1, r#""https://storage.azure.com""#, 60, "")),
        format!("{}x", token("k1")),
    ] {
        assert!(oauth.authenticate(&token, &request(at(0))).await.is_err());
    }
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 0);
    upstream.finish().await;
}

#[tokio::test]
async fn concurrent_bearer_requests_share_one_cold_or_rotating_key_fetch() {
    for rotating in [false, true] {
        let upstream = Upstream::start(vec![(StatusCode::OK, jwks("k2"))], true).await;
        let oauth = upstream.oauth();
        if rotating {
            *oauth.keys.write().unwrap() = Arc::new(KeySet::parse(jwks("k1").as_bytes()).unwrap());
        }
        let token = token("k2");
        let request = request(at(0));
        let mut calls: Vec<_> = (0..16)
            .map(|_| Box::pin(oauth.authenticate(&token, &request)))
            .collect();
        for call in &mut calls {
            call.as_mut().unwrap_pending();
        }
        let mut results = Box::pin(futures_util::future::join_all(calls));
        tokio::select! {
            () = upstream.wait_for(1) => {}
            _ = &mut results => panic!("authentication completed before the upstream was released"),
        }
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
        upstream.release.add_permits(1);
        for result in results.await {
            assert_eq!(result.unwrap().oid.as_deref(), Some("oid-1"));
        }
        assert!(oauth.authenticate(&token, &request).await.is_ok());
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
        upstream.finish().await;
    }
}

#[tokio::test]
async fn cancelling_the_fetch_leader_lets_a_follower_finish() {
    let upstream = Upstream::start(vec![(StatusCode::OK, jwks("k1"))], true).await;
    let oauth = upstream.oauth();
    let token = token("k1");
    let request = request(at(0));
    let mut leader = Box::pin(oauth.authenticate(&token, &request));
    let mut follower = Box::pin(oauth.authenticate(&token, &request));
    leader.as_mut().unwrap_pending();
    follower.as_mut().unwrap_pending();
    tokio::select! {
        () = upstream.wait_for(1) => {}
        _ = &mut leader => panic!("the leader completed before the upstream was released"),
    }
    drop(leader);
    follower.as_mut().unwrap_pending();
    tokio::select! {
        () = upstream.wait_for(2) => {}
        _ = &mut follower => panic!("the follower completed before the upstream was released"),
    }
    upstream.release.add_permits(2);
    assert!(follower.await.is_ok());
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 2);
    upstream.finish().await;
}

#[tokio::test]
async fn transient_http_failures_retry_but_forbidden_and_missing_keys_fail_fast() {
    for status in [
        StatusCode::SERVICE_UNAVAILABLE,
        StatusCode::TOO_MANY_REQUESTS,
        StatusCode::FORBIDDEN,
        StatusCode::NOT_FOUND,
    ] {
        let upstream = Upstream::start(
            vec![(status, String::new()), (StatusCode::OK, jwks("k1"))],
            false,
        )
        .await;
        let oauth = upstream.oauth();
        let result = oauth.load_keys().await;
        let transient =
            status == StatusCode::SERVICE_UNAVAILABLE || status == StatusCode::TOO_MANY_REQUESTS;
        assert_eq!(result.is_ok(), transient, "{status}: {result:?}");
        assert_eq!(
            upstream.calls.load(Ordering::SeqCst),
            if transient { 2 } else { 1 }
        );
        if transient {
            assert!(
                oauth
                    .authenticate(&token("k1"), &request(at(0)))
                    .await
                    .is_ok()
            );
        } else {
            assert_eq!(
                result
                    .unwrap_err()
                    .downcast_ref::<Arc<jwks::FetchError>>()
                    .unwrap()
                    .recovery()
                    .kind(),
                recoverable::RecoveryKind::Never
            );
        }
        upstream.finish().await;
    }
}

#[tokio::test]
async fn exhausted_retries_and_unknown_key_storms_keep_the_last_valid_keys() {
    let upstream = Upstream::start(
        vec![(StatusCode::SERVICE_UNAVAILABLE, String::new())],
        false,
    )
    .await;
    let oauth = upstream.oauth();
    *oauth.keys.write().unwrap() = Arc::new(KeySet::parse(jwks("k1").as_bytes()).unwrap());
    assert!(
        oauth
            .authenticate(&token("k2"), &request(at(0)))
            .await
            .is_err()
    );
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 3);
    assert!(
        oauth
            .authenticate(&token("k3"), &request(at(0)))
            .await
            .is_err()
    );
    assert!(
        oauth
            .authenticate(&token("k1"), &request(at(0)))
            .await
            .is_ok()
    );
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 3);
    upstream.finish().await;
}

#[tokio::test]
async fn invalid_or_oversized_documents_are_not_retried_or_installed() {
    for document in [r#"{"keys":[]}"#.to_owned(), "x".repeat(1024 * 1024 + 1)] {
        let oversized = document.len() > 1024 * 1024;
        let upstream = Upstream::start(vec![(StatusCode::OK, document)], false).await;
        let oauth = upstream.oauth();
        *oauth.keys.write().unwrap() = Arc::new(KeySet::parse(jwks("k1").as_bytes()).unwrap());
        let error = oauth.load_keys().await.unwrap_err();
        let error = error.downcast_ref::<Arc<jwks::FetchError>>().unwrap();
        if oversized {
            assert!(matches!(error.as_ref(), jwks::FetchError::TooLarge));
        } else {
            assert!(matches!(
                error.as_ref(),
                jwks::FetchError::InvalidDocument(_)
            ));
        }
        assert!(
            oauth
                .authenticate(&token("k1"), &request(at(0)))
                .await
                .is_ok()
        );
        assert_eq!(upstream.calls.load(Ordering::SeqCst), 1);
        upstream.finish().await;
    }
}

#[tokio::test]
async fn an_attempt_timeout_retries_within_the_total_budget() {
    let upstream = Upstream::start(vec![(StatusCode::OK, jwks("k1"))], true).await;
    let control = tick::ClockControl::new();
    let clock = control.to_clock();
    let client = crate::http_client::client(&clock);
    let url = crate::http_client::Uri::try_from(upstream.url.as_str()).unwrap();
    let mut fetch = Box::pin(async {
        super::super::jwks::fetch_with_clock(&client, &url, &clock)
            .await
            .map(|_| ())
    });
    tokio::select! {
        () = upstream.wait_for(1) => {}
        _ = &mut fetch => panic!("the first attempt completed before the upstream was released"),
    }
    control.advance(Duration::from_secs(3));
    fetch.as_mut().unwrap_pending();
    control.advance(Duration::from_secs(1));
    tokio::select! {
        () = upstream.wait_for(2) => {}
        _ = &mut fetch => panic!("the retry completed before the upstream was released"),
    }
    upstream.release.add_permits(2);
    fetch.await.unwrap();
    assert_eq!(upstream.calls.load(Ordering::SeqCst), 2);
    upstream.finish().await;
}

#[tokio::test]
async fn the_entire_fetch_budget_expires_without_a_wall_clock_sleep() {
    let upstream = Upstream::start(vec![(StatusCode::OK, jwks("k1"))], true).await;
    let control = tick::ClockControl::new();
    let clock = control.to_clock();
    let client = crate::http_client::client(&clock);
    let url = crate::http_client::Uri::try_from(upstream.url.as_str()).unwrap();
    let mut fetch = Box::pin(async {
        super::super::jwks::fetch_with_clock(&client, &url, &clock)
            .await
            .map(|_| ())
    });
    fetch.as_mut().unwrap_pending();
    control.advance(Duration::from_secs(10));
    assert!(matches!(
        fetch.as_mut().unwrap_ready(),
        Err(super::super::jwks::FetchError::Timeout)
    ));
    upstream.finish().await;
}
