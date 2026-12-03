use crate::{
    http_client::{HttpClient, HttpError, Uri, content_length},
    jwt::KeySet,
};
use axum::http::StatusCode;
use futures_util::TryStreamExt as _;
use layered::{Execute, Service, Stack};
use recoverable::{Recovery, RecoveryInfo};
use seatbelt::{ResilienceContext, retry::Retry, timeout::Timeout};
use std::{fmt, pin::pin, time::Duration};

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub(super) enum FetchError {
    Transport(HttpError),
    Timeout,
    TooLarge,
    InvalidDocument(&'static str),
}

impl fmt::Display for FetchError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(error) => write!(formatter, "could not fetch the JWKS: {error}"),
            Self::Timeout => formatter.write_str("the JWKS fetch timed out"),
            Self::TooLarge => formatter.write_str("the JWKS is too large"),
            Self::InvalidDocument(reason) => formatter.write_str(reason),
        }
    }
}

impl std::error::Error for FetchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            _ => None,
        }
    }
}

impl Recovery for FetchError {
    fn recovery(&self) -> RecoveryInfo {
        match self {
            Self::Timeout => RecoveryInfo::retry(),
            Self::Transport(error) => error.recovery(),
            _ => RecoveryInfo::never(),
        }
    }
}

pub(super) async fn fetch(url: &Uri) -> Result<KeySet, FetchError> {
    let clock = tick::Clock::new_tokio();
    let client = crate::http_client::client(&clock);
    fetch_with_clock(&client, url, &clock).await
}

pub(super) async fn fetch_with_clock(
    client: &HttpClient,
    url: &Uri,
    clock: &tick::Clock,
) -> Result<KeySet, FetchError> {
    let context = ResilienceContext::new(clock);
    let fetch = (
        Timeout::layer("jwks_budget", &context)
            .timeout(FETCH_TIMEOUT)
            .timeout_error(|_| FetchError::Timeout),
        Retry::layer("jwks_retry", &context)
            .clone_input()
            .max_retry_attempts(2)
            .base_delay(Duration::from_millis(100))
            .max_delay(Duration::from_secs(1))
            .recovery_with(|result: &Result<Vec<u8>, FetchError>, _| match result {
                Ok(_) => RecoveryInfo::never(),
                Err(error) => error.recovery(),
            }),
        Timeout::layer("jwks_attempt", &context)
            .timeout(ATTEMPT_TIMEOUT)
            .timeout_error(|_| FetchError::Timeout),
        Execute::new(
            |(client, url): (HttpClient, Uri)| async move { fetch_once(&client, &url).await },
        ),
    )
        .into_service();
    let document = fetch.execute((client.clone(), url.clone())).await?;
    KeySet::parse(&document).map_err(FetchError::InvalidDocument)
}

async fn fetch_once(client: &HttpClient, url: &Uri) -> Result<Vec<u8>, FetchError> {
    let response = client
        .get(url.clone())
        .fetch()
        .await
        .map_err(FetchError::Transport)?;
    let status = response.status();
    if status.is_client_error() || status.is_server_error() {
        let recovery = if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            RecoveryInfo::retry()
        } else {
            RecoveryInfo::never()
        };
        return Err(FetchError::Transport(HttpError::invalid_status_code(
            status, recovery,
        )));
    }
    if !status.is_success() {
        return Err(FetchError::InvalidDocument(
            "the JWKS response is not successful",
        ));
    }
    if content_length(&response).is_some_and(|length| length > MAX_BYTES as u64) {
        return Err(FetchError::TooLarge);
    }
    let mut document = Vec::new();
    let mut stream = pin!(response.into_body().into_stream());
    while let Some(chunk) = stream.try_next().await.map_err(FetchError::Transport)? {
        if chunk.len() > MAX_BYTES - document.len() {
            return Err(FetchError::TooLarge);
        }
        for (slice, _) in chunk.slices() {
            document.extend_from_slice(slice);
        }
    }
    Ok(document)
}
