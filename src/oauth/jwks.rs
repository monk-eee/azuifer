use azuifer_core::jwt::KeySet;
use layered::{Execute, Service, Stack};
use recoverable::{Recovery, RecoveryInfo};
use seatbelt::{ResilienceContext, retry::Retry, timeout::Timeout};
use std::{fmt, time::Duration};

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
pub(super) enum FetchError {
    Transport(reqwest::Error),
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
            Self::Transport(error)
                if error.is_timeout()
                    || error.is_connect()
                    || error.status().is_some_and(|status| {
                        status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error()
                    }) =>
            {
                RecoveryInfo::retry()
            }
            _ => RecoveryInfo::never(),
        }
    }
}

pub(super) async fn fetch(url: &reqwest::Url) -> Result<KeySet, FetchError> {
    let client = reqwest::Client::builder()
        .build()
        .map_err(FetchError::Transport)?;
    let clock = tick::Clock::new_tokio();
    fetch_with_clock(&client, url, &clock).await
}

pub(super) async fn fetch_with_clock(
    client: &reqwest::Client,
    url: &reqwest::Url,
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
            |(client, url): (reqwest::Client, reqwest::Url)| async move {
                fetch_once(&client, &url).await
            },
        ),
    )
        .into_service();
    let document = fetch.execute((client.clone(), url.clone())).await?;
    KeySet::parse(&document).map_err(FetchError::InvalidDocument)
}

async fn fetch_once(client: &reqwest::Client, url: &reqwest::Url) -> Result<Vec<u8>, FetchError> {
    let mut response = client
        .get(url.clone())
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(FetchError::Transport)?;
    if !response.status().is_success() {
        return Err(FetchError::InvalidDocument(
            "the JWKS response is not successful",
        ));
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_BYTES as u64)
    {
        return Err(FetchError::TooLarge);
    }
    let mut document = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(FetchError::Transport)? {
        if chunk.len() > MAX_BYTES - document.len() {
            return Err(FetchError::TooLarge);
        }
        document.extend_from_slice(&chunk);
    }
    Ok(document)
}
