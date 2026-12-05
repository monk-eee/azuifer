use crate::{
    http_client::{HttpClient, HttpError, Uri},
    jwt::KeySet,
};
use axum::http::StatusCode;
use azuniverse_http::{GetError, GetPolicy};
use layered::{Execute, Service, Stack};
use recoverable::{Recovery, RecoveryInfo};
use seatbelt::{ResilienceContext, retry::Retry, timeout::Timeout};
use std::{fmt, time::Duration};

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

impl From<GetError> for FetchError {
    fn from(error: GetError) -> Self {
        match error {
            GetError::Transport(error) => Self::Transport(error),
            GetError::Timeout => Self::Timeout,
            GetError::TooLarge => Self::TooLarge,
            GetError::InvalidPolicy => Self::InvalidDocument("invalid JWKS fetch policy"),
            GetError::Status(status) if status.is_client_error() || status.is_server_error() => {
                let recovery =
                    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                        RecoveryInfo::retry()
                    } else {
                        RecoveryInfo::never()
                    };
                Self::Transport(HttpError::invalid_status_code(status, recovery))
            }
            GetError::Status(_) => Self::InvalidDocument("the JWKS response is not successful"),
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
    // Keep the JWKS retry backoff (100 ms base, 1 s cap). GetPolicy's retry
    // helper sets both to the same delay, so use it for one bounded GET only.
    let attempt = GetPolicy::new(MAX_BYTES, ATTEMPT_TIMEOUT, ATTEMPT_TIMEOUT)?;
    let clock = clock.clone();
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
        Execute::new(move |(client, url): (HttpClient, Uri)| {
            let (attempt, clock) = (attempt.clone(), clock.clone());
            async move {
                attempt
                    .get(&client, url, &clock)
                    .await
                    .map_err(FetchError::from)
            }
        }),
    )
        .into_service();
    let document = fetch.execute((client.clone(), url.clone())).await?;
    KeySet::parse(&document).map_err(FetchError::InvalidDocument)
}
