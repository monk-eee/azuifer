use crate::{
    http_client::{HttpClient, HttpError, Uri},
    jwt::{self, KeySet},
};
use axum::http::StatusCode;
use azuniverse_http::{GetError, GetPolicy};
use recoverable::{Recovery, RecoveryInfo};
use std::{fmt, time::Duration};

const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BYTES: usize = 1024 * 1024;
const RETRIES: u32 = 2;
const RETRY_BASE_DELAY: Duration = Duration::from_millis(100);
const RETRY_MAX_DELAY: Duration = Duration::from_secs(1);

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
    // A 10-second budget for up to three 3-second attempts, retried after 100 ms
    // then up to 1 s for timeouts, transport failures, 429 and 5xx only.
    let document = GetPolicy::new(MAX_BYTES, ATTEMPT_TIMEOUT, FETCH_TIMEOUT)?
        .with_exponential_backoff(RETRIES, RETRY_BASE_DELAY, RETRY_MAX_DELAY)?
        .get(client, url.clone(), clock)
        .await?;
    jwt::parse_jwks(&document).map_err(FetchError::InvalidDocument)
}
