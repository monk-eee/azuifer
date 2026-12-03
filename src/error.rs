//! Errors for the Azuifer binary and library (ADR-0078): `ohno`'s [`AppError`] for startup,
//! configuration, storage-setup and CLI failures. Azure wire errors are separate typed enums in
//! the service crates and never pass through here.

pub(crate) use ohno::{AppError, bail};

pub(crate) type Result<T, E = AppError> = std::result::Result<T, E>;

/// Returns early with an error unless the condition holds.
macro_rules! ensure {
    ($condition:expr, $($message:tt)+) => {
        if !$condition {
            $crate::error::bail!($($message)+);
        }
    };
}
pub(crate) use ensure;

/// Brings a result from a crate that still returns `anyhow` into [`AppError`], keeping the whole
/// context chain in the message.
pub(crate) trait FromAnyhow<T> {
    fn app(self) -> Result<T>;
}

impl<T> FromAnyhow<T> for anyhow::Result<T> {
    fn app(self) -> Result<T> {
        self.map_err(|error| AppError::new(format!("{error:#}")))
    }
}

/// Runs `body` where a store API wants a closure that returns `anyhow::Result`.
pub(crate) fn within<T>(body: impl FnOnce() -> Result<T>) -> anyhow::Result<T> {
    body().map_err(to_anyhow)
}

/// The reverse, for the entry point and for modules that still use `anyhow`.
pub(crate) fn to_anyhow(error: AppError) -> anyhow::Error {
    anyhow::Error::msg(error.to_string())
}
