//! Shared tracing spans used by every service crate without depending on OpenTelemetry.

use std::future::Future;
use tracing::Instrument as _;

pub fn authenticate_span() -> tracing::Span {
    tracing::info_span!("authenticate")
}

/// The operation name is chosen by the typed handler, never taken from the source URL.
pub enum CopyTrace {
    Local(&'static str),
    External(&'static str),
}

impl CopyTrace {
    fn span(self) -> tracing::Span {
        let (operation, source_kind) = match self {
            Self::Local(operation) => (operation, "local"),
            Self::External(operation) => (operation, "external"),
        };
        tracing::info_span!(
            "copy",
            "azuifer.copy.operation" = operation,
            "azuifer.copy.source_kind" = source_kind,
        )
    }
}

pub async fn storage<T>(work: impl Future<Output = T>, copy: Option<CopyTrace>) -> T {
    // Both spans are created under the request, before either is entered.
    let copy = copy.map(CopyTrace::span);
    async move {
        match copy {
            Some(span) => work.instrument(span).await,
            None => work.await,
        }
    }
    .instrument(tracing::info_span!("storage"))
    .await
}
