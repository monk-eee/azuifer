//! Elapsed disk-stage times for the opt-in DEBUG profile (ADR-0080).

use super::Mode;
use std::time::Instant;

pub(super) struct Timer(Option<Instant>);

impl Timer {
    pub(super) fn start(mode: &Mode) -> Self {
        Self(
            (matches!(mode, Mode::Disk { .. })
                && tracing::enabled!(target: "azuifer_blob::commit_tail", tracing::Level::DEBUG))
            .then(Instant::now),
        )
    }

    pub(super) fn finish(self, stage: &'static str) {
        if let Some(start) = self.0 {
            let elapsed_ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            tracing::debug!(target: "azuifer_blob::commit_tail", stage, elapsed_ns);
        }
    }
}
