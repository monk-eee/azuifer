//! The state of a Copy Blob operation as the destination blob reports it (ADR-0068).
//!
//! A copy that completes at once has no stored state (the empty text), exactly as
//! before. A copy held by `--async-copy-delay-seconds`, and one that was aborted or
//! failed, stores `status|due|total|description` in `blobs.copy_state`.

use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum CopyStatus {
    #[default]
    Success,
    Pending,
    Aborted,
    Failed,
}

impl CopyStatus {
    /// The `x-ms-copy-status` value.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Pending => "pending",
            Self::Aborted => "aborted",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct CopyState {
    pub(crate) status: CopyStatus,
    /// When a pending copy completes, in Unix milliseconds on the injected clock.
    pub(crate) due: i64,
    /// The bytes the copy will deliver, for `x-ms-copy-progress`.
    pub(crate) total: u64,
    /// The `x-ms-copy-status-description` of a failed copy.
    pub(crate) description: String,
}

impl CopyState {
    pub(crate) fn pending(due: i64, total: u64) -> Self {
        Self {
            status: CopyStatus::Pending,
            due,
            total,
            description: String::new(),
        }
    }

    pub(crate) fn is_pending(&self) -> bool {
        self.status == CopyStatus::Pending
    }

    /// The same copy after it ended without delivering its bytes.
    pub(crate) fn ended(&self, status: CopyStatus, description: &str) -> Self {
        Self {
            status,
            due: 0,
            total: self.total,
            description: description.to_owned(),
        }
    }

    pub(crate) fn encode(&self) -> String {
        if self.status == CopyStatus::Success {
            return String::new();
        }
        let mut text = self.status.name().to_owned();
        let _ = write!(text, "|{}|{}|{}", self.due, self.total, self.description);
        text
    }

    /// Reads a stored state; unrecognized text is a completed copy, so a damaged
    /// column never hides a blob.
    pub(crate) fn decode(text: &str) -> Self {
        let mut parts = text.splitn(4, '|');
        let status = match parts.next() {
            Some("pending") => CopyStatus::Pending,
            Some("aborted") => CopyStatus::Aborted,
            Some("failed") => CopyStatus::Failed,
            _ => return Self::default(),
        };
        let mut number = || parts.next().and_then(|part| part.parse().ok());
        let (due, total) = (number().unwrap_or(0), number().unwrap_or(0));
        Self {
            status,
            due: i64::try_from(due).unwrap_or(0),
            total,
            description: parts.next().unwrap_or_default().to_owned(),
        }
    }

    /// `x-ms-copy-progress`: `bytes copied/total`.
    pub(crate) fn progress(&self, length: u64) -> String {
        match self.status {
            CopyStatus::Success => format!("{length}/{length}"),
            _ => format!("0/{}", self.total),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_completed_copy_stores_nothing() {
        assert_eq!(CopyState::default().encode(), "");
        assert_eq!(CopyState::decode(""), CopyState::default());
    }

    #[test]
    fn each_state_round_trips() {
        let pending = CopyState::pending(1_700_000_000_000, 42);
        assert_eq!(pending.encode(), "pending|1700000000000|42|");
        assert_eq!(CopyState::decode(&pending.encode()), pending);
        let aborted = pending.ended(CopyStatus::Aborted, "");
        assert_eq!(CopyState::decode(&aborted.encode()), aborted);
        let failed = pending.ended(CopyStatus::Failed, "restart | interrupted");
        let decoded = CopyState::decode(&failed.encode());
        assert_eq!(decoded.status, CopyStatus::Failed);
        assert_eq!(decoded.description, "restart | interrupted");
        assert_eq!(decoded.total, 42);
    }

    #[test]
    fn damaged_text_reads_as_a_completed_copy() {
        for text in ["pend", "unknown|1|2|x", "|", "success|1|2|"] {
            assert_eq!(
                CopyState::decode(text).status,
                CopyStatus::Success,
                "{text}"
            );
        }
    }

    #[test]
    fn progress_is_whole_when_complete_and_zero_otherwise() {
        assert_eq!(CopyState::default().progress(9), "9/9");
        assert_eq!(CopyState::pending(1, 9).progress(0), "0/9");
        assert_eq!(
            CopyState::pending(1, 9)
                .ended(CopyStatus::Aborted, "")
                .progress(0),
            "0/9"
        );
    }
}
