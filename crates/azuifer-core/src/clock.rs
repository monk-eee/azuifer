use crate::{
    domain::{Error, Result},
    wire::xml_error,
};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, request::Parts},
    response::Response,
    routing::any,
};
use azuniverse_clock::{ClockState, TestClock};
use azuniverse_runtime::{AdminAccess, AdminAuth, TestClockRoutes, TestClockSetting};
use std::time::{Duration, SystemTime};

/// Time source for TTLs, visibility, leases, and SAS validity (ADR-0012).
///
/// The system clock is used unless `--test-clock` enables a manual offset. Backed by
/// `azuniverse-clock`'s [`TestClock`] (ADR-0083); clones share one timeline.
#[derive(Clone, Default)]
pub struct Clock {
    clock: TestClock,
    /// Whether `--test-clock` is on.
    adjustable: bool,
}

impl Clock {
    pub fn new() -> Self {
        Self::adjustable(false)
    }

    /// The clock of a server started with or without `--test-clock`.
    pub fn adjustable(adjustable: bool) -> Self {
        Self {
            clock: TestClock::new_system(),
            adjustable,
        }
    }

    /// The time outside, if `--test-clock` lets this clock show another one.
    pub fn real_time(&self) -> Option<SystemTime> {
        self.adjustable.then(SystemTime::now)
    }

    /// A frozen test clock starting at `at` that moves only when [`Self::advance`] is called
    /// (ADR-0069).
    #[cfg(any(test, feature = "test-util"))]
    pub fn fixed(at: SystemTime) -> Self {
        Self {
            clock: TestClock::frozen(at),
            adjustable: false,
        }
    }

    pub fn now(&self) -> SystemTime {
        self.clock.now()
    }

    /// Unix milliseconds, the form persisted in every store.
    pub fn now_millis(&self) -> i64 {
        self.clock.now_millis()
    }

    pub fn advance(&self, by: Duration) {
        self.clock.advance(by);
    }

    /// Resets any manual `--test-clock` offset back to zero (real system time, or the initial
    /// instant for a fixed test clock).
    pub fn reset(&self) {
        self.clock.reset();
    }

    pub fn offset(&self) -> i64 {
        self.clock.offset_millis()
    }

    /// The time, the offset and whether the clock is frozen, read together.
    pub fn state(&self) -> ClockState {
        self.clock.state()
    }

    /// Goes back to a saved state: stopped at `frozen_at`, in Unix milliseconds, or running
    /// `offset` milliseconds away from the system time.
    pub fn restore(&self, offset: i64, frozen_at: Option<i64>) -> Result<()> {
        if let Some(at) = frozen_at {
            let at = from_millis(at)?;
            self.clock.freeze();
            self.clock.set(at);
        } else {
            self.clock.resume();
            self.clock.set_offset_millis(offset);
        }
        Ok(())
    }
}

/// The `/clock` routes that every Azuniverse product answers alike, for the same clock as
/// [`router`]. They answer 404 unless `--test-clock` is on.
pub fn shared_router(clock: &Clock, enabled: bool, access: AdminAccess, auth: AdminAuth) -> Router {
    let setting = if enabled {
        TestClockSetting::Running
    } else {
        TestClockSetting::Off
    };
    TestClockRoutes::new(setting, Some(clock.clock.clone()), access, auth).into_router()
}

/// `--test-clock`: read the clock with `GET /_azuifer/clock` and move it with
/// `POST /_azuifer/clock/advance?seconds=N` (or `ms=N`), so leases, visibility,
/// TTLs, and SAS expiry can be tested without sleeping (ADR-0012).
pub fn endpoint(clock: &Clock, parts: &Parts) -> Response {
    let path = parts.uri.path();
    if parts.method == Method::POST && path == "/_azuifer/clock/advance" {
        let amount = parts
            .uri
            .query()
            .unwrap_or_default()
            .split('&')
            .find_map(|pair| {
                let (name, value) = pair.split_once('=')?;
                let value: u64 = value.parse().ok()?;
                match name {
                    "ms" => Some(Duration::from_millis(value)),
                    "seconds" => Some(Duration::from_secs(value)),
                    _ => None,
                }
            });
        match amount {
            Some(amount) => clock.advance(amount),
            None => {
                return xml_error(
                    StatusCode::BAD_REQUEST,
                    "InvalidQueryParameterValue",
                    "A query parameter is invalid.",
                );
            }
        }
    } else if !(parts.method == Method::GET && path == "/_azuifer/clock") {
        return xml_error(
            StatusCode::NOT_IMPLEMENTED,
            "NotImplemented",
            "This operation or option is not implemented.",
        );
    }
    let mut response = Response::new(Body::from(format!(
        "{{\"unix_ms\":{}}}",
        clock.now_millis()
    )));
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static("application/json"));
    response
}

/// The test-clock endpoints for the admin listener.
pub fn router(clock: Clock) -> Router {
    async fn handle(State(clock): State<Clock>, request: Request) -> Response {
        endpoint(&clock, &request.into_parts().0)
    }
    Router::new()
        .route("/_azuifer/clock", any(handle))
        .route("/_azuifer/clock/advance", any(handle))
        .with_state(clock)
}

pub fn to_millis(time: SystemTime) -> i64 {
    azuniverse_clock::to_unix_millis(time)
}

/// The inverse of [`to_millis`]. Blob stores times as milliseconds and never
/// needs the reverse; the Queue and Table services convert stored times back.
pub fn from_millis(millis: i64) -> Result<SystemTime> {
    azuniverse_clock::from_unix_millis(millis).map_err(|_| Error::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::UNIX_EPOCH;

    #[test]
    fn advancing_moves_now_forward() {
        let clock = Clock::new();
        let before = clock.now_millis();
        clock.advance(Duration::from_secs(60));
        assert!(clock.now_millis() >= before + 60_000);
    }

    #[test]
    fn millis_round_trip() {
        let time = from_millis(1_700_000_000_123).unwrap();
        assert_eq!(to_millis(time), 1_700_000_000_123);
        assert_eq!(to_millis(from_millis(-5).unwrap()), -5);
    }

    #[test]
    fn fixed_clock_moves_only_on_advance_and_reset() {
        let start = from_millis(1_700_000_000_000).unwrap();
        let clock = Clock::fixed(start);
        assert_eq!(clock.now_millis(), 1_700_000_000_000);
        clock.advance(Duration::from_millis(499));
        assert_eq!(clock.now_millis(), 1_700_000_000_499);
        clock.advance(Duration::from_millis(1));
        assert_eq!(clock.now_millis(), 1_700_000_000_500);
        clock.reset();
        assert_eq!(clock.now_millis(), 1_700_000_000_000);
    }

    #[test]
    fn signed_offsets_are_shared_restorable_and_resettable_across_the_epoch() {
        let clock = Clock::fixed(UNIX_EPOCH + Duration::from_millis(123));
        let clone = clock.clone();
        clone.restore(0, Some(-377)).unwrap();
        assert_eq!(clock.now_millis(), -377);
        clock.advance(Duration::from_millis(377));
        let saved = clone.state();
        assert_eq!((saved.unix_ms, saved.offset_ms), (0, -123));
        assert_eq!(clone.now(), UNIX_EPOCH);
        clock.reset();
        assert_eq!(clone.now_millis(), 123);
        clone.restore(saved.offset_ms, Some(saved.unix_ms)).unwrap();
        assert_eq!(clock.now(), UNIX_EPOCH);
        clone.restore(0, None).unwrap();
        assert!(!clock.state().frozen);
    }

    #[test]
    fn fixed_clock_truncates_submillisecond_bases_on_either_side_of_the_epoch() {
        let fraction = Duration::from_nanos(1_234_567);
        for (start, millis) in [(UNIX_EPOCH + fraction, 1), (UNIX_EPOCH - fraction, -1)] {
            let clock = Clock::fixed(start);
            assert_eq!(clock.now(), from_millis(millis).unwrap());
            clock.advance(Duration::from_millis(1));
            assert_eq!(clock.now(), from_millis(millis + 1).unwrap());
            clock.reset();
            assert_eq!(clock.now(), from_millis(millis).unwrap());
        }
    }
}
