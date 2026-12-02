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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Time source for TTLs, visibility, leases, and SAS validity (ADR-0012).
///
/// The system clock is used unless `--test-clock` enables a manual offset.
#[derive(Clone)]
pub struct Clock(std::sync::Arc<ClockState>);

struct ClockState {
    source: tick::SimpleClock,
    offset: std::sync::atomic::AtomicI64,
    #[cfg(any(test, feature = "test-util"))]
    fixed: bool,
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock {
    pub fn new() -> Self {
        Self(std::sync::Arc::new(ClockState {
            source: tick::SimpleClock::new_system(),
            offset: std::sync::atomic::AtomicI64::new(0),
            #[cfg(any(test, feature = "test-util"))]
            fixed: false,
        }))
    }

    /// A frozen test clock starting at `at` that moves only when [`Self::advance`] is called
    /// (ADR-0069).
    #[cfg(any(test, feature = "test-util"))]
    pub fn fixed(at: SystemTime) -> Self {
        Self(std::sync::Arc::new(ClockState {
            source: tick::ClockControl::new_at(at).to_simple_clock(),
            offset: std::sync::atomic::AtomicI64::new(0),
            fixed: true,
        }))
    }

    pub fn now(&self) -> SystemTime {
        let offset = self.0.offset.load(std::sync::atomic::Ordering::Relaxed);
        #[cfg(any(test, feature = "test-util"))]
        if self.0.fixed {
            let total = to_millis(self.0.source.system_time()).saturating_add(offset);
            let shift = Duration::from_millis(total.unsigned_abs());
            return if total >= 0 {
                UNIX_EPOCH + shift
            } else {
                UNIX_EPOCH - shift
            };
        }
        let base = self.0.source.system_time();
        let shift = Duration::from_millis(offset.unsigned_abs());
        if offset >= 0 {
            base + shift
        } else {
            base - shift
        }
    }

    /// Unix milliseconds, the form persisted in every store.
    pub fn now_millis(&self) -> i64 {
        to_millis(self.now())
    }

    pub fn advance(&self, by: Duration) {
        let millis = i64::try_from(by.as_millis()).unwrap_or(i64::MAX);
        self.0
            .offset
            .fetch_add(millis, std::sync::atomic::Ordering::Relaxed);
    }

    /// Resets any manual `--test-clock` offset back to zero (real system time, or the initial
    /// instant for a fixed test clock).
    pub fn reset(&self) {
        self.set_offset(0);
    }

    pub fn offset(&self) -> i64 {
        self.0.offset.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn set_offset(&self, millis: i64) {
        self.0
            .offset
            .store(millis, std::sync::atomic::Ordering::Relaxed);
    }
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
    match time.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_millis()).unwrap_or(i64::MAX),
        Err(before) => -i64::try_from(before.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

/// The inverse of [`to_millis`]. Blob stores times as milliseconds and never
/// needs the reverse; the Queue and Table services convert stored times back.
#[allow(dead_code)]
pub fn from_millis(millis: i64) -> Result<SystemTime> {
    let shift = Duration::from_millis(millis.unsigned_abs());
    if millis >= 0 {
        UNIX_EPOCH.checked_add(shift)
    } else {
        UNIX_EPOCH.checked_sub(shift)
    }
    .ok_or(Error::Internal)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        clone.set_offset(-500);
        assert_eq!(clock.now_millis(), -377);
        clock.advance(Duration::from_millis(377));
        let saved = clone.offset();
        assert_eq!(saved, -123);
        assert_eq!(clone.now(), UNIX_EPOCH);
        clock.reset();
        assert_eq!(clone.now_millis(), 123);
        clone.set_offset(saved);
        assert_eq!(clock.now(), UNIX_EPOCH);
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
