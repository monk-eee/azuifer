//! Boundary and persistence-code checks that scoped mutation testing (ADR-0069) showed the
//! state-machine tests leave open.

use super::*;

fn id(n: u128) -> LeaseId {
    LeaseId(Uuid::from_u128(n))
}

fn stored(kind: LeaseKind, duration: i64, deadline: i64) -> StoredLease {
    StoredLease {
        id: Some(id(1)),
        kind,
        duration,
        deadline,
    }
}

#[test]
fn lease_kinds_persist_under_fixed_codes_and_unknown_codes_read_as_none() {
    for (kind, code) in [
        (LeaseKind::None, 0),
        (LeaseKind::Leased, 1),
        (LeaseKind::Breaking, 2),
    ] {
        assert_eq!(kind.code(), code);
        assert_eq!(LeaseKind::from_code(code), kind);
    }
    assert_eq!(LeaseKind::from_code(3), LeaseKind::None);
    assert_eq!(LeaseKind::from_code(-1), LeaseKind::None);
}

#[test]
fn a_fixed_lease_lapses_at_its_deadline_and_a_break_ends_at_its_deadline() {
    let fixed = stored(LeaseKind::Leased, 15, 1_000);
    assert_eq!(fixed.state(999), LeaseState::Leased);
    assert_eq!(fixed.state(1_000), LeaseState::Expired);
    // Only a negative duration is held forever: a zero-second lease lapses at its deadline too.
    assert_eq!(
        stored(LeaseKind::Leased, 0, 1_000).state(1_000),
        LeaseState::Expired
    );
    let breaking = stored(LeaseKind::Breaking, 15, 1_000);
    assert_eq!(breaking.state(999), LeaseState::Breaking);
    assert_eq!(breaking.state(1_000), LeaseState::Broken);
}

#[test]
fn only_a_negative_duration_is_infinite() {
    assert!(stored(LeaseKind::Leased, -1, 0).view(5).infinite);
    assert!(!stored(LeaseKind::Leased, 0, 1_000).view(5).infinite);
    assert!(!stored(LeaseKind::Leased, 15, 1_000).view(5).infinite);
}

#[test]
fn a_new_lease_records_its_deadline_or_none_when_infinite() {
    let infinite = StoredLease::held(id(1), -1, 5_000);
    assert_eq!((infinite.duration, infinite.deadline), (-1, 0));
    let zero = StoredLease::held(id(1), 0, 5_000);
    assert_eq!((zero.duration, zero.deadline), (0, 5_000));
    assert_eq!(
        StoredLease::held(id(1), 15, 5_000).deadline,
        5_000 + 15 * MS
    );
}

#[test]
fn breaking_a_fixed_lease_without_a_period_waits_out_the_remaining_time() {
    // A zero-second fixed lease still in force exercises the fixed branch, not the infinite one.
    let lease = stored(LeaseKind::Leased, 0, 31_000);
    let outcome = lease
        .apply(LeaseAction::Break { period: None }, 1_000)
        .unwrap();
    assert_eq!(outcome.lease.deadline, 31_000);
    assert_eq!(outcome.break_seconds, Some(30));
}
