//! Checks that scoped mutation testing (ADR-0069) showed the lease tests leave open: the state
//! names and the answer a break in progress gives to a lease ID that is not the holder's.

use super::*;

const HOLDER: &str = "aaaaaaaa-0000-0000-0000-000000000001";
const OTHER: &str = "bbbbbbbb-0000-0000-0000-000000000002";
const PROPOSED: &str = "cccccccc-0000-0000-0000-000000000003";
const NOW: i64 = 1_000_000;

#[test]
fn every_state_has_its_documented_name() {
    for (state, name) in [
        (State::Available, "available"),
        (State::Leased, "leased"),
        (State::Expired, "expired"),
        (State::Breaking, "breaking"),
        (State::Broken, "broken"),
    ] {
        assert_eq!(state.name(), name);
    }
}

#[test]
fn changing_a_lease_that_is_breaking_distinguishes_the_holder_from_another_id() {
    let breaking = Lease {
        id: HOLDER.to_owned(),
        duration: 60,
        expires: NOW + 60_000,
        broken_at: Some(NOW + 10_000),
    };
    let change = |id| {
        apply(
            Kind::Share,
            Some(&breaking),
            NOW,
            Action::Change {
                id,
                proposed: PROPOSED,
            },
            || unreachable!("a change proposes its own ID"),
        )
    };
    assert!(matches!(
        change(HOLDER),
        Err(Error::LeaseIsBreakingAndCannotBeChanged)
    ));
    assert!(matches!(
        change(OTHER),
        Err(Error::LeaseIdMismatchWithFileShareLeaseOperation)
    ));
}
