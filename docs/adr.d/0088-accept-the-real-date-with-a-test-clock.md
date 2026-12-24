# ADR-0088: Accept the real date on signed requests while the test clock is on

- **Status:** Proposed

## Context

A request signed with an account key carries its date, and Azure refuses one that is more than 15 minutes off. Azuifer compares that date with its own clock ([ADR-0012](0012-inject-time-through-one-clock.md)), which `--test-clock` lets a test move. The Azure SDKs always sign with the computer's time. So once a test moves the clock by more than 15 minutes, every SDK client with an account key, `UseDevelopmentStorage=true` included, gets `403`. To pass a lease or a one-hour lifetime with the normal SDKs you would need a SAS.

## Decision and scope

With `--test-clock`, a request signed with Shared Key or Shared Key Lite is accepted if its date is within 15 minutes of the test clock **or** of the real time. This holds for all five services and for the parts of a Submit Batch request.

- `auth::signing_time` in `azuifer-core` picks the time, and `auth::check_skew` compares it as before. No service has a rule of its own.
- The signature is checked as before.
- Everything else follows only the test clock: SAS and token lifetimes, leases, visibility, retention and stored times. Those are what the clock is for.
- Without `--test-clock` nothing changes. The flag is still refused unless every listener is on loopback.

## Alternatives and consequences

- **An option.** Most users would find it only after their first `403`, and nobody needs the refusal by default.
- **Only the real time.** Clients that read the test clock and sign with it, as our own tests do, would stop working.
- **No date check with a test clock.** Then a wrong date could no longer be tested at all.

Moving the clock no longer makes a normally signed request too old. A test for that refusal has to send a date that is wrong for both times.

## Verification criteria

- `crates/azuifer-core/src/auth.rs`: both dates pass with a test clock, a date wrong for both doesn't, and without a test clock only the clock's own date passes.
- `tests/runtime/shared_clock_http.rs`: the same over HTTP for Blob, Queue, Files and Data Lake, a year ahead and a year back. `dfs_follows_the_shared_clock` in `tests/protocol/dfs_http.rs`, which expected the refusal of the real date, now expects its acceptance.
- `tests/test_clock_sdk.py`: the Python SDKs write and read all five services a year ahead and a year back, while a queue message and a SAS expire with the test clock.
- `tests/protocol/blob_http.rs`: `--test-clock` is refused with a non-loopback bind.
