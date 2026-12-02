# ADR-0075: Selectively adopt Microsoft Oxidizer privacy, clock, and future-test crates

- **Status:** Accepted

## Context

Azuifer should contain the minimum code needed to express Azure Storage semantics
correctly. Credential formatting, clock substitution, and manual future polling
are supporting mechanisms, not storage semantics. Published, MIT-licensed
[Microsoft Oxidizer](https://github.com/microsoft/oxidizer) crates provide these
mechanisms without replacing the service architecture.

Adoption is selective, not an endorsement of replacing every existing utility.
Classification protects wrapped values from accidental formatting; it does not
recognize secrets in arbitrary strings. Existing request redaction must still
recognize credential names and encodings before logs or the inspector receive
text. Azure responses must retain the credentials clients legitimately need,
such as Queue pop receipts. Explicit access to classified contents remains
necessary at authentication, persistence, and protocol boundaries.

The shared clock's API and persisted signed millisecond offset are already used
by leases, expiry, pending copies, deterministic tests, and checkpoints
([ADR-0012](0012-inject-time-through-one-clock.md),
[ADR-0069](0069-bolero-fuzzing-and-scoped-mutation-testing.md), and
[ADR-0072](0072-admin-state-checkpoints.md)). These contracts must not change.

## Decision and scope

### Phase 1: implement in this change

- Add `data_privacy` 0.13 from crates.io with default features disabled. Use
  classified credential containers and a replacement redactor at the existing
  shared redaction boundary. Cover account keys, SAS signatures, Queue pop
  receipts, customer-provided encryption keys, and Bearer credentials. Ordinary
  formatting must not reveal their classified contents; intentional raw access
  must be explicit. Preserve the existing `REDACTED` output and wire bytes.
  Use the safe `Sensitive` container behind a private-field credential type:
  the crate's classification macro emits unsafe code, so do not expand it into
  Azuifer or weaken the unsafe-code prohibition.
- Add `tick` 0.10 from crates.io without optional production features. Back
  Azuifer's clock with its time-only `SimpleClock` facade: unlike a timer-capable
  `tick::Clock`, this needs neither a Tokio runtime nor a timer-driver task when
  constructed. Enable `test-util` only in dev-dependencies and use `ClockControl`
  for frozen test time. Preserve every existing Azuifer clock method, exact
  millisecond fixed-time behavior, shared clones, reset, and checkpointable
  positive and negative offsets. Do not migrate persisted timestamps.
- Add `future_assert` 0.1 only to dev-dependencies. Use its manual polling
  assertions for meaningful asynchronous pending/ready and cancellation behavior,
  without wall-clock sleeps. Its no-op waker does not prove executor wakeups.

The dependency policy remains unchanged: crates.io sources only, allowlisted
licenses, the pinned Rust toolchain, and `unsafe_code = "forbid"` in Azuifer.
Classification is not memory encryption or zeroization. Authentication decisions,
Azure error enums, SDK behavior, storage formats, and checkpoint formats remain
outside this refactor.

### Phase 2: evaluate in separate changes

- `uniflight`: coalesce concurrent JWKS retrieval without changing validation,
  refresh, cancellation, or error semantics.
- `seatbelt` and `recoverable`: bounded outbound From-URL and JWKS timeout/retry
  policies, preserving host restrictions, body limits, and cancellation.
- `ohno`: enrich internal and CLI errors while keeping Azure wire error enums,
  statuses, headers, and bodies exact.

These are follow-up evaluations, not implemented features or permission to add
dependencies without a demonstrated boundary and focused verification.

## Alternatives and consequences

Keeping all mechanisms local avoids dependencies, but requires maintaining
formatting protections and test-time machinery. The selected crates supply
shared mechanisms while Azuifer keeps its protocol-specific parsing and policy.
Dependency weight and upstream changes remain costs: disable unused features and
review the locked dependency graph and licenses before adoption.

Do not replace Tokio with `arty`, Axum with `routerama`/`layered`, or `bytes` with
`bytesbuf`. These changes would churn working runtime, HTTP, and buffer boundaries
without improving Azure Storage semantics. Do not add `fundle` dependency
injection, `rest_over_grpc`, or `rallocator`: no current substitution, transport,
or allocation requirement justifies their architectural cost.

The existing clock offset remains local because it can be restored or moved
backwards independently of elapsed timer time. Using a production `ClockControl`
would enable test machinery upstream explicitly recommends keeping out of
production; starting a timer driver merely to read system time adds unnecessary
runtime coupling.

## Verification criteria

- `cargo deny --all-features --locked check` passes without weakening `deny.toml`,
  adding git dependencies, or changing Azuifer's unsafe-code prohibition.
- Existing clock, checkpoint, redaction, protocol, and SDK tests pass unchanged.
  Focused additions verify fixed-time precision, signed offset restoration,
  shared/reset behavior, and meaningful pending/ready future transitions.
- Classified credentials require explicit access for their raw contents.
  The compile-time privacy test first verifies an explicit-access positive control,
  then requires rejection of implicit string access, private storage access, and
  implicit serialization. Runtime tests cover the formatting boundary and shared
  redaction, including encoded query names, CPK headers, signatures, pop receipts,
  and Bearer credentials. Test credentials are synthetic or public fixtures.
- `cargo fmt --check`, strict workspace/all-target/all-feature Clippy,
  `cargo test --workspace --all-features`, and `python scripts/audit-docs.py` pass.
  No new Azure compatibility claim follows from adopting these utilities.
