# Scoped mutation evidence

This is the initial [ADR-0069 Phase 3](adr.d/0069-bolero-fuzzing-and-scoped-mutation-testing.md)
triage for [conditions](../crates/azuifer-core/src/conditions.rs) and the shared
[range map](../crates/azuifer-core/src/ranges.rs), not a repository-wide mutation score or evidence
of Azure compatibility. Production behavior is unchanged.

## Reproduce the scope

The baseline used source commit `982deb5`, cargo-mutants 27.1.0, the pinned Rust
1.100.0 toolchain, and native Windows x86-64. The binary-only crate's unit tests
were selected by both module prefixes; HTTP integration suites were not part
of this campaign. The affected suites had 29 tests before and 34 after.

```sh
cargo mutants --file src/conditions.rs --file src/ranges.rs \
  --all-features --cargo-arg=--locked --cargo-arg=--bin=azuifer \
  --minimum-test-timeout 30 --timeout-multiplier 3 --build-timeout 600 \
  --output target/conditions-ranges-mutants -- -- conditions:: ranges:: --test-threads=2
```

The measured runs additionally used `--in-place` to reuse local build output.
Do not edit source concurrently with an in-place campaign. The initial run
used a 10-second test-timeout floor; the focused recheck used 30 seconds.
Both returned exit 3 because of timed-out mutants, not because the unmutated
baseline failed. Counts below were read from cargo-mutants' native
`outcomes.json`; compiler diagnostics and per-mutant logs informed the triage.

## Measured outcomes

The baseline examined all 175 generated mutations. The recheck examined only
its 13 missed and 14 timed-out mutations, with the additional tests; it did
not rerun the other 148 mutations. Do not read the recheck as a second complete
campaign or combine caught and timeout counts into a score.

| Campaign | Module | Examined | Caught | Missed | Timeout | Unviable |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | Conditions | 26 | 15 | 7 | 1 | 3 |
| Baseline | Ranges | 149 | 92 | 6 | 13 | 38 |
| Recheck | Conditions | 8 | 8 | 0 | 0 | 0 |
| Recheck | Ranges | 19 | 4 | 4 | 11 | 0 |

Nine previously missed mutations now fail assertions:

- Conditional tag checks must accept a matching tag set, reject different,
  empty or absent tags when required, and allow absent tags without a condition.
- An explicit ETag condition is not the create-only wildcard.
- Parsing an operation guard must preserve both its ETag condition and lease.
  Malformed conditions and lease IDs are refused.
- Reconstructing persisted, unsorted adjacent extent pieces must canonicalize
  contiguous extent offsets without joining discontinuous offsets.
- Backfilling immediately before a one-byte extent must also coalesce it.

The three other newly caught mutations had timed out before test output began
under the original 10-second floor. They are not credited as newly closed
behavioral gaps. The remaining 11 range mutations time out after tests begin
under the 30-second floor; timeouts remain separate from assertion failures.
All 41 baseline unviable mutations had compiler errors (unsupported generated
constructors/defaults, incompatible iterator item types, or an invalid
let-chain operator), not observed infrastructure failures.

## Remaining missed mutations

| Mutation | Classification | Reason |
| --- | --- | --- |
| Return `0` or `1` from `Segment::offset` | Unexercised accessor, not equivalent | The selected tests assert the enum's offset fields directly, not this accessor. No trivial accessor test was added solely to improve the count. |
| Always return true from `RangeMap::is_empty` | Unexercised nonempty branch, not equivalent | The measured suite checks an empty default map, but not this accessor on a nonempty map. Meaningful reads, writes and listings use the stored length and mappings. |
| Change `<` to `<=` in `RangeMap::resize` | Equivalent under the map invariant | The additional equal-length branch calls `remove(length, length)`, which returns before changing the map. |

These mutations were not suppressed or annotated away. Further campaigns
should retain native outcomes and promote real defects into deterministic
regressions, rather than optimize an aggregate score.

## Nightly memory cap

On Linux, the nightly campaign (`scripts/nightly_quality.py mutants`) runs each
test binary through a Cargo target runner that sets a 4096 MiB address-space
limit (`MUTATION_TEST_MEMORY_MB` overrides it). Cargo, `rustc` and the CI runner
are not limited. A mutant that turns a loop into unbounded allocation therefore
aborts its own test process and is recorded as caught; before the cap, such a
mutant in the table filter lexer exhausted the hosted runner's memory and the
job died with exit code 143. Hangs that do not allocate still report as
timeouts.
