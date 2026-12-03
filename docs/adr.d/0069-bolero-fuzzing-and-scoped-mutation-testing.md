# ADR-0069: Bolero fuzzing, scoped mutation testing, and deterministic boundary hardening

- **Status:** Accepted

## Context

Azuifer already validates storage semantics with seven seeded state-machine models (`crates/azuifer-core/src/prng.rs`), offline-replayed live Azure cassettes (`tests/contracts/`), five official Azure SDK suites, four Azure CLI releases, fixed-token hostile sweeps (`src/hostile.rs`), and 37 static corpus cases (`fuzz/corpus/`).

Three test-strength gaps remain:

1. **Coverage-guided wire-parser hardening:** `src/hostile.rs` splices a fixed dictionary of fragments into seed strings, which catches many edge cases deterministically but cannot explore arbitrary byte layouts, binary offsets, or grammar state transitions via coverage feedback (for example FileREST binary security descriptors in `crates/azuifer-files/src/sd.rs`, multipart batch framing in `crates/azuifer-blob/src/blob/batch.rs` and `crates/azuifer-table/src/batch.rs`, OData filters in `crates/azuifer-table/src/filter.rs`, and Blob Query SQL in `crates/azuifer-blob/src/blob/query/sql/`).
2. **Silent logic regressions and exact-tick boundaries:** High test pass rates do not prove that boundary, precedence, or error-path mistakes in core pure-logic modules would fail a test. In addition, `Clock::now()` adds an offset to live `SystemTime::now()`, so sub-second boundary checks can drift against wall-clock time instead of pinning an exact millisecond.
3. **Public, reproducible test-quality evidence without PR slowdown:** Contributors and users benefit from verifiable fuzzing and mutation-testing results, provided those campaigns stay off the pull-request critical path and never conflate test strength with Azure wire parity.

## Decision and scope

### 1. In-crate `bolero` (`dev-dependency`) for fuzzing and structured property testing

Keep Azuifer as a binary-only crate (`src/main.rs`) with no library fuzzing facade (`lib.rs`). Add `bolero` under `[dev-dependencies]` and a `[profile.fuzz]` Cargo profile (`inherits = "dev"`, `opt-level = 3`, `codegen-units = 1`).

- Place all `bolero::check!()` targets in one `#[cfg(test)]` module (`src/hostile/bolero.rs`), using `#[cfg(test)] pub(crate)` helpers only where a parser module is private to its service. Production non-test visibility does not change.
- Confining targets to `src/hostile/bolero.rs` keeps Bolero's generated `__fuzz__/` working directories under `src/hostile/`, which is excluded from Git (`.gitignore`) and Docker build contexts (`.dockerignore`). Minimized crash or regression inputs are committed explicitly to `fuzz/corpus/` or as named deterministic unit tests.
- Every target caps its normal `cargo test` budget with explicit `.with_iterations(...)` and `.with_max_len(...)` bounds so Linux, macOS, and Windows PR runs stay fast on stable Rust. Under `cargo bolero test`, Bolero ignores `.with_iterations(...)` and runs coverage-guided `libFuzzer` for the configured time budget.
- `bolero` covers both byte-oriented parser fuzzing and structured property tests with shrinking (`with_type` / `with_generator`), so `proptest` is not added separately and the seven existing `crates/azuifer-core/src/prng.rs` store models are kept rather than rewritten.

### 2. Scoped `cargo-mutants` (external CLI, zero `Cargo.toml` dependencies)

Measure test strength against mechanical AST mutations using the external `cargo-mutants` CLI rather than maintaining a parallel library of hand-edited `.patch` files.

- Scope campaigns to high-value pure-logic modules (`crates/azuifer-core/src/conditions.rs`, `crates/azuifer-core/src/ranges.rs`, `crates/azuifer-core/src/lease.rs`, `crates/azuifer-files/src/lease.rs`, `crates/azuifer-core/src/sas.rs`, `crates/azuifer-core/src/auth.rs`, `crates/azuifer-core/src/posix.rs`, `crates/azuifer-table/src/filter.rs`, `crates/azuifer-blob/src/blob/query/sql/eval.rs`, `crates/azuifer-files/src/sd.rs`) and run them on-demand locally or in scheduled nightly CI, never in normal `cargo test` or PR checks.
- Report caught, missed, timeout, and unviable counts per module. Do not enforce a single aggregate mutation-score gate, do not write tests that assert implementation details solely to kill compiler noise, and never cite mutation results as proof of Azure compatibility (live Azure cassettes remain the parity authority).

### 3. Deterministic exact-tick and interrupted-upload testing without `turmoil`

- Add a `#[cfg(test)] Clock::fixed(SystemTime)` constructor in `crates/azuifer-core/src/clock.rs` whose `advance()` moves by exact milliseconds and `reset()` returns to the initial frozen instant, enabling flake-free `-1 ms` / `0 ms` boundary tests for SAS validity, queue visibility, queue TTL, and leases.
- Verify interrupted/truncated client uploads via direct raw `TcpStream` disconnects against the running HTTP server (`tests/runtime/concurrency_durability_http/durability.rs`), asserting that partial uploads never commit, existing blobs keep their bytes and ETag, and no staging extent leaks.

### Phased rollout

- **Phase 1:** Adopt ADR-0069, add `bolero` dev-dependency and `[profile.fuzz]`, exclude generated `__fuzz__/` directories under `src/hostile/` from Git and Docker, ship the initial `src/hostile/bolero.rs` parser and structured-property targets, add `Clock::fixed()` exact-boundary unit tests, and add a client-disconnect interrupted-upload durability test.
- **Phase 2:** Add a scheduled and manually dispatchable nightly Linux workflow (`quality.yml` under `.github/workflows/`) that runs time-boxed `cargo bolero test` across all targets and rotating scoped `cargo-mutants` runs, publishing Markdown job summaries and machine-readable artifacts.
- **Phase 3:** Triage initial nightly fuzzing and mutation findings, promote any discovered defects into minimized deterministic regressions, and publish an audited test-strength summary alongside `docs/benchmarks.md`.

## Alternatives and consequences

- **`cargo-fuzz` in a separate `fuzz/` Cargo workspace:** Rejected because `azuifer` is a binary-only crate and an external fuzz crate would require exposing a library crate facade (`lib.rs`) solely for fuzzing. Trade-off: `bolero` enters `[dev-dependencies]` and therefore `Cargo.lock` and the workspace Cargo SPDX SBOM (though it is never linked into the release `azuifer` binary); its dependency tree uses `MIT` and `Apache-2.0` licenses compatible with `deny.toml`.
- **Rewriting the seven existing `crates/azuifer-core/src/prng.rs` store models in `proptest`:** Rejected as unnecessary duplication; `bolero` already provides structured generators with shrinking for new property targets.
- **Maintaining a permanent curated `.patch` mutation manifest and custom runner:** Rejected because patch hunks bit-rot rapidly on an active codebase; `cargo-mutants` generates AST mutations from live source with zero `Cargo.toml` dependencies.
- **`turmoil` deterministic network simulator:** Rejected because Azuifer is a single-process SQLite server rather than a multi-node distributed cluster; `Clock::fixed()` plus raw `TcpStream` disconnect tests cover timing boundaries and interrupted bodies without adding a transport abstraction seam.
- **AddressSanitizer with bundled C/assembly dependencies:** `cargo bolero test` enables `-Zsanitizer=address` by default. If `rusqlite` (bundled SQLite C code) or `ring` assembly conflicts with ASan linkage on a nightly runner, the workflow may fall back to `--sanitizer NONE` while preserving full LLVM coverage-guided `libFuzzer` instrumentation on Rust code.

## Verification criteria

- Phase 1: `cargo deny check --all-features --locked`, `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, and `cargo test --workspace --all-features` pass on Linux, macOS, and Windows with `bolero` targets active in `src/hostile/bolero.rs`, `Clock::fixed()` exact-boundary tests passing, and the client-disconnect interrupted-upload test passing; `src/main.rs` remains a binary-only crate with no library target (`lib.rs`) and generated `__fuzz__/` directories under `src/hostile/` excluded in `.gitignore` and `.dockerignore`.
- Phase 2: A nightly Linux workflow runs `cargo bolero test` against every target in `src/hostile/bolero.rs` and scoped `cargo-mutants` against the listed pure-logic modules, publishing per-module summaries and artifacts without slowing pull-request checks.
- Phase 3: Any defect surfaced by fuzzing or mutation testing has a committed deterministic regression test or `fuzz/corpus/` case that fails before the fix and passes under ordinary `cargo test`.
