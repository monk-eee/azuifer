# ADR-0077: Build a modular in-process test harness

- **Status:** Accepted
<!-- Proposed until the implementing change merges, then Accepted. See the status rules in README.md. -->

## Context

`tests/` holds 29 Cargo integration test binaries (`tests/*.rs`, about 111.6K lines, 708 integration tests averaging about 120 lines each). Almost every test starts a full `CARGO_BIN_EXE_azuifer` subprocess, binds TCP ports, polls `/readyz` and carries its own `struct Emulator` wrapper. That costs process start-up per test, a link step for each of 29 binaries, and repeated boilerplate.

The strength to keep is that these tests use no mocks: real HTTP, real SQLite and real extent storage. The cost to remove is the subprocess and the duplication, not the realism.

This record depends on the embeddable `azuifer` library boundary from [ADR-0076](0076-lean-six-crate-workspace.md).

## Decision and scope

### In-process server

Expose an `azuifer::TestServer` that runs the real application on an ephemeral Tokio loopback listener (or, where only routing is under test, drives the router directly with `tower::ServiceExt::oneshot`) over a real in-memory or temporary-directory SQLite and extent store. Protocol tests start no OS subprocess.

### Typed clients and fixtures

Provide reusable `BlobClient`, `DfsClient`, `FilesClient`, `QueueClient` and `TableClient` types with fluent request and assertion builders, and suite-scoped shared server fixtures that isolate tests by container, share, queue, table or account. These replace the per-file `Emulator` wrappers. Signing reuses the existing shared signing helpers under tests/common.

### Three test targets

Consolidate the 29 binaries into three:

1. The services target (new `services` test file): in-process HTTP and protocol suites for all five services.
2. The contracts target (new `contracts` test file): the recorded Azure cassette replay and live-recording harness.
3. The CLI and process target (new `cli_and_process` test file): tests that must be black-box subprocesses: CLI flags, Azurite drop-in flags and environment, TLS, signals, crash and restart, `seed export`, and upgrade rehearsals.

### Table-driven matrices

Collapse repetitive one-off header, version, SAS and error tests into table-driven suites per behavior family, with each case still named in its failure output.

### Rollout

Three pull requests after ADR-0076 lands:

- **PR 6:** `azuifer::TestServer` and the typed clients and assertion builders.
- **PR 7:** consolidate the 29 binaries into the three targets and move protocol tests to `TestServer`, preserving every test case and assertion.
- **PR 8:** convert repetitive validation and error families in Blob, DFS and FileREST into table-driven matrices, aiming for net-negative line count with no coverage drop.

### Implementation status

Delivered: the typed clients (`tests/common/clients/`: Blob, DFS, Files, Queue and Table, with shared assertions), `azuifer::TestServer`, and the test-binary consolidation. `azuifer::TestServer` runs the real services on ephemeral loopback ports in the test process and stops gracefully; `Node::start` runs a server with no storage location in process and starts the real binary whenever a test needs a location (restart, crash recovery) or sets `AZUIFER_TEST_BINARY`. `blob_http`, `dfs_http`, `files_http`, `queue_http` and `table_http` use it for their in-memory tests; `real_world_clients_http`, the CLI, TLS, upgrade, durability and SDK suites still drive the binary.

29 integration test binaries are consolidated into two root binaries — `tests/protocol.rs` (18 service HTTP/protocol suites) and `tests/runtime.rs` (11 CLI, runtime, ops, durability, networking and real-world-client suites) — alongside the three standalone targets kept separate for isolation and live-Azure contract workflows (`tests/tls_auth_http.rs` mounting `tests/contracts/`, `tests/conformance.rs`, and `tests/privacy_compile.rs`), reducing integration test binaries from 32 to 5 with all 991 integration tests preserved (clean Windows `azuifer` test compile+link dropped from 216.8 s and 6.9 GB of `.exe`/`.pdb` files to 78.7 s and 1.4 GB).

Not yet delivered: the table-driven matrices (PR 8) and optional merging of `tls_auth_http` / `conformance` once active contract-recording PRs settle. The in-process run of the five suites measured 21.0 s against 21.8 s as the binary on one Windows developer machine, so `TestServer` removes subprocess boilerplate and gives tests a typed handle on the server, while binary consolidation delivers the main build-time and disk-footprint win.

### Invariants

- No mocks for stores or HTTP in core workflow tests ([AGENTS.md](../../AGENTS.md#tests)).
- No dropped test cases, checked by diffing the test inventory before and after.
- Line coverage does not fall below the current level (at least 97%).
- The five SDK suites, AzCopy, Azure CLI and the recorded cassettes stay green.

Excluded: any production behavior change, and the SDK and tool suites that already run against the real binary.

## Alternatives and consequences

Keeping subprocess tests everywhere is the most faithful to a deployed binary but pays the process, port and link costs on every test. Mocking stores would be faster and would lose the real-SQLite coverage that finds real bugs. An in-process server over real storage keeps almost all of that fidelity; the remaining gap (process start-up, signals, TLS, crash recovery) stays covered by the black-box target. The project gives up some test isolation: shared fixtures need disciplined unique names, and a panic in one test could affect a shared server, so each test must create its own resources.

Merging binaries into three targets shortens builds but makes one failing compile affect more tests, and `cargo test <name>` filters need module paths. Table-driven tests reduce lines but can hide which case failed unless every case reports its own label.

## Verification criteria

- A test inventory diff (names and counts) before and after PR 7 and PR 8 shows no dropped cases.
- `cargo test --workspace --all-features` produces three integration test binaries instead of 29, and protocol tests in the services target spawn no subprocess.
- Line coverage in CI is at least the pre-change figure, and the contract, SDK, AzCopy and Azure CLI jobs pass.
- Measured wall-clock time for the integration tests is reported in each PR; do not claim an improvement before it is measured.
