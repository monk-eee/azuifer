# ADR-0076: Split the binary into a lean six-crate workspace

- **Status:** Accepted
<!-- Proposed until the implementing change merges, then Accepted. See the status rules in README.md. -->

## Context

[ADR-0002](0002-build-an-independent-rust-binary.md) chose one executable and said to use crates for dependency and ownership boundaries once a concrete boundary warrants one. Today about 86.6K lines in 223 files sit in a single binary-only crate (`src/main.rs`) with 69 flat top-level modules, 16 of them `src/blob_*.rs` files. Cross-service coupling between `dfs`, `files`, `queue` and `table` is currently zero, but that is kept by review, not by the compiler.

The single crate has three costs now that the boundaries are understood: every change recompiles and relinks everything (slow incremental builds, coverage, mutation runs and CI), Azuifer cannot be embedded as a Rust library, and a future import across services would compile without complaint.

This record refines the workspace boundaries ADR-0002 proposed. It keeps ADR-0002's rules (service crates never depend on each other, shared semantics live below them, HTTP types stay out of domain and storage APIs) and replaces any finer crate-per-feature sketch with six crates, because more crates would add maintenance without a clearer boundary.

## Decision and scope

Adopt a Cargo workspace with six crates under `crates/`:

| Crate | Owns |
| --- | --- |
| `azuifer-core` | Domain types, authentication and SAS, CORS, wire and XML helpers, clock, SQLite foundation, fault injection, API versions, privacy and redaction. |
| `azuifer-blob` | Blob and DFS together, because they share one object and hierarchical-namespace store ([ADR-0003](0003-share-the-blob-and-dfs-namespace.md)); the 16 flat `blob_*.rs` modules fold underneath it. |
| `azuifer-files` | FileREST over SMB and NFS semantics, and security descriptors. |
| `azuifer-queue` | The Queue service. |
| `azuifer-table` | The Table service, OData and `$batch`. |
| `azuifer` | A thin embeddable library (`lib.rs`) and the CLI (`main.rs`): configuration, server wiring, declarative seeding and export, named checkpoints and admin endpoints. |

Dependency direction is a strict DAG: service crates depend only on `azuifer-core`, never on each other; `azuifer` depends on all of them. Each service crate keeps its Axum adapter inside the crate and exposes the narrow surface the `azuifer` crate needs to mount it. Code that two services genuinely share moves down into `azuifer-core`; it is not borrowed across service crates.

Rollout is five pull requests, each a pure move with no wire, storage-format or behavior change:

1. Workspace root `Cargo.toml` and `azuifer-core`; update the `Dockerfile`, `rust.yml`, `quality.yml`, `release.yml` and the `cargo-llvm-cov`, `cargo-mutants` and Bolero invocations to use `--workspace`.
2. `azuifer-queue`, the smallest service, which proves the pattern and gives a fast `cargo test -p azuifer-queue`.
3. `azuifer-table`.
4. `azuifer-files`.
5. `azuifer-blob` with DFS and the shared `store/`, folding the flat `blob_*.rs` modules.

Excluded: any change to protocol behavior, persisted formats, the CLI, or the dependency policy ([ADR-0075](0075-adopt-microsoft-oxidizer-crates.md)). Do not start before the v0.3.0 release is tagged.

## Alternatives and consequences

Staying with one crate keeps the tree simple but leaves the compile-time, embedding and enforcement costs. Ten or more fine-grained crates (for example separate protocol, auth and storage crates) would give finer isolation but more `pub` surface, more cross-crate churn and more version bookkeeping. A crate per service plus one shared core is the smallest set that makes the ADR-0002 dependency rule compiler-enforced. Co-locating Blob and DFS gives up an independent DFS crate, which is deliberate: splitting them would force the shared object store into core or duplicate it.

Risks and mitigations:

- **Visibility drift.** Moving code behind crate boundaries tempts widening items to `pub`. Prefer `pub(crate)` and a small explicit surface; review each new `pub` item. Orphan-rule limits on trait impls are handled by placing a trait impl in the crate that owns the type or trait.
- **Large mechanical diffs.** Each PR moves files and changes paths only; reviewers compare moved content and require the test inventory to be unchanged.
- **CI and tooling paths.** Coverage, mutation scoping, fuzz targets and Docker builds are updated in PR 1 and re-checked in each later PR.

## Verification criteria

- `cargo metadata` shows no edge between service crates; `azuifer-core` depends on no service crate.
- Every PR keeps all 13 CI jobs green, the recorded Azure cassettes replaying at their current match rate, and the five SDK, AzCopy and Azure CLI suites passing, with no wire or persisted-format change.
- The test inventory (names and counts) is identical before and after each move, and line coverage does not fall.
- `cargo test -p azuifer-queue` (and each later service crate) builds and runs without compiling the other services.
- `azuifer` builds as a library that an external crate can depend on, and the release binary behaves as before.
