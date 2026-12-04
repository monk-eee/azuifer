# Raising API-version ceilings

This playbook turns a weekly `[api-version-drift]` alert (see [ADR-0079](../adr.d/0079-api-version-drift-watch-and-ceiling-bumps.md) and [ADR-0045](../adr.d/0045-data-driven-api-version-policy.md)) into a predictable 1–2 day patch release without unnecessary branching or speculative re-recording.

## Policy rules

- **Gate only real wire-semantic changes.** Add a feature gate in [`crates/azuifer-core/specs/versions.json`](../../crates/azuifer-core/specs/versions.json) and check it via `azuifer_core::versions::feature_enabled(...)` only when Azure actually changes wire semantics at that version (for example, FileREST binary security descriptors at `2024-11-04` or NFS link gates at `2025-05-05`). Do not add broad per-version branches.
- **Do not emulate obsolete historical versions.** Older published versions remain admitted under [ADR-0045](../adr.d/0045-data-driven-api-version-policy.md), but Azuifer does not pursue exact historical quirks for obsolete API versions.
- **Admission is not conformance promotion.** Raising `strict_max` admits the new GA `x-ms-version` in strict mode; keep `baseline` equal to each service's `specs/conformance/*.json` `api_version` unless you are deliberately re-baselining the conformance suite.

## Step-by-step ceiling bump

### 1. Inspect the drift report and Azure REST delta

1. Open the `[api-version-drift]` issue (or run `.github/workflows/sdk-version-watch.yml` manually via `workflow_dispatch` with `dry_run=true`) and note which GA client(s), package version(s), service(s), and `x-ms-version` date(s) drifted past `strict_max`.
2. Check Microsoft's [Previous Azure Storage service versions](https://learn.microsoft.com/en-us/rest/api/storageservices/previous-azure-storage-service-versions) and the release notes for every version between the current `strict_max` and the new GA version.
3. Classify each change in that window:
   - **No wire change for implemented operations** (new opt-in headers/operations not used by default, or server-side features outside scope): no code change needed beyond `crates/azuifer-core/specs/versions.json`.
   - **Wire-semantic change for an implemented operation** (changed default header, error code, status, or response element): note the exact operation and version threshold for Step 2 and Step 4.

### 2. Record targeted live-Azure cassettes (only where behavior changed)

If Step 1 identified a real wire-semantic change on an implemented operation:

1. Follow [Azure contracts](azure-contracts.md) and the [recording plan](azure-recording-plan.md) to record a small, targeted cassette against a dedicated throwaway Azure Storage account covering only the changed behavior.
2. Scrub and promote the cassette under `tests/contracts/cassettes/`, update `docs/compatibility/wire-discrepancies.json` if any intentional difference remains, and run:

   ```sh
   python scripts/audit-azure-recording-plan.py
   python scripts/audit-wire-discrepancies.py
   ```

If Step 1 showed no wire-semantic change for implemented operations, skip live recording completely (zero Azure spend).

### 3. Bump `crates/azuifer-core/specs/versions.json`

1. Add any newly published dates to `"published"` in [`crates/azuifer-core/specs/versions.json`](../../crates/azuifer-core/specs/versions.json) in strictly ascending chronological order.
2. Raise `"strict_max"` only for the service(s) that have verified GA client evidence (do not raise ceilings speculatively for preview-only dates).
3. If Step 1 identified a version-gated wire change, add a named threshold under that service's `"features"` object and register it in `crates/azuifer-core/src/versions.rs`.
4. Update unit and protocol version tests (`crates/azuifer-core/src/versions/tests.rs` and `tests/runtime/ops_http/versions.rs`) so the new `strict_max` is admitted and the next unpublished/preview date above it is still refused in strict mode.

### 4. Gate only real behavioral deltas

Where Azure changed wire semantics at a specific version, guard the new behavior with `azuifer_core::versions::feature_enabled(...)` and add a focused test covering the boundary immediately before and at the threshold (as done for FileREST symlinks in `tests/runtime/ops_http/versions.rs`). Keep handlers free of literal version strings.

### 5. Update pinned SDK/CLI fixtures and run the full gate

1. If appropriate for the release, update the corresponding pinned SDK manifest (`tests/js_sdk/package.json`, `tests/dotnet_sdk/DotnetSdk.csproj`, `tests/java_sdk/pom.xml`, `tests/go_sdk/go.mod`, `tests/azure_cli_versions.json`, or `tests/azcopy_version.json`) so PR CI exercises the new GA client directly.
2. Run the local merge gate:

   ```sh
   cargo fmt --check
   cargo clippy --workspace --all-targets --all-features -- -D warnings
   cargo test --workspace --all-features
   python scripts/audit-workspace-dag.py
   python scripts/audit-docs.py
   ```

3. Open a pull request referencing the `[api-version-drift]` issue and wait for all jobs in [`.github/workflows/rust.yml`](../../.github/workflows/rust.yml) (Linux/macOS/Windows Rust checks, coverage, Azure Linux/CLI, AzCopy, all five SDK suites, dependencies, and upgrade rehearsal) to pass.

### 6. Cut a patch release and close the drift issue

1. Bump the patch version (`0.x.(y+1)`) following [Release Azuifer](../releases.md), verify all release assets and attestations, and publish the post-tag pin PR.
2. Close the `[api-version-drift]` issue (or re-run `.github/workflows/sdk-version-watch.yml` via `workflow_dispatch` to confirm zero remaining drift).
