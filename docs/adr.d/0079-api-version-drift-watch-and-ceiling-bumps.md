# ADR-0079: Automated SDK/CLI API-version drift watch and ceiling-bump playbook

- **Status:** Accepted

## Context

[ADR-0045](0045-data-driven-api-version-policy.md) moved Azuifer's API-version policy into [`crates/azuifer-core/specs/versions.json`](../../crates/azuifer-core/specs/versions.json), separating each service's conformance `baseline` (`2023-11-03`) from its strict-mode admission ceiling (`strict_max`). That design works well, but official Azure Storage SDKs (Python, .NET, JavaScript, Java, Go), Azure CLI, and AzCopy periodically ship new GA releases whose default `x-ms-version` header advances past a service's `strict_max`.

Without an early-warning check:

- Pull-request CI in [`.github/workflows/rust.yml`](../../.github/workflows/rust.yml) tests pinned client versions (lockfiles, Maven POMs, `go.mod`, `DotnetSdk.csproj`, `tests/azure_cli_versions.json`, `tests/azcopy_version.json`) so PR gates stay reproducible — which means newly released GA clients can silently drift ahead of `strict_max` until a user hits `400 InvalidHeaderValue` or `UnsupportedRestVersion`.
- Conversely, raising ceilings ad hoc without a repeatable procedure invites either over-engineering (broad per-version branching or emulating obsolete historical versions) or under-verification (bumping `strict_max` without checking Azure REST deltas or recording changed wire behavior).

## Decision and scope

### 1. Scheduled weekly API-version drift watch (`.github/workflows/sdk-version-watch.yml`)

Add a scheduled weekly workflow (plus manual `workflow_dispatch`) in [`.github/workflows/sdk-version-watch.yml`](../../.github/workflows/sdk-version-watch.yml), isolated from PR CI in `rust.yml`:

- Builds a strict-mode `azuifer` binary (default API-version enforcement, **no** `--skip-api-version-check`) and runs a lightweight stdlib loopback reverse proxy in [`scripts/sdk_version_watch.py`](../../scripts/sdk_version_watch.py) in front of all five services (`blob`, `dfs`, `queue`, `table`, `file`) while also enabling `--request-log-size 1000` (`GET /_admin/requests`, [ADR-0070](0070-admin-request-inspector.md)).
- Installs the **latest unpinned GA** official Azure Storage SDKs (Python, .NET, JavaScript, Java, Go), **latest Azure CLI**, and **latest AzCopy** and issues lightweight probes against all five services.
- Records each client's installed package version, every observed `x-ms-version` request header per service, and any strict-mode rejection (`400 InvalidHeaderValue` or `400 UnsupportedRestVersion`), then compares observed versions against [`crates/azuifer-core/specs/versions.json`](../../crates/azuifer-core/specs/versions.json).
- Uploads a Markdown and JSON drift report artifact on every run and **opens or updates a single deduplicated GitHub issue** titled `[api-version-drift] ...` only when at least one latest GA client sends an `x-ms-version` above `strict_max`, sends an unpublished version, or receives a strict version rejection. Never opens duplicate issues and never blocks PR merges in `rust.yml`.

### 2. Repeatable ceiling-bump playbook (`docs/compatibility/raising-api-version-ceilings.md`)

Publish a concise, step-by-step maintainer playbook at [Raising API-version ceilings](../compatibility/raising-api-version-ceilings.md) (linked from [Release Azuifer](../releases.md) and [ADR-0045](0045-data-driven-api-version-policy.md)) turning a new GA SDK version into a routine 1–2 day patch release:

1. Review the Azure Storage REST API changelog delta between the current `strict_max` and the new GA version.
2. Record targeted live-Azure cassettes under `tests/contracts/` only for operations whose wire contract actually changed.
3. Update `crates/azuifer-core/specs/versions.json` (`published` and the affected service `strict_max`; keep `baseline` tied to the recorded conformance baseline unless a full baseline shift is warranted).
4. Gate only real behavioral deltas (Rule 3 below).
5. Pass the full Rust, 5-SDK, Azure CLI, and AzCopy verification gate.
6. Cut a patch release and close the `[api-version-drift]` issue.

### 3. Narrow, semantic-only version gating

Add version-specific code via `azuifer_core::versions::feature_enabled(...)` **only** where Azure Storage actually changes wire semantics between versions (for example, FileREST binary security-descriptor headers at `2024-11-04`, Bearer share management at `2024-11-04`, and NFS hard-link/symlink gates at `2025-05-05`). Never introduce broad per-version handler branching or duplicate code paths when a newer version is wire-compatible with the existing implementation.

### Explicit non-goal: historical behavior for obsolete API versions

Azuifer does **not** pursue exact historical wire behavior for obsolete older API versions (for example, reproducing 2015–2019 error-code or header quirks when a caller pins an ancient `x-ms-version`). Few users pin obsolete versions, and maintaining historical matrices multiplies combinatorial code and test complexity without proportionate value. Older published versions continue to be admitted up to `strict_max` per [ADR-0045](0045-data-driven-api-version-policy.md), using the current baseline implementation plus the narrow semantic feature gates in `crates/azuifer-core/specs/versions.json`.

## Alternatives and consequences

- **Unpin SDKs directly in `rust.yml` PR CI.** Rejected: external package releases would break unrelated PRs unpredictably and hurt reproducibility. Separating drift detection into a scheduled workflow keeps PR CI deterministic while giving weekly advance notice.
- **Record `x-ms-version` inside `GET /_admin/requests` in production Rust code.** Rejected for now: [ADR-0070](0070-admin-request-inspector.md) deliberately keeps the request inspector header set minimal (two request IDs and `x-ms-error-code`). A stdlib loopback proxy in `scripts/sdk_version_watch.py` captures the exact `x-ms-version` header alongside `/_admin/requests` status and error codes with zero production code changes.
- **Automatically open a PR bumping `strict_max`.** Rejected: raising `strict_max` requires human review of Azure REST API deltas and targeted differential evidence when wire semantics change ([ADR-0045](0045-data-driven-api-version-policy.md)). Opening one deduplicated issue gives maintainers a clear signal without blind ceiling bumps.
- **Consequence:** A newly released GA SDK or CLI advancing `x-ms-version` surfaces within a week in one tracked issue, with the exact observed versions and services attached, and follows a repeatable 1–2 day ceiling-bump workflow.

## Verification criteria

- Hermetic unit tests in [`scripts/test_sdk_version_watch.py`](../../scripts/test_sdk_version_watch.py) verify:
  - strict comparison against `crates/azuifer-core/specs/versions.json` (`<= strict_max` passes, `> strict_max` flags drift, unpublished version flags drift, `400 InvalidHeaderValue`/`UnsupportedRestVersion` flags rejection);
  - the stdlib loopback proxy captures real `x-ms-version` request headers and upstream status/error codes across services;
  - deduplicated issue synchronization creates one issue when none is open, updates the existing open issue in place without creating duplicates, skips commenting when the drift fingerprint is unchanged, and takes no issue action when zero drift is detected.
- `python scripts/audit-docs.py` and `python -m unittest discover -s scripts -p "test_*.py"` pass cleanly in `rust.yml` across Linux, macOS, and Windows.
- Manual `workflow_dispatch` of `.github/workflows/sdk-version-watch.yml` produces a complete report across the latest GA SDKs, Azure CLI, and AzCopy without modifying PR CI behavior.
