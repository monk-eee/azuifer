# ADR-0052: Blob `Set Blob Tier` on snapshots and versions, and Table secondary-only `Get Table Service Stats`

- **Status:** Accepted

## Context

Two wire-compatibility gaps remained across Blob and Table Storage:

1. **Blob `Set Blob Tier` on snapshots and versions (`PUT /{account}/{container}/{blob}?comp=tier&snapshot=...` / `&versionid=...`):**
   - Microsoft Learn's [Set Blob Tier](https://learn.microsoft.com/en-us/rest/api/storageservices/set-blob-tier) supports optional `snapshot` and `versionid` query parameters (never both together) on block blobs, as well as `Submit Batch` `Set Blob Tier` subrequests targeting snapshots and versions.
   - `blob_history` already persists `access_tier` and `access_tier_changed` columns, and `respond.rs` / `blob_snapshot.rs` already surface explicit tiers (`x-ms-access-tier`, `x-ms-access-tier-change-time`, omitting `x-ms-access-tier-inferred` as verified by live cassette `blob-tier.json`, plus `<AccessTier>` / `<AccessTierChangeTime>` on `List Blobs` with `include=snapshots,versions`).
   - However, `crates/azuifer-blob/src/protocol/blob.rs` rejected `snapshot` and `versionid` on `PUT ?comp=tier`, and `Store::set_blob_tier` updated only the live `blobs` table.
2. **Table `Get Table Service Stats` on primary vs. `-secondary`:**
   - Microsoft Learn's [Get Table Service Stats](https://learn.microsoft.com/en-us/rest/api/storageservices/get-table-service-stats) states that replication statistics are available only on the `-secondary` endpoint and return `403 InsufficientAccountPermissions` when secondary reads are unavailable.
   - Following [ADR-0051](0051-secondary-endpoints-and-queue-update-visibility.md), both Blob and Queue reject `Get Service Stats` on the primary endpoint with `403 InsufficientAccountPermissions`, whereas Table still answered `200 OK` on the primary endpoint.
   - Official `azure-data-tables` `TableServiceClient.get_service_stats()` already sends `LocationMode.SECONDARY` (`/{account}-secondary/...`), so aligning Table with Blob, Queue, and Microsoft Learn preserves SDK compatibility.

## Decision and scope

### 1. Support `snapshot=` and `versionid=` on `Set Blob Tier` and `Submit Batch` (`crates/azuifer-blob/src/protocol.rs`, `crates/azuifer-blob/src/protocol/blob.rs`, `crates/azuifer-blob/src/blob/exec.rs`, `crates/azuifer-blob/src/store/blobs.rs`)

- Extend `Operation::SetBlobTier` to `SetBlobTier(BlobKey, Option<Selector>, AccessTier, Guard)` and allow the exact `Azure/azure-rest-api-specs` `setTier` parameters (`snapshot`, `versionid`, `x-ms-lease-id`, `x-ms-if-tags`, `x-ms-access-tier`, and `x-ms-rehydrate-priority` `High`/`Standard`, without `If-Match`/`If-None-Match`) in `crates/azuifer-blob/src/protocol/blob.rs`. Sending both `snapshot` and `versionid` continues to fail with `400 InvalidQueryParameterValue`.
- In `Store::set_blob_tier`, resolve `Option<Selector>` inside one SQLite transaction with zero schema changes (`SCHEMA_VERSION` unchanged):
  - **Current blob** (`None` or `Selector::Version(v)` matching the live row's `version_id`): keeps existing `check_tier` rules (block tiers for block blobs, premium tiers for page blobs, reject append blobs), checks lease and conditional/tag guards, updates `blobs.access_tier` and `blobs.access_tier_changed` without altering ETag or `last_modified`, and returns `202 Accepted` when rehydrating from `Archive` or `200 OK` otherwise.
  - **Snapshot or non-current historical version** (`blob_history`, live `deleted_at IS NULL`):
    - Rejects non-block blobs (page or append snapshots/versions) with `409 InvalidBlobType`, and rejects premium tiers on block snapshots/versions with `400 InvalidHeaderValue` (`IncompatibleBlobTier`).
    - Checks `row.lease` (`Lease::default()` on history rows -> `412 LeaseNotPresentWithBlobOperation` if `x-ms-lease-id` is sent), conditional headers, and `x-ms-if-tags` (loading historical version tags from `blob_tags`, empty for snapshots).
    - Enforces Microsoft Learn's archive rule: rehydrating an `Archive`-tiered snapshot or non-current version to an online tier (`Hot`/`Cool`/`Cold`) fails with `409 BlobArchived` without mutating state; setting `Archive` on an already-archived snapshot/version returns `200 OK`.
    - Updates `blob_history.access_tier` and `blob_history.access_tier_changed` without modifying the current blob's tier, ETag, or `last_modified`, and returns `200 OK`.
- `Submit Batch` (`crates/azuifer-blob/src/blob/batch.rs`) already accepts `Operation::SetBlobTier(..)` and routes each subrequest through `protocol::parse_batched`, so batch `Set Blob Tier` subrequests targeting `?snapshot=` or `?versionid=` work automatically (with individual authorization and per-part status).

### 2. Align Table `Get Table Service Stats` with Blob and Queue (`crates/azuifer-table/src/error.rs`, `crates/azuifer-table/src/handlers.rs`, `crates/azuifer-table/src/lib.rs`)

- Add `Kind::InsufficientAccountPermissions` (`403 InsufficientAccountPermissions`) to `crates/azuifer-table/src/error.rs`.
- Pass `secondary: bool` in `handlers::Context` from `crates/azuifer-table/src/lib.rs` and reject `Operation::GetServiceStats` when `!ctx.secondary` with `403 InsufficientAccountPermissions`.
- Preserve existing `-secondary` read-only routing (`GET` reads and `OPTIONS` CORS preflights succeed on host-style `{account}-secondary.table.{domain}` and path-style `/{account}-secondary/...`, while non-`GET` writes return `405 MethodNotAllowed` as tested in `tests/protocol/addressing_http.rs`).

## Unverified until live Azure recording

- **Blob history tiering (`B-53`):** Live Azure verification is pending for `Set Blob Tier` on snapshots and historical versions, `Submit Batch` tiering of snapshots/versions, the exact error code for attempting to rehydrate an archived snapshot or non-current version (`409 BlobArchived` vs `409 FeatureVersionMismatch`), the exact error code for `x-ms-lease-id` on a snapshot/historical version (`412 LeaseNotPresentWithBlobOperation` vs `400 InvalidOperation`), and tiering page/append snapshots (`409 InvalidBlobType` vs `400 InvalidHeaderValue`).
- **Table primary `Get Table Service Stats` (`T-17`):** Exact live refusal status/code on a non-secondary Table endpoint (`403 InsufficientAccountPermissions` vs `400 InvalidQueryParameterValue`) and `-secondary` CORS preflight await live geo-redundant recording.

## Alternatives and consequences

- **Adding a separate `set_history_tier` operation/method** was rejected; sharing `Operation::SetBlobTier` and `Store::set_blob_tier` with `Option<Selector>` reuses `blob_history`'s existing columns and keeps `Submit Batch` homogeneous without special cases.
- **Allowing archived snapshot/version rehydration** was rejected because Microsoft Learn explicitly forbids rehydrating archived snapshots/non-current versions in place while allowing root/current version rehydration (`202 Accepted`).
- Callers that previously sent `GET /{account}/?restype=service&comp=stats` to the primary Table endpoint now receive `403 InsufficientAccountPermissions` and must address `{account}-secondary.table.{domain}` or `/{account}-secondary/`, matching Blob, Queue, and `azure-data-tables`.

## Verification criteria

- Failing-first HTTP integration tests in `tests/protocol/blob_versions_http/tier_history.rs` verify:
  - `Set Blob Tier` on snapshots, historical versions, and current version via `versionid=` (both disk + restart persistence and in-memory), verifying `HEAD`/`GET` headers (`x-ms-access-tier`, `x-ms-access-tier-change-time`, absent `x-ms-access-tier-inferred`, unchanged ETag) and `List Blobs` (`include=snapshots,versions`) XML.
  - Current version rehydration from `Archive` returns `202 Accepted`, whereas archived snapshots and non-current historical versions refuse rehydration with `409 BlobArchived` and reject `GET` reads with `409 BlobArchived` while still serving `HEAD`.
  - Refusal of `snapshot` + `versionid` together (`400`), `x-ms-lease-id` on snapshots/non-current versions (`412`), `x-ms-if-tags` mismatch (`412`), page/append snapshot tiering (`409 InvalidBlobType`), and premium tiers on block snapshots (`400 InvalidHeaderValue`).
  - `Submit Batch` `Set Blob Tier` subrequests targeting snapshots and versions.
- Official Python SDK check in `tests/blob_snapshots_sdk.py` exercises `set_standard_blob_tier` on a snapshot and version.
- Failing-first Table HTTP tests in `tests/protocol/table_http.rs` verify primary `Get Table Service Stats` returns `403 InsufficientAccountPermissions`, host-style & path-style `-secondary` return `200 OK` (`<Status>live</Status>`), and `-secondary` `OPTIONS` CORS preflights succeed.
