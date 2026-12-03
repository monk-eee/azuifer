# ADR-0055: Blob Permanent Delete (`DELETE ?deletetype=permanent`)

- **Status:** Accepted

## Context

`crates/azuifer-core/src/service_props.rs` already parses, persists, and renders `<DeleteRetentionPolicy><AllowPermanentDelete>` on Blob Service Properties, but `DELETE /{account}/{container}/{blob}?deletetype=permanent` previously answered `501 NotImplemented` because `crates/azuifer-blob/src/protocol/blob.rs` only allowed `snapshot` and `versionid` query parameters on `Delete Blob`.

Microsoft Learn's [Delete Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/delete-blob#permanent-delete), [Soft delete for blobs](https://learn.microsoft.com/en-us/azure/storage/blobs/soft-delete-blob-overview#feature-interactions), [Create a service SAS](https://learn.microsoft.com/en-us/rest/api/storageservices/create-service-sas#construct-a-service-sas), [Create an account SAS](https://learn.microsoft.com/en-us/rest/api/storageservices/create-account-sas#account-sas-permissions-by-operation), and [Create a user delegation SAS](https://learn.microsoft.com/en-us/rest/api/storageservices/create-user-delegation-sas#construct-a-user-delegation-sas) — together with `Azure/azure-rest-api-specs` (`BlobStorage/Common/routes.tsp`, `BlobStorage/Common/models.tsp`) and the official `.NET`, `Python`, `Go`, and `JavaScript` Blob SDKs — document the contract:

- `deletetype` is an optional query parameter on `Delete Blob` (API version `2020-02-10` and later). Its only valid value is `permanent` (case-insensitive: Learn writes `permanent`, while TypeSpec's `BlobDeleteType::Permanent` and official SDKs send `Permanent`). Any other value is rejected with `400 InvalidQueryParameterValue`.
- Permanent delete applies only to **soft-deleted snapshots** (`?snapshot=<ts>&deletetype=permanent`) and **soft-deleted versions** (`?versionid=<vid>&deletetype=permanent`).
- Blob Storage returns `409 Conflict` when any of the following holds:
  1. The permanent delete feature is not enabled on the storage account (`DeleteRetentionPolicy` is disabled or `<AllowPermanentDelete>` is not `true`).
  2. Neither `snapshot` nor `versionid` is provided (permanent delete does not target a base blob, whether live or soft-deleted).
  3. The specified snapshot or version exists and is not soft-deleted (including a live snapshot, an active previous version, or the current version).
- SAS authorization requires the **`y` (Permanent Delete)** permission on Service SAS, Account SAS (`ss=b`, `srt=o`), and User Delegation SAS. The ordinary `d` (Delete) permission alone is refused with `403 AuthorizationPermissionMismatch`.
- On success, `Delete Blob` returns `202 Accepted` with `x-ms-delete-type-permanent: true`, removes the soft-deleted snapshot or version permanently (so `List Blobs` `include=deleted` no longer returns it and `Undelete Blob` cannot restore it), and reclaims unreferenced storage extents immediately.

## Decision and scope

### 1. Protocol parsing and SAS authorization (`crates/azuifer-blob/src/blob/snapshot.rs`, `crates/azuifer-blob/src/protocol/blob.rs`, `crates/azuifer-blob/src/protocol.rs`, `crates/azuifer-blob/src/domain.rs`, `crates/azuifer-blob/src/respond/error.rs`)

- Extend `Removal` (`crates/azuifer-blob/src/blob/snapshot.rs`) with `pub(crate) permanent: bool`.
- Allow `deletetype` on `DELETE` in `crates/azuifer-blob/src/protocol/blob.rs` (including `Submit Batch` `Delete Blob` subrequests via `parse_batched`).
- In `blob_snapshot::removal`, parse `deletetype` case-insensitively: absent -> `false`, `"permanent"` (ignoring ASCII case) -> `true`, anything else -> `400 InvalidQueryParameterValue`.
- Add `PERMANENT_DELETE_BLOB: Need = need(Some("y"), Some(('o', "y")), Public::Never)` in `crates/azuifer-blob/src/protocol.rs` and select it in `Operation::need()` whenever `Operation::DeleteBlob(_, _, removal)` has `removal.permanent == true`, enforcing `sp=y` across Service SAS, Account SAS, User Delegation SAS, and `Submit Batch`.
- Add `Error::PermanentDeleteNotAllowed` mapped to `409 Conflict` (`BlobOperationNotSupported`) in `crates/azuifer-blob/src/respond/error.rs`.

### 2. Store execution and immediate extent reclamation (`crates/azuifer-blob/src/store/snapshots.rs`, `crates/azuifer-blob/src/store/snapshots/deletion.rs`, `crates/azuifer-blob/src/store/blobs.rs`)

- Add `snapshots::allows_permanent_delete(db, account)` requiring `delete_retention` to have `enabled == true`, `days.is_some()`, and `allow_permanent_delete == Some(true)`.
- Guard `Store::delete_path` (`crates/azuifer-blob/src/store/blobs.rs`) with `!removal.permanent` so `DELETE /{hns-dir}?deletetype=permanent` cannot bypass the permanent-delete check and remove an HNS directory.
- In `Store::delete_blob` (`crates/azuifer-blob/src/store/snapshots/deletion.rs`), when `removal.permanent` is true:
  1. Check `allows_permanent_delete` -> `409 Error::PermanentDeleteNotAllowed` when false.
  2. Require `Some(Selector::Snapshot(_))` or `Some(Selector::Version(_))` -> `409 Error::PermanentDeleteNotAllowed` when `None`.
  3. For `Selector::Version(v)`, if the live current blob carries version `v` -> `409 Error::PermanentDeleteNotAllowed` (not soft-deleted).
  4. Resolve the history row with `find(db, key, kind, state, now)` (after purging already-expired soft-deleted rows):
     - `None` -> `404 ContainerNotFound` / `404 BlobNotFound`.
     - `tombstone.is_none()` -> `409 Error::PermanentDeleteNotAllowed` (live snapshot or active version).
     - Check WORM protection (`kept.row.info.lifecycle.protection.check_delete(now)?`) -> `409 BlobImmutableDueToPolicy` or `409 BlobImmutableDueToLegalHold`.
     - Check conditional headers (`guard.conditions.check(Some(kept.row.info.entity), false)?`).
  5. Permanently delete only that soft-deleted `blob_history` row (cascading `history_blocks` and `history_ranges`), drop any version `blob_tags`, collect `history_ranges` extents via `page_history::free`, and push `content_id` to `released`. After commit, `snapshots::release` immediately unpins and reclaims any disk extent no longer referenced by a live blob or remaining history row.
  6. Return `Deletion::Permanent` -> `202 Accepted` with `x-ms-delete-type-permanent: true`.

### 3. State-machine model and tests

- Add failing-first HTTP protocol tests in `tests/protocol/blob_versions_http/permanent_delete.rs` covering `AllowPermanentDelete` gating, base-blob and live-item `409` refusal, soft-deleted snapshot and soft-deleted version permanent deletion (including `Submit Batch`, WORM refusal, `Undelete Blob`, restart persistence, disk extent reclamation, and in-memory mode), and SAS `sp=d` (`403`) vs `sp=y` (`202`) on Account SAS, Service SAS, and User Delegation SAS.
- Extend `crates/azuifer-blob/src/store/snapshots/model/` with a `SoftPermanent` profile (`AllowPermanentDelete=true`) verifying permanent deletion and exact on-disk extent accounting across restarts.
- Add an official Python `azure-storage-blob` check in `tests/blob_snapshots_sdk.py` calling `delete_blob(blob_delete_type="Permanent")` on a soft-deleted snapshot.

## Unverified until live Azure recording

- **`B-56` (`history + config`):**
  - Exact Azure `409 Conflict` XML `<Code>` strings returned when (a) `AllowPermanentDelete` is disabled, (b) neither `snapshot` nor `versionid` is provided (both for a live base blob and a soft-deleted base blob), and (c) the named snapshot or version is live rather than soft-deleted (Azuifer currently returns `409 BlobOperationNotSupported`).
  - Whether Azure rejects `sp=y` on a container-scoped Service SAS (`sr=c`) or allows both `sr=c` and `sr=b`/`bs`/`bv` (Microsoft Learn's Service SAS table lists `Blob` for `y`, while Azuifer's `Need` checks permission letters uniformly across Service SAS scopes).
  - Exact interaction when conditional headers (`If-Match`, `If-Modified-Since`) or `x-ms-lease-id` are sent on a `deletetype=permanent` request.

## Alternatives and consequences

- **Allowing `deletetype=permanent` without `snapshot` or `versionid` to permanently delete a soft-deleted base blob** was rejected because Microsoft Learn (`Delete Blob`, `Soft delete for blobs`), `Azure/azure-sdk-for-go`, and AzCopy all explicitly state that Azure permanent delete only deletes soft-deleted snapshots and versions and returns `409 Conflict` when neither `snapshot` nor `versionid` is supplied.
- Zero SQLite schema changes (`SCHEMA_VERSION` unchanged) and zero new Cargo dependencies.

## Verification criteria

- Failing-first HTTP tests in `tests/protocol/blob_versions_http/permanent_delete.rs` fail before the implementation and pass after.
- Extended state-machine oracle in `crates/azuifer-blob/src/store/snapshots/model/` passes in both in-memory and disk+restart modes with exact extent counts.
- Official Python SDK check in `tests/blob_snapshots_sdk.py` passes against the built binary.
- `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, and all Python audit scripts pass.
