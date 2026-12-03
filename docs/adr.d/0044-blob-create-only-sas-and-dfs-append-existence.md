# ADR-0044: Enforce Blob create-only SAS non-overwrite and DFS Append Data path existence

- **Status:** Accepted

## Context

Two wire-compatibility gaps were previously left open as explicit caveats in the conformance manifests:

1. [`specs/conformance/blob.json`](../../specs/conformance/blob.json) noted on `Put Blob`: *"A SAS with only the create permission may overwrite."* Microsoft Learn documents that across Service SAS, User Delegation SAS, and Account SAS, the Create (`c`) permission allows creating a new blob (or taking a snapshot) and forbids overwriting an existing blob — overwriting requires Write (`w`), and a `c`-only SAS targeting an existing blob must fail with `403 AuthorizationPermissionMismatch`.
2. [`specs/conformance/dfs.json`](../../specs/conformance/dfs.json) noted on `Append Data`: *"Appending to a missing path creates it, which is unverified against Azure."* Microsoft Learn's `Path - Update` reference, `Azure/azure-rest-api-specs` (`DataLakeStorage/routes.tsp`), and the official `.NET` Data Lake SDK's recorded test `FileClientTests.AppendDataAsync_Error` verify that `PATCH /{account}/{filesystem}/{path}?action=append` requires the target file to already exist, returning `404 PathNotFound` when missing and `409 ResourceTypeMismatch` when targeting a directory.

## Decision and scope

### 1. Blob create-only SAS (`sp=c` without `w`)

- Record whether an authorized SAS token grants Write (`w`) inside `blob_sas::Token::authorize` (evaluating `sp` or the container Stored Access Policy `si=` when `sp` is omitted) and expose `Credentials::allows_overwrite()`.
- Pass `create_only = !ctx.credentials.allows_overwrite()` on every Blob operation that accepts Create (`c`) or Write (`w`) to create or replace a blob:
  - `Put Blob` (`BlockBlob`, `PageBlob`, `AppendBlob`)
  - `Put Blob From URL`
  - `Put Block` and `Put Block From URL`
  - `Put Block List`
  - `Copy Blob` (block, page, and append blob destinations)
  - `Incremental Copy Blob`
- Enforce the boundary atomically inside each store SQLite transaction via one shared helper (`store::blobs::check_overwrite`) against the current live blob (`blob(&tx, &key, now)?`), **before** lease, precondition (`If-Match` / `If-None-Match` / `x-ms-if-tags`), blob-type, or immutability checks:
  - When no live blob exists at `key` (never created, deleted, soft-deleted, or expired), a create-only SAS succeeds (`201 Created` / `202 Accepted`), including staging multiple uncommitted blocks via `Put Block` / `Put Block From URL` and committing them via `Put Block List`.
  - When a live blob already exists at `key`, a create-only SAS fails with `403 AuthorizationPermissionMismatch`, rolls back the transaction, and leaves the existing blob's bytes, ETag, metadata, and staged blocks untouched.
- `Snapshot Blob` continues to permit `sp=c` on an existing blob because creating a snapshot does not overwrite the base blob, matching Microsoft Learn.
- Shared Key, Shared Key Lite, write-authorized Bearer tokens, and SAS tokens granting `w` (including `cw`) are unaffected and continue to overwrite normally.

### 2. DFS `Append Data` path existence

- Remove the implicit `create_file` fallback in `store::dfs_data::Store::append_path` so `PATCH /{account}/{filesystem}/{path}?action=append` resolves the target strictly through `data_target(&tx, &key, now)?`:
  - Missing filesystem: `404 FilesystemNotFound`.
  - Missing file (or expired file): `404 PathNotFound`, creating no phantom file, parent directories, or staged extents.
  - Existing directory (or non-block blob): `409 ResourceTypeMismatch`.
- Retain the existing `dfs_pending` column in SQLite (`crates/azuifer-blob/src/store/dfs_paths.rs`) and its read in `flush` so persisted pre-upgrade databases remain readable with no schema migration; newly created files never set `dfs_pending`, so `Flush Data` with `If-None-Match: *` on an existing file continues to return `409 PathAlreadyExists` (preserving SDK `upload_data(..., overwrite=False)` rejection on existing files).

## Unverified until live Azure recording

- **Blob `sp=c` (`B-51` in the recording plan):** Microsoft Learn documents `Create (c)` on `Put Block`, `Put Block From URL`, and `Put Block List` beginning with `x-ms-version: 2026-04-06` (earlier versions required `w`); Azuifer permits `c` for creating a new block blob at baseline `2023-11-03` while enforcing the non-overwrite boundary uniformly across all seven operations. The exact live Azure precedence between `403 AuthorizationPermissionMismatch` and missing-container / lease / precondition errors on a `c`-only SAS overwrite remains unverified until `B-51` is recorded.
- **DFS `Append Data` (`D-17` in the recording plan):** `404 PathNotFound` on a missing file is corroborated by the `.NET` SDK's `[RecordedTest]` `AppendDataAsync_Error`, while the exact status/error code for appending to an existing HNS directory (`409 ResourceTypeMismatch`) and missing filesystem (`404 FilesystemNotFound`) remain unverified by a local Azuifer cassette until `D-17` is recorded on an HNS account.

## Alternatives and consequences

- **Pre-checking existence outside the SQLite transaction** was rejected because a concurrent writer could create the blob between the check and the write (TOCTOU race), letting a `c`-only SAS silently overwrite. Checking inside the writer transaction guarantees atomicity.
- **Rejecting `sp=c` on `Put Block` / `Put Block List` at `2023-11-03`** was not chosen because Azuifer already accepted `c` in `CREATE_BLOB` for staged-block creation and Microsoft Learn now documents `c`-creates / `w`-overwrites across all block-upload operations; documenting the `2026-04-06` version note keeps the difference explicit.
- **Dropping `dfs_pending` via a schema migration** was rejected because keeping the unused nullable column preserves forward/backward compatibility with existing on-disk SQLite stores without adding migration complexity.

## Verification criteria

- Regression tests fail before the fix and pass after it:
  - Blob `sp=c` (Service SAS, Account SAS, Stored Access Policy SAS, and User Delegation SAS) creates new blobs (`Put Blob` block/page/append, `Put Blob From URL`, `Put Block` + `Put Block List`, `Put Block From URL`, `Copy Blob` block/page/append, `Incremental Copy Blob`) and refuses overwriting existing live blobs with `403 AuthorizationPermissionMismatch` without altering bytes, ETag, metadata, or staged blocks, while `Snapshot Blob` still succeeds with `sp=c` and `sp=w` / `sp=cw` still overwrite.
  - DFS `PATCH ?action=append` on a missing path returns `404 PathNotFound` without creating any file, parent directory, or extent on disk; on a missing filesystem returns `404 FilesystemNotFound`; and on an existing directory returns `409 ResourceTypeMismatch`, while `Create Path` -> `Append Data` -> `Flush Data` and all official Data Lake SDK suites continue to pass.
