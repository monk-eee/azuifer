# ADR-0059: Refuse Bearer share and service management below 2024-11-04, require a source token for Bearer Put Range From URL, and allocate List Ranges in sectors

- **Status:** Accepted

## Context

Live Azure recordings of FileREST with a Bearer token (rows F-05, F-07, F-08, F-10, F-11, F-36, F-37 and F-39) showed four places where Azuifer differed from Azure and had been left as recorded gaps by [ADR-0057](0057-files-request-intent-and-source-trailing-dot.md):

- Azure answers `409 FileOAuthManagementApiRestrictedToSrp` ("This API does not support bearer tokens. For OAuth, use the Storage Resource Provider APIs instead") to Bearer service and share management below `2024-11-04`. Azuifer served it.
- A Bearer Put Range From URL with no source SAS and no `x-ms-copy-source-authorization` is `401 CannotVerifyCopySource` on Azure. Azuifer read a same-instance source with the destination request's own token.
- Azure reports List Ranges in whole 512-byte sectors, so one 8-byte write lists as 0-511. Azuifer listed the bytes written.
- Azure treats a Bearer request to Get Share Properties at 2024-11-04 as valid with no `x-ms-file-request-intent`, and with `bogus`. Azuifer required it.

## Verified

From Microsoft Learn, [Access Azure file shares by using Microsoft Entra ID with Azure Files OAuth over REST](https://learn.microsoft.com/azure/storage/files/authorize-oauth-rest): OAuth over REST for the `FileService` and `FileShare` resources is available from `2024-11-04`; file and directory operations need `2022-11-02`. The restricted operations are Get and Set File Service Properties, List Shares, and Create, Snapshot, Get and Set Properties, Get and Set Metadata, Delete, Restore, Get and Set ACL, Get Stats and Lease for a share. Create Permission, Get Permission and every directory and file operation are data-plane.

From live Azure (Entra-only account, `tests/contracts/cassettes/`):

- Rows F-36 (`files-management-apis-need-srp.json`), F-07 (Get Share Stats), F-08 (Lease Share) and F-11 (Snapshot, Delete, Restore): `409` at `2023-11-03`, checked before the intent header.
- Row F-37 (`files-management-versions.json`): List Shares at `2024-08-04` is still `409`. At `2024-11-04` List Shares is `200`, and Get Share Properties is `200` with no intent, with `backup` and with `bogus`.
- Row F-10 (`files-copy-from-url.json`): Put Range From URL without the header is `401 CannotVerifyCopySource`; with `x-ms-copy-source-authorization: Bearer <token>` it is `201`. Copy File accepts a same-account source either way.
- Row F-39 (`files-range-allocation.json`) and row F-05: allocated ranges are whole 512-byte sectors, touching sectors are joined, the last is clamped to the file length, and a requested window clips the result.

## Decision

- **Version-gated boundary.** The feature `bearer_share_management` (`2024-11-04`, `crates/azuifer-core/specs/versions.json`, [ADR-0045](0045-data-driven-api-version-policy.md)) gates `Operation::is_share_management()`. A Bearer request to one of those operations at an earlier version is `409 FileOAuthManagementApiRestrictedToSrp`. The check runs after the token is verified and before the intent check. Shared Key and SAS are untouched.
- **Intent.** A Bearer request to share or service management skips the intent check. Data operations, and Shared Key and SAS requests, keep it ([ADR-0057](0057-files-request-intent-and-source-trailing-dot.md)).
- **Newer versions.** Azuifer's baseline is `2023-11-03`; a client at `2024-11-04` or later still needs `--skip-api-version-check`, and gets baseline behavior behind these gates. Every current SDK sends such a version.
- **Source token.** A Bearer Put Range From URL whose source has no SAS needs `x-ms-copy-source-authorization: Bearer <token>`, verified as a token, or it is `401 CannotVerifyCopySource` (`Error::CopySourceTokenRefused`). Copy File does not need it.
- **List Ranges.** The non-diff listing of an SMB share is rounded out to whole sectors, merged and clamped (`sector_aligned`), then clipped to the window. NFS shares keep exact ranges.

## Not done, and unverified

- **Clear Range zero-fill (closed, row F-39, WD-071).** Azure keeps or creates an allocated sector where a clear covers it only in part. This ADR first left that as a recorded gap, because Azuifer freed every cleared byte. It was closed afterwards: on SMB shares `Clear Range` now frees fully covered 512-byte sectors and zero-fills partly covered ones, with at most one small zero extent per partial-sector clear, and row F-39 replays with no gap. NFS shares stay byte-exact until Azure's NFS behavior is recorded. The shared `crates/azuifer-core/src/ranges.rs`, which serves page blobs, was not changed.
- **Diff listings** (`prevsharesnapshot`) and **NFS shares** are left unaligned; Azure's behavior was not recorded for either.
- **Other management operations' intent.** Only Get Share Properties was probed at `2024-11-04`; exempting every management operation is an inference.
- **A bad `x-ms-copy-source-authorization` value** is assumed to give the same `401 CannotVerifyCopySource`.
- **Put Range From URL with Shared Key and no SAS source**: the account disables Shared Key; Azuifer's behavior is unchanged.
- **Rows F-34 and F-35** (Shared Key) stay pending.

## Alternatives and consequences

- **Keep serving management with a token below 2024-11-04.** Rejected: it hid the failure a developer will hit on real Azure, and the gap had live evidence.
- **Make the gate depend on `--skip-api-version-check`.** Rejected: the requested version already decides the feature, as for the other gated features.
- **Consequence:** a Bearer client that manages shares at the baseline now gets `409` as it would on Azure. Tests and the SDK suites run at `2024-11-04` with `--skip-api-version-check`. A same-instance Bearer Put Range From URL now needs a source SAS or the source header; the SDK suites use SAS sources and are unaffected.

## Verification criteria

- `tests/tls_auth_http/file_intent.rs`: management operations are `409` at `2023-11-03` and `2024-08-04` and succeed at `2024-11-04` without an intent; data operations keep the intent rules; Put Range From URL needs the source token.
- `crates/azuifer-files/src/store/nodes/ranges.rs` unit tests for sector alignment.
- The F-05, F-07, F-08, F-10, F-11, F-36 and F-37 cassettes replay exactly; F-39 replays with no gap.
- `tests/tls_auth_sdk.py`, `tests/files_sdk.py` and `tests/files_nfs_sdk.py` still pass.
