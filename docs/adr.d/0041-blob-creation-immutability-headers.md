# ADR-0041: Apply immutability policies and legal holds when a blob is created

- **Status:** Accepted

## Context

`Set Blob Immutability Policy` and `Set Blob Legal Hold` protect a blob that already exists ([ADR-0039](0039-blob-version-immutability.md)). A client that wants a protected blob therefore has to create it unprotected and protect it in a second request, which leaves a window in which the blob can be changed or deleted. ADR-0039 listed "immutability headers on `Put Blob`" as out of scope, and `Put Blob`, `Put Block List`, and `Copy Blob` answered `501 NotImplemented` to the three headers.

Verification against the Microsoft Learn REST pages for [Put Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob), [Put Block List](https://learn.microsoft.com/en-us/rest/api/storageservices/put-block-list), [Copy Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/copy-blob), and [Set Blob Immutability Policy](https://learn.microsoft.com/en-us/rest/api/storageservices/set-blob-immutability-policy), and against the OpenAPI document `specification/storage/data-plane/BlobStorage/stable/2026-10-06/blob.json` in `Azure/azure-rest-api-specs`, establishes:

1. `x-ms-immutability-policy-until-date` (RFC 1123), `x-ms-immutability-policy-mode` (`unlocked` or `locked`; the OpenAPI enum spells them `Unlocked` and `Locked`), and `x-ms-legal-hold` (`true` or `false`) are request headers from version `2020-06-12` on **exactly** these operations: `Put Blob` for block, page, and append blobs (`BlockBlob_Upload`, `PageBlob_Create`, `AppendBlob_Create`), `Put Block List` (`BlockBlob_CommitBlockList`), `Copy Blob` (`Blob_StartCopyFromURL`), and `Copy Blob From URL` (`Blob_CopyFromURL`, the `x-ms-requires-sync: true` form of the same route). Learn's Copy Blob From URL page does not list them; the OpenAPI document does, and it is the source used here for that form.
2. Their OpenAPI definitions are absent from `Put Blob From URL`, `Put Block`, `Put Block From URL`, `Put Page`, `Put Page From URL`, `Append Block`, `Append Block From URL`, and `Snapshot Blob`, and from the Data Lake Storage OpenAPI document (`DataLakeStorage/stable/2026-06-06`), which does not mention immutability or legal holds at all.
3. Set Blob Immutability Policy documents the rules for the same header pair: the retain-until time is required, the mode is optional and defaults to `Unlocked`, and a past time is not valid. Learn restates none of these for the creating operations.
4. Learn states that a blob-level policy still permits `Put Blob`, `Put Block List`, and `Copy Blob` because each generates a new version.
5. The `Put Blob` response lists no immutability headers, so nothing is echoed; the state is read back with `Get Blob Properties` and `List Blobs`.

## Decision and scope

- **Accept the headers on the five documented forms only.** `crates/azuifer-blob/src/protocol.rs` gains one `PROTECTION` header list that `Put Blob`, `Put Block List`, `Copy Blob` (and so `Copy Blob From URL`), and the page and append `Put Blob` forms include in their allowed headers ([ADR-0038](0038-named-compatibility-mode.md), [ADR-0040](0040-strict-unknown-headers-across-all-services.md)). Every other operation keeps refusing them with `501 NotImplemented`, because Azure defines no such header there and a silent ignore would create an unprotected blob the client believes is protected. `Put Blob From URL` takes the block-blob `Put Blob` route with `x-ms-copy-source`, but its allowed-header list is separate and does not include them. The three names stay in `compat::NEVER_RELAXED`, so `lenient` mode cannot ignore them anywhere.
- **Parse once, validate once, reuse.** `blob_write` reads the headers into `blob_immutability::Requested` using the same `PolicyRequest::parse` and `parse_legal_hold` as the Set operations, so a mode without a retain-until time is `400 MissingRequiredHeader`, an unknown mode, a malformed time, or a hold other than `true` or `false` is `400 InvalidHeaderValue`, and the mode defaults to `Unlocked`. `Requested::resolve` applies `Protection::set_policy`, so a retain-until time that is not after the store's clock is `400 InvalidHeaderValue`. There is no second copy of those rules.
- **Resolve before writing, record in the commit.** Each writer (`put_blob`, `commit_blocks`, `create_paged`, `copy_ranges`) resolves the protection right after its lease and condition checks, before any extent or row is written, so a bad request creates nothing and replaces nothing. `snapshots::finish_write` then records the protection in `blob_lifecycle` in the same SQLite transaction that wrote the blob row and tags (`expiry::set_protection`), so the new blob is never visible without it. The DFS writers define no such headers and record none.
- **No schema change.** `blob_lifecycle` already holds `immutable_until`, `immutability_mode`, and `legal_hold` for the current blob (ADR-0022), and `GET`, `HEAD`, `List Blobs` (`include=immutabilitypolicy,legalhold`), delete, overwrite, and version retirement already read it (ADR-0039). A blob created with the headers is in the state `Set Blob Immutability Policy` and `Set Blob Legal Hold` would have produced.
- **Copy.** The headers on a copy protect the destination only. The source's protection is not copied, and the source is not changed.
- **Overwrites.** On an account without versions an overwrite of a protected blob is refused before anything is written, whatever the new request carries (the existing rule). On a versioned account an overwrite is allowed, the previous version keeps its protection, and the new current version has only what the request names.

## Unverified until live Azure recording

B-50 in the [recording plan](../compatibility/azure-recording-plan.md) is pending, so `Put Blob`, `Put Block List`, and `Copy Blob` stay `known-difference`:

- Whether Azure accepts a retain-until time without a mode on these operations (Azuifer applies the Set default, `Unlocked`), and whether it answers a mode without a retain-until time with `MissingRequiredHeader` or another code.
- The status and error code for a past retain-until time, a malformed value, and an unknown mode on these operations (Azuifer answers `400 InvalidHeaderValue`).
- Whether Azure refuses the headers on a container that has no version-level immutability support. Azuifer does not model per-container support ([ADR-0039](0039-blob-version-immutability.md)), so it accepts them on every container.
- How Azure answers the headers on `Put Blob From URL`, `Put Block`, `Put Page`, and `Append Block`. Azuifer refuses with `501`; Azure may ignore or reject them with another status.
- Whether `Copy Blob` of a protected source to an unprotected destination leaves the destination unprotected, as Azuifer does.
- Whether `x-ms-legal-hold: false` alone on creation is accepted and leaves no hold header, as Azuifer does.

## Alternatives and consequences

- **Accepting the headers on every write and ignoring them where undefined** was rejected: it creates unprotected blobs that look protected, the failure a WORM feature must not have.
- **Applying the protection with a second statement after the response** was rejected for the unprotected window it leaves.
- **Resolving the protection inside `finish_write`** was rejected because an invalid request would fail after the new extent was published, leaving an unreferenced extent for recovery to collect. Resolving first costs one call per writer and keeps a refused request side-effect free.

## Verification criteria

- Unit tests in `crates/azuifer-blob/src/blob/immutability.rs` cover `Requested::parse` and `resolve`: no headers, hold only, mode without a time, both, a past time, and a malformed hold.
- HTTP tests in `tests/protocol/blob_versions_http/creation_immutability.rs` (written failing-first, in memory and on disk) cover Put Blob with a Locked policy and a hold read back by `HEAD`, `GET`, and `List Blobs` and persisting across a restart; the default mode; protection against delete and overwrite until the hold is cleared and the policy ends on the test clock; versioned overwrites keeping the old version protected; Put Block List; Copy Blob (destination protected, source untouched, protected source copied to an unprotected destination, and the synchronous form); page and append creation; every bad or incomplete header combination failing with no blob created and no existing blob changed; and `501` on the operations Azure does not define the headers for.
- The official Python SDK check in `tests/blob_snapshots_sdk.py` exercises `upload_blob`, `commit_block_list`, `start_copy_from_url`, `create_append_blob`, and `create_page_blob` with `immutability_policy` and `legal_hold`, reads the state back with `get_blob_properties` and `list_blobs`, and releases it.

## Live findings and alignment (row B-50)

Live Azure recording `blob-creation-immutability.json` (16 exchanges, `WD-059`) settled the creation-time header behavior, and Azuifer now matches all 16 exchanges:

- `Put Blob` with `x-ms-immutability-policy-mode` without `x-ms-immutability-policy-until-date` returns `400 ImmutableStorageWithVersioningHeaderConflict`, and a past `until-date` returns `400 InvalidHeaderValue`.
- `Put Blob From URL` applies creation-time protection headers (`201`).
- `Append Block` and `Put Page` return `201` and silently ignore `x-ms-legal-hold: true` without applying a legal hold; Azuifer now matches this behavior.
