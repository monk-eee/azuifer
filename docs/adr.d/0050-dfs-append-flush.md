# ADR-0050: Append Data with `flush=true`

- **Status:** Accepted

## Context

`PATCH /{filesystem}/{path}?action=append` stages bytes that stay invisible until a separate `action=flush`. Azure's Data Lake REST API also lets one Append Data publish its own bytes by adding `flush=true`, and the SDKs use it: `DataLakeFileClient.append_data(..., flush=True)` sends that query parameter. Azuifer accepted only `action` and `position` on an append, so `flush=true` answered `501 NotImplemented` in strict mode, and a client that uploaded a file in one request could not.

## Verified

From [Path - Update](https://learn.microsoft.com/en-us/rest/api/storageservices/datalakestoragegen2/path/update) and the Python SDK's generated client (`azure-sdk-for-python`, `azure-storage-file-datalake`, `_generated/operations/_operations.py`, service version `2026-06-06`):

- **`flush`** is a boolean query parameter, "valid only for append calls": "if `true` the data will be flushed with the append call". Its default is `false`.
- **With `flush=true`**, `x-ms-cache-control`, `x-ms-content-encoding`, `x-ms-content-type`, `x-ms-content-language`, `x-ms-content-md5` and `x-ms-content-disposition` are not supported; they belong to `action=flush`.
- **`close`** and **`retainUncommittedData`** are valid only for `action=flush`.
- **An append's parameters and headers** are `position`, `flush`, `timeout`, `Content-Length`, `Content-MD5`, `x-ms-content-crc64`, `x-ms-lease-id`, `x-ms-lease-action`, `x-ms-lease-duration`, `x-ms-proposed-lease-id` and the customer-provided-key headers. The generated client sends no conditional header on an append, and Learn calls `If-Match`, `If-None-Match`, `If-Modified-Since` and `If-Unmodified-Since` "invalid for Append Data".
- **Lease actions.** Learn: an append supports `acquire`, `auto-renew` and `acquire-release`; `release` "is only supported in flush operation". The SDK's documentation for `append_data` says `release` and `acquire-release` "require `flush=True`". The two disagree about `acquire-release` without a flush.
- **Status.** The generated `append_data` accepts only `202` and raises on anything else, and the SDK's own live tests call it with `flush=True`, so Azure answers `202` for an append that flushes. Learn's `200` text ("the data was flushed") describes `action=flush`. The `202` response headers the client reads are `ETag`, `Content-MD5`, `x-ms-content-crc64`, `x-ms-request-server-encrypted`, `x-ms-lease-renewed` and the request identity headers.
- **Errors** Learn lists for the operation include `InvalidFlushPosition` (data not contiguous), `InvalidQueryParameterValue`, `InvalidHeaderValue`, `PathNotFound`, `LeaseIdMissing` and `RequestBodyTooLarge`.

## Decision

- **`flush` is accepted on an append** and must be `true` or `false`; anything else is `400 InvalidQueryParameterValue`.
- **`flush=true` is one transaction.** The append stages its bytes and the same transaction publishes the contiguous staged ranges through the end of this append: the committed bytes, every staged chunk that continues them, and these bytes. The publication is the code Flush Data uses (`publish` in `crates/azuifer-blob/src/store/dfs_data.rs`, no second copy). Every check happens before commit, so a rejected request stages and publishes nothing: a bad checksum is refused before the store is touched, and a position gap, a lease, a size limit or a quota failure rolls the transaction back and the extent the request wrote is removed.
- **The response is `202`** with the file's new `ETag` (Blob and DFS then agree on it immediately), the checksum header and `x-ms-request-server-encrypted`, plus `x-ms-lease-id` when the request acquired a lease. `Last-Modified` is left out: no source lists it for an append.
- **Leases.** `acquire`, `auto-renew` and `acquire-release` act with the flush, and `release` is accepted only with `flush=true` (`400 InvalidHeaderValue` otherwise), where Learn and the SDK agree. `acquire-release` without a flush stays accepted, as before, because the sources disagree. A leased file without its lease id is `412 LeaseIdMissing` and nothing changes.
- **The flush point.** The flush position is the end of the appended bytes, which is what Azure's flush position means ("the length of the file after all data has been written"). Staged data that continues past that point is kept for a later flush, which is a local choice (below).
- **Unchanged.** `close`, `retainUncommittedData` and the content-property headers are not in an append's allowed set, so they stay `501 NotImplemented` in strict mode rather than being ignored. Conditional headers keep their existing behavior on an append (checked against the file, as they always were) although Learn calls them invalid there.

## Unverified

- **Not recorded against Azure.** Everything here is taken from Learn and the SDK's generated client, and there is no local cassette. Recording-plan row D-18 is pending, and `Append Data` stays `known-difference`.
- **Staged data beyond the flush.** Azure's `retainUncommittedData` defaults to deleting such data on `action=flush`. Whether an append with `flush=true` deletes data staged past its end, or keeps it, is not documented. Azuifer keeps it, so a flush cannot lose bytes a client staged. A client that expected deletion would see the later chunk published by its next flush.
- **Error codes** for a malformed `flush` value (`InvalidQueryParameterValue` is Learn's code for a bad query parameter), for `release` without `flush` (`InvalidHeaderValue` is a guess) and for the unsupported headers (Learn lists `UnsupportedHeader`; Azuifer's strict mode answers `501`).
- **`ETag` on the append response.** The generated client reads it; whether Azure sends it on an append without a flush is unknown, and Azuifer sends it only for a flush.
- **Conditionals on an append** remain a superset of Azure, which calls them invalid.

## Alternatives and consequences

- **Answer `200` for a flushing append**, following Learn's status text. Rejected: the SDK's generated client raises on anything but `202`, so a `200` would break the clients this exists for.
- **Delete staged data past the flush** like `retainUncommittedData=false`. Rejected as destructive on an undocumented rule.
- **Implement the append and then call Flush Data's entry point.** Rejected: two transactions would leave a window in which the data is staged but not published, and a failure in the second would leave the first behind.
- **Consequence:** `append_path` is now a thin wrapper over a function that can also publish, and `flush_path` shares `publish` with it.

## Verification criteria

- `tests/protocol/dfs_http/append_flush.rs` (memory and disk): a single-request upload and its ETag, chunks staged with and without `flush=false` then published by a final `flush=true`, out-of-order staging kept, `flush` values other than `true` and `false` refused, a wrong `Content-MD5`, a position gap and a missing lease each leaving nothing staged or published, `close`, `retainUncommittedData` and content headers refused, a missing path (`404`) and a directory (`409`), the lease actions with a flush and `release` refused without one, and persistence across a restart.
- `tests/protocol/dfs_cross_http.rs`: bytes and ETag are the same through Blob and DFS at once; an append without a flush is invisible to Blob until the flush; a Blob overwrite is seen by the next append.
- `tests/dfs_sdk.py`: `DataLakeFileClient.append_data(..., flush=True)` with and without checksum validation and lease actions, read back through DFS and Blob.
