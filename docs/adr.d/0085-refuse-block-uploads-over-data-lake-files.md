# ADR-0085: Refuse block uploads over files Data Lake created

- **Status:** Accepted

## Context

On an account with a hierarchical namespace, Azure does not let the Blob API replace every file that the Data Lake API made. The [known issues](https://learn.microsoft.com/en-us/azure/storage/blobs/data-lake-storage-known-issues#blob-storage-apis) say: "You can't overwrite blobs that are created by using a Data Lake Storage operation such as Path - Create by using PutBlock or PutBlockList. However, you can overwrite these blobs by using PutBlob." The [Blob error codes](https://learn.microsoft.com/en-us/rest/api/storageservices/blob-service-error-codes) name the answer: `409 BlobOperationNotSupported`, which "can appear if you use the PutBlock or PutBlockList operation against a blob that was created by using Path - Create".

Azuifer accepted those writes. A tool that edits a Data Lake file through the Blob SDK worked locally and failed once deployed. The store could not tell the two kinds of file apart: both are the same row in `blobs`.

## Decision and scope

- **Record the origin.** `blobs.dfs_created` is 1 for a file made by Path - Create. Appends and flushes, rename, soft delete, undelete and restart keep it. A write that replaces the whole blob through the Blob API sets it to 0, and Path - Create over an existing file sets it to 1.
- **Refuse blocks.** On hierarchical accounts Put Block, Put Block From URL and Put Block List answer `409 BlobOperationNotSupported` when the current file has the mark, after the lease and condition checks. Nothing is staged or changed.
- **Keep Put Blob**, as the known issues page allows. Copy Blob, page blobs and append blobs are not named there and keep working.
- **Schema.** Version 14 adds the column to `blobs`, `blob_history` and `dfs_deleted_paths`. Files from an earlier release have no recorded origin, so they stay 0 and keep accepting blocks until Data Lake creates them again.

Learn does not say these things, so they are choices until D-28 is recorded: Put Block From URL behaves like Put Block; both Put Block and Put Block List are refused, rather than only the commit; a Blob-created file that Data Lake later appends to still accepts blocks; and a file replaced by Put Blob accepts them again.

## Alternatives and consequences

- **Guess the origin** from the missing committed block list or from ACLs. A blob written by a single Put Blob looks the same, so this would refuse writes that Azure accepts.
- **Mark every existing file on a hierarchical account.** It would break files that the Blob API made, with no way to correct one short of rewriting it.
- **Warn instead of refusing.** The local run would still pass where Azure fails.

Large blobs that the Blob SDKs upload in blocks now fail over a Data Lake file, as in Azure. Use the Data Lake SDK, or Put Blob, which takes up to 5,000 MiB in one request.

An older Azuifer refuses a data directory with this schema and leaves it untouched ([ADR-0034](0034-refuse-newer-schemas-and-linked-storage.md)).

## Verification criteria

- `tests/protocol/dfs_cross_http/block_overwrite.rs`: the three operations are refused with the documented code and leave the file, its ETag and its content alone; Put Blob replaces it; the origin survives a rename, soft delete with undelete, and a restart; a file the Blob API made takes blocks after a Data Lake append.
- The [upgrade rehearsal](../../tests/upgrade_rehearsal_sdk.py) opens a data directory written by the released v0.5.3 and finds every byte and property unchanged.
