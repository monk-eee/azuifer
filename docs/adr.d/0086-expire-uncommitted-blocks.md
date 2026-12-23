# ADR-0086: Discard uncommitted blocks after a week

- **Status:** Accepted

## Context

An upload that stops before Put Block List leaves its blocks behind. Azure removes them: "Any uncommitted blocks are also garbage collected if there are no successful calls to `Put Block` or `Put Block List` on the same blob within a week following the last successful `Put Block` operation" ([Put Block](https://learn.microsoft.com/en-us/rest/api/storageservices/put-block#remarks), [Put Block List](https://learn.microsoft.com/en-us/rest/api/storageservices/put-block-list#remarks)). Azuifer kept them until the blob was committed, overwritten or deleted, so abandoned uploads filled the disk, or the memory limit with `--in-memory`. Since [ADR-0084](0084-use-azure-limits-and-stream-every-transfer.md) one of them can be very large.

## Decision and scope

- **The newest block sets the deadline.** Each block's row holds the time it arrived, in the new column `staged_at`. A blob's blocks are gone a week after the newest of them, so another Put Block or Put Block From URL keeps the earlier blocks of a slow upload. Put Block writes nothing else for this. A Data Lake rename and a soft-deleted container take the rows along; when blocks wait under both names of a rename, the newest one decides for all.
- **The injected clock decides** ([ADR-0012](0012-inject-time-through-one-clock.md)), so a test can pass the week with `--test-clock`. Expired blocks are gone at exactly seven days. Learn does not give the instant, and Azure's collector probably runs later; code should not depend on either.
- **Clean-up is lazy.** As with expired blobs, a Blob or Data Lake request after the deadline removes the blocks, and their files with them. Reads, lists and commits check the time themselves, so removing them only gives back space. Azuifer remembers when the next deadline is due and looks at the table again only then, at most once a second and for less than one percent of the time. An idle server keeps the files until the next request.
- **A failed clean-up does not fail the request**, which may be the delete that frees a full disk. Azuifer logs it once, tries again after ten seconds, and until then treats the expired blocks as gone: they are not listed and cannot be committed, and a Put Block on that blob or a rename over it fails rather than giving them another week.
- **The same holds for other expired data**: blobs past their expiry with their snapshots, soft-deleted blobs, snapshots and versions, and soft-deleted containers. If removing them fails, reads, lists, copies and leases still treat them as gone, and they can't be restored. Only a request that puts something at the name of such an expired blob, above it or below it can fail, because the rest of the old blob has to go first. On an account that keeps versions an expired blob becomes a version, and while the removal fails that version is missing too. Blobs under a legal hold or a running policy don't expire, as before.
- **Schema.** Version 16 adds the column. Version 15 kept the deadlines in a table of their own and existed only in builds of `main`; their blocks keep the deadline they had. Earlier releases did not record when a block arrived, so blocks in their data directories get a week from the first start of this version.

Only blocks are covered. Learn does not say that Azure discards Data Lake appends that were never flushed, so Azuifer keeps those.

## Alternatives and consequences

- **One row per blob with its deadline.** This was the first version. It made each Put Block write two more database pages, the row and its index, and cost 4% of the throughput for 64 KiB blocks on Linux and 8% on Windows. With the time on each block, finding what has expired reads all waiting blocks, but only when a deadline has passed.
- **A background timer.** It would add a task that wakes an idle process, and tests would have to wait for it.
- **Date existing blocks from their files.** Copying or restoring a data directory changes file times, and an upload in progress could disappear at the upgrade.

An older Azuifer refuses a data directory with this schema and leaves it untouched ([ADR-0034](0034-refuse-newer-schemas-and-linked-storage.md)). There is no way back for that directory, so copy it before the upgrade if you may need the old version. Contents that fixtures can hold also survive through `azuifer seed export` ([ADR-0073](0073-exportable-seed-bundles.md)).

## Verification criteria

- `crates/azuifer-blob/src/store/uncommitted/tests.rs`: blocks exist one millisecond before the deadline and are gone at it; a later Put Block keeps the earlier ones; a commit ends the deadline; disk files and in-memory quota are released; a rename takes the deadline along; blocks from the previous schema get one week, and a restart does not extend it.
- `tests/runtime/ops_http/expired_blocks.rs`: with an injected failure, reads, lists, writes and deletes go on, and expired blocks, blobs, snapshots and containers stay unusable.
- `crates/azuifer-blob/src/store/snapshots/model/run.rs` and `store/dfs_paths/model/run.rs`: random operations whose clean-up always fails give the same answers as the models.
- `tests/protocol/blob_http.rs`: the same over HTTP with `--test-clock`, where a read alone triggers the clean-up.
- The [upgrade rehearsal](../../tests/upgrade_rehearsal_sdk.py) opens a data directory written by the released v0.5.3 and finds every byte and property unchanged.
