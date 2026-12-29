# ADR-0084: Use Azure's size limits and stream every transfer

- **Status:** Accepted

## Context

With its default settings Azuifer refused work that Azure accepts. A single Put Blob stopped at 256 MiB, a committed block blob or Data Lake file at 512 MiB, and a Data Lake append at 100 MiB. An upload failed after 60 seconds in total even while bytes were still arriving. Only 16 Blob and Data Lake requests, and 16 Files requests, ran at a time; the next one waited five seconds and then got `503 ServerBusy`, so 16 slow uploads locked everyone else out. `--in-memory` held 64 MiB.

The history explains most of these numbers. The first releases read bodies into memory, so a small ceiling and 16 permits kept the process small. Uploads have streamed to disk since [ADR-0004](0004-commit-durable-content-references.md), and block lists stopped being copied with [ADR-0080](0080-concurrent-blob-dfs-storage-engine.md), but the ceilings stayed. Put Block went the other way: its default was 5,000 MiB, more than Azure takes.

Two accepted records rest on the old ceilings. [ADR-0027](0027-query-blob-contents-with-a-small-sql-subset.md) reads a queried blob whole because "the blob size is already capped". ADR-0080 leaves Data Lake flushes copying the whole file under the metadata lock.

## Decision and scope

A limit needs a reason: Azure has it, or it protects something named next to it in the code. Everything else goes.

**Sizes.** Defaults are Azure's limits at the `2023-11-03` baseline, which serves every request version ([ADR-0045](0045-data-driven-api-version-policy.md)).

| Request | Default | Source |
| --- | --- | --- |
| Put Blob | 5,000 MiB | [Put Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/put-blob#remarks) |
| Put Block | 4,000 MiB | [Put Block](https://learn.microsoft.com/en-us/rest/api/storageservices/put-block#remarks) |
| Put Block List, Data Lake flush | 50,000 x 4,000 MiB | [Put Block List](https://learn.microsoft.com/en-us/rest/api/storageservices/put-block-list#remarks) |
| Data Lake append | 4,000 MiB | [`DataLakeFileClient.Append`](https://learn.microsoft.com/en-us/dotnet/api/azure.storage.files.datalake.datalakefileclient.append) |

The existing flags, environment variables and TOML keys keep working and lower these for tests. `--max-block-bytes` still accepts 5,000 MiB, its former default. A larger body is `413 RequestBodyTooLarge`, as before.

**Time.** `--upload-timeout-seconds` now measures silence. The clock restarts with every chunk and does not run while Azuifer is writing. Copies from an external source follow the same rule. Any value from one second up is accepted.

**Concurrency.** There are no request permits. Each request costs a connection, one staging file and at most two 1 MiB batches of its body. The process raises its open-file limit to the hard limit at startup, because macOS starts a process with 256. Disk reads use one read-only SQLite connection per core instead of four.

**Memory.** Bodies are written and hashed on the blocking pool while the next batch arrives. MD5 runs beside the write, and only for requests that store or return one. Written bytes are sent on to the disk every 2 MiB, so the final sync has little left to do. These large flushes take turns, and small ones go before those that wait. Downloads read one 256 KiB chunk ahead. A Data Lake flush publishes a manifest of the appended extents, as a block list does; it copies only when the pieces average less than 64 KiB, where one file per piece would cost more than the copy. Query Blob reads, evaluates and answers a piece at a time; its memory grows only with the longest record. Rows before a malformed JSON record are now returned ahead of the error, because they have already been sent. Copy sources are read without the metadata lock, and Files makes a range durable before taking its lock.

**In-memory mode keeps a bound**, because its content is process memory and the alternative is being killed by the operating system. The default is a quarter of the machine's memory, or of the container's, instead of 64 MiB; see the measurements below. All services share one budget, and stored content, uploads in flight and most metadata count against it. An upload reserves its bytes when it starts, so an overwrite needs room for the old and the new content until it commits. Content is kept outside SQLite, so one blob can use the whole budget. A full store answers `507 InsufficientStorage` with a message that names the setting to change.

**After a commit, clean-up can no longer fail a request.** New content is marked as kept as soon as its metadata is committed. If removing the replaced content then fails, the request still succeeds, and the removal is retried by a later request or at the next start. The other way round, content that a request stores before its commit is removed again if the commit doesn't happen.

**Shutdown takes at most 5 seconds more.** Azuifer stops accepting connections, gives open requests 5 seconds and closes the rest, so one slow upload cannot hold it open. An upload still running then is cut off: its client gets a connection error and nothing of it is stored. `docker stop` kills a container after 10.

This replaces only the size cap in ADR-0027 and the assembled flush in ADR-0080. Two dependencies are added: `sysinfo`, because the standard library cannot read the machine's or container's memory and `unsafe` is forbidden, and `rlimit` on Unix for the open-file limit.

The default comes from [`tests/memory_limit_sdk.py`](../../tests/memory_limit_sdk.py), where 24 clients of all five services fill, overwrite and delete until the store is full. Containers of 256 MiB, 512 MiB and 1 GiB ran twice at each setting:

| `--memory-limit` | Runs killed for lack of memory | Highest use of the container's memory |
| --- | ---: | ---: |
| Half | 6 of 6 | all of it |
| A third | 2 of 6 | 85% |
| A quarter | 0 of 6 | 63% |

The budget counts what is stored, not what the allocator and SQLite need around it, and that part is relatively large in a small container.

## Alternatives and consequences

- **Raise the numbers and keep the structure.** Query Blob would then buffer 5,000 MiB several times over, and a flush would stop every other request while it copied the file.
- **Enforce Azure's own operation timeouts** (10 minutes per MiB for writes). They are generous enough that a stalled client would hold a connection for days. A silent client is the case worth ending.
- **More permits.** Any number is a guess about someone else's machine. The disk and the connection already apply backpressure.
- **Keep in-memory content in SQLite rows.** A row stops at 1 GB, and content in SQLite was counted apart from uploads in flight, so together they could pass the limit and get the process killed.

A client can now start more work than the machine can finish quickly, and it slows down instead of failing. A data directory written by this version can hold Data Lake files as manifests; the schema already had them for block blobs, so it does not change.

Azuifer still accepts some copies Azure refuses: Copy Blob From URL above 256 MiB, Put Blob From URL above 5,000 MiB, and Put Block From URL above its limit, which Learn gives as both 100 MiB and 4,000 MiB on one page. Uncommitted blocks used to stay until they were committed, overwritten or deleted; [ADR-0086](0086-expire-uncommitted-blocks.md) discards them after a week, as Azure does. None of the size limits here has been checked against live Azure.

## Verification criteria

- `tests/protocol/blob_http.rs` and `tests/protocol/dfs_http.rs`: a request of exactly the default limit is accepted and one byte more is `413`; a 640 MiB blob commits and reads back; an upload that trickles past the timeout succeeds and a silent one fails; 64 stalled uploads do not delay other requests; the in-memory refusal names the setting, and a slow upload cannot hold up a shutdown. For Put Blob and Put Block, the test waits for `100 Continue` at the limit and a final `413 RequestBodyTooLarge` above it, without sending a payload in either case.
- `crates/azuifer-blob/src/store/cleanup_tests.rs`: with clean-up made to fail, committed content survives, the request succeeds and the leftovers go later; a request that fails leaves no content behind.
- [`tests/full_disk_sdk.py`](../../tests/full_disk_sdk.py) and [`tests/memory_limit_sdk.py`](../../tests/memory_limit_sdk.py), in CI: on a full disk and in full containers of 256 MiB to 2 GiB, nothing stored is lost and Azuifer is not killed.
- `crates/azuifer-core/src/receive.rs`: digests and bytes match for every body shape, and a blocked disk stops the reader after two batches.
- `crates/azuifer-blob/src/store/prepared_upload.rs`: a flush keeps one extent per large append, survives reopening, and an overwrite frees them.
- `crates/azuifer-blob/src/blob/query/`: the same rows and errors wherever the blob is cut.
- [`scripts/benchmark_transfers.py`](../../scripts/benchmark_transfers.py) through [`transfers.yml`](../../.github/workflows/transfers.yml): peak memory does not grow with the size of a transfer. Results are in the [benchmark guide](../benchmarks.md#large-transfers).
