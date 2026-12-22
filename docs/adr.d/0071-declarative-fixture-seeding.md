# ADR-0071: Seed local fixture data without overwriting runtime state

- **Status:** Accepted

## Context

[ADR-0062](0062-declarative-startup-resource-seeding.md) creates empty resources. A test that needs a binary blob, a directory of files, a queued job and a typed entity still needs a second bootstrap step. Replaying a list of writes on every restart would replace application data and redeliver consumed messages.

## Decision and scope

Extend the detailed resource tables in `azuifer.toml`. Existing name strings and empty resource declarations keep their meaning. See the [fixture guide](../fixture-seeding.md) for a complete configuration.

- A container's `blobs` have a `name`, exactly one of `file` or inline UTF-8 `content`, and optional `content_type`, `metadata` and `tags`. A share's `files` have a `path`, the same content choice, `content_type` and `metadata`. Create missing parent directories using normal service defaults. Validate names, metadata, tags, HNS paths and FileREST identities before serving.
- Read regular files relative to the **configuration file's directory**, never a URL or the server's data directory. Use portable `/`-separated relative paths. Refuse absolute paths, `..`, links/reparse points, missing files and special files. Configuration and its input directory are trusted local operator inputs and must not be concurrently modified by an untrusted process. Respect the configured Blob size limit. The plan stays in memory, so all payloads together count against `--memory-limit`, by default a quarter of the machine's or container's memory, whether the store is on disk or in memory. With `--in-memory` that is the same budget as the stored content. Check a file's size before reading it, and name the fixture and the setting when it does not fit. There is no other limit on size or number. Validate all declarations, even for inactive listeners. Capture bytes at validation/startup; reset uses the captured plan, not a second disk read.
- A queue's `messages` have UTF-8 `content`, optional `ttl_seconds` and `visibility_timeout_seconds`. Use the Put Message text limit, visibility bounds, and defaults (seven days and zero seconds); `-1` means no expiry. For fixtures, positive TTLs are limited to signed 32-bit seconds. Insert the messages, in order, in the transaction that creates the queue. An existing queue is **never** refilled, even if it is empty: identical bodies can be distinct jobs, and a consumed or expired job has no surviving identity.
- A table accepts the existing name string or `{ name, entities }`. An entity is a TOML table or a JSON object supplied as a string, with string `PartitionKey` and `RowKey`. Use Table's existing insert/EDM parser, property limits and `@odata.type` annotations. Do not invent a second type system.
- For named data, insert missing identities even under existing resources; leave existing content, properties, ETags, versions, leases and timestamps alone. Reject duplicate declarations and file/directory conflicts. Use normal store transactions and extent publication, not HTTP loopback or direct writes to the storage directory. A failing fixture prevents startup or returns a reset error; writes to different resources are not one global transaction.
- [ADR-0063](0063-opt-in-admin-live-reset.md) still clears only the selected services and reseeds only on request. After a successful `reseed=true`, the selected resources contain the original fixtures again; messages get new IDs and visibility/expiry relative to reseeding. Blob and DFS retain one object identity.

## Alternatives and consequences

Seeding only when a parent is new would ignore a newly declared blob in an existing container. Upserts would erase local changes. A persistent per-message seed ledger would add a schema and reconciliation policy for a local bootstrap convenience; queue creation is a simpler, observable boundary. The in-memory plan intentionally trades memory for predictable resets, up to the limit above. Reading files again on reset would need no memory, but a reset could then restore something other than what the process started with. The first version of this record allowed 4 MiB per payload, 16 MiB in total and 1,024 fixtures. Those numbers only kept the plan small, so the memory limit of [ADR-0084](0084-use-azure-limits-and-stream-every-transfer.md) replaced them. Directory imports, remote sources, arbitrary scripts and synchronizing changes from disk are out of scope.

## Verification criteria

The [CLI validation tests](../../tests/runtime/cli_commands/seeding.rs) and [fixture input tests](../../src/seed/fixtures/tests.rs) check paths, sizes, keys and duplicates. The [cross-service workflow](../../tests/runtime/ops_http/fixtures.rs) drives the built binary, reads an HNS blob through DFS, modifies and consumes fixtures, reopens a persistent store, and verifies preservation on restart and restoration on selective and full admin reseed. The [FileREST storage tests](../../crates/azuifer-files/src/store/edge_tests.rs) check that quota failure rolls back the file and its extent together. This is a local configuration feature, not an Azure compatibility claim.
