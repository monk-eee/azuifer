# ADR-0080: Concurrent Blob/DFS storage engine and parallel-load benchmarking

- **Status:** Proposed

## Context

Blob and DFS share one SQLite connection behind the namespace metadata mutex.
Uploads already stream into private staging files without that mutex, but publishing
their immutable UUID extents currently renames and synchronizes files while holding
it. A slow filesystem synchronization therefore delays unrelated reads and writes.
In-memory writes also repeatedly sum six content tables to check their byte quota.
The existing single-client benchmark does not expose either source of contention.

[ADR-0004](0004-commit-durable-content-references.md) requires durable content before
metadata publication. Moving work outside a transaction must not introduce missing
content, stale conditional writes, early reclamation, or quota drift after rollback.
Blob and DFS must continue sharing object identity and content.

## Decision and scope

Develop the engine in four separately verifiable steps. Phase A delivered the
parallel harness and ready-upload publication/quota changes. Steps 3 and 4 add
virtual block commits and concurrent disk reads; acceptance still requires the
validation and matched measurements below.

| Step | Boundary and changes | Reuse / implementation | Effort |
| --- | --- | --- | --- |
| 1: parallel baseline | Extend `scripts/benchmark_workloads.py` and `scripts/benchmark.py` with concurrent Put Block followed by Put Block List, and mixed GET/PUT across containers. Keep all existing sequential measurements. | Reuse the signed HTTP client, payload validation, report comparison and server lifecycle. Add per-worker connections, coordinated starts and aggregate wall-clock throughput. | Medium |
| 2: ready-upload publication | Durably prepare incoming Put Blob, Put Block, Append Block, Put Page and DFS Append Data extents before taking the metadata mutex; publish only their references in the transaction. Retain ownership until commit and unlink rejected or rolled-back uploads. | Reuse UUID extents, filesystem durability ordering and reader protection. Keep authorization, leases, conditions and namespace validation inside their existing transaction. | High |
| 2: quota accounting | Replace per-write six-table scans with a connection-local in-memory byte counter. Apply deltas atomically with the metadata mutation, including cascades and rollback; initialize on open and rebuild after checkpoint restore. | Reuse the current six-table sum as the initialization and test oracle. A transactional SQLite TEMP counter avoids a second, manually synchronized Rust accounting state and requires no persisted schema migration. | High |
| 3: virtual block commit | Replace assembled block-blob copies with references to immutable block extents, scatter/gather reads and reference-aware extent reclamation. | Extend the existing range/read-plan and snapshot retention boundaries only where block semantics agree. Not part of Phase A. | High |
| 4: concurrent reads | Use read-only SQLite WAL connections for GET, HEAD and List while retaining one metadata writer. | Preserve transactional read snapshots, content pins, shutdown and checkpoint exclusion. Not part of Phase A. | High |

### Tracks & Dependencies

| Track | Scope | PR | Explicit prerequisites | Implementation / merge status |
| --- | --- | --- | --- | --- |
| A | Phase A: steps 1 and 2 | [#236](https://github.com/monk-eee/azuifer/pull/236) | Runtime execution facade in [#220](https://github.com/monk-eee/azuifer/pull/220), merged | Implemented and merged |
| B | Step 3: virtual block commit | Not opened | Track A, including its extent ownership and accounting invariants | Implemented locally; validation pending |
| C | Step 4: concurrent metadata reads | Not opened | Track A; independent of Track B because read pooling also supports assembled immutable content | Implemented locally; validation pending |

Tracks B and C may proceed in parallel after A merges. Each must preserve A's
publication, reader protection, reset, restore and quota invariants. Update this
table with their PR links before delivery; linked PRs are the source of truth for
merge state, not the numerical order of the roadmap.

### Publication and failure boundaries

```text
stream and validate -> durable private UUID extent (no metadata mutex)
                    -> lock metadata -> validate current state -> commit reference
                    -> release private ownership / preserve live extent
failure or cancellation before commit -> remove private extent
```

The preparation owner must survive cancellation of the waiting async request while
its blocking metadata operation finishes. A failed filesystem synchronization must
not leave a publishable reference. Reset and checkpoint restore must not reclaim a
prepared extent that can still be committed.

In Phase A, content assembled from existing metadata, including `commit_blocks`
and DFS flush, remained serialized. Step 3 replaces disk block-list assembly with
manifest publication; DFS flush still assembles its output under the writer.
Neither phase introduces optimistic retries or changes conditions merely to move
assembly outside the mutex.

### Steps 3 and 4 implementation boundary

Disk block-list commits publish an immutable, ordered extent manifest under
the new content UUID, in the same transaction as the blob and committed block
list. A forward-only schema migration adds manifest tables; existing monolithic
content needs no rewrite. Resolving a committed block flattens its source window
to physical extent slices, never chains manifests. Empty manifests remain
distinguishable from legacy empty extent files. In-memory commits retain their
current byte representation and quota accounting.

Reuse the existing pinned range body for streaming, ranged MD5/CRC64, copy
sources and DFS flush input. Snapshots, versions and deleted DFS paths already
retain content UUIDs, so manifests outlive names and renames without copying
their payloads. Reclamation must check all metadata roots and manifest slices
before unlinking a physical extent. Checkpoint extent enumeration includes only
physical files, and recovery removes unreachable manifests before finding
orphaned files. One indexed metadata-reference view replaces the former retained-ID
cache, so current blobs, staging, history, deleted DFS paths and manifests share
the same reclamation rule. Existing named checkpoints still require a matching
schema version; upgrading a live store does not convert an older checkpoint image.

Disk reads lease one of four read-only WAL connections and establish one
SQLite read transaction for the complete metadata lookup and content plan.
Writes retain the existing serialized connection. Track active read plans before
establishing their SQLite snapshots: reclamation waits until these plans have
opened or pinned their content, while downloads retain the existing file/pin
lifetime. Retired extents wait only for read plans from their epoch or an older
one, so a continuous stream of newer reads cannot starve collection. This permits
reading the preceding committed state while a writer
transaction is open, without a publication mutex around the entire write.
Reset and checkpoint restore pause new read leases and drain existing read
transactions before replacing state; idle connections must see restored schema
and data on their next transaction. On final store shutdown, close pooled readers
before the writer so SQLite checkpoints its WAL while the directory lock is still
held. Closing the writer first can leave committed metadata only in the WAL.

Read-only connections cannot perform lazy expiry or complete a due held copy.
Check for due maintenance in the read snapshot and release the lease before
falling back to the existing writer path. Preserve the same clock, lease,
condition, expiry and pending-copy semantics; do not retry failed reads against
another backend or hide a SQLite busy error. Memory mode keeps its single
connection.

Verification must include metadata-only commits, legacy committed-block reuse, repeated and
empty blocks, range boundaries/checksums, retained content and reclamation,
restart, checkpoint/reset races, and reads completing while the writer holds an
uncommitted transaction. Run real-binary upgrade and seed-export workflows plus
matched eight-worker ABBA measurements with distinct executable hashes, including
large multi-block commits. `--parallel-block-kib` selects 1 through 8192 KiB per
worker, retaining the existing 64 KiB default and recording the exact payload
size in schema-v4 reports. Keep performance regressions and unrun checks visible.

### Accounting invariant

The tracked bytes must equal the existing sum of block-blob lengths, staged block
lengths, in-memory range extents, retained history bytes, DFS soft-deleted bytes and
DFS staged bytes. A counter update belongs to the same transaction as its rows:
rollback restores both, and deletion cascades subtract their actual contributions.
Reset leaves zero tracked bytes; checkpoint restore reconstructs the counter from
the restored database before another write can check its quota.

### Measurement contract

Each concurrent worker owns its HTTP connection. Worker failures must fail the run.
Validate committed block order and bytes, and the final contents of mixed writes;
HTTP success alone is insufficient. Report per-request latency and compute aggregate
throughput from the entire concurrent wave's elapsed time, not summed overlapping
request latencies. Record worker count and payload size in a new report schema so
comparison rejects incompatible parameters and older sequential-only reports.

Measure each phase against its unchanged predecessor with the same harness,
release profile, host, storage location and settings. Publish before/after numbers
without treating a noisy local timing result as Azure compatibility evidence.

### Dependencies and exclusions

Implementation is confined to this record/index, benchmark scripts and their
focused tests, and the Blob/DFS store implementation and workflow tests. It adds
no dependency, crate, public configuration, endpoint or unsafe code. Phase A
required no persistent schema change; Step 3 adds schema V13 for content manifests.
Core authentication, application startup and Azure recordings are unchanged.

Track a separate follow-up to verify repeated-query-parameter Shared Key
canonicalization against the Azure specification and focused differential evidence.
Do not change authentication as part of this storage work.

## Alternatives and consequences

Keeping synchronization under the metadata mutex preserves a simple ordering but
serializes unrelated workloads behind filesystem latency. Committing metadata
before synchronization violates durable-reference ordering and is rejected.
Preparing immutable uploads first preserves ordering at the cost of an explicit
owner for rollback and cancellation cleanup.

A manually updated atomic Rust counter would make reads cheap but duplicate
transaction bookkeeping across overwrite, history, expiry, range writes, DFS
staging, cascades and restore. Transaction-local delta accounting makes those
changes commit together, with constant-time quota reads, but adds small per-row
trigger work. The counter is temporary process state, never checkpoint payload.
The quota still measures stored content, not in-flight upload reservations or
total process RSS.

Virtual block commit and WAL read pooling follow Phase A separately so their
durability and performance effects remain measurable. They share the immutable
extent lifetime boundary: read transactions protect planning until stream pins
take over, and metadata references determine when a physical extent can retire.
Memory mode retains its original representation and serialized connection.

## Steps 3 and 4 validation

The Windows candidate at `d2b2147803b9c6c56222bd7df2be76a9f6eedb95`
passed formatting, strict workspace clippy, all 1,545 enabled Rust tests,
the workspace DAG and documentation/conformance-record audits, all Python tooling
tests, and the real-binary benchmark smoke test. The 166 existing ignored tests
were not enabled; no Azure resources were used.

Focused regressions first failed for assembled disk commits, reads blocked by an
uncommitted writer, and missing main-database metadata after shutdown. The fixes
pass those regressions and the existing customer-provided-key restart test.
Additional coverage exercises retained manifests and physical extent reclamation,
legacy/repeated/empty block selection, all cached read connections after restore,
and Blob/DFS checksums, soft delete, rename, checkpoint restore and seed export
through a running binary.

Real-binary upgrades from published `v0.1.0`, `v0.2.0` and `v0.3.0` passed
37, 40 and 40 checks respectively. These upgrade live stores to V13; they do not
change the exact-schema requirement for older named checkpoint images.

## Verification criteria

- Benchmark tests distinguish aggregate wall time from overlapping request latency,
  reject mismatched worker settings and propagate failed workers. A real-binary
  smoke run exercises both disk and memory modes and verifies resulting content.
- Storage tests prove ready-upload preparation can finish while the metadata mutex
  is held elsewhere, and failed/rolled-back/idempotently skipped writes leave no
  new extent or changed object. Committed content remains readable after restart.
- Counter tests compare committed and rolled-back deltas with the exact six-table
  SQL sum, including overwrite, staging, retained history, range extents, cascades,
  reset and checkpoint restore. Ordinary tests need no Azure credentials.
- Run formatting, strict workspace clippy, complete workspace tests, workspace DAG
  and documentation audits, and the benchmark Python suite. Record matched
  before/after parallel measurements in the implementing PR.
- Steps 3 and 4 must demonstrate metadata-only disk commits and concurrent read
  snapshots, including retention, shutdown, restart, reset and restore. An ADR
  status alone establishes neither behavior.
