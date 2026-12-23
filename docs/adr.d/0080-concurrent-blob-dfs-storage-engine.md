# ADR-0080: Concurrent Blob/DFS storage engine and parallel-load benchmarking

- **Status:** Accepted

## Context

Before Phase A, Blob and DFS shared one SQLite connection behind the namespace
metadata mutex. Uploads streamed into private staging files without that mutex,
but publication renamed and synchronized immutable UUID extents while holding
it. A slow synchronization delayed unrelated reads and writes. In-memory writes
repeatedly summed six content tables to check their byte quota. The single-client
benchmark exposed neither source of contention.

[ADR-0004](0004-commit-durable-content-references.md) requires durable content before
metadata publication. Moving work outside a transaction must not introduce missing
content, stale conditional writes, early reclamation, or quota drift after rollback.
Blob and DFS must continue sharing object identity and content.

## Decision and scope

All four steps below shipped by [v0.4.0](https://github.com/monk-eee/azuifer/releases/tag/v0.4.0).
Acceptance covers the design, not a performance pass. The
[hosted rerun](#hosted-rerun-of-64-kib-staging) addresses small-block staging,
not the other historical regressions.

**Amended after [v0.5.3](https://github.com/monk-eee/azuifer/releases/tag/v0.5.3).**
[ADR-0084](0084-use-azure-limits-and-stream-every-transfer.md) and
[#298](https://github.com/monk-eee/azuifer/pull/298) replaced the six-table
counter with a [shared memory budget](../../crates/azuifer-core/src/memory.rs)
that includes uploads in flight. In-memory content now lives outside SQLite.
[Data Lake flushes](../../crates/azuifer-blob/src/store/dfs_data.rs) can publish
manifests, copying pieces when they average less than 64 KiB. The
[WAL pool](../../crates/azuifer-blob/src/store/read_pool.rs) uses available
parallelism, falling back to four connections if it cannot be determined.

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
| B | Step 3: virtual block commit | [#243](https://github.com/monk-eee/azuifer/pull/243) | Track A, including its extent ownership and accounting invariants | Implemented and merged |
| C | Step 4: concurrent metadata reads | [#243](https://github.com/monk-eee/azuifer/pull/243) | Track A; independent of Track B because read pooling also supports assembled immutable content | Implemented and merged |

Tracks B and C landed together. Their merge did not close the performance
findings below; [#249](https://github.com/monk-eee/azuifer/pull/249) follows
up on staging, commit and download costs.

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
and DFS flush, remained serialized. Step 3 replaced disk block-list assembly with
manifest publication; DFS flush still assembled its output under the writer then.
Neither phase introduces optimistic retries or changes conditions merely to move
assembly outside the mutex.

### Steps 3 and 4 implementation boundary

Disk block-list commits publish an immutable, ordered extent manifest under
the new content UUID, in the same transaction as the blob and committed block
list. A forward-only schema migration adds manifest tables; existing monolithic
content needs no rewrite. Resolving a committed block flattens its source window
to physical extent slices, never chains manifests. Empty manifests remain
distinguishable from legacy empty extent files. Step 3 did not change in-memory
representation or accounting.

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

Disk reads lease a read-only WAL connection and establish one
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

This describes the Phase A counter through v0.5.3, not the shared budget in ADR-0084.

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

The separate repeated-query-parameter Shared Key follow-up landed in
[#242](https://github.com/monk-eee/azuifer/pull/242), with B-71 differential evidence.
Authentication changes are not part of this storage work.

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
That quota measured stored content, not in-flight upload reservations or
total process RSS.

Virtual block commit and WAL read pooling follow Phase A separately so their
durability and performance effects remain measurable. They share the immutable
extent lifetime boundary: read transactions protect planning until stream pins
take over, and metadata references determine when a physical extent can retire.
At this step, memory mode retained its original representation and serialized connection.

## Steps 3 and 4 validation

The Windows candidate at `d2b2147803b9c6c56222bd7df2be76a9f6eedb95`
passed formatting, strict workspace clippy, all 1,545 enabled Rust tests,
the workspace DAG and documentation/conformance-record audits, all Python tooling
tests, and the real-binary benchmark smoke test. The 166 existing ignored tests
were not enabled; no Azure resources were used.

Focused regressions first failed for assembled disk commits and reads blocked by
an uncommitted writer. The initial pool also introduced a shutdown checkpoint
regression: committed metadata remained only in the WAL. Its failing regression
now passes, along with the existing customer-provided-key restart test.
Additional coverage exercises retained manifests and physical extent reclamation,
legacy/repeated/empty block selection, all cached read connections after restore,
and Blob/DFS checksums, soft delete, rename, checkpoint restore and seed export
through a running binary.

Real-binary upgrades from published `v0.1.0`, `v0.2.0` and `v0.3.0` passed
37, 40 and 40 checks respectively. These upgrade live stores to V13; they do not
change the exact-schema requirement for older named checkpoint images.

After integrating upstream changes, `7b033bdb9201a1ed76049a115229d10d727b7f33`
passed the complete gate again: 1,556 Rust tests passed, with 170 existing tests
left ignored. The real-binary smoke and all three upgrade rehearsals also passed
again against that integrated binary.

### Matched eight-worker measurements

Release builds with no optional features and optimization level 3 were frozen
before the integration rebase:

| Build | Source | Executable SHA-256 |
| --- | --- | --- |
| Baseline | `caad2fb3d9c1b42eeab4c201545dec9bd296c732` | `e528664bc69a6717e71f20f68e441266d97fc72a5393beaab21650428bbbdf00` |
| Candidate | `d2b2147803b9c6c56222bd7df2be76a9f6eedb95` | `ac65cab47cc555fdb88a7470e16bc4862be948861950b7fb3fe8d7b410d657ca` |

Each profile ran baseline, candidate, candidate, baseline, serially on the same
shared Windows 11 / AMD64 host (16 logical CPUs, Python 3.14.10), using two server
threads and the same storage root. The 64 KiB profile used five warmups and
100 measured waves per run; the 8 MiB profile used three warmups and 20 measured
waves, committing eight blocks into a 64 MiB blob. Both used ten 32 MiB streaming
pairs. Comparisons validated matching parameters, and executable hashes were
verified distinct. The later upstream CLI/auth/wire fixes are outside this timing
comparison.

The following values are arithmetic means of the two run-level measurements,
including the run-level p95s; they are not pooled percentiles. Mixed GET throughput
counts GET operations only; PUT throughput has the same wave denominator.

| Payload / mode | Put Block op/s | Commit p95 ms | Mixed GET op/s | Mixed GET p95 ms | Peak RSS MiB |
| --- | --- | --- | --- | --- | --- |
| 64 KiB / disk | 158.66 -> 198.98 | 29.71 -> 17.71 | 134.94 -> 155.63 | 24.57 -> 8.90 | 37.15 -> 37.40 |
| 64 KiB / memory | 1541.64 -> 1602.01 | 3.98 -> 3.53 | 745.54 -> 916.29 | 5.64 -> 4.66 | 193.81 -> 188.34 |
| 8 MiB / disk | 50.55 -> 43.34 | 280.45 -> 20.74 | 8.24 -> 10.43 | 667.83 -> 631.95 | 48.09 -> 49.17 |
| 8 MiB / memory | 43.01 -> 42.55 | 143.30 -> 138.64 | 39.33 -> 40.05 | 113.88 -> 111.43 | 1047.33 -> 1046.57 |

Disk commit p95 improved by 40.4% and 92.6% for the small and large profiles,
respectively. This is not a blanket performance pass: all four pairwise
comparisons returned 1 under the default 10% throughput / 15% latency / 15% RSS
regression tolerances, flagging 10, 9, 18 and 22 operation rows. Large-profile
disk staging throughput fell 14.3% on average; one large commit run's p99 rose
from 364 to 676 ms despite its improved p95. Large-profile streaming GET p95
increased 21.3% on disk and 16.0% in memory. Small reads, checkpoint restore and
untouched FileREST/Queue/Table operations also had regressed rows. Shared-host
variability limits attribution, but does not justify discarding those results.

The disk RSS cap was 256 MiB throughout. Memory caps were 768 MiB for the small
profile and 1536 MiB for the large profile, identically for both builds. A
completed large baseline pilot exceeded 768 MiB at 1047.1 MiB; all four final
large runs were measured again with the disclosed higher cap. Logical memory
quota was 96 MiB and 256 MiB respectively, not a process-RSS promise. An initial
100-wave large run was stopped to bound shared-host I/O before it produced a
report; no incomplete timing data is included.

### Post-merge investigation

The streaming benchmark reads a **Put Blob**, not a block-list manifest. It
doesn't traverse manifest slices. On disk, both Blob and DFS used a 4 KiB
`ReaderStream` for plain files (8,192 reads for 32 MiB at that size). Both now
use up to 64 KiB, still bounded by the requested range. In memory, SQLite
materialized a `substr` result before copying it into the response. An
incremental BLOB read now fills the destination directly; the download no
longer probes for disk-only manifests. Memory has no WAL read pool.

Disk staging reopened each private file to stream into it. The writer now
uses the original handle; flush, sync, ownership on cancellation and durable
publication are unchanged. The benchmark consumes staging rows at each
commit, so its following staging wave doesn't reclaim replaced blocks.
The reopen predates #243; removing it does not explain the historical
throughput loss.

Replacing an unretained manifest **did** add a second, fully synchronous WAL
write: the block list committed, then the old manifest was deleted in
autocommit under the same writer lock. An injected deletion failure returned
an error after making the replacement visible. The same test now sees the
old bytes and can retry the staged replacement. Metadata retirement shares the
publishing transaction; physical unlink still waits for commit, read-plan
epochs and stream pins. No change to SQLite synchronization or checkpoint policy.

| Measured build | Source | Release executable SHA-256 |
| --- | --- | --- |
| A: `origin/main` at freeze | `50c873c82b95432bc7d24f5323f54ca3b3259294` | `9d270f6d95b7224ec9235af920d9db4e3bc1cccaa6af1a99f385140f87be106c` |
| B: follow-up before integration | `be75851f4c721670c730ad25b948d1931c80a4db` | `028f90f9b2b13e9150b586eb1c10371328d7e2b89e07f1c2fddd9cecb937070e` |

Both binaries used `cargo build --locked --release --bin azuifer`. The serial
A/B/B/A runs used the original worker, payload, warmup, sample and cap settings
above, with fresh stores on the same C: volume on the shared Windows host.
These are means of the two run-level measurements, not pooled percentiles.
Compare A with B within each row, not with the earlier host timings.
Subsequent integration of #247 and #248 changed neither the Blob/DFS crate
nor the benchmark harness; the final integrated binary was not timed.

| Block / mode | Staging op/s | Commit p95 ms | Commit p99 ms | 32 MiB GET p95 ms | Mixed GET op/s | Peak RSS MiB |
| --- | --- | --- | --- | --- | --- | --- |
| 64 KiB / disk | 152.84 -> 148.79 | 53.53 -> 32.45 | 102.86 -> 266.74 | 1932.51 -> 374.70 | 99.92 -> 97.88 | 33.82 -> 35.40 |
| 64 KiB / memory | 728.85 -> 794.30 | 5.81 -> 7.52 | 7.24 -> 10.14 | 251.69 -> 103.52 | 490.23 -> 447.03 | 187.71 -> 189.78 |
| 8 MiB / disk | 23.40 -> 21.42 | 67.43 -> 72.22 | 73.34 -> 177.51 | 6640.59 -> 429.67 | 4.32 -> 14.50 | 46.11 -> 42.69 |
| 8 MiB / memory | 19.00 -> 20.54 | 652.99 -> 436.42 | 1151.34 -> 542.05 | 214.03 -> 200.90 | 17.29 -> 17.90 | 1047.17 -> 1048.19 |

The large disk commit p99 was **108.65 / 245.08 / 109.93 / 38.02 ms** in run
order. Both candidate pairs were worse. With 20 commits p99 is the slowest
commit; with ten streaming pairs p95 is the slowest GET. Disk staging was
**19.93 / 17.89 / 24.95 / 26.88 op/s**: the mean loss of 8.5% is inside the
10% tolerance, but it does not recover the loss against Phase A. The large
streaming GET p95 improved by 93.5% on disk and 6.1% in memory. All four
default comparisons exited 1 (12 and 29 flagged rows at 64 KiB; 17 and 23
at 8 MiB), including untouched services. Neither absolute RSS cap was breached.

An earlier D: series never completed: one startup readiness failure, then a
completed large A/B pair (disk staging 3.44 -> 2.47 op/s, commit p99
535.56 -> 1245.29 ms), then two B2 request timeouts while builds shared the
volume. No D: timings enter the C: averages; both binaries were rerun there.
These end-to-end measurements cannot attribute a particular spike to a WAL
checkpoint, extent unlink or scheduler delay.
Next, measure writer wait, upload sync, transaction commit and post-commit
unlink separately on an idle volume with enough commits to estimate p99.

The follow-up passed formatting, strict Clippy, 1,557 enabled workspace tests
(170 ignored), the workspace DAG and documentation audits, and the benchmark
tooling tests. Release upgrade rehearsals passed 38, 41 and 41 checks from
v0.1.0, v0.2.0 and v0.3.0 respectively, including checkpoint and seed export
on the latter two. No Azure resource was used.

### Commit-tail attribution on the thread-per-core runtime

Retiring eight old 8 MiB blocks spent **12.69 ms median, 14.98 ms p99**
on post-commit reclamation under the writer. Waiting to *acquire* the writer
for Put Block List took only 0.0012 ms p99: this workload joins all eight
staging requests before committing. Upload sync belongs to Put Block, not
Put Block List. Changing SQLite's durability or checkpoint policy would not
remove the measured unlink cost.

The candidate hands at most one multi-file batch to the blocking pool after
the replacement commits, and only if there are no older read plans. Active
epochs and stream pins keep their original protection. Single files and
overflow are reclaimed on the existing path; there is no growing worker
queue. Restore/reset drain the slot before reusing paths, and shutdown drains
it before releasing the directory lock. A regression test stalls the only
blocking worker, drains its batch for restore, reuses a filename, and checks
both the restored bytes and backpressure before the worker resumes.

All binaries below used `cargo build --locked --release --bin azuifer`,
including the [ADR-0082 runtime](0082-thread-per-core-arty-execution.md).

| Build | Source commit | Executable SHA-256 |
| --- | --- | --- |
| A: main, no timers | `52bef35bde99dc0387528dcc3f001d6dcd3613ac` | `4e21c6e16ee4fb908965a8ce48cd857452037211c70407d3bc99f0bb8f5affea` |
| P: A plus instrumentation, synchronous unlink | `e17ef6102aa133691be84e6e1b78c194f90eb270` | `5b4e14dee221c4579cb23bce03f3be96276bb2afea22426776087c76825ccb17` |
| B: bounded collector | `55d4abc4cb839414f54b9fd00f56815f58b3bb0c` | `2b52d4ef88c27a8d0bc8a4648ebdf117b149a9089be8790b8fc976f05cbe00b9` |

The [focused harness](../../scripts/benchmark_commit_tail.py) reuses the
eight-client HTTP staging wave, replaces one HNS blob and reads back every
byte in order after each commit. Each fresh disk store received eight warmup
commits, then 512 measured at 64 KiB/block or 400 at 8 MiB/block (4,096 or
3,200 staged blocks per leg). Nearest-rank p99 leaves five or four slower
commits, respectively. Run `python scripts/benchmark_commit_tail.py BINARY
--data-root ROOT --block-bytes 8388608 --commits 400` (or `65536` and `512`).
Use `--profile` in a **separate** run to enable DEBUG events. No raw request
logs or keys are needed to reproduce the tables.

Untraced, serial **A1 / B1 / B2 / A2**, on the same shared Windows host and
C: volume; D: held the build artifacts. No builds or tests were launched by
this worker during the series. Physical disk C: averaged at least 95% idle
over five one-second samples before each final leg; this is not an exclusive
host or a guarantee of no I/O during a leg.

| Block | Commit p95 ms, A/B/B/A | Commit p99 ms, A/B/B/A | Staging op/s, A/B/B/A |
| --- | --- | --- | --- |
| 64 KiB | 9.75 / 7.83 / 7.45 / 9.46 | 15.46 / 12.59 / 9.36 / 14.15 | 375.75 / 355.01 / 309.63 / 368.16 |
| 8 MiB | 19.42 / 10.93 / 11.18 / 17.14 | 33.73 / 13.34 / 13.00 / 22.45 | 63.49 / 69.44 / 71.33 / 69.40 |

Stage p99s (ms) below compare separate DEBUG profiles of P and B. SQLite
commit includes any automatic WAL checkpoint; this does **not** isolate
checkpoint time from other commit work. Unlink measures the writer's time
through reclamation or handoff, not how long a background deletion takes.

| Timed boundary | 64 KiB P -> B | 8 MiB P -> B |
| --- | --- | --- |
| Put Block: rename / publish private file | 7.39 -> 2.26 | 4.33 -> 4.32 |
| Put Block: upload sync and close | 7.12 -> 1.91 | 42.59 -> 43.38 |
| Put Block: writer lock wait | 5.31 -> 3.93 | 3.05 -> 3.76 |
| Put Block: SQLite commit | 5.14 -> 1.54 | 5.71 -> 5.72 |
| Put Block List: writer lock wait | 0.0010 -> 0.0008 | 0.0012 -> 0.0008 |
| Put Block List: metadata work before commit | 5.42 -> 3.03 | 2.99 -> 2.72 |
| Put Block List: SQLite commit | 3.44 -> 2.26 | 5.17 -> 3.09 |
| Put Block List: post-commit unlink / handoff | 6.64 -> 0.048 | 14.98 -> 0.051 |

Independent stage p99s are not additive. In B's five slowest large HTTP
commits (16.13 ms mean), the **same requests** spent 0.0004 ms waiting,
1.70 ms preparing metadata, 3.76 ms committing and 2.27 ms reclaiming or
handing off files. The other 8.40 ms includes work outside those intervals,
including dispatch, maintenance, logging and HTTP; it is not evidence of a
WAL stall. For the six slowest small commits the corresponding residual was
12.20 of 14.79 ms. Profiling changes timing; only untraced legs enter ABBA.

**Result at the time: slower staging.** Mean run-level commit p99 improved 25.9% at
64 KiB and 53.1% at 8 MiB. Large staging gained 5.9%, but small staging
fell **10.65%** (371.95 -> 332.32 op/s), outside the 10% throughput tolerance.
Both small candidate legs were slower than their matched baselines. An
earlier collector revision, before the queued-worker restore fix, showed a
14.8% higher small commit p99 and roughly flat small staging; those runs are
not pooled with B. Neither series establishes the cause of the small staging
loss. Next compare synchronous and offloaded cleanup for small retirements
on a dedicated host, measuring cleanup overlap with the following staging
wave. Do not select a byte threshold or weaken fsync from these data alone.
These disk-only measurements do not requalify memory or untouched services.

The final candidate passed formatting, strict workspace Clippy, 1,569 Rust
tests (170 ignored), both workspace DAG and documentation audits, and all 91
Python tooling tests including the disk/memory real-binary smoke test. Upgrade
rehearsals from v0.1.0, v0.2.0 and v0.3.0 passed 38, 41 and 41 checks,
respectively. All workloads used local storage; no Azure resources were used.

### Does reclamation overlap the next 64 KiB staging wave?

**No retired files were visible at the start of any of 512 measured waves.**
The focused workload does not start the next Put Block immediately after Put
Block List: it first GETs the replacement and checks every byte. In a separate
diagnostic run of `a2dd68f`, `--probe-retirement` enumerated the content
directory after this readback, just before dispatching the next wave. All 512
counts were 16: eight permanent worker blobs and eight live manifest slices.
A second run observed the same result. This argues against delayed physical
unlinks directly competing with the next wave **in this workload**. It does
not measure outstanding kernel I/O or workloads that stage without a GET.
The store directory lock is taken at open, not per Put Block.

The trial candidate (B, **not shipped**) kept the collector unchanged. Disk
writers used the existing `maintenance_due` check, with a cached SQL statement,
before running expiry sweeps and completing pending copies. This avoided a
no-op `DELETE` and other maintenance on each stage when nothing was due. A was
`a2dd68f43636275293ffe7c24ad7ef0f99d95ee1`; both used `cargo build --locked
--release --bin azuifer`. Executable SHA-256:

- A: `f42c812a7ef429b2596bafb1584f528534482209a6d658c15a656aa3df4bbd7c`
- B: `0eb721d98dbd550de9178c85ab6acb981bfed859d3ffc1382927732ad852b073`

Serial, untraced A1 / B1 / B2 / A2 on fresh C: stores on the same shared
Windows host, with no builds or tests started by this worker during timing.
The focused harness used the same eight workers, eight warmups and 512 small
or 400 large measured commits per leg as above. After each leg a fresh server
ran the benchmark's plain 32 MiB streaming PUT/GET pair twice for warmup and
ten times for measurement, including GET digest verification. The streaming
p95 is therefore the slowest of ten GETs, not a manifest read.

| Disk profile | 64 KiB: A1 / B1 / B2 / A2 | 8 MiB: A1 / B1 / B2 / A2 |
| --- | --- | --- |
| Put Block op/s | 243.93 / 236.14 / 259.66 / 272.36 | 38.88 / 29.30 / 56.50 / 35.62 |
| Commit p95 ms | 15.73 / 13.58 / 13.65 / 13.70 | 15.95 / 17.89 / 14.92 / 14.86 |
| Commit p99 ms | 24.74 / 17.43 / 17.05 / 18.97 | 19.34 / 22.82 / 19.92 / 24.80 |
| Plain streaming GET p95 ms | 244.01 / 158.98 / 203.04 / 130.94 | 342.18 / 623.23 / 315.30 / 121.56 |

Two additional 64 KiB legs with the frozen pre-collector `52bef35` executable
(hash above) bracketed the small series: **219.52 and 247.43 op/s**.
The current collector baseline averaged **258.15**, versus **233.48** for
synchronous cleanup (+10.6%). The historical -10.65% did not reproduce;
absolute rates also changed, so comparing today's candidate to yesterday's
371.95 op/s is not a matched comparison.

Separate DEBUG profiles at 64 KiB measured A -> B staging writer wait at
0.89 -> 0.34 ms median but 3.18 -> 3.46 ms p99. Rename, file sync and SQLite
stage commit p99 were 3.75 -> 3.93, 1.98 -> 4.01 and 1.49 -> 3.35 ms,
respectively. These intervals include filesystem work; they do not isolate
directory-internal contention or blocking-pool dispatch. Neither the probe
nor these independent percentiles identify a cause for the historical loss.

**Decision: do not change the writer or collector on this evidence.** B's small
staging averaged **247.90 op/s (-4.0%)**, slower in both pairs, not a recovery
over current main. Mean commit p99 fell 21.1% for small blocks and 3.2% for
large blocks against A (already including #254), but the large-profile
streaming GET p95 rose **231.87 -> 469.27 ms (+102.4%)**. The spread does
not establish that B caused the streaming regression or that it preserves
the win. There is no evidence here for pacing unlinks, a payload-size cutoff
or weakening durability. To reassess performance, repeat the synchronous and
collector controls on an idle host; instrument enqueue-to-start separately
from create/rename/sync if the small staging loss recurs.

### Hosted rerun of 64 KiB staging

The [matched run](https://github.com/monk-eee/azuifer/actions/runs/51217116669)
compared A, `6721b71` (the parent of [#254](https://github.com/monk-eee/azuifer/pull/254)),
B, `d0f653e` (v0.5.3), and C, `e5923af` (main at dispatch, not a release tag).
A is the last commit before the collector merged, not the earlier `52bef35`
used in the original experiment.

Each hosted runner built all three locked release binaries before timing.
The [same harness](../../scripts/benchmark_commit_tail.py) ran six rounds
in order ABC, CBA, BCA, ACB, CAB, BAC. Each leg used a fresh disk store,
eight clients, eight warmups and 512 measured commits, checking every
replacement by GET. The job logs include executable hashes and every result.
Throughput is staged blocks per second, not commits per second.

| Runner | Build | Six rounds (op/s, rounded) | Mean | Range |
| --- | --- | --- | ---: | ---: |
| [Windows 2025](https://github.com/monk-eee/azuifer/actions/runs/51217116669/job/158197739162) | A | 442, 475, 430, 405, 401, 439 | 431.90 | 401–475 |
| Windows | B | 427, 463, 457, 428, 429, 423 | 437.82 | 423–463 |
| Windows | C | 475, 459, 457, 441, 424, 458 | 452.12 | 424–475 |
| [Ubuntu 24.04](https://github.com/monk-eee/azuifer/actions/runs/51217116669/job/158197738932) | A | 1366, 1409, 1502, 1509, 1374, 1350 | 1418.39 | 1350–1509 |
| Ubuntu | B | 1105, 1241, 859, 1201, 1187, 1162 | 1125.97 | 859–1241 |
| Ubuntu | C | 1485, 1486, 1092, 1170, 1392, 1295 | 1320.14 | 1092–1486 |

**The 10.65% Windows slowdown did not recur.** C beat A in five of six
Windows rounds and averaged 4.68% above A and 3.27% above B. On Ubuntu,
C averaged 17.25% above B but 6.93% below A. C beat A in three rounds
and lost three, with paired differences from −27.27% to +8.76%. Neither
runner crossed the 10% regression threshold on mean throughput. This closes
the original Windows staging question for this revision, not a claim of
Linux equivalence or a result for the final v0.6.0 commit.

## Verification criteria

Evidence for the criteria below:

- [Benchmark tests](../../scripts/test_benchmark.py) cover wall time, mismatched
  settings and worker failures. The [Linux CI job at 60190fc](https://github.com/monk-eee/azuifer/actions/runs/51205645900/job/158159298622)
  passed the real-binary disk and memory smoke test, workspace checks and audits.
- [Upload tests](../../crates/azuifer-blob/src/store/prepared_upload.rs) cover
  preparation under contention and cleanup after rejection, rollback and skips.
  [Block tests](../../crates/azuifer-blob/src/store/blocks/tests.rs) cover file
  reuse, retention, restart, shutdown and reads under an uncommitted writer.
  [Pool tests](../../crates/azuifer-blob/src/store/read_pool.rs) cover restore
  and reclamation. See [the integrated validation](#steps-3-and-4-validation)
  for upgrade and seed-export results.
- [The v0.5.3 counter tests](https://github.com/monk-eee/azuifer/blob/v0.5.3/crates/azuifer-blob/src/store/memory_quota.rs)
  compare against the SQL sum through rollback, cascades, reset and restore.
  That criterion is historical. The [memory-limit suite](../../tests/memory_limit_sdk.py)
  tests the replacement budget, not the removed counter.
- [Matched measurements](#matched-eight-worker-measurements) and the
  [commit-tail study](#commit-tail-attribution-on-the-thread-per-core-runtime)
  document gains and regressions. Small-block staging lost 10.65% in the
  latter study, outside tolerance. See the [hosted rerun](#hosted-rerun-of-64-kib-staging)
  for the subsequent comparison and its limits.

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
