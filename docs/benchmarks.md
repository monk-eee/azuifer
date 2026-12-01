# Azuifer performance regressions

The [benchmark runner](../scripts/benchmark.py) measures one native Azuifer binary on loopback. It requires Python 3.11 or later and no packages, SDKs, Azure account, or collector. Use it for release-over-release regression measurements, not Azure performance equivalence.

[Scoped mutation evidence](test-strength.md) records parser and range-map
test-strength measurements separately from performance and Azure conformance.

## Run and compare

Build the candidate with the pinned Rust toolchain, or extract a verified archive using the [release guide](releases.md). Run the same revision of the harness against both binaries. Replace `CANDIDATE_SHA` and `BASELINE_SHA` with the full source commits that built the binaries, not the commit that contains the harness. Use `azuifer.exe` for native Windows builds.

```sh
cargo build --locked --release
python scripts/benchmark.py --binary target/release/azuifer --commit CANDIDATE_SHA --output current.json
python scripts/benchmark.py --binary /path/to/previous/azuifer --commit BASELINE_SHA --output baseline.json
python scripts/benchmark.py --compare baseline.json current.json
```

The script also runs with `uv run --script scripts/benchmark.py`. Without `--output`, a benchmark writes JSON to stdout. The comparison prints a Markdown table with baseline, current, and percentage change for each operation and the process peaks. Defaults allow throughput to fall at most 10%, and latency or RSS to increase at most 15%. Change these with `--throughput-tolerance-pct`, `--latency-tolerance-pct`, and `--rss-tolerance-pct`. A breach returns exit 1; an invalid, failed, or incomparable run returns exit 2. A run that exceeds an absolute RSS limit still writes its report but exits 1.

Keep the baseline and candidate on the same host and architecture, with the same OS, Python, build profile, CPU power settings, and filesystem. Use `--data-root` to place temporary state on the same volume for both runs; a system temp directory backed by RAM is not a disk benchmark. Use a quiet host, repeat runs, and investigate jitter before enforcing tight tolerances. The comparator refuses different recorded host metadata or settings; it cannot detect differences in local load, storage hardware, or power policy.

## Workloads and timing

Each mode starts a fresh process with a synthetic local account key, fixed API version `2023-11-03`, two Tokio workers, opt-in telemetry disabled, and ephemeral ports. A small `azuifer.toml` seeds a container, queue, table and share ([ADR-0062](adr.d/0062-declarative-startup-resource-seeding.md)). Both binaries under comparison must support [live reset](adr.d/0063-opt-in-admin-live-reset.md) and [named checkpoints](admin-checkpoints.md); the released `v0.2.0` binary predates checkpoints. The client issues one request at a time using persistent HTTP connections and a synthetic account SAS. Disk mode creates disposable SQLite and content state; in-memory mode uses `--in-memory`. Setup, cleanup, and extra correctness checks do not count as samples. Each round overwrites or cleans up its data so listings and queries do not grow with iteration count.

| Surface | Timed requests |
| --- | --- |
| Blob | 1 KiB block Blob PUT, GET and list; Query Blob Contents (`POST ?comp=query`); separate streaming PUT and GET |
| DFS | Create a file, append and flush 4 KiB, rename the enclosing directory |
| FileREST | Create a file, PUT and GET a 64 KiB range, list files |
| Queue | Enqueue, dequeue and delete using the returned receipt |
| Table | Insert, query a partition and commit a two-entity changeset in that partition |
| Admin | Reset with reseeding; create a named checkpoint and restore it |

`blob.query_sql` filters a 2,000-row CSV blob (about 30 KiB, with a header row) with `SELECT id, name ... WHERE CAST(score AS INT) >= 90 AND name LIKE 'user%'` and writes CSV. The runner decodes the Avro container the service answers with and requires the exact rows and the source size in its `end` record, so a regression that returns wrong rows fails the run instead of looking fast. The time includes receiving the whole Avro stream.

`admin.reset_reseed` runs after the data-plane workloads because a reset empties all five services. Before each timed reset, an untimed step writes a blob, a queue message, a table entity and a file into the seeded resources. The timed request is the reset only. Afterwards, untimed checks require the report (`status` `ok`, `reseeded` true, all five services), that each seeded resource still answers `200` and is empty, and that the written blob is gone. The first reset also frees the large streaming blob; the warmup passes absorb that work, and `--warmup 0` would not.

`admin.checkpoint_restore` uses the empty seeded resources after each reset. It writes a 1 KiB blob and a file with a 64 KiB range, creates a checkpoint, overwrites the blob, deletes the file, and restores the checkpoint. **One sample is the sum of the create and first restore HTTP durations**, so throughput means create/restore pairs per second. The mutations, a second restore of the same name, and validation are untimed. After each restore the runner compares both payloads and the exact set of extent paths to the saved baseline. After it deletes the checkpoint and both objects, no extent file may remain. The separate [five-SDK workflow](../tests/v030_ops_sdk.py) checks checkpoint behavior with real clients; it is not timed.

Time is measured with `perf_counter_ns()` from sending the request until the body has been consumed. The Blob stream uses 64 KiB client chunks without buffering the payload, and the timed GET hashes the received bytes. `ops_per_second` is sample count divided by the summed request durations, not total workflow throughput or load at saturation. `mib_per_second` uses the transferred payload size and those same durations for streaming PUT and GET; it is `null` for other operations. Latencies are nearest-rank p50, p95 and p99 in milliseconds. A small sample set makes tail percentiles discrete: with ten samples the p95 and p99 are both the maximum.

The defaults are five warmups per workload, 100 measured passes for small requests, and ten measured 32 MiB streaming PUT/GET pairs. Set `--warmup`, `--iterations`, `--stream-iterations`, or `--stream-mib` to change them. `--quick` defaults to one warmup, two measured small-workload passes, and one measured 2 MiB streaming pair. CI runs `--quick` against the real binary on Linux, macOS, and Windows to check behavior and unit conversions, not to compare performance across shared runners.

## Peak memory and the JSON report

`peak_rss_kib` is the kernel high-water mark for the emulator process in each mode, not a sampled approximation or a per-operation allocation estimate. It includes startup, warmup, the large transfer, resets and checkpoint cycles. Linux and macOS use the reaped child's `ru_maxrss` (converted from bytes on macOS), including shutdown. Windows reads `PeakWorkingSetSize` after the workloads, before closing stdin. A peak cannot show whether memory grows with each restore; the extent checks measure files, not memory. These counters do not measure total OS page cache or Python memory. Reported values are comparable only on the same platform.

The persistent peak limit defaults to 128 MiB. In-memory peak defaults to 128 MiB plus four times the streaming payload: that mode intentionally retains payload bytes. Override the bounds with `--max-persistent-rss-mib` and `--max-in-memory-rss-mib`. The storage quota is separate and is the larger of 64 MiB or three times the payload. For a stronger persistent-streaming check, run e.g. `--stream-mib 128 --stream-iterations 1 --warmup 1` with the same persistent cap. An absolute cap detects excessive memory for the chosen workload; it does not prove memory scales independently of size.

Report schema version `3` adds `admin.checkpoint_restore` (22 operations instead of 21) and enables the checkpoint request gate in both modes. The comparator refuses schema `1` and `2`: rerun both binaries with the same runner and checkpoint support rather than relabel an old baseline.

The report includes `commit_sha`, `azuifer_version`, `binary_sha256`, the `platform` and `parameters` used, and `modes.persistent` and `modes.in_memory`. Each mode holds `peak_rss_kib` and keyed `operations` with `samples`, throughput, and `latency_ms`. Commit and binary hash identify the inputs, but they do not prove that the declared source built the binary.
