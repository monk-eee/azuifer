"""Time repeated disk block-list replacements. Profile separately from untraced ABBA runs."""

import argparse
from collections import defaultdict
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import tempfile

if __package__:
    from . import benchmark as bench
else:
    import benchmark as bench

w = bench.workload


def retired_extents(content, workers):
    # One permanent worker blob and one current manifest slice per worker.
    remaining = sum(path.name.startswith("extent-") for path in content.iterdir()) - 2 * workers
    w.require(remaining >= 0, "missing live extents before the next staging wave")
    return remaining


def stages(lines, commit_ns, warmup, workers):
    samples = defaultdict(list)
    wait = None
    for line in lines:
        event = json.loads(line)
        if event.get("target") != "azuifer_blob::commit_tail":
            continue
        fields = event["fields"]
        stage, ns = fields["stage"], fields["elapsed_ns"]
        w.require(type(ns) is int and ns >= 0, f"{stage}: invalid duration")
        if stage == "writer_wait":
            wait = ns
        else:
            samples[stage].append(ns)
            if stage in ("stage_commit", "list_metadata"):
                w.require(wait is not None, f"missing writer acquisition for {stage}")
                samples[stage + "_wait"].append(wait)
                wait = None
    commits = len(commit_ns)
    result = {}
    tail_rank = (commits * 99 + 99) // 100
    tail = sorted(range(commits), key=commit_ns.__getitem__)[tail_rank - 1:]
    residual = list(commit_ns)
    for stage in ("upload_sync", "upload_rename", "stage_commit", "stage_commit_wait",
                  "list_metadata", "list_metadata_wait", "list_commit", "list_unlink"):
        staging = not stage.startswith("list_")
        count = commits * (workers if staging else 1)
        expected = (commits + warmup) * (workers if staging else 1)
        if stage.startswith("upload_"):
            expected += workers  # Initial worker blobs in ParallelWorkloads.
        values = samples[stage]
        w.require(len(values) == expected, f"{stage}: expected {expected} samples, got {len(values)}")
        measured = sorted(values[-count:])
        result[stage] = {f"p{p}_ms": bench.percentile(measured, p) / 1e6 for p in bench.PERCENTILES}
        if not staging:
            ordered = values[-count:]
            result[stage]["http_tail_mean_ms"] = sum(ordered[i] for i in tail) / (len(tail) * 1e6)
            residual = [r - n for r, n in zip(residual, ordered, strict=True)]
    w.require(min(residual) >= 0, "stage intervals exceed the matching HTTP request")
    result["http_tail"] = dict(samples=len(tail), mean_ms=sum(commit_ns[i] for i in tail) / (len(tail) * 1e6),
                               residual_mean_ms=sum(residual[i] for i in tail) / (len(tail) * 1e6))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--block-bytes", type=int, required=True)
    parser.add_argument("--commits", type=int, default=512)
    diagnostic = parser.add_mutually_exclusive_group()
    diagnostic.add_argument("--profile", action="store_true")
    diagnostic.add_argument("--probe-retirement", action="store_true",
                            help="count leftover retired files after readback, before the next wave")
    args = parser.parse_args()
    w.require(args.commits >= 100 and args.block_bytes >= 2, "need >=100 commits and >=2 bytes/block")
    binary = args.binary.resolve(strict=True)
    with binary.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    workers, warmup = 8, 8
    with tempfile.TemporaryDirectory(dir=args.data_root) as tmp:
        root = Path(tmp).resolve()
        key = os.urandom(32)
        log = root / "stages.jsonl" if args.profile else None
        with bench.server(binary, "persistent", root, key, 256, stage_log=log) as (_, ports):
            with closing(w.Workloads(ports, key, len(w.BLOCK))) as client, closing(
                w.ParallelWorkloads(client, ports, key, workers, args.block_bytes)
            ) as parallel:
                leftovers = []
                for i in range(warmup + args.commits):
                    client.measuring = i >= warmup
                    if args.probe_retirement and client.measuring:
                        leftovers.append(retired_extents(root / "data" / "content", workers))
                    parallel.commit_wave()
                stage = "blob.put_block_parallel"
                staging = bench.summarize(client.samples[stage], elapsed_ns=parallel.wall_ns[stage])
                commit_ns = client.samples["blob.commit_blocks_parallel"]
                commits = bench.summarize(commit_ns)
        result = dict(sha256=digest, commits=commits, staging=staging, block_bytes=args.block_bytes,
                      workers=workers, warmup=warmup)
        if args.probe_retirement:
            result["retirement_probe"] = dict(waves=len(leftovers), nonempty=sum(n > 0 for n in leftovers),
                                              max_remaining=max(leftovers))
        if log is not None:
            with log.open(encoding="utf-8") as lines:
                result["stages"] = stages(lines, commit_ns, warmup, workers)
        print(json.dumps(result))


if __name__ == "__main__":
    main()
