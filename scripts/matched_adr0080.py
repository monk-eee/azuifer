"""Throwaway bench branch only. Use the same untraced release workloads for all refs."""

import csv
import hashlib
import json
import os
from pathlib import Path
import platform
from statistics import mean, median
import subprocess
import sys

import benchmark

RESULTS = Path("results")
ORDERS = ("ABC", "CBA", "BCA", "ACB", "CAB", "BAC")


def rounds(profile, system):
    # Each label appears twice in each position per cycle. Bound the extra 25 GiB/leg
    # tail study separately: the full large profile already measures every release.
    if profile == "tail":
        return ("BC", "CB", "CB", "BC")
    orders = ORDERS if profile == "stage" else tuple(s.replace("A", "P") for s in ORDERS)
    return orders * (2 if system == "Linux" else 1)


def measure(profile, label, commit, binary, output):
    common = ["--data-root", "disk"]
    if profile in ("stage", "tail"):
        size, commits = (65536, 512) if profile == "stage" else (8388608, 400)
        result = subprocess.check_output([
            sys.executable, "-B", "scripts/benchmark_commit_tail.py", str(binary), *common,
            "--commits", str(commits), "--block-bytes", str(size),
        ])
        output.write_bytes(result)
        report = json.loads(result)
        if (report["workers"], report["warmup"], report["block_bytes"],
                report["staging"]["samples"], report["commits"]["samples"]) != (
                8, 8, size, 8 * commits, commits):
            raise ValueError("unexpected focused workload")
        return report["sha256"], {"disk": {"operations": {
            "blob.put_block_parallel": report["staging"],
            "blob.commit_blocks_parallel": report["commits"],
        }}}

    size, warmup, waves, cap = (64, 5, 100, 768) if profile == "small" else (8192, 3, 20, 1536)
    cmd = [
        sys.executable, "-B", "scripts/benchmark.py", "--binary", str(binary), *common,
        "--commit", commit, "--output", str(output), "--parallel-workers", "8",
        "--parallel-block-kib", str(size), "--warmup", str(warmup), "--iterations", str(waves),
        "--stream-iterations", "10", "--stream-mib", "32", "--max-persistent-rss-mib", "256",
        "--max-in-memory-rss-mib", str(cap),
    ]
    result = subprocess.run(cmd, env=dict(os.environ, BENCH_SQLITE_MEMORY="0" if label == "C" else "1"))
    if result.returncode not in (0, 1) or not output.is_file():
        raise RuntimeError(f"invalid benchmark run: {label} {profile} ({result.returncode})")
    report = json.loads(output.read_bytes())
    benchmark.validate(report)
    if report["commit_sha"] != commit:
        raise ValueError("mismatched commit")
    return report["binary_sha256"], report["modes"]


def flatten(modes):
    for mode, data in modes.items():
        if "peak_rss_kib" in data:
            yield (mode, "server", "rss_kib"), data["peak_rss_kib"]
        for name, operation in data["operations"].items():
            yield (mode, name, "ops/s"), operation["ops_per_second"]
            for percentile, value in operation["latency_ms"].items():
                yield (mode, name, percentile + "_ms"), value


def summarize(profile, series):
    # Ratios of run-level means, not pooled percentiles. Include every row, not just
    # threshold breaches, so consistent sub-threshold losses are visible too.
    with (RESULTS / f"{profile}-summary.csv").open("w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(("control", "mode", "operation", "metric", "n", "control_mean", "control_min",
                         "control_max", "candidate_mean", "candidate_min", "candidate_max",
                         "change_pct", "paired_min_pct", "paired_median_pct", "paired_max_pct",
                         "slower_rounds", "over_tolerance"))
        for label in sorted(series.keys() - {"C"}):
            for key in sorted(series["C"]):
                base, candidate = series[label][key], series["C"][key]
                changes = [100 * (y / x - 1) for x, y in zip(base, candidate, strict=True)]
                change = 100 * (mean(candidate) / mean(base) - 1)
                throughput = key[-1] == "ops/s"
                slower = sum(delta < 0 if throughput else delta > 0 for delta in changes)
                breach = change < -10 if throughput else change > 15
                row = (label, *key, len(base), mean(base), min(base), max(base), mean(candidate),
                       min(candidate), max(candidate), change, min(changes), median(changes), max(changes),
                       slower, breach)
                writer.writerow(row)
                if breach or slower >= len(base) - 1 or profile in ("stage", "tail"):
                    print("COMPARE", profile, *row, flush=True)


def main(profile):
    refs = dict(line.split() for line in (RESULTS / "commits.txt").read_text().splitlines())
    binaries = {k: Path(k) / ("azuifer.exe" if os.name == "nt" else "azuifer") for k in refs}
    hashes = {k: hashlib.sha256(binary.read_bytes()).hexdigest() for k, binary in binaries.items()}
    if len(set(hashes.values())) != len(refs):
        raise ValueError("expected distinct release binaries")
    print(platform.platform(), platform.processor(), os.cpu_count(), refs, hashes, flush=True)
    Path("disk").mkdir(exist_ok=True)
    series = {}
    caps = []
    settings = None
    for i, order in enumerate(rounds(profile, platform.system()), 1):
        for label in order:
            output = RESULTS / f"{profile}-{i:02d}-{label}.json"
            print("LEG", profile, i, label, flush=True)
            digest, modes = measure(profile, label, refs[label], binaries[label], output)
            if digest != hashes[label]:
                raise ValueError("wrong binary")
            if profile in ("small", "large"):
                report = json.loads(output.read_bytes())
                current = report["parameters"], report["platform"]
                if settings is not None and current != settings:
                    raise ValueError("unmatched settings or host")
                settings = current
                if benchmark.rss_failures(report):
                    caps.append(output.name)
            for key, value in flatten(modes):
                series.setdefault(label, {}).setdefault(key, []).append(value)
    summarize(profile, series)
    if caps:
        raise ValueError(f"absolute RSS cap exceeded: {caps}")


if __name__ == "__main__":
    main(sys.argv[1])
