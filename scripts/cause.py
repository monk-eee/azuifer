"""Throwaway: which commit costs what. Labels run in rotated order, each on a fresh server."""
from contextlib import closing
import itertools
import json
import os
from pathlib import Path
from statistics import mean
import sys
from tempfile import TemporaryDirectory

import benchmark as bench

w = bench.workload
os.environ["BENCH_SQLITE_MEMORY"] = "1"


def peak(process):
    if sys.platform == "win32":
        return bench.windows_peak_kib(process.pid)
    text = Path(f"/proc/{process.pid}/status").read_text()
    return int(next(l for l in text.splitlines() if l.startswith("VmHWM")).split()[1])


def rate(client, name, wall=None):
    return bench.summarize(client.samples[name], elapsed_ns=wall)["ops_per_second"]


def stage(client, ports, key, process, mode):
    if mode == "in_memory":
        client.call("dfs", "PUT", "/lake?resource=filesystem", 201)
        for i in range(20 + 300):
            client.measuring = i >= 20
            client.dfs()
        return {f"dfs.{op}": rate(client, f"dfs.{op}") for op in ("create", "append", "flush", "rename_directory")}
    name = "blob.put_block_parallel"
    with closing(w.ParallelWorkloads(client, ports, key, 8, 65536)) as workers:
        for i in range(16 + 320):
            client.measuring = i >= 16
            workers.commit_wave()
        return {name: rate(client, name, workers.wall_ns[name]),
                "blob.commit_blocks_parallel": rate(client, "blob.commit_blocks_parallel")}


def small(client, ports, key, process, mode):
    client.setup()
    result = {"rss_start": peak(process)}
    with closing(w.ParallelWorkloads(client, ports, key, 8, 65536)) as workers:
        for i in range(10 + 120):
            client.measuring = i >= 10
            for service in w.SERVICES:
                getattr(client, service)()
        result["rss_small"] = peak(process)
        for i in range(5 + 60):
            client.measuring = i >= 5
            workers.run()
        result["rss_parallel"] = peak(process)
        client.measuring = False
        for _ in range(4):
            client.stream()
        result["rss_stream"] = peak(process)
        for name, samples in client.samples.items():
            if samples:
                result[name] = rate(client, name, workers.wall_ns.get(name))
    return result


def main(profile, *pairs):
    binaries = {label: Path(path).resolve() for label, path in (pair.split("=", 1) for pair in pairs)}
    labels = list(binaries)
    series = {}
    rounds = 6
    for i in range(rounds):
        order = labels[i % len(labels):] + labels[:i % len(labels)]
        if i % 2:
            order.reverse()
        for label, mode in itertools.product(order, ("persistent", "in_memory")):
            with TemporaryDirectory(dir=Path.cwd()) as folder:
                key = os.urandom(32)
                with bench.server(binaries[label], mode, Path(folder), key, 256) as (process, ports):
                    with closing(w.Workloads(ports, key, 32 * w.MIB)) as client:
                        values = globals()[profile](client, ports, key, process, mode)
            print(json.dumps(dict(round=i, label=label, mode=mode, values=values)), flush=True)
            for name, value in values.items():
                series.setdefault((mode, name), {}).setdefault(label, []).append(value)
    base = labels[0]
    print("TABLE", "mode", "operation", base, *(f"{l} %(lower rounds)" for l in labels[1:]), sep="|")
    for (mode, name), values in sorted(series.items()):
        cells = [f"{mean(values[base]):.1f}"]
        for label in labels[1:]:
            change = 100 * (mean(values[label]) / mean(values[base]) - 1)
            lower = sum(new < old for old, new in zip(values[base], values[label], strict=True))
            cells.append(f"{change:+.1f} ({lower}/{rounds})")
        print("TABLE", mode, name, *cells, sep="|", flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
