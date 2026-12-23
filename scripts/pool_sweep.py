"""Throwaway: how many blocking threads, with and without flushes taking turns.

label=binary@threads ...; every label gets a fresh server in each round.
"""
from contextlib import closing
import os
from pathlib import Path
import re
from statistics import median
import sys
from tempfile import TemporaryDirectory
import threading
import time

import benchmark as bench

w = bench.workload
CPUS = os.environ.get("SERVER_CPUS")
if CPUS:  # Only the server is limited, as in a small container.
    import subprocess
    real = subprocess.Popen

    class Popen(real):
        def __init__(self, command, *args, **options):
            super().__init__(["taskset", "-c", CPUS, *command], *args, **options)
    bench.subprocess.Popen = Popen


def memory(process):
    if sys.platform == "win32":
        return bench.windows_peak_kib(process.pid) / 1024
    text = Path(f"/proc/{process.pid}/status").read_text()
    return int(re.search(r"VmHWM:\s+(\d+)", text)[1]) / 1024


def client(ports, key, size=8 * w.MIB):
    return closing(w.Workloads(ports, key, size))


def quantile(values, share):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * share))]


def beside_uploads(ports, key, count, seconds=4):
    result = {}
    with client(ports, key) as small:
        small.setup()
        stop = threading.Event()
        uploaded = [0] * count

        def upload(i):
            with client(ports, key, 128 * w.MIB) as other:
                while not stop.is_set():
                    other.call("blob", "PUT", f"/stream/data{i}", 201, headers=w.BLOB_TYPE, stream=True)
                    uploaded[i] += 128

        threads = [threading.Thread(target=upload, args=(i,)) for i in range(count)]
        for thread in threads:
            thread.start()
        time.sleep(0.3)
        small.measuring = True
        started = time.monotonic()
        while time.monotonic() < started + seconds:
            small.queue()
            small.call("blob", "PUT", "/small/data", 201, op="put_small", headers=w.BLOB_TYPE, body=w.SMALL_BLOB)
            small.call("blob", "GET", "/small/data", 200, op="get_small")
        stop.set()
        for thread in threads:
            thread.join()
        result["the uploads, MiB/s"] = sum(uploaded) / (time.monotonic() - started + 0.3)
        for op in ("queue.dequeue", "blob.put_small", "blob.get_small"):
            values = [ns / 1e6 for ns in small.samples[op]]
            result[f"{op} p50, ms"] = quantile(values, .5)
            result[f"{op} p99, ms"] = quantile(values, .99)
    return result


def parallel(ports, key, count, seconds=2.5):
    body = bytes(w.BLOCK[:65536])
    counts = {}

    def run(action):
        done = [0] * count
        barrier = threading.Barrier(count + 1)
        failed = []

        def worker(i):
            try:
                with client(ports, key) as one:
                    barrier.wait()
                    end = time.monotonic() + seconds
                    while time.monotonic() < end:
                        action(one, i, done[i])
                        done[i] += 1
            except Exception as error:
                failed.append(error)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
        for thread in threads:
            thread.start()
        barrier.wait()
        started = time.monotonic()
        for thread in threads:
            thread.join()
        if failed:
            raise failed[0]
        return sum(done) / (time.monotonic() - started)

    counts["uploads/s"] = run(lambda one, i, n: one.call(
        "blob", "PUT", f"/small/p{i}", 201, headers=w.BLOB_TYPE, body=body))
    counts["blocks/s"] = run(lambda one, i, n: one.call(
        "blob", "PUT", f"/small/b{i}?comp=block&blockid={n % 90 + 10}AA", 201, body=body))
    counts["downloads/s"] = run(lambda one, i, n: one.call("blob", "GET", f"/small/p{i}", 200))
    return counts


def main(rounds, *pairs):
    specs = []
    for pair in pairs:
        label, _, rest = pair.partition("=")
        path, _, size = rest.partition("@")
        specs.append((label, Path(path).resolve(), size))
    found = {label: {} for label, _, _ in specs}
    for i in range(int(rounds)):
        turn = i % len(specs)
        order = specs[turn:] + specs[:turn]
        for label, binary, size in (order[::-1] if i % 2 else order):
            os.environ["POOL"] = size
            values = {}
            for name in ("1 upload", "4 uploads", "8 uploads", 1, 8, 32):
                with TemporaryDirectory(dir=Path.cwd()) as folder:
                    key = os.urandom(32)
                    with bench.server(binary, "persistent", Path(folder), key, 1024) as (process, ports):
                        if isinstance(name, str):
                            values["memory at the start, MiB"] = memory(process)
                            result = beside_uploads(ports, key, int(name[0]))
                        else:
                            with client(ports, key) as one:
                                one.setup()
                            result = parallel(ports, key, name)
                            result["peak memory, MiB"] = memory(process)
                for op, value in result.items():
                    values[f"{name} clients: {op}" if isinstance(name, int) else f"beside {name}: {op}"] = value
            for op, value in values.items():
                found[label].setdefault(op, []).append(value)
    labels = [label for label, _, _ in specs]
    print("TABLE|" + "|".join(["measure", *labels]))
    for op in found[labels[0]]:
        cells = [f"{median(found[label][op]):.1f} ({min(found[label][op]):.1f}-{max(found[label][op]):.1f})"
                 for label in labels]
        print("TABLE|" + "|".join([op, *cells]), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
