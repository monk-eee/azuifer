# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Compare two Azuifer binaries with eight clients at once, by the size of the blobs.

One client at a time hides what requests do to each other, such as disk flushes that overlap.
"""

import argparse
import multiprocessing
import os
from pathlib import Path
import queue
from statistics import mean
import sys
import tempfile
import threading
import time

if __package__:
    from . import benchmark, benchmark_workloads as workload
else:
    import benchmark
    import benchmark_workloads as workload

CLIENTS = 8
SIZES_KIB = (32, 64, 65, 256)
NAMES = 8


def measure(binary, mode, uploads, threads):
    """Requests per second of each operation and size, from a fresh server."""
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
        key = os.urandom(32)
        room = 2 * CLIENTS * (NAMES + 1) * sum(SIZES_KIB) // 1024 + 64
        with benchmark.server(binary, mode, Path(folder), key, room) as (_, ports):
            client = workload.Workloads(ports, key, workload.MIB)
            try:
                client.call("blob", "PUT", "/parallel?restype=container", 201)
            finally:
                client.close()
            return {
                (operation, size): together(ports, key, operation, size, count, threads)
                for size in SIZES_KIB for operation, count in (("put", uploads), ("get", 10 * uploads))
            }


def together(ports, key, operation, size, count, threads):
    """Processes measure Azuifer. Threads also wait for each other, as they do in a Python program."""
    run, gates, queues = ((threading.Thread, threading, queue) if threads
                          else (multiprocessing.Process, multiprocessing, multiprocessing))
    gate, results = gates.Barrier(CLIENTS), queues.Queue()
    clients = [run(target=one_client, args=(index, ports, key, operation, size, count, gate, results), daemon=True)
               for index in range(CLIENTS)]
    for client in clients:
        client.start()
    try:
        spans = [results.get(timeout=300) for _ in clients]
    finally:
        for client in clients:
            client.join(10)
    for span in spans:
        workload.require(not isinstance(span, str), span)
    return CLIENTS * count / (max(end for _, end in spans) - min(start for start, _ in spans))


def one_client(index, ports, key, operation, size, count, gate, results):
    try:
        client = workload.Workloads(ports, key, workload.MIB)
        body = os.urandom(size * 1024)

        def put(name):
            client.call("blob", "PUT", f"/parallel/{size}-{index}-{name}", 201,
                        headers=workload.BLOB_TYPE, body=body)

        put("read")
        gate.wait(60)
        start = time.time()
        for number in range(count):
            if operation == "put":
                put(number % NAMES)
            else:
                answer = client.call("blob", "GET", f"/parallel/{size}-{index}-read", 200, limit=len(body))
                workload.require(answer == body, "a parallel download returned other bytes")
        results.put((start, time.time()))
        client.close()
    except Exception as error:
        gate.abort()
        results.put(f"client {index}: {error!r}")


def compare(rounds, tolerance):
    """Rows of (operation, size, baseline, candidate, change in percent, slower), from pairs of rates."""
    rows = []
    for operation, size in rounds[0][0]:
        old, new = (mean(pair[side][operation, size] for pair in rounds) for side in (0, 1))
        change = 100 * (new / old - 1)
        rows.append((operation, size, old, new, change, change < -tolerance))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--candidate", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=6)
    parser.add_argument("--uploads", type=int, default=60,
                        help="uploads per client, size and round; ten times as many downloads")
    parser.add_argument("--threads", action="store_true",
                        help="run the clients as threads of one Python process")
    parser.add_argument("--tolerance-pct", type=benchmark.percentage, default=15)
    args = parser.parse_args()
    binaries = args.baseline.resolve(), args.candidate.resolve()
    slower = False
    print("| Eight clients | Baseline | Candidate | Change |\n| --- | ---: | ---: | ---: |")
    for mode in benchmark.MODES:
        rounds = []
        for number in range(args.rounds):
            order = (0, 1) if number % 2 == 0 else (1, 0)
            pair = {side: measure(binaries[side], mode, args.uploads, args.threads) for side in order}
            rounds.append((pair[0], pair[1]))
        for operation, size, old, new, change, fails in compare(rounds, args.tolerance_pct):
            slower |= fails
            print(f"| {mode} {operation} {size} KiB | {old:,.0f}/s | {new:,.0f}/s | "
                  f"{change:+.1f}%{' **slower**' if fails else ''} |", flush=True)
    return int(slower)


if __name__ == "__main__":
    sys.exit(main())
