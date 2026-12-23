# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Compare two Azuifer binaries with eight clients at once, by the size of the blobs.

One client at a time hides what requests do to each other: on Windows, flushes that overlap and
answers larger than the receive window of a connection.
"""

import argparse
import os
from pathlib import Path
from statistics import mean
import sys
import tempfile

if __package__:
    from . import benchmark, benchmark_workloads as workload
else:
    import benchmark
    import benchmark_workloads as workload

CLIENTS = 8
SIZES_KIB = (32, 64, 65, 256)
OPERATIONS = ("put", "get")


def measure(binary, mode, waves):
    """Requests per second of each operation and size, from a fresh server."""
    rates = {}
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as folder:
        key = os.urandom(32)
        # Every upload gets a name of its own, and all of them stay.
        room = 2 * CLIENTS * (waves + 5) * sum(SIZES_KIB) // 1024 + 64
        with benchmark.server(binary, mode, Path(folder), key, room) as (_, ports):
            client = workload.Workloads(ports, key, workload.MIB)
            workers = workload.ParallelWorkloads(client, ports, key, CLIENTS)
            try:
                for size in SIZES_KIB:
                    body = os.urandom(size * 1024)
                    for operation in OPERATIONS:
                        rates[operation, size] = wave_rate(workers, operation, size, body, waves)
            finally:
                workers.close()
                client.close()
    return rates


def wave_rate(workers, operation, size, body, waves):
    label = f"blob.{operation}_mixed_parallel"
    workers.wall_ns[label] = 0
    for number in range(-5, waves):
        workers.client.measuring = number >= 0

        def request(index, client):
            path = f"/parallel-{index % 2}/size-{size}-{number if operation == 'put' else 0}-{index}"
            if operation == "put":
                client.call("blob", "PUT", path, 201, op="put_mixed_parallel",
                            headers=workload.BLOB_TYPE, body=body)
            else:
                answer = client.call("blob", "GET", path, 200, op="get_mixed_parallel", limit=len(body))
                workload.require(answer == body, "a parallel download returned other bytes")

        workers.wave((label,), request)
    return waves * CLIENTS * 1_000_000_000 / workers.wall_ns[label]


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
    parser.add_argument("--waves", type=int, default=60, help="measured requests per client, size and round")
    parser.add_argument("--tolerance-pct", type=benchmark.percentage, default=15)
    args = parser.parse_args()
    binaries = args.baseline.resolve(), args.candidate.resolve()
    slower = False
    print("| Eight clients | Baseline | Candidate | Change |\n| --- | ---: | ---: | ---: |")
    for mode in benchmark.MODES:
        rounds = []
        for number in range(args.rounds):
            order = (0, 1) if number % 2 == 0 else (1, 0)
            pair = {side: measure(binaries[side], mode, args.waves) for side in order}
            rounds.append((pair[0], pair[1]))
        for operation, size, old, new, change, fails in compare(rounds, args.tolerance_pct):
            slower |= fails
            print(f"| {mode} {operation} {size} KiB | {old:,.0f}/s | {new:,.0f}/s | "
                  f"{change:+.1f}%{' **slower**' if fails else ''} |", flush=True)
    return int(slower)


if __name__ == "__main__":
    sys.exit(main())
