"""Throwaway: what one blocking thread at the start costs. label=binary[@threads] ..."""
from contextlib import closing
import os
from pathlib import Path
from statistics import median
import sys
from tempfile import TemporaryDirectory
import threading
import time

import benchmark as bench

w = bench.workload


def threads(process):
    status = Path(f"/proc/{process.pid}/task")
    if not status.exists():
        return 0
    return sum("blocking" in (task / "comm").read_text() or "blockin" in (task / "comm").read_text()
               for task in status.iterdir())


def small(client):
    client.queue()
    client.call("blob", "PUT", "/small/data", 201, op="put_small", headers=w.BLOB_TYPE, body=w.SMALL_BLOB)
    client.call("blob", "GET", "/small/data", 200, op="get_small")


def neighbour(ports, key, process, uploads):
    """Small requests while other clients upload."""
    with closing(w.Workloads(ports, key, 128 * w.MIB)) as client:
        client.setup()
        stop = threading.Event()

        def upload(index):
            with closing(w.Workloads(ports, key, 128 * w.MIB)) as other:
                while not stop.is_set():
                    other.call("blob", "PUT", f"/stream/data{index}", 201, headers=w.BLOB_TYPE, stream=True)

        others = [threading.Thread(target=upload, args=(i,)) for i in range(uploads)]
        for thread in others:
            thread.start()
        time.sleep(0.3)
        client.measuring = True
        end = time.monotonic() + 5
        while time.monotonic() < end:
            small(client)
        count = threads(process)
        stop.set()
        for thread in others:
            thread.join()
        return {op: [ns / 1e6 for ns in client.samples[op]] for op in
                ("queue.enqueue", "queue.dequeue", "blob.put_small", "blob.get_small")}, count


def parallel(ports, key, process, workers):
    with closing(w.Workloads(ports, key, 8 * w.MIB)) as client:
        client.setup()
        with closing(w.ParallelWorkloads(client, ports, key, workers, 65536)) as pool:
            client.measuring = True
            for _ in range(40):
                pool.run()
            return {op: len(client.samples[op]) / (ns / 1e9) for op, ns in pool.wall_ns.items()
                    if client.samples[op]}, threads(process)


def main(rounds, *pairs):
    specs = []
    for pair in pairs:
        label, _, rest = pair.partition("=")
        path, _, size = rest.partition("@")
        specs.append((label, Path(path).resolve(), size or "0"))
    tests = [("1 upload", neighbour, 1), ("3 uploads", neighbour, 3),
             ("8 clients", parallel, 8), ("32 clients", parallel, 32)]
    for name, test, argument in tests:
        found = {label: ([], []) for label, _, _ in specs}
        for i in range(int(rounds)):
            for label, binary, size in specs[i % len(specs):] + specs[:i % len(specs)]:
                os.environ["POOL"] = size
                with TemporaryDirectory(dir=Path.cwd()) as folder:
                    key = os.urandom(32)
                    with bench.server(binary, "persistent", Path(folder), key, 1024) as (process, ports):
                        values, count = test(ports, key, process, argument)
                found[label][0].append(values)
                found[label][1].append(count)
        for op in found[specs[0][0]][0][0]:
            for label, _, _ in specs:
                runs, counts = found[label]
                if test is neighbour:
                    tail = [sorted(run[op]) for run in runs]
                    text = "  ".join(f"{q}: {median(t[min(len(t) - 1, int(len(t) * p))] for t in tail):8.2f}"
                                     for q, p in (("p50", .5), ("p95", .95), ("p99", .99), ("max", 1)))
                    text += f" ms  n {median(len(t) for t in tail):.0f}"
                else:
                    text = f"{median(run[op] for run in runs):9.0f} per second"
                print(f"TABLE|{name}|{op}|{label}|{text}|{median(counts):.0f} blocking threads", flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
