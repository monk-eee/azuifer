"""Throwaway: every server runs at once and takes short turns, so that the machine's mood is shared.

label=binary[@switch,switch] ...; the first label is the base.
"""
from contextlib import ExitStack, closing
import ctypes
import os
from pathlib import Path
import re
from statistics import mean, median
import sys
from tempfile import TemporaryDirectory
import time

import benchmark as bench

w = bench.workload
TURN = 15
OPS = ("queue.enqueue", "queue.dequeue", "queue.delete", "table.insert", "table.query", "table.batch",
       "blob.put_small", "blob.get_small", "blob.list", "file.create", "file.put_range", "file.get_range",
       "file.list")


def cpu_seconds(process):
    if sys.platform == "win32":
        times = [ctypes.c_ulonglong() for _ in range(4)]
        assert ctypes.windll.kernel32.GetProcessTimes(int(process._handle), *map(ctypes.byref, times))
        return (times[2].value + times[3].value) / 1e7
    fields = Path(f"/proc/{process.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def switches(process):
    if sys.platform == "win32":
        return 0
    total = 0
    for task in Path(f"/proc/{process.pid}/task").iterdir():
        try:
            total += sum(map(int, re.findall(r"ctxt_switches:\s+(\d+)", (task / "status").read_text())))
        except OSError:
            pass
    return total


def blob(client):
    client.call("blob", "PUT", "/small/data", 201, op="put_small", headers=w.BLOB_TYPE, body=w.SMALL_BLOB)
    client.call("blob", "GET", "/small/data", 200, op="get_small")
    client.call("blob", "GET", "/small?restype=container&comp=list", 200, op="list")


def turn(client):
    for _ in range(TURN):
        client.queue()
        client.table()
        blob(client)
        client.file()


def compare(mode, specs, rounds):
    with TemporaryDirectory(dir=Path.cwd()) as folder, ExitStack() as stack:
        running = {}
        for label, binary, skip in specs:
            root = Path(folder, label)
            root.mkdir()
            os.environ["CAUSE_SKIP"] = skip
            key = os.urandom(32)
            process, ports = stack.enter_context(bench.server(binary, mode, root, key, 256))
            client = stack.enter_context(closing(w.Workloads(ports, key, 32 * w.MIB)))
            client.setup()
            turn(client)
            client.measuring = True
            running[label] = (client, process)
        labels = list(running)
        times = {label: {op: [] for op in OPS} for label in labels}
        used = {label: [0.0, 0] for label in labels}
        for i in range(rounds):
            order = labels[i % len(labels):] + labels[:i % len(labels)]
            for label in (order[::-1] if i // len(labels) % 2 else order):
                client, process = running[label]
                before = cpu_seconds(process), switches(process)
                turn(client)
                used[label][0] += cpu_seconds(process) - before[0]
                used[label][1] += switches(process) - before[1]
                for op in OPS:
                    times[label][op].append(mean(client.samples[op]) / 1000)
                    client.samples[op].clear()
        requests = rounds * TURN * 17
        base = labels[0]
        print("TABLE", mode, "operation", f"{base} us", *labels[1:], sep="|")
        for op in OPS:
            cells = [f"{median(times[base][op]):.0f}"]
            for label in labels[1:]:
                pairs = list(zip(times[base][op], times[label][op], strict=True))
                cells.append(f"{100 * (median(b / a for a, b in pairs) - 1):+.1f}"
                             f" ({sum(b > a for a, b in pairs)}/{rounds})")
            print("TABLE", mode, op, *cells, sep="|", flush=True)
        for index, name in enumerate(("CPU us per request", "context switches per request")):
            scale = 1e6 if index == 0 else 1
            print("TABLE", mode, name, *(f"{scale * used[label][index] / requests:.2f}" for label in labels),
                  sep="|", flush=True)


def main(rounds, *pairs):
    specs = []
    for pair in pairs:
        label, _, rest = pair.partition("=")
        path, _, skip = rest.partition("@")
        specs.append((label, Path(path).resolve(), skip))
    for mode in ("in_memory", "persistent"):
        compare(mode, specs, int(rounds))


if __name__ == "__main__":
    main(*sys.argv[1:])
