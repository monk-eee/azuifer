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


def machine():
    if sys.platform == "win32":
        import ctypes
        idle, kernel, user = (ctypes.c_ulonglong() for _ in range(3))
        ctypes.windll.kernel32.GetSystemTimes(*map(ctypes.byref, (idle, kernel, user)))
        return [idle.value, kernel.value + user.value, 0, 0]
    cpu = [int(n) for n in Path("/proc/stat").read_text().split("\n")[0].split()[1:9]]
    busy = sum(int(line.split()[12]) for line in Path("/proc/diskstats").read_text().splitlines()
               if re.search(r" (sd[a-z]|nvme\dn\d) ", line))
    return [cpu[3] + cpu[4], sum(cpu), busy, time.monotonic() * 1000]


def usage(before, after):
    idle, total, busy, wall = (b - a for a, b in zip(before, after))
    result = {"machine: CPU busy, %": 100 * (1 - idle / total)}
    if wall:
        result["machine: disks busy, %"] = 100 * busy / wall
    return result


def threads_of(process):
    if sys.platform == "win32":
        import subprocess as sp
        return int(sp.run(["powershell", "-NoProfile", "-Command", f"(Get-Process -Id {process.pid}).Threads.Count"],
                          capture_output=True, text=True, check=True).stdout)
    return int(re.search(r"Threads:\s+(\d+)", Path(f"/proc/{process.pid}/status").read_text())[1])


def quantile(values, share):
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * share))]


def beside_uploads(ports, key, count, blocks=False, writers=1, readers=0, kind='blob', seconds=4):
    result = {}
    with client(ports, key) as small:
        small.setup()
        stop = threading.Event()
        uploaded = [0] * count
        block = bytes(4 * w.MIB)
        written = [0] * (writers - 1)

        queries = [0] * readers
        if readers:
            for row in range(300):
                small.call("table", "POST", "/Benchmark", 204, headers=w.TABLE_JSON,
                           body=b'{"PartitionKey":"q","RowKey":"%d","Value":"%s"}' % (row, b"x" * 200))

        def write(i):
            with client(ports, key) as other:
                if kind == "file":
                    other.call("file", "PUT", f"/share/w{i}", 201,
                               headers={"x-ms-type": "file", "x-ms-content-length": "4096"})
                while not stop.is_set():
                    if kind == "table":
                        body = b'{"PartitionKey":"w%d","RowKey":"%d","Value":"x"}' % (i, written[i])
                        other.call("table", "POST", "/Benchmark", 204, headers=w.TABLE_JSON, body=body)
                    elif kind == "file":
                        other.call("file", "PUT", f"/share/w{i}?comp=range", 201, body=bytes(4096),
                                   headers={"x-ms-range": "bytes=0-4095", "x-ms-write": "update"})
                    else:
                        other.call("blob", "PUT", f"/small/w{i}", 201, headers=w.BLOB_TYPE, body=w.SMALL_BLOB)
                    written[i] += 1


        def upload(i):
            with client(ports, key, 128 * w.MIB) as other:
                while not stop.is_set():
                    if blocks:
                        n = uploaded[i] // 4 % 90 + 10
                        other.call("blob", "PUT", f"/stream/data{i}?comp=block&blockid={n}AA", 201, body=block)
                        uploaded[i] += 4
                        continue
                    other.call("blob", "PUT", f"/stream/data{i}", 201, headers=w.BLOB_TYPE, stream=True)
                    uploaded[i] += 128

        threads = [threading.Thread(target=upload, args=(i,)) for i in range(count)]
        threads += [threading.Thread(target=write, args=(i,)) for i in range(writers - 1)]
        import json as js, subprocess as sp
        apart = [sp.Popen([sys.executable, "-B", __file__, "--reader", js.dumps(ports), key.hex(), str(seconds)],
                          stdout=sp.PIPE, text=True) for _ in range(readers)]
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
        result["rounds of small requests/s"] = len(small.samples["blob.put_small"]) / seconds
        if readers:
            result["table queries/s"] = sum(int(one.communicate()[0]) for one in apart) / seconds
        if written:
            result[f"the others' {kind} writes/s"] = sum(written) / seconds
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
        path, size, *settings = rest.split("@")
        specs.append((label, Path(path).resolve(), size, settings))
    found = {label: {} for label, *_ in specs}
    for i in range(int(rounds)):
        turn = i % len(specs)
        order = specs[turn:] + specs[:turn]
        for label, binary, size, settings in (order[::-1] if i % 2 else order):
            os.environ["POOL"] = size
            probe = Path("probe.txt").resolve()
            os.environ.update({"STEP": "", "ROW": "", "AHEAD": "", "APART": "", "PROBE_OUT": str(probe)})
            os.environ.update(setting.split("=") for setting in settings)
            values = {}
            for name in ("4 uploads and 7 small writers", "4 uploads and 7 table writers", "4 uploads and 7 file writers", 8, 256):
                with TemporaryDirectory(dir=Path.cwd()) as folder:
                    key = os.urandom(32)
                    with bench.server(binary, "persistent", Path(folder), key, 1024) as (process, ports):
                        if isinstance(name, str):
                            values["memory at the start, MiB"] = memory(process)
                            result = beside_uploads(ports, key, int(name[0]), "block" in name, 8 if "writers" in name else 1, 6 if "readers" in name else 0,
                                                    name.split()[4] if name.split()[4:5] in (["table"], ["file"]) else "blob")
                        else:
                            with client(ports, key) as one:
                                one.setup()
                            result = parallel(ports, key, name)
                            result["peak memory, MiB"] = memory(process)
                            result["threads at the end"] = threads_of(process)
                for op, value in result.items():
                    values[f"{name} clients: {op}" if isinstance(name, int) else f"beside {name}: {op}"] = value
            for op, value in values.items():
                found[label].setdefault(op, []).append(value)
    labels = [label for label, *_ in specs]
    print("TABLE|" + "|".join(["measure", *labels]))
    for op in dict.fromkeys(op for label in labels for op in found[label]):
        cells = [f"{median(found[label][op]):.1f} ({min(found[label][op]):.1f}-{max(found[label][op]):.1f})" if op in found[label] else "-"
                 for label in labels]
        print("TABLE|" + "|".join([op, *cells]), flush=True)


def reader(ports, key, seconds):
    import json as js
    done = 0
    with client(js.loads(ports), bytes.fromhex(key)) as one:
        end = time.monotonic() + float(seconds)
        while time.monotonic() < end:
            one.call("table", "GET", "/Benchmark()?%24filter=PartitionKey%20eq%20'q'", 200, headers=w.TABLE_JSON)
            done += 1
    print(done)


if __name__ == "__main__":
    if sys.argv[1] == "--reader":
        reader(*sys.argv[2:])
    else:
        main(*sys.argv[1:])
