"""Throwaway: 256 clients that stage 64 KiB blocks, v0.6.0 and the new build in pairs, second by second."""
import os, sys, threading, time
from pathlib import Path
from tempfile import TemporaryDirectory
import benchmark as bench
import pool_sweep as sweep
w = bench.workload


def one(binary, what, count=256, seconds=6):
    body, stamps, slow, failed = bytes(65536), [], [], []
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        key = os.urandom(32)
        with bench.server(binary, "persistent", Path(folder), key, 1024) as (process, ports):
            with sweep.client(ports, key) as first:
                first.setup()
            barrier = threading.Barrier(count + 1)
            begin = [0.0]

            def worker(i):
                try:
                    with sweep.client(ports, key) as c:
                        barrier.wait()
                        n = 0
                        while time.monotonic() < begin[0] + seconds:
                            start = time.monotonic()
                            if what == "blocks":
                                c.call("blob", "PUT", f"/small/b{i}?comp=block&blockid={n % 90 + 10}AA", 201, body=body)
                            else:
                                c.call("blob", "PUT", f"/small/p{i}", 201, headers=w.BLOB_TYPE, body=body)
                            end = time.monotonic()
                            stamps.append(end - begin[0])
                            slow.append(end - start)
                            n += 1
                except Exception as error:
                    failed.append(repr(error))

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(count)]
            for t in threads: t.start()
            before = sweep.machine()
            begin[0] = time.monotonic()
            barrier.wait()
            time.sleep(seconds / 2)
            alive = sweep.threads_of(process)
            for t in threads: t.join()
            cpu = sweep.usage(before, sweep.machine())["machine: CPU busy, %"]
    each = [sum(second <= s < second + 1 for s in stamps) for second in range(seconds)]
    slow.sort()
    return len(stamps) / seconds, each, slow[len(slow) // 2], slow[-1], alive, cpu, failed[:2]


pairs = [p.split("=") for p in sys.argv[2:]]
for turn in range(int(sys.argv[1])):
    for what in ("blocks", "uploads"):
        for name, path in pairs if turn % 2 else pairs[::-1]:
            rate, each, p50, longest, alive, cpu, failed = one(Path(path).resolve(), what)
            print(f"ROUND {turn} | {what} | {name} | {rate:.0f}/s | each second {each} | p50 {p50 * 1000:.0f} ms, longest {longest * 1000:.0f} | {alive} threads | CPU {cpu:.0f}% | {failed}", flush=True)
