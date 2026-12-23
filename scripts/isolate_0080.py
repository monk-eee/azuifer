"""Windows triage only; these focused RSS peaks do not replace full-suite peaks."""
from contextlib import closing
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

if __package__:
    from . import benchmark as bench
else:
    import benchmark as bench

w = bench.workload


def measure(binary, mode):
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        key = os.urandom(32)
        with bench.server(binary.resolve(), mode, Path(folder), key, 256) as (process, ports):
            with closing(w.Workloads(ports, key, len(w.BLOCK))) as client:
                if mode == "persistent":
                    name = "blob.put_block_parallel"
                    with closing(w.ParallelWorkloads(client, ports, key, 8, 65536)) as workers:
                        for i in range(8 + 256):
                            client.measuring = i >= 8
                            workers.commit_wave()
                        report = bench.summarize(client.samples[name], elapsed_ns=workers.wall_ns[name])
                    w.require(report["samples"] == 2048, "missing blocks")
                else:
                    name = "dfs.rename_directory"
                    client.call("dfs", "PUT", "/lake?resource=filesystem", 201)
                    for i in range(8 + 200):
                        client.measuring = i >= 8
                        client.dfs()
                    report = bench.summarize(client.samples[name])
                    w.require(report["samples"] == 200, "missing renames")
                return {name: report, "peak_rss_kib": bench.windows_peak_kib(process.pid)}


if __name__ == "__main__":
    binaries = dict(arg.split("=", 1) for arg in sys.argv[1:])
    w.require(len(binaries) == 4, "expected four label=executable pairs")
    order = list(binaries)
    for i, indices in enumerate(("0132", "1203", "2310", "3021"), 1):
        for index in indices:
            label = order[int(index)]
            for mode in ("persistent", "in_memory"):
                result = measure(Path(binaries[label]), mode)
                print(json.dumps(dict(round=i, label=label, mode=mode, **result)), flush=True)
