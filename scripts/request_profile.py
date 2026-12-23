"""Throwaway, Linux: instructions, system calls and samples per request for one binary."""
from contextlib import closing
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import benchmark as bench
import request_cost as cost

w = bench.workload


def run(*command, **options):
    return subprocess.run(command, check=False, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          **options).stdout


def loop(client, seconds):
    end, requests = time.monotonic() + seconds, 0
    while time.monotonic() < end:
        client.queue()
        client.table()
        requests += 10
    return requests


def attached(client, pid, command, seconds):
    tool = subprocess.Popen(["sudo", *command, "-p", str(pid)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    time.sleep(1.5)
    requests = loop(client, seconds)
    run("sudo", "pkill", "-INT", "-x", Path(command[0]).name)
    return tool.communicate(timeout=60)[0], requests


def main(label, binary, mode):
    binary = Path(binary).resolve()
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        key = os.urandom(32)
        with bench.server(binary, mode, Path(folder), key, 256) as (process, ports):
            with closing(w.Workloads(ports, key, 32 * w.MIB)) as client:
                client.setup()
                loop(client, 2)
                text, requests = attached(client, process.pid, ["perf", "stat", "-e",
                    "task-clock,context-switches,instructions:u,instructions:k,cycles"], 5)
                print(f"### {label} {mode} perf stat, {requests} requests\n{text}")
                text, requests = attached(client, process.pid, ["strace", "-c", "-f"], 5)
                calls = []
                for line in text.splitlines():
                    fields = line.split()
                    if len(fields) in (5, 6) and fields[3].isdigit() and fields[-1] != "total":
                        calls.append((int(fields[3]), fields[-1]))
                calls.sort(reverse=True)
                print(f"### {label} {mode} system calls per request ({requests} requests)")
                for count, name in calls[:14]:
                    print(f"  {count / requests:7.2f} {name}")
                attached(client, process.pid, ["perf", "record", "-e", "cpu-clock", "-F", "4000", "--call-graph",
                         "fp", "-o", f"{label}.perf"], 12)
                run("sudo", "chmod", "a+r", f"{label}.perf")
        for title, options in (
            ("self", ["--no-children", "-g", "none", "--percent-limit", "0.4"]),
            ("threads", ["--no-children", "-g", "none", "--sort", "comm"]),
            ("inclusive", ["--children", "-g", "none", "--percent-limit", "0.8"]),
        ):
            sort = [] if "--sort" in options else ["--sort", "sym"]
            text = run("perf", "report", "--stdio", "-i", f"{label}.perf", *options, *sort)
            lines = [line for line in text.splitlines() if line.strip() and not line.startswith("#")]
            print(f"### {label} {mode} {title}\n" + "\n".join(line[:170] for line in lines[:110]))


def callgrind(label, binary, mode):
    """Counts instructions for a fixed number of requests; the clock plays no part."""
    with TemporaryDirectory(dir=Path.cwd()) as folder:
        wrapper = Path(folder, "server.sh")
        out = Path(f"{label}-{mode}.callgrind").resolve()
        wrapper.write_text(f'#!/bin/sh\nexec valgrind -q --tool=callgrind --callgrind-out-file={out} '
                           f'--separate-threads=no --instr-atstart=yes {Path(binary).resolve()} "$@"\n')
        wrapper.chmod(0o755)
        key = os.urandom(32)
        with bench.server(wrapper, mode, Path(folder), key, 256) as (process, ports):
            with closing(w.Workloads(ports, key, 32 * w.MIB)) as client:
                client.setup()
                for _ in range(10):
                    client.queue()
                    client.table()
                run("callgrind_control", "-z", str(process.pid))
                for _ in range(100):
                    client.queue()
                    client.table()
                run("callgrind_control", "-d", str(process.pid))
        dump = Path(f"{out}.1")
        for options in (["--inclusive=no"], ["--inclusive=yes"]):
            text = run("callgrind_annotate", *options, "--threshold=95", str(dump))
            print(f"### {label} {mode} instructions for 1000 requests {options[0]}")
            kept = [line for line in text.splitlines() if re.match(r"\s*[\d,]+ \(", line)]
            print("\n".join(line[:200] for line in kept[:120]))


if __name__ == "__main__":
    (callgrind if sys.argv[1] == "callgrind" else main)(*sys.argv[-3:])
