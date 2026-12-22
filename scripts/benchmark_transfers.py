# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Measure large transfers through one Azuifer binary against writing the same bytes to disk.

Each workload runs on a fresh server and data directory, so its peak memory is its own. The
result gives throughput, the direct-to-disk throughput for the same bytes on the same volume,
the server's peak memory, and how many cores it kept busy.
"""

import argparse
import base64
from concurrent.futures import ProcessPoolExecutor
import contextlib
import json
import os
from pathlib import Path
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import benchmark, benchmark_workloads as workload
else:
    import benchmark
    import benchmark_workloads as workload

MIB = workload.MIB
CHUNK = 1 * MIB
# Not compressible and not constant, and the same in every client process.
PATTERN = bytes((i * 167 + (i >> 8) * 31 + (i >> 16) * 7) & 0xFF for i in range(CHUNK))
CONTAINER = workload.SEEDED["container"]
SHARE = workload.SEEDED["share"]


class Client:
    """One keep-alive connection that sends and checks pattern bytes without buffering them."""

    def __init__(self, port, sas):
        self.address = ("127.0.0.1", port)
        self.sas = sas
        self.socket = socket.create_connection(self.address, timeout=900)
        self.socket.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.buffer = bytearray(CHUNK)
        self.window = memoryview(self.buffer)

    def close(self):
        self.socket.close()

    def head(self, method, path, headers, length):
        lines = [
            f"{method} /{workload.ACCOUNT}{path}{'&' if '?' in path else '?'}{self.sas} HTTP/1.1",
            f"Host: 127.0.0.1:{self.address[1]}",
            f"x-ms-version: {workload.API_VERSION}",
            f"Content-Length: {length}",
            *(f"{name}: {value}" for name, value in headers.items()),
        ]
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")

    def response(self, expected, label):
        received = b""
        while b"\r\n\r\n" not in received:
            part = self.socket.recv(65536)
            if not part:
                raise ValueError(f"{label}: the server closed the connection")
            received += part
        head, _, rest = received.partition(b"\r\n\r\n")
        status, *fields = head.decode("latin-1").split("\r\n")
        headers = {
            name.strip().lower(): value.strip()
            for name, _, value in (field.partition(":") for field in fields)
        }
        status = int(status.split()[1])
        if status != expected:
            raise ValueError(f"{label}: expected HTTP {expected}, got {status} "
                             f"({headers.get('x-ms-error-code', 'no error code')})")
        return headers, rest

    def drain(self, headers, rest, label):
        """Discards the small body a write may answer with, chunked or not."""
        if headers.get("transfer-encoding") == "chunked":
            while not rest.endswith(b"0\r\n\r\n"):
                rest += self.socket.recv(65536)
            return
        left = int(headers.get("content-length", 0)) - len(rest)
        while left > 0:
            part = self.socket.recv(min(left, 65536))
            workload.require(part, f"{label}: truncated response")
            left -= len(part)

    def send(self, method, path, expected, *, headers=None, size=0, body=None):
        label = f"{method} {path.split('?', 1)[0]}"
        length = size if body is None else len(body)
        try:
            self.socket.sendall(self.head(method, path, headers or {}, length))
            if body is not None:
                self.socket.sendall(body)
            else:
                whole, tail = divmod(size, CHUNK)
                for _ in range(whole):
                    self.socket.sendall(PATTERN)
                if tail:
                    self.socket.sendall(memoryview(PATTERN)[:tail])
        except (BrokenPipeError, ConnectionResetError):
            pass  # The server answered early and stopped reading; its reply says why.
        self.drain(*self.response(expected, label), label)

    def get(self, path, size, *, expected=200):
        label = f"GET {path}"
        self.socket.sendall(self.head("GET", path, {}, 0))
        headers, rest = self.response(expected, label)
        workload.require(int(headers["content-length"]) == size, f"{label}: wrong length")
        filled, left = len(rest), size
        workload.require(filled <= min(CHUNK, left), f"{label}: unexpected first read")
        self.window[:filled] = rest
        while left:
            want = min(CHUNK, left)
            while filled < want:
                count = self.socket.recv_into(self.window[filled:want])
                workload.require(count, f"{label}: truncated response")
                filled += count
            # Comparing memoryviews goes byte by byte in Python and would cap the measurement.
            same = self.buffer == PATTERN if want == CHUNK else self.window[:want] == PATTERN[:want]
            workload.require(same, f"{label}: received different bytes")
            left -= want
            filled = 0


def run_calls(port, sas, calls):
    """Runs one worker's calls on its own connection, in a client process of its own."""
    client = Client(port, sas)
    try:
        for name, args, kwargs in calls:
            getattr(client, name)(*args, **kwargs)
    finally:
        client.close()


def spread(calls, workers):
    return [calls[index::workers] for index in range(workers) if calls[index::workers]]


def block_id(index):
    return base64.b64encode(f"{index:08d}".encode("ascii")).decode("ascii").replace("=", "%3D")


def blocks_xml(count):
    names = (base64.b64encode(f"{index:08d}".encode("ascii")).decode("ascii") for index in range(count))
    return ("<BlockList>" + "".join(f"<Latest>{name}</Latest>" for name in names) + "</BlockList>").encode("ascii")


BLOCK_BLOB = {"x-ms-blob-type": "BlockBlob"}


def put_blob(size):
    path = f"/{CONTAINER}/single.bin"
    return {
        "service": "blob", "bytes": size, "files": [size],
        "upload": [[[("send", ("PUT", path, 201), {"headers": BLOCK_BLOB, "size": size})]]],
        "download": [[[("get", (path, size), {})]]],
    }


def blocks(size, block, workers):
    path, count = f"/{CONTAINER}/blocks.bin", size // block
    puts = [("send", ("PUT", f"{path}?comp=block&blockid={block_id(index)}", 201), {"size": block})
            for index in range(count)]
    commit = [("send", ("PUT", f"{path}?comp=blocklist", 201), {"body": blocks_xml(count)})]
    return {
        "service": "blob", "bytes": size, "files": [size],
        "upload": [spread(puts, workers), [commit]],
        "download": [[[("get", (path, size), {})]]],
    }


def dfs_appends(size, append):
    path = f"/{CONTAINER}/lake.bin"
    calls = [("send", ("PUT", f"{path}?resource=file", 201), {})]
    calls += [("send", ("PATCH", f"{path}?action=append&position={at}", 202), {"size": append})
              for at in range(0, size, append)]
    calls.append(("send", ("PATCH", f"{path}?action=flush&position={size}", 200), {}))
    return {
        "service": "dfs", "bytes": size, "files": [size],
        "upload": [[calls]], "download": [[[("get", (path, size), {})]]],
    }


def files_ranges(size, workers):
    path, step = f"/{SHARE}/large.bin", 4 * MIB
    create = [("send", ("PUT", path, 201), {"headers": {"x-ms-type": "file", "x-ms-content-length": str(size)}})]
    puts = [("send", ("PUT", f"{path}?comp=range", 201), {
        "size": step,
        "headers": {"x-ms-write": "update", "x-ms-range": f"bytes={at}-{at + step - 1}"},
    }) for at in range(0, size, step)]
    return {
        "service": "file", "bytes": size, "files": [size],
        "upload": [[create], spread(puts, workers)],
        "download": [[[("get", (path, size), {})]]],
    }


def parallel(size, transfers):
    paths = [f"/{CONTAINER}/parallel-{index}.bin" for index in range(transfers)]
    return {
        "service": "blob", "bytes": size * transfers, "files": [size] * transfers,
        "upload": [[[("send", ("PUT", path, 201), {"headers": BLOCK_BLOB, "size": size})] for path in paths]],
        "download": [[[("get", (path, size), {})] for path in paths]],
    }


def workloads(scale):
    """The transfers the limits decision (ADR-0084) reports; `scale` divides every size."""
    def mib(value):
        return max(1, value // scale // 8) * 8 * MIB  # Whole 8 MiB blocks and appends.

    return {
        "put_blob_1gib": put_blob(mib(1024)),
        "blocks_5gib": blocks(mib(5120), 8 * MIB, 8),
        "dfs_appends_2gib": dfs_appends(mib(2048), 8 * MIB),
        "files_ranges_2gib": files_ranges(mib(2048), 8),
        "parallel_32x128mib": parallel(mib(128), 32),
    }


def write_direct(path, size):
    with open(path, "wb", buffering=0) as output:
        for _ in range(size // CHUNK):
            output.write(PATTERN)
        os.fsync(output.fileno())


def direct_seconds(pool, root, sizes):
    target = root / "direct"
    target.mkdir()
    started = time.perf_counter()
    for job in [pool.submit(write_direct, target / str(index), size) for index, size in enumerate(sizes)]:
        job.result()
    elapsed = time.perf_counter() - started
    shutil.rmtree(target)
    return elapsed


def cpu_seconds(pid):
    if sys.platform.startswith("linux"):
        fields = Path(f"/proc/{pid}/stat").read_text(encoding="ascii").rpartition(")")[2].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.restype = wintypes.HANDLE
        handle = wintypes.HANDLE(kernel.OpenProcess(0x1000, False, pid))
        times = [wintypes.FILETIME() for _ in range(4)]
        try:
            if not kernel.GetProcessTimes(handle, *(ctypes.byref(value) for value in times)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(handle)
        return sum((value.dwHighDateTime << 32 | value.dwLowDateTime) for value in times[2:]) / 1e7
    raise ValueError("transfer benchmarks measure the server on Linux and Windows")


def peak_mib(pid):
    if sys.platform == "win32":
        return benchmark.windows_peak_kib(pid) / 1024
    for line in Path(f"/proc/{pid}/status").read_text(encoding="ascii").splitlines():
        if line.startswith("VmHWM:"):
            return int(line.split()[1]) / 1024
    raise ValueError("the kernel does not report peak memory")


@contextlib.contextmanager
def server(binary, root, key, extra):
    config = root / "transfers.toml"
    config.write_text(
        f'[[accounts]]\nname = "{workload.ACCOUNT}"\nkeys = ["{base64.b64encode(key).decode("ascii")}"]\n'
        f'hns = true\ncontainers = ["{CONTAINER}"]\nshares = ["{SHARE}"]\n', encoding="utf-8")
    command = [str(binary), "serve", "--port", "0", "--admin-port", "0", "--config", str(config),
               "--services", ",".join(workload.SERVICES), "--shutdown-on-stdin-eof",
               "--location", str(root / "data"), *extra]
    output = root / "listeners.txt"
    with output.open("wb") as listeners:
        process = subprocess.Popen(command, cwd=root, env=benchmark.server_environment(),
                                   stdin=subprocess.PIPE, stdout=listeners, stderr=subprocess.DEVNULL)
        try:
            yield process, benchmark.ready_ports(process, output)
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=60)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def timed(pool, process, port, sas, phases):
    cpu, started = cpu_seconds(process.pid), time.perf_counter()
    for phase in phases:
        for job in [pool.submit(run_calls, port, sas, calls) for calls in phase]:
            job.result()
    elapsed = time.perf_counter() - started
    return elapsed, (cpu_seconds(process.pid) - cpu) / elapsed


def measure(binary, data_root, name, plan, extra):
    with tempfile.TemporaryDirectory(prefix="azuifer-transfers-", dir=data_root) as directory:
        root, key = Path(directory), os.urandom(32)
        workers = max(len(phase) for phase in (*plan["upload"], *plan["download"]))
        with ProcessPoolExecutor(max_workers=workers) as pool:
            list(pool.map(abs, range(workers * 4)))  # Start the clients before anything is timed.
            direct = direct_seconds(pool, root, plan["files"])
            sas = workload.account_sas(key)
            with server(binary, root, key, extra) as (process, ports):
                port = ports[plan["service"]]
                result = {"workload": name, "mib": plan["bytes"] / MIB,
                          "direct_write_mib_s": plan["bytes"] / MIB / direct}
                try:
                    up, up_cores = timed(pool, process, port, sas, plan["upload"])
                    down, down_cores = timed(pool, process, port, sas, plan["download"])
                except (ValueError, OSError) as error:
                    return {**result, "error": str(error)}
                return {**result, "upload_mib_s": plan["bytes"] / MIB / up, "upload_cores": up_cores,
                        "download_mib_s": plan["bytes"] / MIB / down, "download_cores": down_cores,
                        "peak_mib": peak_mib(process.pid)}


def markdown(label, results):
    lines = [f"| {label} | Upload MiB/s | Direct write MiB/s | Upload cores | Download MiB/s "
             "| Download cores | Peak MiB |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for item in results:
        if "error" in item:
            lines.append(f"| {item['workload']} | failed: {item['error']} "
                         f"| {item['direct_write_mib_s']:.0f} | | | | |")
        else:
            lines.append(f"| {item['workload']} | {item['upload_mib_s']:.0f} | {item['direct_write_mib_s']:.0f} "
                         f"| {item['upload_cores']:.1f} | {item['download_mib_s']:.0f} "
                         f"| {item['download_cores']:.1f} | {item['peak_mib']:.0f} |")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--label", default="azuifer")
    parser.add_argument("--data-root", type=Path, help="directory on the volume to measure")
    parser.add_argument("--scale", type=int, default=1, help="divide every size, for a quick check")
    parser.add_argument("--only", action="append", help="run only this workload (repeatable)")
    parser.add_argument("--server-arg", action="append", default=[],
                        help="extra `azuifer serve` argument, such as --server-arg=--max-blob-bytes=5242880000")
    parser.add_argument("--output", type=Path, help="write the JSON report here")
    args = parser.parse_args()
    plans = workloads(args.scale)
    unknown = set(args.only or ()) - plans.keys()
    if args.scale < 1 or unknown:
        parser.error(f"unknown workload {sorted(unknown)}" if unknown else "--scale must be at least 1")
    results = []
    for name, plan in plans.items():
        if args.only and name not in args.only:
            continue
        results.append(measure(args.binary.resolve(), args.data_root, name, plan, args.server_arg))
        print(json.dumps(results[-1]), file=sys.stderr, flush=True)
    report = {"label": args.label, "system": platform.system(), "arch": platform.machine(),
              "logical_cpus": os.cpu_count(), "scale": args.scale, "results": results}
    if args.output:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(markdown(args.label, results))
    return 1 if any("error" in item for item in results) else 0


if __name__ == "__main__":
    sys.exit(main())
