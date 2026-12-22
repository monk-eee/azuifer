#!/usr/bin/env python3
"""Fill a small disk and check that Azuifer keeps everything it said it stored.

    python tests/full_disk_sdk.py --binary target/release/azuifer --disk DIR [--requests 1100]

`DIR` is an empty directory on a small filesystem of its own, which this script fills to the brim
again and again. In CI that is a loop-mounted image; see `.github/workflows/rust.yml`.

Files are written through Data Lake appends, with and without a separate flush, with overlapping
retries, and through Put Blob. The rules, checked while the disk is full, after
space is back, and after a restart:

- content that was flushed or committed with a success stays readable, byte for byte, whatever
  happens to later requests on the same file;
- content that was appended with a success can still be flushed;
- a request that failed changed nothing.
"""

import argparse
import collections
import os
import random
import re
import subprocess
from pathlib import Path

from azure.core.exceptions import AzureError, HttpResponseError
from azure.storage.blob import BlobServiceClient
from azure.storage.filedatalake import DataLakeServiceClient

ACCOUNT = "devstoreaccount1"
KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
PIECE = 100_000


class Server:
    def __init__(self, binary, location):
        self.process = subprocess.Popen(
            [binary, "serve", "--location", str(location), "--port", "0", "--admin-port", "0",
             "--services", "blob,dfs", "--hns-accounts", ACCOUNT, "--shutdown-on-stdin-eof"],
            env={**os.environ, "AZUIFER_DFS_PORT": "0"}, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        urls = {}
        while "admin" not in urls:
            line = self.process.stdout.readline()
            if not line:
                raise SystemExit("azuifer did not start")
            found = re.search(r"(\w+)_url\W+(http://127\.0\.0\.1:\d+)", line)
            if found:
                urls[found[1]] = found[2]
        options = {"credential": {"account_name": ACCOUNT, "account_key": KEY},
                   "api_version": "2023-11-03", "retry_total": 0}
        self.blob = BlobServiceClient(f"{urls['blob']}/{ACCOUNT}", **options).get_container_client("box")
        self.dfs = DataLakeServiceClient(f"{urls['dfs']}/{ACCOUNT}", **options).get_file_system_client("box")

    def stop(self):
        self.process.stdin.close()
        self.process.wait(60)


class Run:
    def __init__(self, server, disk, rng):
        self.server, self.disk, self.rng = server, disk, rng
        self.filler = disk / "filler"
        self.committed, self.staged, self.outcomes = {}, {}, collections.Counter()
        self.lost = {}

    def fill(self, spare):
        """Leaves about `spare` bytes free."""
        free = os.statvfs(self.disk)
        available = free.f_bavail * free.f_frsize - spare
        with open(self.filler, "ab") as file:
            try:
                while available > 0:
                    file.write(bytes(min(available, 1 << 16)))
                    file.flush()
                    available -= 1 << 16
            except OSError:
                pass

    def attempt(self, name, action):
        try:
            action()
        except HttpResponseError as error:
            self.outcomes[f"{name}: {error.status_code}"] += 1
            return False
        except AzureError as error:
            self.outcomes[f"{name}: {type(error).__name__}"] += 1
            return False
        self.outcomes[f"{name}: ok"] += 1
        return True

    def piece(self):
        return self.rng.randbytes(self.rng.choice((500, PIECE, PIECE)))

    def request(self, index):
        files = list(self.committed)
        if len(files) > 6 or (files and self.rng.random() < 0.05):
            name = self.rng.choice(files)
            if self.attempt("delete", self.server.dfs.get_file_client(name).delete_file):
                self.committed.pop(name)
                self.staged.pop(name, None)
            return
        if len(files) < 3 or self.rng.random() < 0.1:
            name = f"file-{index}"
            if self.attempt("create", self.server.dfs.get_file_client(name).create_file):
                self.committed[name] = b""
            return
        name = self.rng.choice(files)
        client, old = self.server.dfs.get_file_client(name), self.committed[name]
        kind = self.rng.choice(("append+flush", "append+flush", "append", "flush", "put blob"))
        if kind == "put blob":
            data = self.piece()
            if self.attempt(kind, lambda: self.server.blob.upload_blob(name, data, overwrite=True)):
                self.committed[name] = data
                self.staged.pop(name, None)
            return
        if kind == "flush":
            data = self.staged.get(name, b"")
            if self.attempt(kind, lambda: client.flush_data(len(old) + len(data))):
                self.committed[name] = old + data
                self.staged.pop(name, None)
            return
        # Always right behind the committed bytes, so an append without a flush is replaced by the
        # next one, as when a client retries.
        data = self.piece()
        flush = kind == "append+flush"
        if self.attempt(kind, lambda: client.append_data(data, len(old), len(data), flush=flush)):
            if flush:
                self.committed[name] = old + data
                self.staged.pop(name, None)
            else:
                rest = self.staged.get(name, b"")[len(data):]
                self.staged[name] = data + rest

    def check(self, when):
        for name, expected in self.committed.items():
            if name in self.lost:
                continue
            try:
                found = self.server.dfs.get_file_client(name).download_file().readall()
            except AzureError as error:
                found = f"{type(error).__name__} {getattr(error, 'status_code', '')}"
            if found != expected:
                self.lost[name] = when
                shown = found if isinstance(found, str) else f"{len(found)} other bytes"
                print(f"LOST {name}: {len(expected)} committed bytes, now {shown} ({when})")

    def check_staged(self):
        """Appends that succeeded must still be there to flush."""
        for name, data in sorted(self.staged.items()):
            old = self.committed[name]
            client = self.server.dfs.get_file_client(name)
            if self.attempt("late flush", lambda: client.flush_data(len(old) + len(data))):
                self.committed[name] = old + data
            else:
                self.lost[f"{name} (appended)"] = "late flush"
                print(f"LOST {name}: {len(data)} appended bytes can no longer be flushed")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--disk", required=True, type=Path)
    parser.add_argument("--requests", type=int, default=1100)
    parser.add_argument("--seed", type=int, default=1)
    options = parser.parse_args()
    data = options.disk / "data"
    server = Server(options.binary, data)
    server.dfs.create_file_system()
    run = Run(server, options.disk, random.Random(options.seed))
    try:
        for index in range(options.requests):
            if index % 10 == 0:
                run.fill(run.rng.choice((0, 0, 50_000, 300_000)))
            run.request(index)
            if index % 25 == 24:
                run.check(f"disk full, request {index}")
            if index % 40 == 39:
                run.filler.unlink(missing_ok=True)
        run.filler.unlink(missing_ok=True)
        run.check("space is back")
        server.stop()
        run.server = server = Server(options.binary, data)
        run.check("after a restart")
        run.check_staged()
        run.check("after the late flushes")
        # Everything can be deleted, and the space comes back.
        for name in list(run.committed):
            server.dfs.get_file_client(name).delete_file()
        server.stop()
        left = sum(1 for _ in (data / "content").iterdir())
        print(f"content files left after deleting everything: {left}")
    finally:
        server.process.kill()
    for outcome, count in sorted(run.outcomes.items()):
        print(f"{count:6} {outcome}")
    failures = sum(count for name, count in run.outcomes.items() if not name.endswith("ok"))
    if not failures:
        raise SystemExit("the disk never filled up, so this proved nothing")
    if run.lost or left:
        raise SystemExit(f"{len(run.lost)} losses, {left} files left behind")
    print("nothing that was reported as stored was lost")


if __name__ == "__main__":
    main()