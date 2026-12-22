#!/usr/bin/env python3
"""Fill an --in-memory Azuifer inside a memory limit and check that it refuses work instead of dying.

    python tests/memory_limit_sdk.py --binary target/release/azuifer --image ubuntu:latest \
        --memory 1g [--seconds 60] [--memory-limit BYTES]

It runs the binary in a container with that much memory and no swap, and does not tell Azuifer about
it: `--memory-limit` has to come from the cgroup, version 1 or 2. Clients of all five services then
write, overwrite, download and delete at once until everything answers `507 InsufficientStorage`.
The container must survive, every other answer must be a success, and once the data is deleted there
must be room again, up to a quarter of the container's memory: the default, not the machine's.
"""

import argparse
import collections
import random
import subprocess
import threading
import time
import uuid

from azure.core.exceptions import AzureError, HttpResponseError, ResourceNotFoundError
from azure.data.tables import TableServiceClient
from azure.storage.blob import BlobServiceClient
from azure.storage.filedatalake import DataLakeServiceClient
from azure.storage.fileshare import ShareServiceClient
from azure.storage.queue import QueueServiceClient

ACCOUNT = "devstoreaccount1"
KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
MIB = 1 << 20
SIZES = (1000, 300_000, 5 * MIB, 40 * MIB)
DATA = random.Random(1).randbytes(max(SIZES))


def docker(*arguments, check=True):
    return subprocess.run(("docker", *arguments), check=check, capture_output=True, text=True).stdout.strip()


class Load:
    def __init__(self, services):
        self.services, self.stop = services, threading.Event()
        self.outcomes, self.lock = collections.Counter(), threading.Lock()
        self.wrong = []

    def attempt(self, name, action, allowed=()):
        try:
            action()
            outcome = "ok"
        except ResourceNotFoundError:
            outcome = "404"  # another client deleted it first
        except HttpResponseError as error:
            code = getattr(error, "error_code", None) or ""
            full = error.status_code == 507 and "InsufficientStorage" in f"{code}{error}"
            outcome = "507" if full else f"{error.status_code} {code}"
            if not full and error.status_code not in allowed:
                self.wrong.append(f"{name}: {error.status_code} {code} {error.reason}")
        except AzureError as error:
            outcome = type(error).__name__
            self.wrong.append(f"{name}: {error!r}"[:300])
        with self.lock:
            self.outcomes[f"{name}: {outcome}"] += 1
        return outcome

    def blobs(self, rng):
        box = self.services["blob"].get_container_client("box")
        name = f"blob-{rng.randrange(40)}"
        data = DATA[: rng.choice(SIZES)]
        kind = rng.choice(("put blob", "put blob", "blocks", "download", "download", "delete"))
        if kind == "put blob":
            self.attempt(kind, lambda: box.upload_blob(name, data, overwrite=True))
        elif kind == "blocks":
            large = self.services["blocks"].get_container_client("box")
            # Two clients can commit each other's staged blocks away, as in Azure.
            self.attempt(kind, lambda: large.upload_blob(name, DATA, overwrite=True), allowed=(400,))
        elif kind == "download":
            self.attempt(kind, lambda: collections.deque(box.download_blob(name).chunks(), maxlen=0), allowed=(412,))
        else:
            self.attempt(kind, lambda: box.delete_blob(name))

    def lake(self, rng):
        file = self.services["dfs"].get_file_system_client("lake").get_file_client(f"file-{rng.randrange(20)}")
        data = DATA[: rng.choice(SIZES)]

        def write():
            file.create_file()
            file.append_data(data, 0, len(data))
            file.flush_data(len(data))
        # Another client can replace or flush the same file in between.
        self.attempt("append and flush", write, allowed=(400, 409, 412))

    def files(self, rng):
        file = self.services["file"].get_share_client("docs").get_file_client(f"file-{rng.randrange(20)}")
        data = DATA[: rng.choice(SIZES)]
        self.attempt("upload file", lambda: file.upload_file(data), allowed=(416,))

    def queue(self, _):
        queue = self.services["queue"].get_queue_client("jobs")
        self.attempt("send message", lambda: queue.send_message("m" * 48_000))

    def table(self, _):
        table = self.services["table"].get_table_client("Rows")
        entity = {"PartitionKey": "p", "RowKey": uuid.uuid4().hex, **{f"Text{i}": "t" * 30_000 for i in range(8)}}
        self.attempt("insert entity", lambda: table.create_entity(entity))

    def run(self, seconds):
        def loop(action, seed):
            rng = random.Random(seed)
            while not self.stop.is_set():
                action(rng)
        kinds = [self.blobs] * 12 + [self.lake] * 4 + [self.files] * 4 + [self.queue] * 2 + [self.table] * 2
        threads = [threading.Thread(target=loop, args=(kind, seed)) for seed, kind in enumerate(kinds)]
        for thread in threads:
            thread.start()
        time.sleep(seconds)
        self.stop.set()
        for thread in threads:
            thread.join()


def clients(ports):
    credential = {"account_name": ACCOUNT, "account_key": KEY}
    options = {"credential": credential, "api_version": "2023-11-03", "retry_total": 0, "read_timeout": 120}

    def url(name):
        return f"http://127.0.0.1:{ports[name]}/{ACCOUNT}"
    from azure.core.credentials import AzureNamedKeyCredential
    return {
        "blob": BlobServiceClient(url("blob"), **options),
        "blocks": BlobServiceClient(url("blob"), max_single_put_size=MIB, max_block_size=4 * MIB, **options),
        "dfs": DataLakeServiceClient(url("dfs"), **options),
        "file": ShareServiceClient(url("file"), **options),
        "queue": QueueServiceClient(url("queue"), **options),
        "table": TableServiceClient(url("table"), credential=AzureNamedKeyCredential(ACCOUNT, KEY), retry_total=0),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--image", default="ubuntu:latest")
    parser.add_argument("--memory", default="1g")
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--memory-limit", type=int, help="override what Azuifer works out for itself")
    parser.add_argument("--keep-going", action="store_true", help="report without failing")
    options = parser.parse_args()
    ports = {"blob": 10000, "queue": 10001, "table": 10002, "dfs": 10003, "file": 10004}
    name = f"azuifer-memory-{uuid.uuid4().hex[:8]}"
    docker("run", "--detach", "--name", name, "--network", "host", "--memory", options.memory,
           "--memory-swap", options.memory, "--volume", f"{options.binary}:/azuifer:ro", options.image,
           "/azuifer", "serve", "--in-memory", "--services", "blob,queue,table,dfs,file",
           "--hns-accounts", ACCOUNT, *(("--memory-limit", str(options.memory_limit)) if options.memory_limit else ()))
    failed = []
    try:
        services = clients(ports)
        for _ in range(100):
            try:
                services["blob"].create_container("box")
                break
            except AzureError:
                time.sleep(0.1)
        services["dfs"].create_file_system("lake")
        services["file"].create_share("docs")
        services["queue"].create_queue("jobs")
        services["table"].create_table("Rows")
        load = Load(services)
        load.run(options.seconds)

        def alive():
            # Docker notices a kill a moment late, so ask Azuifer too.
            time.sleep(2)
            state = docker("inspect", "--format", "{{.State.Status}} {{.State.OOMKilled}}", name)
            try:
                services["blob"].get_service_properties()
            except AzureError as error:
                state += f", {type(error).__name__}"
            return state == "running false", state
        running, state = alive()
        if not running:
            failed.append(f"the container did not survive: {state}")
            print(docker("logs", "--tail", "20", name, check=False))
        else:
            memory = docker("exec", name, "sh", "-c",
                            "cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.peak 2>/dev/null || "
                            "cat /sys/fs/cgroup/memory/memory.limit_in_bytes "
                            "/sys/fs/cgroup/memory/memory.max_usage_in_bytes").split()
            limit, peak = map(int, memory)
            print(f"limit {limit / MIB:.0f} MiB, peak {peak / MIB:.0f} MiB ({peak / limit:.0%})")
            for service, container in (("blob", "box"), ("blob", "lake")):
                services[service].delete_container(container)
            services["file"].delete_share("docs")
            services["queue"].delete_queue("jobs")
            services["table"].delete_table("Rows")
            services["blob"].create_container("again")
            room = 0
            again = services["blob"].get_container_client("again")
            piece = DATA[: 4 * MIB]
            while load.attempt("refill", lambda: again.upload_blob(f"b{room}", piece)) == "ok":
                room += 1
            stored = room * len(piece)
            budget = options.memory_limit or limit // 4
            print(f"room after deleting everything: {stored / MIB:.0f} of {budget / MIB:.0f} MiB")
            if not budget * 0.8 <= stored <= budget:
                failed.append("deleted data still takes up memory, or the limit is not the expected one")
            running, state = alive()
            if not running:
                failed.append(f"the container did not survive the refill: {state}")
        for outcome, count in sorted(load.outcomes.items()):
            print(f"{count:6} {outcome}")
        if not any(outcome.endswith(": 507") for outcome in load.outcomes):
            failed.append("memory never ran out, so this proved nothing")
        failed.extend(sorted(set(load.wrong))[:10])
    finally:
        docker("rm", "--force", name, check=False)
    for reason in failed:
        print(f"FAILED: {reason}")
    if failed and not options.keep_going:
        raise SystemExit(1)


if __name__ == "__main__":
    main()