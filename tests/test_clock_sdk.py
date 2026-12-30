#!/usr/bin/env python3
"""The Azure SDKs keep working wherever `--test-clock` moves the time (ADR-0088).

    pip install azure-storage-blob azure-storage-queue azure-storage-file-share \\
        azure-storage-file-datalake azure-data-tables
    python tests/test_clock_sdk.py [--binary target/debug/azuifer]

The clients sign with an account key and the real time, while the emulator's clock is a year
ahead and then a year back. What the test clock is for still follows it: a queue message and a
SAS expire. The default account and key are the public development-storage fixture.
"""

import argparse
import os
import subprocess
import threading
import urllib.request
from datetime import datetime, timedelta, timezone

from azure.core.exceptions import HttpResponseError
from azure.data.tables import TableServiceClient
from azure.storage.blob import BlobClient, BlobSasPermissions, BlobServiceClient, generate_blob_sas
from azure.storage.filedatalake import DataLakeServiceClient
from azure.storage.fileshare import ShareServiceClient
from azure.storage.queue import QueueServiceClient
from sdk_v030.run import fixture_admin_headers

ACCOUNT = "devstoreaccount1"
# The well-known public development-storage key; never a production credential.
KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="


def require(condition, message):
    if not condition:
        raise AssertionError(message)
    print(f"ok  {message}")


class Server:
    def __init__(self, binary):
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("AZUIFER_")}
        self.admin_headers = fixture_admin_headers(env)
        self.process = subprocess.Popen(
            [binary, "serve", "--in-memory", "--test-clock", "--port", "0", "--admin-port", "0",
             "--hns-accounts", ACCOUNT, "--shutdown-on-stdin-eof"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, text=True)
        self.urls = {}
        while "admin" not in self.urls:
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError("the server did not start")
            name, _, value = line.strip().partition("=")
            if name.endswith("_url"):
                self.urls[name[:-4]] = value
        threading.Thread(target=lambda: [None for _ in self.process.stdout], daemon=True).start()

    def clock(self, change):
        request = urllib.request.Request(f"{self.urls['admin']}/clock/{change}", method="POST", headers=self.admin_headers)
        with urllib.request.urlopen(request, timeout=30) as answer:
            answer.read()

    def client(self, kind, service):
        name = {"blob": "Blob", "queue": "Queue", "table": "Table", "file": "File"}[service]
        return kind.from_connection_string(
            f"DefaultEndpointsProtocol=http;AccountName={ACCOUNT};AccountKey={KEY};"
            f"{name}Endpoint={self.urls[service]}/{ACCOUNT};")


def use_every_service(server, where, tag, at):
    data = tag.encode() * 1000
    blobs = server.client(BlobServiceClient, "blob").create_container(f"box-{tag}")
    blob = blobs.upload_blob("blob", data)
    require(blob.download_blob().readall() == data, f"{where}: Blob")
    for name in ("batched-1", "batched-2"):
        blobs.upload_blob(name, data)
    deleted = [part.status_code for part in blobs.delete_blobs("batched-1", "batched-2")]
    require(deleted == [202, 202] and [b.name for b in blobs.list_blobs()] == ["blob"],
            f"{where}: Submit Batch, whose parts are signed too")

    lake = DataLakeServiceClient(f"{server.urls['dfs']}/{ACCOUNT}", credential=KEY)
    file = lake.create_file_system(f"lake-{tag}").create_file("file")
    file.append_data(data, 0)
    file.flush_data(len(data))
    require(file.download_file().readall() == data, f"{where}: Data Lake")

    file = server.client(ShareServiceClient, "file").create_share(f"share-{tag}").get_file_client("file")
    file.upload_file(data)
    require(file.download_file().readall() == data, f"{where}: Files")

    table = server.client(TableServiceClient, "table").create_table(f"table{tag}")
    table.create_entity({"PartitionKey": "p", "RowKey": "r", "Text": tag})
    require(table.get_entity("p", "r")["Text"] == tag, f"{where}: Table")

    queue = server.client(QueueServiceClient, "queue").create_queue(f"queue-{tag}")
    queue.send_message(tag, time_to_live=60)
    sas = generate_blob_sas(ACCOUNT, f"box-{tag}", "blob", account_key=KEY,
                            permission=BlobSasPermissions(read=True), expiry=at + timedelta(seconds=60))
    shared = BlobClient.from_blob_url(f"{blob.url}?{sas}")
    require([m.content for m in queue.peek_messages()] == [tag], f"{where}: Queue")
    require(shared.download_blob().readall() == data, f"{where}: a SAS that is valid then")
    server.clock("advance?by=PT61S")
    require(queue.peek_messages() == [], f"{where}: the message expires with the test clock")
    try:
        shared.download_blob()
        status = 200
    except HttpResponseError as error:
        status = error.status_code
    require(status == 403, f"{where}: the SAS expires with the test clock")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", default=os.path.join("target", "debug", "azuifer"))
    server = Server(parser.parse_args().binary)
    try:
        server.clock("freeze")
        for where, tag, days in (("a year ahead", "ahead", 365), ("a year back", "back", -365)):
            at = (datetime.now(timezone.utc) + timedelta(days=days)).replace(microsecond=0)
            server.clock(f"set?at={at:%Y-%m-%dT%H:%M:%SZ}")
            use_every_service(server, where, tag, at)
    finally:
        server.process.stdin.close()
        server.process.wait(30)


if __name__ == "__main__":
    main()
