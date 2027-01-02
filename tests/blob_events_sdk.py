#!/usr/bin/env python3
"""The Azure Storage Blob SDK's uploads and deletions arrive at a loopback webhook as Azure's
`Microsoft.Storage.BlobCreated` and `BlobDeleted` events (ADR-0090).

    pip install azure-storage-blob
    python tests/blob_events_sdk.py [--binary target/debug/azuifer]

The script runs its own webhook and starts Azuifer with `--event-webhook` pointing at it. The
default account and key are the public development-storage fixture.
"""

import argparse
import json
import os
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from azure.storage.blob import BlobServiceClient, ContentSettings

ACCOUNT = "devstoreaccount1"
# The well-known public development-storage key; never a production credential.
KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
EVENTS = []
ARRIVED = threading.Condition()


def require(condition, message):
    if not condition:
        raise AssertionError(message)
    print(f"ok  {message}")


class Webhook(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers["content-length"]))
        with ARRIVED:
            EVENTS.extend(json.loads(body))
            ARRIVED.notify_all()
        self.send_response(200)
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def wait_for(count):
    deadline = time.monotonic() + 20
    with ARRIVED:
        while len(EVENTS) < count:
            left = deadline - time.monotonic()
            if left <= 0:
                raise AssertionError(f"expected {count} events, got {len(EVENTS)}")
            ARRIVED.wait(left)
        return list(EVENTS)


def start(binary, webhook):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("AZUIFER_")}
    process = subprocess.Popen(
        [binary, "serve", "--in-memory", "--services", "blob", "--port", "0", "--admin-port", "0",
         "--event-webhook", webhook, "--shutdown-on-stdin-eof"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, text=True)
    urls = {}
    while "blob" not in urls or "admin" not in urls:
        line = process.stdout.readline()
        if not line:
            raise RuntimeError("the server did not start")
        name, _, value = line.strip().partition("=")
        if name.endswith("_url"):
            urls[name[:-4]] = value
    threading.Thread(target=lambda: [None for _ in process.stdout], daemon=True).start()
    return process, urls["blob"]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--binary", default=os.path.join("target", "debug", "azuifer"))
    binary = parser.parse_args().binary
    webhook = ThreadingHTTPServer(("127.0.0.1", 0), Webhook)
    threading.Thread(target=webhook.serve_forever, daemon=True).start()
    process, endpoint = start(binary, f"http://127.0.0.1:{webhook.server_port}/events")
    try:
        service = BlobServiceClient.from_connection_string(
            f"DefaultEndpointsProtocol=http;AccountName={ACCOUNT};AccountKey={KEY};"
            f"BlobEndpoint={endpoint}/{ACCOUNT};")
        container = service.create_container("photos")
        blob = container.upload_blob(
            "cats/tom.txt", b"meow", content_settings=ContentSettings(content_type="text/plain"))
        uploaded = blob.get_blob_properties()
        created = wait_for(1)[0]
        subject = "/blobServices/default/containers/photos/blobs/cats/tom.txt"
        require(created["eventType"] == "Microsoft.Storage.BlobCreated"
                and created["subject"] == subject, "an upload is reported as BlobCreated")
        data = created["data"]
        require(data["api"] == "PutBlob" and data["blobType"] == "BlockBlob"
                and data["contentType"] == "text/plain" and data["contentLength"] == 4,
                "its data names the operation, type and content")
        require(data["eTag"] == uploaded.etag.strip('"'), "its eTag is the blob's, unquoted")
        require(data["url"] == blob.url, "its url is the blob's URL")
        require(data.get("clientRequestId"), "it carries the SDK's client request ID")

        blob.delete_blob()
        deleted = wait_for(2)[1]
        require(deleted["eventType"] == "Microsoft.Storage.BlobDeleted"
                and deleted["subject"] == subject and deleted["data"]["api"] == "DeleteBlob",
                "a deletion is reported as BlobDeleted")
        require(deleted["data"]["sequencer"] > data["sequencer"], "sequencers increase")
    finally:
        process.stdin.close()
        process.wait(30)
        webhook.shutdown()


if __name__ == "__main__":
    main()
