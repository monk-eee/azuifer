"""The request inspector (`GET /_admin/requests`, ADR-0070) seen through the official Python
Azure Storage SDKs.

Usage (from the repository root, after `cargo build`):

    python -m venv .venv
    .venv/bin/pip install azure-storage-blob azure-storage-queue requests
    .venv/bin/python tests/request_log_sdk.py [--binary target/debug/azuifer]

The script starts Azuifer with `--request-log-size 200` and a synthetic account key, drives
the Blob and Queue SDKs with a SAS (so a signature is on every URL) and with the account key,
then reads the inspector. It requires the operations the SDKs made, the client request ID the
script set, an error code for a missing blob, and no signature or key anywhere in the answer.
"""

import argparse
import base64
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone

import requests
from azure.core.exceptions import ResourceNotFoundError
from azure.storage.blob import AccountSasPermissions, BlobServiceClient, ResourceTypes, generate_account_sas
from azure.storage.queue import QueueServiceClient
from azure.storage.queue import generate_account_sas as queue_sas
from azure.storage.queue import ResourceTypes as QueueResourceTypes, AccountSasPermissions as QueuePermissions
from sdk_v030.run import fixture_admin_headers

ACCOUNT = "testaccount"
KEY = base64.b64encode(bytes(range(32))).decode()
PASSED = []


def check(name, condition, detail=""):
    if not condition:
        raise AssertionError(f"{name} failed {detail}")
    PASSED.append(name)
    print(f"ok  {name}")


class Server:
    def __init__(self, binary):
        env = {k: v for k, v in os.environ.items() if not k.startswith("AZUIFER_")}
        env["AZUIFER_ACCOUNT_NAME"] = ACCOUNT
        env["AZUIFER_ACCOUNT_KEY"] = KEY
        self.admin_headers = fixture_admin_headers(env)
        command = [binary, "serve", "--port", "0", "--admin-port", "0", "--in-memory",
                   "--services", "blob,queue", "--queue-port", "0", "--request-log-size", "200",
                   "--shutdown-on-stdin-eof"]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, env=env, text=True)
        self.urls = {}
        while True:
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError("server exited during startup")
            name, _, url = line.strip().partition("_url=")
            self.urls[name] = url
            if name == "admin":
                break

    def stop(self):
        self.process.stdin.close()
        self.process.wait(timeout=15)


def sas_tokens():
    expiry = datetime.now(timezone.utc) + timedelta(hours=1)
    blob = generate_account_sas(
        ACCOUNT, KEY, resource_types=ResourceTypes(service=True, container=True, object=True),
        permission=AccountSasPermissions(read=True, write=True, list=True, create=True, add=True), expiry=expiry,
    )
    queue = queue_sas(
        ACCOUNT, KEY, resource_types=QueueResourceTypes(service=True, container=True, object=True),
        permission=QueuePermissions(read=True, write=True, list=True, create=True, add=True, process=True), expiry=expiry,
    )
    return blob, queue


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", default="target/debug/azuifer")
    arguments = parser.parse_args()
    server = Server(arguments.binary)
    try:
        token, queue_token = sas_tokens()
        signatures = [t.split("sig=")[1].split("&")[0] for t in (token, queue_token)]
        trace = f"trace-{uuid.uuid4().hex[:8]}"
        keyed = BlobServiceClient(server.urls["blob"] + f"/{ACCOUNT}", credential={"account_name": ACCOUNT, "account_key": KEY})
        keyed.create_container("sdk")
        shared = BlobServiceClient(server.urls["blob"] + f"/{ACCOUNT}", credential=token)
        blob = shared.get_blob_client("sdk", "hello.txt")
        blob.upload_blob(b"hello inspector", client_request_id=trace)
        check("blob read through a SAS", blob.download_blob().readall() == b"hello inspector")
        try:
            shared.get_blob_client("sdk", "absent.txt").download_blob()
            check("a missing blob raises", False)
        except ResourceNotFoundError:
            check("a missing blob raises", True)
        queues = QueueServiceClient(server.urls["queue"] + f"/{ACCOUNT}", credential=queue_token)
        queues.create_queue("work")
        queues.get_queue_client("work").send_message("ping")

        answer = requests.get(server.urls["admin"] + "/_admin/requests", headers=server.admin_headers,
                              timeout=10, proxies={"http": None, "https": None})
        check("the inspector answers", answer.status_code == 200, answer.text)
        body = answer.json()
        text = answer.text
        entries = body["requests"]
        check("newest first", [e["sequence"] for e in entries] == sorted((e["sequence"] for e in entries), reverse=True))
        check("every request was recorded", body["recorded"] == len(entries) and len(entries) >= 6, str(body["recorded"]))
        uploads = [e for e in entries if e["method"] == "PUT" and e["path"].endswith("/sdk/hello.txt")]
        check("the SDK upload carries the client request ID",
              len(uploads) == 1 and uploads[0]["client_request_id"] == trace and uploads[0]["status"] == 201, str(uploads))
        absent = [e for e in entries if e["path"].endswith("/sdk/absent.txt")]
        check("the missing blob has its error code",
              len(absent) == 1 and absent[0]["status"] == 404 and absent[0]["error_code"] == "BlobNotFound", str(absent))
        check("both services appear", {e["service"] for e in entries} == {"blob", "queue"})
        check("the SAS signature is masked", "sig=REDACTED" in text)
        check("no signature reaches the inspector", all(s not in text for s in signatures))
        check("no account key reaches the inspector", KEY not in text and "SharedKey" not in text)
        queue_only = requests.get(server.urls["admin"] + "/_admin/requests?service=queue&status=2xx",
                                  headers=server.admin_headers, timeout=10, proxies={"http": None, "https": None}).json()
        check("filters apply", queue_only["returned"] >= 2 and all(e["service"] == "queue" for e in queue_only["requests"]))
    finally:
        server.stop()
    print(f"{len(PASSED)} checks passed")


if __name__ == "__main__":
    sys.exit(main())
