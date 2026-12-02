"""Exercise a held (pending) Copy Blob, Abort Copy Blob, and the container version-level
immutability flag with the Azure Storage Blob Python SDK against a running Azuifer
Blob listener (ADR-0068).

Start Azuifer with the test clock and a 60 second hold, and a container that was
seeded with `immutable_storage_with_versioning = true` (Azure sets that flag outside
the data plane, so the SDK can only read it):

    azuifer serve --in-memory --test-clock \
        --async-copy-delay-seconds 60 --config azuifer.toml

    pip install azure-storage-blob requests
    python tests/blob_async_copy_sdk.py --blob-url http://127.0.0.1:10000 \
        --immutable-container vault

The hold must stay under the 15 minute Shared Key skew window, because the SDK signs with
the real time while the test clock moves the server's. The default account and key are the
public development-storage fixture.
"""

import argparse
import os
import sys
import time
import traceback
import uuid

import requests
from azure.core.exceptions import HttpResponseError
from azure.storage.blob import BlobServiceClient

ACCOUNT = "devstoreaccount1"
# The well-known public development-storage key; never a production credential.
PUBLIC_DEV_KEY = (
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
)
HOLD_SECONDS = 60
BODY = b"hello world"

RESULTS = []
CHECKS = []


def check(name):
    def wrap(function):
        def run(context):
            started = time.monotonic()
            try:
                function(context)
            except Exception:
                RESULTS.append((name, "FAIL", traceback.format_exc()))
                print(f"FAIL {name}")
                return
            RESULTS.append((name, "PASS", f"{time.monotonic() - started:.2f}s"))
            print(f"PASS {name}")

        CHECKS.append(run)
        return run

    return wrap


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def expect(code, call):
    try:
        call()
    except HttpResponseError as error:
        actual = getattr(error, "error_code", None)
        actual = getattr(actual, "value", actual)
        require(actual == code, f"expected {code}, got {actual}: {error}")
        return
    raise AssertionError(f"expected {code}, but the call succeeded")


class Context:
    def __init__(self, blob_url, account, key, immutable_container):
        self.blob_url = blob_url.rstrip("/")
        self.account_url = f"{self.blob_url}/{account}"
        self.service = BlobServiceClient(self.account_url, credential=key)
        self.immutable_container = immutable_container
        self.container_name = "copy-" + uuid.uuid4().hex[:12]
        self.container = self.service.create_container(self.container_name)
        self.source = self.container.get_blob_client("source")
        self.source.upload_blob(BODY, overwrite=True)

    def advance(self, seconds):
        response = requests.post(
            f"{self.blob_url}/_azuifer/clock/advance", params={"seconds": seconds}, timeout=10
        )
        require(response.status_code == 200, f"clock advance answered {response.status_code}")


@check("a copy without requires_sync stays pending and reports its progress")
def pending_copy(ctx):
    destination = ctx.container.get_blob_client("pending")
    started = destination.start_copy_from_url(ctx.source.url)
    require(started["copy_status"] == "pending", started)
    properties = destination.get_blob_properties()
    require(properties.copy.status == "pending", properties.copy.status)
    require(properties.copy.id == started["copy_id"], "the copy id is stable")
    require(properties.copy.progress == f"0/{len(BODY)}", properties.copy.progress)
    require(properties.size == 0, "the destination is empty while the copy is pending")
    require(destination.download_blob().readall() == b"", "nothing to read yet")
    # Azure lets metadata and snapshots through while the copy is pending (B-60).
    destination.set_blob_metadata({"a": "b"})
    require(destination.create_snapshot()["snapshot"], "a pending destination can be snapshotted")
    require(destination.get_blob_properties().copy.status == "pending", "still pending")
    listed = {b.name: b for b in ctx.container.list_blobs(include=["copy"])}
    require(listed["pending"].copy.status == "pending", "List Blobs include=copy shows pending")
    ctx.advance(HOLD_SECONDS)
    done = destination.get_blob_properties()
    require(done.copy.status == "success", done.copy.status)
    require(done.copy.completion_time is not None, "a finished copy has a completion time")
    require(done.size == len(BODY), done.size)
    require(destination.download_blob().readall() == BODY, "the copied bytes arrive")
    expect("NoPendingCopyOperation", lambda: destination.abort_copy(started["copy_id"]))


@check("abort_copy cancels a pending copy and leaves an empty blob")
def abort_copy(ctx):
    destination = ctx.container.get_blob_client("aborted")
    started = destination.start_copy_from_url(ctx.source.url, metadata={"kept": "yes"})
    require(started["copy_status"] == "pending", started)
    expect("CopyIdMismatch", lambda: destination.abort_copy(str(uuid.uuid4())))
    destination.abort_copy(started["copy_id"])
    properties = destination.get_blob_properties()
    require(properties.copy.status == "aborted", properties.copy.status)
    require(properties.size == 0, properties.size)
    require(properties.metadata.get("kept") == "yes", properties.metadata)
    ctx.advance(HOLD_SECONDS)
    require(destination.get_blob_properties().size == 0, "an aborted copy never delivers")


@check("requires_sync completes the copy before the response")
def requires_sync(ctx):
    destination = ctx.container.get_blob_client("sync")
    started = destination.start_copy_from_url(ctx.source.url, requires_sync=True)
    require(started["copy_status"] == "success", started)
    require(destination.download_blob().readall() == BODY, "the bytes are there at once")


@check("a container Azure created with version-level immutability reports it")
def immutable_flag(ctx):
    if not ctx.immutable_container:
        print("     (no --immutable-container given)")
        return
    sealed = ctx.service.get_container_client(ctx.immutable_container).get_container_properties()
    require(sealed.immutable_storage_with_versioning_enabled is True, sealed)
    require(not ctx.container.get_container_properties().immutable_storage_with_versioning_enabled, "a plain container does not")
    listed = {c.name: c for c in ctx.service.list_containers()}
    require(listed[ctx.immutable_container].immutable_storage_with_versioning_enabled is True, "list shows it")


@check("clean up")
def cleanup(ctx):
    ctx.container.delete_container()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--blob-url", default="http://127.0.0.1:10000")
    parser.add_argument("--account", default=ACCOUNT)
    parser.add_argument("--immutable-container", default="")
    arguments = parser.parse_args()
    key = os.environ.get("AZUIFER_ACCOUNT_KEY", PUBLIC_DEV_KEY)
    context = Context(arguments.blob_url, arguments.account, key, arguments.immutable_container)
    for run in CHECKS:
        run(context)
    failed = [result for result in RESULTS if result[1] == "FAIL"]
    for name, _, detail in failed:
        print(f"\n--- {name}\n{detail}")
    print(f"\n{len(RESULTS) - len(failed)} passed, {len(failed)} failed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
