# /// script
# requires-python = ">=3.11"
# dependencies = ["azure-storage-blob", "azure-storage-file-datalake", "azure-storage-queue", "azure-data-tables", "azure-storage-file-share"]
# ///
"""Restore a disk-backed, client-built baseline twice using five official Azure SDK clients.

Run `uv run --script tests/v030_ops_sdk.py --binary <azuifer>` on a host where
devstoreaccount1.{blob,dfs}.localhost resolve to loopback. No Azure credentials are used.
"""

import argparse
import base64
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import tempfile
import time
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from azure.core.credentials import AzureSasCredential
from azure.data.tables import EdmType, TableServiceClient
from azure.storage.blob import BlobServiceClient, generate_account_sas
from azure.storage.filedatalake import DataLakeServiceClient
from azure.storage.fileshare import ShareServiceClient
from azure.storage.queue import QueueServiceClient

from sdk_v030.run import ACCOUNT, FIXTURE_READS, PAYLOAD, server, verify_reads, write_fixtures

CHECKPOINT = "/_admin/checkpoints/baseline"
RUNTIME = b"created by the SDK, not a configured seed"
CHANGED = b"body-only-marker-after-the-checkpoint"


def verify_state(blob, lake, queue, table, file):
    props = blob.get_blob_properties()
    assert blob.download_blob().readall() == PAYLOAD
    assert props.metadata == {"origin": "disk"} and props.content_settings.content_type == "application/x-seed"
    assert blob.get_blob_tags() == {"stage": "baseline"}

    assert [p.name for p in lake.get_paths()] == ["runtime.bin"]
    path = lake.get_file_client("runtime.bin")
    assert path.download_file().readall() == RUNTIME
    msg, = queue.peek_messages(max_messages=32)
    assert msg.content == "fixture-job" and msg.dequeue_count == 0
    entity = table.get_entity("p", "r")
    units = entity["Units"]
    assert (units.edm_type, units.value) == (EdmType.INT64, 5_000_000_000)
    assert [(e["PartitionKey"], e["RowKey"]) for e in table.list_entities()] == [("p", "r")]
    fp = file.get_file_properties()
    assert fp.metadata == {"source": "fixture"} and fp.content_settings.content_type == "application/x-file-seed"
    assert file.download_file().readall() == PAYLOAD
    return props.etag, path.get_file_properties().etag, msg.id, entity.metadata["etag"], fp.etag


def mutate(blob, lake, queue, table, file):
    blob.upload_blob(CHANGED, overwrite=True, metadata={"origin": "runtime"}, tags={"stage": "changed"})
    assert blob.download_blob().readall() == CHANGED and blob.get_blob_tags() == {"stage": "changed"}
    lake.get_file_client("runtime.bin").delete_file()
    lake.get_file_client("later.bin").upload_data(CHANGED, overwrite=True)
    assert [p.name for p in lake.get_paths()] == ["later.bin"]
    message = queue.receive_message()
    assert message.content == "fixture-job" and message.pop_receipt
    updated = queue.update_message(message, content="updated", visibility_timeout=30)
    assert updated.pop_receipt and updated.pop_receipt != message.pop_receipt
    queue.delete_message(updated)
    queue.send_message(CHANGED.decode())
    assert [m.content for m in queue.peek_messages()] == [CHANGED.decode()]
    table.delete_entity("p", "r")
    table.create_entity({"PartitionKey": "p", "RowKey": "later", "Temp": True})
    assert [e["RowKey"] for e in table.list_entities()] == ["later"]
    file.delete_file()
    assert not file.exists()
    file.upload_file(CHANGED, metadata={"source": "runtime"})
    assert file.download_file().readall() == CHANGED
    return {"Queue pop receipt": message.pop_receipt, "updated Queue pop receipt": updated.pop_receipt}


def verify_mutations(entries):
    writes = {(e["service"], e["method"], unquote(e["path"]).removeprefix(f"/{ACCOUNT}"))
              for e in entries if 200 <= e["status"] < 300}
    expected = {("blob", "PUT", "/vault/seed.bin"), ("dfs", "DELETE", "/lake/runtime.bin"),
                ("table", "DELETE", FIXTURE_READS["table"]), ("file", "DELETE", FIXTURE_READS["file"])}
    assert expected <= writes, f"inspector is missing SDK mutations: {expected - writes}"
    receipts = {e["method"] for e in entries if e["service"] == "queue" and e["status"] == 204
                and parse_qs(e.get("query", "")).get("popreceipt") == ["REDACTED"]}
    assert {"PUT", "DELETE"} <= receipts, "inspector did not mask both Queue pop receipts"


def run(binary):
    key = base64.b64encode(os.urandom(32)).decode()
    sas = generate_account_sas(ACCOUNT, key, services="bqtf", resource_types="sco", permission="rwdlacupt",
                               expiry=datetime.now(timezone.utc) + timedelta(hours=2))
    with tempfile.TemporaryDirectory(prefix="azuifer-ops-sdk-") as directory, ExitStack() as stack:
        root = Path(directory)
        location = root / "data"
        write_fixtures(root, key)
        urls, auth = stack.enter_context(server(binary, root, "--location", location, "--admin-checkpoints",
                                          "--request-log-size", "200"))
        options = {"connection_verify": urls["tls_cert"], "retry_total": 0, "use_env_settings": False}
        endpoints = {s: f"{urls[s + '_url']}/{ACCOUNT}" for s in ("blob", "queue", "table", "file")}
        dfs = f"https://{ACCOUNT}.dfs.localhost:{urlsplit(urls['dfs_url']).port}"
        blob = stack.enter_context(BlobServiceClient(endpoints["blob"], sas, **options)).get_blob_client("vault", "seed.bin")
        lake = stack.enter_context(DataLakeServiceClient(dfs, sas, **options)).get_file_system_client("lake")
        queue = stack.enter_context(QueueServiceClient(endpoints["queue"], sas, **options)).get_queue_client("jobs")
        table = stack.enter_context(TableServiceClient(endpoints["table"], credential=AzureSasCredential(sas),
                                                       **options)).get_table_client("Items")
        file = stack.enter_context(ShareServiceClient(endpoints["file"], sas, **options)).get_share_client(
            "docs").get_file_client("nested/seed.bin")
        clients = blob, lake, queue, table, file
        opener = build_opener(ProxyHandler({}))

        def admin(path, method="GET", status=200):
            request = Request(urls["admin_url"] + path, method=method, headers=auth)
            with opener.open(request, timeout=15) as response:
                body = response.read()
                assert response.status == status
                return json.loads(body) if body else None

        def check_offset(seconds):
            before = time.time_ns() // 1_000_000
            wall = admin("/_azuifer/clock")["unix_ms"] - seconds * 1000
            assert before - 100 <= wall <= time.time_ns() // 1_000_000 + 100, "wrong test-clock offset"

        secrets = {"account key": key, "SAS signature": parse_qs(sas)["sig"][0],
                   "baseline body": RUNTIME.decode(), "mutation body": CHANGED.decode()}

        def inspector():
            report = admin("/_admin/requests?limit=200")
            assert report["capacity"] == 200 and report["evicted"] == 0
            text = unquote(json.dumps(report))
            for label, secret in secrets.items():
                if secret in text:
                    raise AssertionError(f"request inspector disclosed the {label}")
            return report["requests"]

        # A fresh reseed cannot reproduce this object, or the identities recorded below.
        keyed = stack.enter_context(BlobServiceClient(endpoints["blob"], {"account_name": ACCOUNT, "account_key": key},
                                                      **options))

        def remember_auth(response):
            authorization = response.http_request.headers["Authorization"]
            assert authorization.startswith("SharedKey ")
            secrets["Shared Key signature"] = authorization.split(":")[-1]

        keyed.get_blob_client("lake", "runtime.bin").upload_blob(RUNTIME, raw_response_hook=remember_auth)
        assert "Shared Key signature" in secrets
        observed = {**FIXTURE_READS, "dfs": "/lake/runtime.bin"}
        baseline = verify_state(*clients)
        verify_reads(inspector(), observed)
        live = set(location.rglob("extent-*"))
        assert live, "persistent SDK baseline must include disk extents"
        admin("/_azuifer/clock/advance?seconds=60", "POST")
        image = admin(CHECKPOINT, "POST", 201)
        assert image["name"] == "baseline" and image["extent_count"] == len(live)
        saved = set(location.rglob("extent-*"))
        secrets.update(mutate(*clients))
        admin("/_azuifer/clock/advance?seconds=300", "POST")
        check_offset(360)
        mark = admin("/_admin/requests?limit=1")["recorded"]
        for _ in range(2):
            admin(CHECKPOINT + "/restore", "POST", 204)
            check_offset(60)
            assert verify_state(*clients) == baseline, "restore changed a saved ETag or message ID"
            assert set(location.rglob("extent-*")) == saved, "restored disk extents differ from capture"
            entries = inspector()
            verify_reads([e for e in entries if e["sequence"] > mark], observed)
            mark = entries[0]["sequence"]

        verify_mutations(entries)
        admin(CHECKPOINT, "DELETE", 204)
        assert set(location.rglob("extent-*")) == live, "checkpoint deletion left image extents"
        reset = admin("/_admin/reset", "POST")
        assert reset["reseeded"] is False
        assert not any(location.rglob("extent-*")), "reset left unreferenced live extents"
    print("PASS five SDKs: disk fixtures, twice-restored state and clock, no leaked extents or inspector secrets")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    default = Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug" / ("azuifer.exe" if os.name == "nt" else "azuifer")
    parser.add_argument("--binary", type=Path, default=default)
    run(parser.parse_args().binary.resolve(strict=True))
