#!/usr/bin/env python3
"""Official-SDK round trip of `azuifer seed export`, checkpoints and live reset (ADR-0071 to 0073).

    pip install azure-storage-blob azure-storage-queue azure-storage-file-share azure-data-tables requests
    python tests/v030_seed_export_sdk.py [--binary target/debug/azuifer]

Starts the built binary itself, on the public development account over plain HTTP:

1. fills a persistent data directory through the Blob, Queue, Table and Files SDKs;
2. stops it and runs `azuifer seed export`, then `azuifer config validate` on the bundle;
3. boots a brand-new instance from the bundle with `--admin-checkpoints --admin-reset` and
   reads everything back through the SDKs;
4. takes a checkpoint, changes the data, restores it, and checks the baseline again;
5. changes the data again and calls `POST /_admin/reset?reseed=true`, which must bring back
   the exported fixtures.

Exits non-zero if any check fails. It is a compatibility run, not part of `cargo test`.
"""

import argparse
import datetime
import os
import subprocess
import sys
import tempfile
import threading
import traceback
import uuid
from pathlib import Path

import requests
from azure.core.credentials import AzureNamedKeyCredential
from azure.core.exceptions import ResourceNotFoundError
from azure.data.tables import EdmType, EntityProperty, TableServiceClient
from azure.storage.blob import BlobServiceClient, ContentSettings
from azure.storage.fileshare import ContentSettings as FileContentSettings
from azure.storage.fileshare import ShareServiceClient
from azure.storage.queue import QueueServiceClient
from sdk_v030.run import fixture_admin_headers

ACCOUNT = "devstoreaccount1"
# The public development key; never a production credential.
KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="

BINARY = bytes(range(256)) * 40
UNICODE = "GrÃ¼ÃŸe, cafÃ© â˜• â€” ä½ å¥½\n".encode("utf-8")
SHARE_BYTES = b"\x00\x01share\xff\xfe" * 100
STAMP = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
GUID = uuid.UUID("12345678-1234-5678-1234-567812345678")


def environment():
    return {k: v for k, v in os.environ.items() if not k.upper().startswith(("AZUIFER_", "AZURITE_"))}


class Server:
    def __init__(self, binary, *args):
        command = [binary, "serve", "--port", "0", "--admin-port", "0"]
        command += [*args, "--shutdown-on-stdin-eof"]
        env = environment()
        self.admin_headers = fixture_admin_headers(env)
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env, text=True
        )
        self.urls = {}
        for line in self.process.stdout:
            name, _, value = line.strip().partition("=")
            if name.endswith("_url"):
                self.urls[name[: -len("_url")]] = value
            if name == "admin_url":
                break
        threading.Thread(target=lambda: [None for _ in self.process.stdout], daemon=True).start()
        if "blob" not in self.urls:
            raise RuntimeError("server did not report its listeners")

    def endpoint(self, service):
        return f"{self.urls[service]}/{ACCOUNT}"

    def admin(self, method, path):
        return requests.request(method, f"{self.urls['admin']}{path}", headers=self.admin_headers, timeout=60)

    def stop(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.process.kill()
        assert self.process.returncode == 0, self.process.returncode


class Clients:
    def __init__(self, server):
        self.blob = BlobServiceClient(server.endpoint("blob"), credential={"account_name": ACCOUNT, "account_key": KEY})
        self.queue = QueueServiceClient(server.endpoint("queue"), credential={"account_name": ACCOUNT, "account_key": KEY})
        self.table = TableServiceClient(server.endpoint("table"), credential=AzureNamedKeyCredential(ACCOUNT, KEY))
        self.file = ShareServiceClient(server.endpoint("file"), credential={"account_name": ACCOUNT, "account_key": KEY})


def populate(clients):
    container = clients.blob.create_container("assets", metadata={"team": "core"})
    container.upload_blob(
        "images/logo.bin", BINARY, metadata={"origin": "sdk", "kind": "binary"},
        content_settings=ContentSettings(content_type="image/x-test"),
    )
    container.get_blob_client("images/logo.bin").set_blob_tags({"stage": "dev", "owner": "qa"})
    container.upload_blob(
        "docs/Ã¼ file.txt", UNICODE, metadata={"lang": "multi"},
        content_settings=ContentSettings(content_type="text/plain; charset=utf-8"),
    )
    clients.blob.create_container("empty-box")

    queue = clients.queue.create_queue("jobs", metadata={"tier": "fast"})
    for text in ("first job", "second job â€” Ã¼", "third"):
        queue.send_message(text)
    clients.queue.create_queue("idle")

    table = clients.table.create_table("Products")
    table.create_entity({
        "PartitionKey": "demo", "RowKey": "typed",
        "Name": "cafÃ©", "Count": 7, "Active": True, "Ratio": 2.5,
        "Big": EntityProperty(5000000000, EdmType.INT64),
        "Raw": b"\x00\xffbytes",
        "When": STAMP,
        "Id": GUID,
    })
    table.create_entity({"PartitionKey": "demo", "RowKey": "plain", "Note": "second"})
    clients.table.create_table("Unused")

    share = clients.file.create_share("docs", quota=5, metadata={"team": "docs"})
    share.create_directory("guides")
    share.create_directory("guides/deep")
    share.get_directory_client("guides").get_file_client("start.bin").upload_file(
        SHARE_BYTES, metadata={"author": "sdk"}, content_settings=FileContentSettings(content_type="application/x-doc"),
    )
    share.get_directory_client("guides/deep").get_file_client("n.txt").upload_file(
        b"nested", content_settings=FileContentSettings(content_type="text/plain")
    )
    share.get_file_client("top.txt").upload_file(b"top", metadata={"level": "root"})


def verify(clients, label):
    """Everything `populate` wrote, read back through the SDKs."""
    containers = {c.name: c for c in clients.blob.list_containers(include_metadata=True)}
    assert {"assets", "empty-box"} <= set(containers), (label, list(containers))
    assert containers["assets"].metadata == {"team": "core"}, (label, containers["assets"].metadata)
    assets = clients.blob.get_container_client("assets")
    logo = assets.get_blob_client("images/logo.bin")
    assert logo.download_blob().readall() == BINARY, label
    props = logo.get_blob_properties()
    assert props.metadata == {"origin": "sdk", "kind": "binary"}, (label, props.metadata)
    assert props.content_settings.content_type == "image/x-test", label
    assert logo.get_blob_tags() == {"stage": "dev", "owner": "qa"}, label
    text = assets.get_blob_client("docs/Ã¼ file.txt")
    assert text.download_blob().readall() == UNICODE, label
    assert text.get_blob_properties().metadata == {"lang": "multi"}, label
    assert text.get_blob_properties().content_settings.content_type == "text/plain; charset=utf-8", label

    queues = {q.name: q for q in clients.queue.list_queues(include_metadata=True)}
    assert {"jobs", "idle"} <= set(queues) and queues["jobs"].metadata == {"tier": "fast"}, (label, list(queues))
    jobs = clients.queue.get_queue_client("jobs")
    assert [m.content for m in jobs.peek_messages(max_messages=32)] == ["first job", "second job â€” Ã¼", "third"], label
    assert list(clients.queue.get_queue_client("idle").peek_messages()) == [], label

    assert {"Products", "Unused"} <= {t.name for t in clients.table.list_tables()}, label
    products = clients.table.get_table_client("Products")
    typed = products.get_entity("demo", "typed")
    assert typed["Name"] == "cafÃ©" and typed["Count"] == 7 and typed["Active"] is True, (label, dict(typed))
    assert typed["Ratio"] == 2.5 and typed["Raw"] == b"\x00\xffbytes" and typed["Id"] == GUID, (label, dict(typed))
    assert typed["When"] == STAMP, (label, typed["When"])
    big = typed["Big"]
    assert (big.value, big.edm_type) == (5000000000, EdmType.INT64), (label, big)
    assert products.get_entity("demo", "plain")["Note"] == "second", label
    assert len(list(products.list_entities())) == 2, label

    shares = {s.name: s for s in clients.file.list_shares(include_metadata=True)}
    assert shares["docs"].metadata == {"team": "docs"} and shares["docs"].quota == 5, (label, shares["docs"].metadata)
    docs = clients.file.get_share_client("docs")
    start = docs.get_file_client("guides/start.bin")
    assert start.download_file().readall() == SHARE_BYTES, label
    start_props = start.get_file_properties()
    assert start_props.metadata == {"author": "sdk"}, (label, start_props.metadata)
    assert start_props.content_settings.content_type == "application/x-doc", label
    assert docs.get_file_client("guides/deep/n.txt").download_file().readall() == b"nested", label
    top = docs.get_file_client("top.txt")
    assert top.download_file().readall() == b"top" and top.get_file_properties().metadata == {"level": "root"}, label


def disturb(clients):
    """Changes every service, so a restore or reseed has something to undo."""
    assets = clients.blob.get_container_client("assets")
    assets.get_blob_client("images/logo.bin").delete_blob()
    assets.upload_blob("added-later.txt", b"intruder")
    jobs = clients.queue.get_queue_client("jobs")
    jobs.clear_messages()
    jobs.send_message("only job")
    clients.table.get_table_client("Products").delete_entity("demo", "typed")
    docs = clients.file.get_share_client("docs")
    docs.get_file_client("top.txt").delete_file()
    docs.get_file_client("extra.txt").upload_file(b"extra")


def disturbed(clients):
    assets = clients.blob.get_container_client("assets")
    try:
        assets.get_blob_client("images/logo.bin").get_blob_properties()
    except ResourceNotFoundError:
        pass
    else:
        raise AssertionError("the disturbance did not delete the blob")
    assert assets.get_blob_client("added-later.txt").download_blob().readall() == b"intruder"


def gone(clients):
    try:
        clients.blob.get_container_client("assets").get_blob_client("added-later.txt").get_blob_properties()
    except ResourceNotFoundError:
        return
    raise AssertionError("a blob written after the baseline survived")


def run(binary, args, **options):
    return subprocess.run([binary, *args], capture_output=True, text=True, env=environment(), timeout=180, **options)


def main():
    parser = argparse.ArgumentParser()
    default = os.path.join(os.path.dirname(__file__), "..", "target", "debug", "azuifer")
    parser.add_argument("--binary", default=default + (".exe" if os.name == "nt" else ""))
    binary = parser.parse_args().binary
    failures = 0
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        data, bundle, fresh = scratch / "data", scratch / "bundle", scratch / "fresh"
        steps = []

        def step(function):
            nonlocal failures
            try:
                function()
                print(f"PASS {function.__name__}")
            except Exception:
                failures += 1
                print(f"FAIL {function.__name__}")
                traceback.print_exc()
                raise SystemExit(1)
            return function

        @step
        def populate_a_persistent_instance_through_the_sdks():
            server = Server(binary, "--location", str(data))
            try:
                clients = Clients(server)
                populate(clients)
                verify(clients, "source")
            finally:
                server.stop()

        @step
        def export_the_stopped_data_directory_as_a_valid_bundle():
            done = run(binary, ["seed", "export", "--location", str(data), "--out", str(bundle)])
            assert done.returncode == 0, done.stderr
            assert "Account keys were not copied" in done.stdout, done.stdout
            config = bundle / "azuifer.toml"
            text = config.read_text(encoding="utf-8")
            assert KEY in text and "fixtures/0001.bin" in text, text
            assert len(list((bundle / "fixtures").iterdir())) == 5, list((bundle / "fixtures").iterdir())
            valid = run(binary, ["config", "validate", "--config", str(config)])
            assert valid.returncode == 0, valid.stderr

        server = None

        @step
        def a_new_instance_from_the_bundle_serves_the_same_data():
            nonlocal server
            server = Server(
                binary, "--config", str(bundle / "azuifer.toml"), "--location", str(fresh),
                "--admin-checkpoints", "--admin-reset",
            )
            verify(Clients(server), "bundle")

        try:
            clients = Clients(server)

            @step
            def a_checkpoint_restores_the_exported_baseline_after_changes():
                created = server.admin("POST", "/_admin/checkpoints/baseline")
                assert created.status_code == 201, created.text
                disturb(clients)
                disturbed(clients)
                restored = server.admin("POST", "/_admin/checkpoints/baseline/restore")
                assert restored.status_code == 204, (restored.status_code, restored.text)
                verify(clients, "restored")
                gone(clients)

            @step
            def a_live_reset_with_reseed_brings_back_the_exported_fixtures():
                disturb(clients)
                disturbed(clients)
                reset = server.admin("POST", "/_admin/reset?reseed=true")
                assert reset.status_code == 200, (reset.status_code, reset.text)
                assert reset.json()["reseeded"] is True, reset.text
                verify(clients, "reseeded")
                gone(clients)

            @step
            def a_second_export_of_the_new_instance_matches_the_first():
                nonlocal server
                server.stop()
                again = scratch / "bundle2"
                done = run(binary, ["seed", "export", "--config", str(bundle / "azuifer.toml"), "--location", str(fresh), "--out", str(again)])
                assert done.returncode == 0, done.stderr
                first = {p.relative_to(bundle).as_posix(): p.read_bytes() for p in bundle.rglob("*") if p.is_file()}
                second = {p.relative_to(again).as_posix(): p.read_bytes() for p in again.rglob("*") if p.is_file()}
                first_text = first.pop("azuifer.toml").decode("utf-8")
                second_text = second.pop("azuifer.toml").decode("utf-8")
                # A message's remaining lifetime is the one value that differs between runs.
                strip = lambda text: "\n".join(l for l in text.splitlines() if not l.startswith("ttl_seconds"))
                assert strip(first_text) == strip(second_text)
                assert first == second
                server = None
        finally:
            if server is not None:
                server.stop()
    print(f"{'all steps passed' if not failures else f'{failures} failed'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
