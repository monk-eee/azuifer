# /// script
# requires-python = ">=3.11"
# dependencies = ["azure-storage-blob", "azure-storage-queue", "azure-data-tables"]
# ///
"""Exercise the literal Azurite development connection string with three official SDKs.

Run after cargo build, with loopback ports 10000-10002 and 10005 available.
"""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import tempfile

from azure.data.tables import TableServiceClient
from azure.storage.blob import BlobServiceClient
from azure.storage.queue import QueueServiceClient

from sdk_v030.run import running_server


def run(binary):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("AZUIFER_", "AZURITE_", "OTEL_"))}
    args = [binary, "azurite", "--blobHost", "127.0.0.1", "--blobPort", "10000",
            "--queueHost", "127.0.0.1", "--queuePort", "10001", "--tableHost", "127.0.0.1", "--tablePort", "10002",
            "--inMemoryPersistence", "--loose", "--skipApiVersionCheck", "--silent"]
    connection = "UseDevelopmentStorage=true"
    options = {"retry_total": 0, "use_env_settings": False}
    with tempfile.TemporaryDirectory(prefix="azuifer-azurite-sdk-") as directory, ExitStack() as stack:
        urls = stack.enter_context(running_server(args, Path(directory), env))
        blobs = stack.enter_context(BlobServiceClient.from_connection_string(connection, **options))
        queues = stack.enter_context(QueueServiceClient.from_connection_string(connection, **options))
        tables = stack.enter_context(TableServiceClient.from_connection_string(connection, **options))
        for service, client in (("blob", blobs), ("queue", queues), ("table", tables)):
            assert client.url.rstrip("/") == f"{urls[service + '_url']}/devstoreaccount1", service

        container = blobs.create_container("dropin")
        blob = container.upload_blob("payload", b"\x00drop-in\xff")
        assert blob.download_blob().readall() == b"\x00drop-in\xff"

        queue = queues.create_queue("jobs")
        sent = queue.send_message("drop-in job")
        received = queue.receive_message()
        assert received.id == sent.id and received.content == "drop-in job"
        assert queue.get_queue_properties().approximate_message_count == 1
        queue.delete_message(received)
        assert queue.get_queue_properties().approximate_message_count == 0

        table = tables.create_table("Items")
        for partition, units in (("selected", 42), ("other", 7)):
            table.create_entity({"PartitionKey": partition, "RowKey": "row", "Units": units})
        query = "PartitionKey eq 'selected'"
        assert [(e["RowKey"], e["Units"]) for e in table.query_entities(query)] == [("row", 42)]
        table.delete_entity("selected", "row")
        assert not list(table.query_entities(query))
        assert table.get_entity("other", "row")["Units"] == 7
    print("PASS UseDevelopmentStorage=true: Blob round-trip, Queue receive/delete, Table query/delete")


if __name__ == "__main__":
    default = Path(os.environ.get("CARGO_TARGET_DIR", "target")) / "debug" / ("azuifer.exe" if os.name == "nt" else "azuifer")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=default)
    run(parser.parse_args().binary.resolve(strict=True))
