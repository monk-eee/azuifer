# /// script
# requires-python = ">=3.11"
# dependencies = ["azure-storage-blob", "azure-storage-queue", "azure-data-tables", "prometheus-client"]
# ///
"""Scrape a native Azurite-mode instance before and after signed SDK requests."""

import argparse
import base64
from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import tempfile
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import ProxyHandler, build_opener

from azure.core.credentials import AzureNamedKeyCredential
from azure.core.exceptions import ResourceNotFoundError
from azure.data.tables import TableServiceClient
from azure.storage.blob import BlobClient, BlobServiceClient, generate_blob_sas
from azure.storage.queue import QueueServiceClient
from prometheus_client.parser import text_string_to_metric_families

from sdk_v030.run import fixture_admin_headers, running_server
from urllib.request import Request


def scrape(url, secrets, auth):
    with build_opener(ProxyHandler({})).open(Request(url + "/metrics", headers=auth), timeout=10) as response:
        assert response.status == 200
        assert response.headers.get_content_type() == "text/plain"
        assert response.headers.get_param("version") == "0.0.4"
        text = response.read().decode("utf-8")
    assert text.endswith("\n"), "Prometheus text must end with a newline"
    if any(secret in unquote(text) for secret in secrets):
        raise AssertionError("metrics exposed a test credential or payload")

    families = list(text_string_to_metric_families(text))
    requests, = [f for f in families if f.name == "azuifer_http_requests"]
    assert requests.type == "counter"
    counts = Counter()
    for sample in requests.samples:
        assert sample.name == "azuifer_http_requests_total" and set(sample.labels) == {"service", "status"}
        series = sample.labels["service"], sample.labels["status"]
        assert series not in counts and sample.value >= 0 and float(sample.value).is_integer()
        counts[series] = int(sample.value)
    return counts


def run(binary, ports):
    primary, secondary, other = (base64.b64encode(os.urandom(32)).decode() for _ in range(3))
    payload = "private-dropin-body"
    secrets = {primary, secondary, other, payload, "SharedKey "}
    observed = Counter()

    def observe(service):
        def capture(reply):
            auth = reply.http_request.headers.get("Authorization")
            if auth:
                assert auth.startswith(("SharedKey ", "SharedKeyLite "))
                secrets.add(auth.split(":", 1)[1])
            else:
                signature, = parse_qs(urlsplit(reply.http_request.url).query)["sig"]
                secrets.add(signature)
            observed[service, str(reply.http_response.status_code)] += 1
        return capture

    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("AZUIFER_", "AZURITE_", "OTEL_"))}
    env.update(AZURITE_ACCOUNTS=f"firstacct:{primary}:{secondary};secondacct:{other}",
               AZUIFER_PROMETHEUS="true", AZUIFER_ADMIN_PORT="0")
    auth = fixture_admin_headers(env)
    secrets.add(env["AZUIFER_ADMIN_TOKEN"])
    args = [binary, "azurite", "--blobHost", "localhost", "--blobPort", str(ports[0]),
            "--queueHost", "127.0.0.1", "--queuePort", str(ports[1]), "--tableHost", "localhost", "--tablePort", str(ports[2]),
            "--inMemoryPersistence", "--loose", "--silent", "--shutdown-on-stdin-eof"]
    with tempfile.TemporaryDirectory(prefix="azuifer-dropin-metrics-") as directory, ExitStack() as stack:
        urls = stack.enter_context(running_server(args, Path(directory), env))
        endpoints = {k.removesuffix("_url"): v for k, v in urls.items() if k.endswith("_url")}
        assert set(endpoints) == {"blob", "queue", "table", "admin"}
        addresses = [urlsplit(v) for v in endpoints.values()]
        assert all(a.hostname == "127.0.0.1" and a.port for a in addresses)
        assert len({a.port for a in addresses}) == len(addresses)
        for service, requested in zip(("blob", "queue", "table"), ports, strict=True):
            if requested:
                assert urlsplit(endpoints[service]).port == requested, f"ignored --{service}Port"
        before = scrape(endpoints["admin"], secrets, auth)
        options = {"retry_total": 0, "use_env_settings": False}
        blobs = stack.enter_context(BlobServiceClient(
            endpoints["blob"] + "/firstacct", credential={"account_name": "firstacct", "account_key": primary},
            api_version="2024-11-04", **options))
        queues = stack.enter_context(QueueServiceClient(endpoints["queue"] + "/firstacct",
            credential={"account_name": "firstacct", "account_key": secondary}, **options))
        tables = stack.enter_context(TableServiceClient(endpoints["table"] + "/secondacct",
            credential=AzureNamedKeyCredential("secondacct", other), **options))

        blob_hook, queue_hook, table_hook = (observe(s) for s in ("blob", "queue", "table"))
        box = blobs.create_container("dropin", headers={"x-ms-useragent": "dropin-e2e"}, raw_response_hook=blob_hook)
        obj = box.get_blob_client("item")
        obj.upload_blob(payload.encode(), raw_response_hook=blob_hook)
        assert obj.download_blob(raw_response_hook=blob_hook).readall() == payload.encode()
        token = generate_blob_sas("firstacct", box.container_name, obj.blob_name, account_key=primary,
                                  permission="r", expiry=datetime.now(timezone.utc) + timedelta(hours=1))
        sas_blob = stack.enter_context(BlobClient.from_blob_url(obj.url, credential=token, **options))
        assert sas_blob.download_blob(raw_response_hook=blob_hook).readall() == payload.encode()
        try:
            box.get_blob_client("absent").get_blob_properties(raw_response_hook=blob_hook)
        except ResourceNotFoundError as e:
            assert e.status_code == 404
        else:
            raise AssertionError("missing blob did not return 404")
        queue = queues.create_queue("jobs", raw_response_hook=queue_hook)
        queue.send_message(payload, raw_response_hook=queue_hook)
        assert [m.content for m in queue.peek_messages(raw_response_hook=queue_hook)] == [payload]
        table = tables.create_table("Items", raw_response_hook=table_hook)
        table.create_entity({"PartitionKey": "p", "RowKey": "r", "Note": payload}, raw_response_hook=table_hook)
        assert table.get_entity("p", "r", raw_response_hook=table_hook)["Note"] == payload

        after = scrape(endpoints["admin"], secrets, auth)
        assert observed["blob", "200"] + observed["blob", "206"] == 2 and observed["blob", "404"] == 1
        assert {s for s, status in observed if status.startswith("2")} == {"blob", "queue", "table"}
        assert after == before + observed, f"request/status counters differ from the SDK responses: {before}, {observed}, {after}"
    print("PASS Azurite drop-in: Prometheus counter deltas match",
          ", ".join(f"{s}/{status}={count}" for (s, status), count in sorted(observed.items())))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--ports", type=int, nargs=3, metavar=("BLOB", "QUEUE", "TABLE"), default=(0, 0, 0),
                        help="requested data ports (default: ephemeral for parallel local runs)")
    args = parser.parse_args()
    run(args.binary.resolve(strict=True), args.ports)
