# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""End-to-end containerized smoke test for ADR-0061 Azurite drop-in compatibility.

Runs four real journeys against the built Azure Linux distroless image (`azuifer:ci`):
  1. Aspire / Testcontainers `azurite --blobHost 0.0.0.0 ... --location /data --loose
     --skipApiVersionCheck` with `UseDevelopmentStorage=true` across Blob, Queue, Table,
     verifying the non-loopback public dev-key warning and container health check.
  2. `AZURITE_ACCOUNTS` (with primary + secondary key rotation) + `--inMemoryPersistence`,
     verifying the custom account works and default `devstoreaccount1` is disabled.
  3. Single-service `azurite-blob --blobHost 0.0.0.0 --inMemoryPersistence`, verifying
     only Blob runs and serves requests.
  4. Security boundary regression check: bare `serve --bind 0.0.0.0 --in-memory` without
     `--allow-dev-key-on-bind` or a custom key exits non-zero refusing `PUBLIC_DEV_KEY`.

Journeys 2 and 3 mount only an admin secret file, read-only, with storage still in memory.
Every container created is labeled and removed in `finally`, and leftovers fail the run.
"""

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

DEV_ACCOUNT = "devstoreaccount1"
PUBLIC_DEV_KEY = (
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
)
BLOB_BODY = b"azurite drop-in container smoke \x00\xff"
QUEUE_MSG = "azurite drop-in queue message"
TABLE_ENTITY = {"PartitionKey": "p", "RowKey": "r", "Note": "azurite drop-in entity"}
CLI_ERRORS = (OSError, subprocess.SubprocessError)
HTTP_ERRORS = (OSError, http.client.HTTPException)


class SmokeError(Exception):
    pass


def run_raw(*args, env=None, timeout=180):
    return subprocess.run(
        args,
        env=env,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def run(*args, env=None, timeout=180):
    result = run_raw(*args, env=env, timeout=timeout)
    if result.returncode:
        detail = (result.stdout + result.stderr).strip()
        raise SmokeError(f"{' '.join(args[:4])} exited {result.returncode}: {detail}")
    return result.stdout.strip()


class Client:
    """Minimal Shared Key / SharedKeyLite HTTP client using only the Python stdlib."""

    def __init__(self, account, key_b64):
        self.account = account
        self.key = base64.b64decode(key_b64)

    def sign(self, method, route, query, body, headers, table):
        resource = f"/{self.account}/{self.account}{route}"
        if table:
            return "SharedKeyLite", f"{headers['x-ms-date']}\n{resource}"
        canonical = "".join(
            f"{name}:{value}\n"
            for name, value in sorted((k.lower(), v) for k, v in headers.items())
            if name.startswith("x-ms-")
        )
        length = str(len(body)) if body else ""
        content_type = headers.get("Content-Type", "")
        params = "".join(f"\n{name}:{value}" for name, value in sorted(query))
        return "SharedKey", (
            f"{method}\n\n\n{length}\n\n{content_type}\n\n\n\n\n\n\n{canonical}{resource}{params}"
        )

    def request(self, port, method, path, body=b"", headers=None, table=False):
        headers = dict(headers or {})
        headers["x-ms-date"] = datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
        headers.setdefault("x-ms-version", "2023-11-03")
        route, _, raw_query = path.partition("?")
        query = [tuple(pair.split("=", 1)) for pair in raw_query.split("&") if pair]
        scheme, to_sign = self.sign(method, route, query, body, headers, table)
        signature = base64.b64encode(
            hmac.new(self.key, to_sign.encode("utf-8"), hashlib.sha256).digest()
        ).decode("ascii")
        headers["Authorization"] = f"{scheme} {self.account}:{signature}"
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            conn.request(method, f"/{self.account}{path}", body=body, headers=headers)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def expect(self, wanted, port, method, path, body=b"", headers=None, table=False):
        status, payload = self.request(port, method, path, body=body, headers=headers, table=table)
        if status not in wanted:
            raise SmokeError(
                f"{method} /{self.account}{path} answered {status}, wanted {wanted}: {payload[:300]!r}"
            )
        return payload


def host_port(container, container_port):
    mapping = run("docker", "port", container, f"{container_port}/tcp")
    first = mapping.splitlines()[0].strip()
    return int(first.rsplit(":", 1)[1])


def wait_ready(container, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        res = run_raw("docker", "exec", container, "/azuifer", "status", "--ready", timeout=15)
        if res.returncode == 0:
            return
        state = run("docker", "inspect", "-f", "{{.State.Running}}", container)
        if state != "true":
            logs = run_raw("docker", "logs", container)
            raise SmokeError(
                f"container {container} exited before becoming ready:\n{logs.stdout}{logs.stderr}"
            )
        time.sleep(0.5)
    logs = run_raw("docker", "logs", container)
    raise SmokeError(
        f"container {container} was not ready within {seconds}s:\n{logs.stdout}{logs.stderr}"
    )


def verify_hardening(container):
    inspect = json.loads(run("docker", "inspect", container))[0]
    user = inspect["Config"]["User"]
    readonly = inspect["HostConfig"]["ReadonlyRootfs"]
    if user != "65532:65532" or not readonly:
        raise SmokeError(f"expected non-root read-only container, found user={user!r} ro={readonly}")


def admin_token_mount(directory, name):
    source = directory / name
    source.write_text(secrets.token_hex(32), encoding="ascii")
    if os.name != "nt":
        # The host directory is private. The container's separate UID sees only this file.
        source.chmod(0o444)
    target = "/data/admin-token"
    return (
        "--mount", f"type=bind,source={source},target={target},readonly",
        "--env", f"AZUIFER_ADMIN_TOKEN_FILE={target}",
    )


def verify_in_memory_status(container):
    verify_hardening(container)
    wait_ready(container)
    status = json.loads(run("docker", "exec", container, "/azuifer", "status", "--json"))
    if status["storage"] != "in-memory":
        raise SmokeError("the mounted admin secret must not change the storage backend")
    return status


def journey_aspire_full(image, label, track):
    name = f"azuifer-dropin-full-{secrets.token_hex(4)}"
    track.append(name)
    run(
        "docker", "run", "--detach", "--name", name, "--label", label,
        "--read-only",
        "--tmpfs", "/data:rw,mode=0770,uid=65532,gid=65532,size=128m",
        "-p", "127.0.0.1:0:10000",
        "-p", "127.0.0.1:0:10001",
        "-p", "127.0.0.1:0:10002",
        image,
        "azurite",
        "--blobHost", "0.0.0.0", "--blobPort", "10000",
        "--queueHost", "0.0.0.0", "--queuePort", "10001",
        "--tableHost", "0.0.0.0", "--tablePort", "10002",
        "--location", "/data",
        "--loose",
        "--skipApiVersionCheck",
    )
    verify_hardening(name)
    wait_ready(name)

    blob_p = host_port(name, 10000)
    queue_p = host_port(name, 10001)
    table_p = host_port(name, 10002)
    client = Client(DEV_ACCOUNT, PUBLIC_DEV_KEY)

    # Blob: proves --skipApiVersionCheck (2099-01-01) and --loose (x-ms-useragent).
    client.expect(
        (201,), blob_p, "PUT", "/aspirebox?restype=container",
        headers={"Content-Length": "0", "x-ms-version": "2099-01-01", "x-ms-useragent": "aspire-e2e"},
    )
    client.expect(
        (201,), blob_p, "PUT", "/aspirebox/hello.bin", BLOB_BODY,
        headers={"x-ms-blob-type": "BlockBlob", "Content-Type": "application/octet-stream"},
    )
    got_blob = client.expect((200,), blob_p, "GET", "/aspirebox/hello.bin")
    if got_blob != BLOB_BODY:
        raise SmokeError("blob body mismatch in Aspire/Testcontainers journey")

    # Queue: Create Queue + Put Message + Get Messages.
    client.expect((201, 204), queue_p, "PUT", "/aspireq", headers={"Content-Length": "0"})
    msg_xml = f"<QueueMessage><MessageText>{QUEUE_MSG}</MessageText></QueueMessage>".encode()
    client.expect(
        (201,), queue_p, "POST", "/aspireq/messages", msg_xml,
        headers={"Content-Type": "application/xml"},
    )
    got_msg = client.expect((200,), queue_p, "GET", "/aspireq/messages")
    if QUEUE_MSG.encode() not in got_msg:
        raise SmokeError(f"queue message missing in Get Messages: {got_msg[:200]!r}")

    # Table: Create Table + Insert Entity + Query Entity.
    json_hdrs = {
        "Content-Type": "application/json",
        "Accept": "application/json;odata=nometadata",
    }
    client.expect(
        (201, 204), table_p, "POST", "/Tables",
        json.dumps({"TableName": "aspiret"}).encode(), headers=json_hdrs, table=True,
    )
    client.expect(
        (201, 204), table_p, "POST", "/aspiret",
        json.dumps(TABLE_ENTITY).encode(), headers=json_hdrs, table=True,
    )
    got_entity = client.expect(
        (200,), table_p, "GET", "/aspiret(PartitionKey='p',RowKey='r')",
        headers={"Accept": "application/json;odata=nometadata"}, table=True,
    )
    if json.loads(got_entity).get("Note") != TABLE_ENTITY["Note"]:
        raise SmokeError(f"table entity mismatch: {got_entity!r}")

    # Verify container logs contain the non-loopback public dev-key warning.
    logs = run_raw("docker", "logs", name)
    combined = logs.stdout + logs.stderr
    if "public development Shared Key on a non-loopback interface" not in combined:
        raise SmokeError(f"expected non-loopback dev-key WARN in container logs:\n{combined}")

    print("PASS journey 1: Aspire/Testcontainers azurite full (Blob, Queue, Table + WARN)", flush=True)


def journey_azurite_accounts(image, label, track, secrets_dir):
    name = f"azuifer-dropin-accts-{secrets.token_hex(4)}"
    track.append(name)
    k1 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    k2 = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    env = dict(os.environ, AZURITE_ACCOUNTS=f"customacct:{k1}:{k2}")
    run(
        "docker", "run", "--detach", "--name", name, "--label", label,
        "--read-only",
        *admin_token_mount(secrets_dir, name),
        "-e", "AZURITE_ACCOUNTS",
        "-p", "127.0.0.1:0:10000",
        image,
        "azurite",
        "--blobHost", "0.0.0.0",
        "--inMemoryPersistence",
        env=env,
    )
    verify_in_memory_status(name)
    blob_p = host_port(name, 10000)

    c1 = Client("customacct", k1)
    c1.expect((201,), blob_p, "PUT", "/cbox?restype=container", headers={"Content-Length": "0"})
    c1.expect(
        (201,), blob_p, "PUT", "/cbox/data.txt", b"custom-ok",
        headers={"x-ms-blob-type": "BlockBlob"},
    )
    # Secondary key also authenticates.
    c2 = Client("customacct", k2)
    if c2.expect((200,), blob_p, "GET", "/cbox/data.txt") != b"custom-ok":
        raise SmokeError("secondary key read mismatch on customacct")

    # Default devstoreaccount1 is disabled when AZURITE_ACCOUNTS is set.
    dev = Client(DEV_ACCOUNT, PUBLIC_DEV_KEY)
    status, _ = dev.request(
        blob_p, "PUT", "/deniedbox?restype=container", headers={"Content-Length": "0"}
    )
    if status not in (403, 404):
        raise SmokeError(f"expected devstoreaccount1 rejection (403/404), got {status}")

    print("PASS journey 2: AZURITE_ACCOUNTS (primary+secondary keys, devstoreaccount1 disabled)", flush=True)


def journey_single_service_blob(image, label, track, secrets_dir):
    name = f"azuifer-dropin-blob-{secrets.token_hex(4)}"
    track.append(name)
    run(
        "docker", "run", "--detach", "--name", name, "--label", label,
        "--read-only",
        *admin_token_mount(secrets_dir, name),
        "-p", "127.0.0.1:0:10000",
        image,
        "azurite-blob",
        "--blobHost", "0.0.0.0",
        "--inMemoryPersistence",
    )
    status_json = verify_in_memory_status(name)
    svc_names = [s["name"] for s in status_json["services"]]
    if svc_names != ["blob"]:
        raise SmokeError(f"expected only ['blob'] in azurite-blob, found {svc_names}")

    blob_p = host_port(name, 10000)
    client = Client(DEV_ACCOUNT, PUBLIC_DEV_KEY)
    client.expect((201,), blob_p, "PUT", "/singlebox?restype=container", headers={"Content-Length": "0"})
    client.expect(
        (201,), blob_p, "PUT", "/singlebox/one.txt", b"single-blob",
        headers={"x-ms-blob-type": "BlockBlob"},
    )
    if client.expect((200,), blob_p, "GET", "/singlebox/one.txt") != b"single-blob":
        raise SmokeError("azurite-blob read mismatch")

    print("PASS journey 3: single-service azurite-blob container", flush=True)


def journey_serve_security_boundary(image, label, track):
    name = f"azuifer-dropin-sec-{secrets.token_hex(4)}"
    track.append(name)
    res = run_raw(
        "docker", "run", "--name", name, "--label", label,
        "--read-only",
        image,
        "serve", "--bind", "0.0.0.0", "--in-memory",
        timeout=60,
    )
    combined = (res.stdout + res.stderr).strip()
    if res.returncode == 0:
        raise SmokeError("bare `serve --bind 0.0.0.0` unexpectedly succeeded with PUBLIC_DEV_KEY")
    if "the public development Shared Key requires loopback" not in combined:
        raise SmokeError(f"unexpected refusal message for bare serve --bind 0.0.0.0:\n{combined}")

    print("PASS journey 4: bare `serve --bind 0.0.0.0` still refuses PUBLIC_DEV_KEY", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="azuifer:ci", help="locally built Azuifer image to test")
    args = parser.parse_args()

    run_id = secrets.token_hex(4)
    label = f"azuifer-dropin-smoke={run_id}"
    containers = []
    failure = None
    with tempfile.TemporaryDirectory(prefix="azuifer-dropin-admin-") as directory:
        secrets_dir = Path(directory)
        try:
            journey_aspire_full(args.image, label, containers)
            journey_azurite_accounts(args.image, label, containers, secrets_dir)
            journey_single_service_blob(args.image, label, containers, secrets_dir)
            journey_serve_security_boundary(args.image, label, containers)
        except (SmokeError, *CLI_ERRORS, *HTTP_ERRORS) as exc:
            failure = exc
        finally:
            for name in containers:
                run_raw("docker", "rm", "-f", name, timeout=30)
            leftovers = run_raw("docker", "ps", "-aq", "--filter", f"label={label}", timeout=30)
            leftover_ids = leftovers.stdout.split() if leftovers.returncode == 0 else []
            if leftover_ids and failure is None:
                failure = SmokeError(f"leftover containers after cleanup: {leftover_ids}")

    if failure is not None:
        print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("All 4 containerized Azurite drop-in E2E smoke journeys passed.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
