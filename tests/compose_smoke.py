# /// script
# requires-python = ">=3.10"
# dependencies = []
# ///
"""Smoke-test packaging/compose.yaml, or with --azurite packaging/compose.azurite.yaml.

Brings the real Compose file up with the image already built as azuifer:ci (no second
build), run through the file's `AZUIFER_IMAGE` override as azuifer:compose, checks the container is non-root with a read-only root and a passing healthcheck,
runs `status` inside it, writes a Blob, a Queue message and a Table entity, stops the
service, runs `doctor` against the same configuration and volume, starts it again, and reads
all three back from the named /data volume. Everything the
run created is removed in `finally`, and leftovers fail the run.

The default file uses a private account key and publishes every port. The Azurite file uses
Azurite's command line and the public development key, so no key is supplied.
"""

import argparse
import base64
import hashlib
import hmac
import http.client
import json
import os
import secrets
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PACKAGING = Path(__file__).resolve().parents[1] / "packaging"
COMPOSE_IMAGE = "azuifer:compose"  # what AZUIFER_IMAGE points the Compose file at
ACCOUNT = "devstoreaccount1"
BLOB, QUEUE, TABLE, ADMIN = 10000, 10001, 10002, 10005
PORTS = (BLOB, QUEUE, TABLE, 10003, 10004, ADMIN)
AZURITE_PORTS = (BLOB, QUEUE, TABLE)
PUBLIC_DEV_KEY = (
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
)
BLOB_BODY = b"compose smoke blob \x00\xff persisted across a restart"
MESSAGE = "compose smoke message"
ENTITY = {"PartitionKey": "p", "RowKey": "r", "Note": "compose smoke entity"}
CLI_ERRORS = (OSError, subprocess.SubprocessError)
HTTP_ERRORS = (OSError, http.client.HTTPException)


class SmokeError(Exception):
    pass


def run(*args, env=None, timeout=180):
    result = subprocess.run(
        args, env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=timeout,
    )
    if result.returncode:
        detail = (result.stdout + result.stderr).strip()
        raise SmokeError(f"{' '.join(args[:4])} exited {result.returncode}: {detail}")
    return result.stdout.strip()


class Client:
    """A minimal Shared Key client: enough to prove state survives a restart."""

    def __init__(self, key):
        self.key = base64.b64decode(key)

    def sign(self, method, path, query, body, headers, table):
        # Path-style addressing: the URL path starts with the account, so it appears twice.
        resource = f"/{ACCOUNT}/{ACCOUNT}{path}"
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
        headers["Authorization"] = f"{scheme} {ACCOUNT}:{signature}"
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        try:
            connection.request(method, f"/{ACCOUNT}{path}", body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def expect(self, wanted, *args, **kwargs):
        status, body = self.request(*args, **kwargs)
        if status not in wanted:
            raise SmokeError(f"{args[1]} {args[2]} answered {status}, wanted {wanted}: {body[:300]!r}")
        return body

    def write_all(self):
        self.expect((201,), BLOB, "PUT", "/smoke?restype=container", headers={"Content-Length": "0"})
        self.expect((201,), BLOB, "PUT", "/smoke/blob.bin", BLOB_BODY,
                    {"x-ms-blob-type": "BlockBlob", "Content-Type": "application/octet-stream"})
        self.expect((201, 204), QUEUE, "PUT", "/smoke", headers={"Content-Length": "0"})
        message = f"<QueueMessage><MessageText>{MESSAGE}</MessageText></QueueMessage>".encode()
        self.expect((201,), QUEUE, "POST", "/smoke/messages", message,
                    {"Content-Type": "application/xml"})
        json_headers = {"Content-Type": "application/json", "Accept": "application/json;odata=nometadata"}
        self.expect((201, 204), TABLE, "POST", "/Tables", json.dumps({"TableName": "smoke"}).encode(),
                    json_headers, table=True)
        self.expect((201, 204), TABLE, "POST", "/smoke", json.dumps(ENTITY).encode(),
                    json_headers, table=True)

    def verify_all(self):
        blob = self.expect((200,), BLOB, "GET", "/smoke/blob.bin")
        if blob != BLOB_BODY:
            raise SmokeError("the blob read back after the restart differs from what was written")
        peeked = self.expect((200,), QUEUE, "GET", "/smoke/messages?peekonly=true")
        if MESSAGE.encode() not in peeked:
            raise SmokeError("the queue message did not survive the restart")
        entity = self.expect(
            (200,), TABLE, "GET", "/smoke(PartitionKey='p',RowKey='r')",
            headers={"Accept": "application/json;odata=nometadata"}, table=True,
        )
        if json.loads(entity).get("Note") != ENTITY["Note"]:
            raise SmokeError("the table entity did not survive the restart")


def require_free_ports(ports):
    for port in ports:
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                raise SmokeError(f"port {port} is already in use; stop whatever holds it first")


class Compose:
    def __init__(self, project, env, file):
        self.project = project
        self.env = env
        self.file = file

    def __call__(self, *args, timeout=180):
        return run("docker", "compose", "-p", self.project, "-f", str(self.file), *args,
                   env=self.env, timeout=timeout)

    def up(self):
        self("up", "--pull", "never", "--wait", "--wait-timeout", "120", timeout=240)

    def container(self):
        found = self("ps", "-q", "azuifer")
        if not found:
            raise SmokeError("the azuifer service has no container")
        return found.split()[0]

    def leftovers(self):
        label = f"label=com.docker.compose.project={self.project}"
        return [
            *run("docker", "ps", "-aq", "--filter", label).split(),
            *run("docker", "volume", "ls", "-q", "--filter", label).split(),
        ]


def check_container(container):
    inspect = json.loads(run("docker", "inspect", container))[0]
    config, host, state = inspect["Config"], inspect["HostConfig"], inspect["State"]
    if config["User"] != "65532:65532" or not host["ReadonlyRootfs"]:
        raise SmokeError(f"expected a non-root container with a read-only root, found "
                         f"user={config['User']!r} read_only={host['ReadonlyRootfs']}")
    if state.get("Health", {}).get("Status") != "healthy":
        raise SmokeError(f"the healthcheck is {state.get('Health', {}).get('Status')!r}, not healthy")
    mounts = [m for m in inspect["Mounts"] if m["Destination"] == "/data"]
    if len(mounts) != 1 or mounts[0]["Type"] != "volume":
        raise SmokeError("/data is not a single named volume")


def wait_ready(container, seconds=60):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            run("docker", "exec", container, "/azuifer", "status", "--ready", timeout=15)
            return
        except (SmokeError, subprocess.TimeoutExpired):
            time.sleep(1)
    raise SmokeError(f"the restarted container was not ready within {seconds}s")


def smoke(compose, key, doctor_flags):
    client = Client(key)
    compose.up()
    container = compose.container()
    check_container(container)
    print("compose up: healthy, non-root, read-only root, named /data volume", flush=True)
    status = run("docker", "exec", container, "/azuifer", "status")
    print(f"azuifer status:\n{status}", flush=True)
    client.write_all()
    print("wrote a blob, a queue message and a table entity", flush=True)
    # doctor is a pre-flight: against a running server it rightly reports that server's
    # own ports and directory lock as taken. Run it as the service would start, on the
    # same volume, once the server is stopped.
    compose("stop", "--timeout", "20", timeout=120)
    doctor = compose("run", "--rm", "--no-deps", "azuifer", "doctor",
                     "--bind", "0.0.0.0", "--location", "/data", *doctor_flags, timeout=120)
    print(f"azuifer doctor (service stopped, same volume):\n{doctor}", flush=True)
    compose.up()
    container = compose.container()
    wait_ready(container)
    client.verify_all()
    print("read all three back after stopping and starting the service: persisted", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="azuifer:ci", help="locally built Azuifer image to run")
    parser.add_argument("--azurite", action="store_true",
                        help="test packaging/compose.azurite.yaml instead of packaging/compose.yaml")
    args = parser.parse_args()
    project = f"azuifer-smoke-{secrets.token_hex(4)}"
    if args.azurite:
        # The public key is not a secret, so it is not redacted from messages.
        key, env, ports = PUBLIC_DEV_KEY, dict(os.environ, AZUIFER_IMAGE=COMPOSE_IMAGE), AZURITE_PORTS
        file, doctor_flags = PACKAGING / "compose.azurite.yaml", ["--allow-dev-key-on-bind"]
    else:
        key = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        env, ports = dict(os.environ, AZUIFER_ACCOUNT_KEY=key, AZUIFER_IMAGE=COMPOSE_IMAGE), PORTS
        file, doctor_flags = PACKAGING / "compose.yaml", []
    compose = Compose(project, env, file)
    failure = None
    try:
        require_free_ports(ports)
        run("docker", "image", "inspect", "--format", "{{.Id}}", args.image)
        run("docker", "tag", args.image, COMPOSE_IMAGE)
        smoke(compose, key, doctor_flags)
    except (SmokeError, *CLI_ERRORS, *HTTP_ERRORS, KeyError, ValueError) as error:
        failure = str(error) if args.azurite else str(error).replace(key, "[redacted]")
        try:
            print(compose("logs", "--no-color", "--tail", "80"), file=sys.stderr)
        except (SmokeError, *CLI_ERRORS):
            pass
    finally:
        try:
            compose("down", "-v", "--remove-orphans", "--timeout", "20", timeout=120)
            left = compose.leftovers()
            if left:
                failure = failure or f"teardown left containers or volumes behind: {left}"
        except (SmokeError, *CLI_ERRORS) as error:
            failure = failure or f"teardown failed: {error}"
    if failure:
        print(f"Compose smoke: FAIL\n{failure}", file=sys.stderr)
        return 1
    print("Compose smoke: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
