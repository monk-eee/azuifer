"""Drive one official SDK probe through the same fixture, clock and reseed sequence.

Usage: python run.py --binary <azuifer> -- <native probe command and arguments>
Only the local admin controls use HTTP here. All storage calls are made by the child SDK.
"""

import argparse
import base64
import contextlib
import json
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

ACCOUNT = "devstoreaccount1"
PAYLOAD = b"v030 fixture\x00\xff\n"
CONFIG = """\
[[accounts]]
name = "devstoreaccount1"
keys = ["KEY"]
hns = true
queues = [{ name = "jobs", messages = [{ content = "fixture-job" }] }]
tables = [{ name = "Items", entities = [{ PartitionKey = "p", RowKey = "r", Units = "5000000000", "Units@odata.type" = "Edm.Int64" }] }]

[[accounts.containers]]
name = "lake"
[[accounts.containers]]
name = "vault"
immutable_storage_with_versioning = true
[[accounts.containers.blobs]]
name = "seed.bin"
file = "input.bin"
content_type = "application/x-seed"
metadata = { origin = "disk" }
tags = { stage = "baseline" }

[[accounts.shares]]
name = "docs"
[[accounts.shares.files]]
path = "nested/seed.bin"
file = "input.bin"
content_type = "application/x-file-seed"
metadata = { source = "fixture" }
"""
FIXTURE_READS = {"blob": "/vault/seed.bin", "file": "/docs/nested/seed.bin",
                 "queue": "/jobs/messages", "table": "/Items(PartitionKey='p',RowKey='r')"}


def write_fixtures(root, key):
    (root / "azuifer.toml").write_text(CONFIG.replace("KEY", key), encoding="utf-8")
    (root / "input.bin").write_bytes(PAYLOAD)

def admin_headers():
    """Use the credential configured for an externally started server."""
    token_file = os.environ.get("AZUIFER_ADMIN_TOKEN_FILE")
    token = Path(token_file).read_text(encoding="utf-8").strip() if token_file else os.environ.get("AZUIFER_ADMIN_TOKEN")
    if not token:
        raise RuntimeError("an Azuifer admin token is required for this probe")
    return {"Authorization": f"Bearer {token}"}


def fixture_admin_headers(env):
    """Configure a private token for a server the test launches itself."""
    token = os.urandom(32).hex()
    env["AZUIFER_ADMIN_TOKEN"] = token
    return {"Authorization": f"Bearer {token}"}


@contextlib.contextmanager
def server(binary, root, *options):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("AZUIFER_", "AZURITE_"))}
    args = [binary, "serve", "--config", root / "azuifer.toml", "--port", "0", "--admin-port", "0",
            "--log-file", root / "server.log", "--tls-generate", "--test-clock", "--admin-reset",
            "--shutdown-on-stdin-eof", *options]
    auth = fixture_admin_headers(env)
    with running_server(args, root, env) as urls:
        yield urls, auth


@contextlib.contextmanager
def running_server(args, root, env):
    """Wait for this child's listeners; stop it via stdin when supported, otherwise terminate it."""
    listeners = root / "listeners.txt"
    with listeners.open("wb") as out, subprocess.Popen(
        args, stdin=subprocess.PIPE, stdout=out, env=env, cwd=root
    ) as process:
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"Azuifer exited at startup ({process.returncode})")
                text = listeners.read_text(encoding="utf-8")
                urls = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
                if "admin_url" in urls and text.endswith("\n"):
                    break
                time.sleep(0.05)
            else:
                raise TimeoutError("Azuifer did not report its listeners within 30 seconds")
            yield urls
        finally:
            expected_exit = {0}
            if "--shutdown-on-stdin-eof" not in args and process.poll() is None:
                process.terminate()
                expected_exit.add(1 if os.name == "nt" else -signal.SIGTERM)
            process.stdin.close()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
        if process.returncode not in expected_exit:
            raise RuntimeError(f"Azuifer exited with code {process.returncode}")


def verify_reads(entries, expected=FIXTURE_READS):
    for service, path in expected.items():
        reads = [e for e in entries if e["service"] == service and e["method"] == "GET"
                 and e["status"] in (200, 206) and unquote(e["path"]).endswith(path)]
        if not reads:
            raise AssertionError(f"inspector is missing the SDK's successful {service} fixture read")
        if not any(parse_qs(e.get("query", "")).get("sig") == ["REDACTED"] for e in reads):
            raise AssertionError(f"{service} fixture read did not record a redacted SAS")
    for e in entries:
        for signature in parse_qs(e.get("query", ""), keep_blank_values=True).get("sig", []):
            if signature != "REDACTED":
                raise AssertionError("inspector disclosed a SAS signature")


def run(binary, command, file_port):
    with tempfile.TemporaryDirectory(prefix="azuifer-sdk-") as directory:
        root = Path(directory)
        key = base64.b64encode(os.urandom(32)).decode()
        write_fixtures(root, key)
        with server(binary, root, "--in-memory", "--file-port", str(file_port),
                    "--async-copy-delay-seconds", "300", "--request-log-size", "512") as (urls, auth):
            env = dict(os.environ, V030_ACCOUNT=ACCOUNT, V030_KEY=key, V030_CA=urls["tls_cert"],
                       NODE_EXTRA_CA_CERTS=urls["tls_cert"], V030_BYTES=base64.b64encode(PAYLOAD).decode())
            env["NO_PROXY"] = ",".join(filter(None, [env.get("NO_PROXY"), "127.0.0.1", "localhost", ".localhost"]))
            env["no_proxy"] = env["NO_PROXY"]
            for name in ("blob", "queue", "table", "file"):
                env[f"V030_{name.upper()}"] = f"{urls[name + '_url']}/{ACCOUNT}"
            env["V030_DFS"] = f"https://{ACCOUNT}.dfs.localhost:{urlsplit(urls['dfs_url']).port}"
            if file_port == 443:
                env["V030_FILE"] = f"https://{ACCOUNT}.file.localhost"
            opener = build_opener(ProxyHandler({}))

            def admin(path, method="GET"):
                request = Request(urls["admin_url"] + path, method=method, headers=auth)
                with opener.open(request, timeout=15) as result:
                    assert result.status == 200
                    return result.read()

            def phase(name):
                subprocess.run(command, env=dict(env, V030_PHASE=name), check=True, timeout=180)

            def snapshot():
                raw = admin("/_admin/requests?limit=512")
                if key.encode() in raw:
                    raise AssertionError("inspector disclosed the account key")
                result = json.loads(raw)
                assert result["evicted"] == 0
                return result["requests"]

            phase("initial")
            verify_reads(snapshot())
            admin("/_azuifer/clock/advance?seconds=301", "POST")
            phase("completed")
            (root / "input.bin").unlink()  # Reset must use the captured plan.
            cleared = json.loads(admin("/_admin/reset", "POST"))["cleared"]
            counts = [("blob_dfs", "blobs"), ("file", "nodes"), ("queue", "messages"), ("table", "entities")]
            assert all(cleared[store][kind] > 0 for store, kind in counts)
            reset = json.loads(admin("/_admin/reset?reseed=true", "POST"))
            assert reset["reseeded"] and all(reset["cleared"][s][k] == 0 for s, k in counts)
            sequence = max(e["sequence"] for e in snapshot())
            phase("restored")
            verify_reads([e for e in snapshot() if e["sequence"] > sequence])
            print("PASS SDK fixture reads and redacted inspector entries before and after reseed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--file-port", type=int, default=0, help="443 for Java's host-style Files client")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if len(args.command) < 2 or args.command[0] != "--":
        parser.error("supply the native SDK command after --")
    run(args.binary.resolve(), args.command[1:], args.file_port)
