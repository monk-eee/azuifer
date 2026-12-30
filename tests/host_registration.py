#!/usr/bin/env python3
"""Verify authenticated registration and clock forwarding with the released host."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from urllib.request import ProxyHandler, Request, build_opener

from sdk_v030.run import running_server


@contextmanager
def host(binary, root, env):
    log = root / "host-listeners.txt"
    with log.open("wb") as out, subprocess.Popen(
        [binary, "serve", "--in-memory", "--admin-port", "0", "--no-identity",
         "--test-clock", "--shutdown-on-stdin-eof"],
        cwd=root, env=env, stdin=subprocess.PIPE, stdout=out,
    ) as process:
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RuntimeError(f"Azuniverse exited at startup ({process.returncode})")
                for line in log.read_text(encoding="utf-8").splitlines():
                    if line.startswith("admin: http://127.0.0.1:"):
                        yield line.removeprefix("admin: ")
                        return
                time.sleep(0.05)
            raise TimeoutError("Azuniverse did not report its admin listener")
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise


def verify(azuifer, azuniverse, root):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AZUNIVERSE_", "AZUIFER_"))}
    host_token, product_token = (secrets.token_hex(32) for _ in range(2))
    opener = build_opener(ProxyHandler({}))
    with host(azuniverse, root, dict(env, AZUNIVERSE_ADMIN_TOKEN=host_token)) as base:
        def discovery(path="/discovery/services", method="GET"):
            headers = {"Authorization": f"Bearer {host_token}", "x-azuniverse-ui": "1"}
            with opener.open(Request(base + path, headers=headers, method=method), timeout=10) as response:
                return json.load(response)

        def registered():
            return [entry for entry in discovery()["services"] if entry["name"] == "azuifer"]

        args = [azuifer, "serve", "--in-memory", "--port", "0", "--admin-port", "0",
                "--services", "blob", "--test-clock", "--shutdown-on-stdin-eof"]
        child_env = dict(env, AZUNIVERSE_ADMIN_URL=base, AZUIFER_ADMIN_TOKEN=product_token)
        with running_server(args, root, dict(child_env, AZUNIVERSE_ADMIN_TOKEN=secrets.token_hex(32))) as urls:
            with opener.open(urls["admin_url"] + "/readyz", timeout=10) as response:
                assert response.read().strip() == b"ready"
            assert not registered(), "host accepted registration with the wrong credential"

        with running_server(args, root, dict(child_env, AZUNIVERSE_ADMIN_TOKEN=host_token)) as urls:
            products = registered()
            assert len(products) == 1, "token-authenticated registration is missing"
            product = products[0]
            assert product["admin_url"] == urls["admin_url"]
            assert product["endpoints"][0]["url"] == urls["blob_url"]
            snapshot = json.dumps(discovery())
            assert host_token not in snapshot and product_token not in snapshot, "discovery exposed a token"
            assert discovery("/clock/freeze", "POST")["products"] == [
                {"service": "azuifer", "status": 200}
            ], "host could not authenticate the forwarded clock request"
        assert not registered(), "graceful exit did not deregister the product"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--azuifer", type=Path, required=True)
    parser.add_argument("--azuniverse", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="azuifer-registration-") as directory:
        verify(args.azuifer.resolve(), args.azuniverse.resolve(), Path(directory))
    print("Authenticated registration, clock forwarding, and deregistration passed.")
