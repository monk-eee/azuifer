#!/usr/bin/env python3
"""Run tests/azcopy_smoke.py against Azuifer with a pinned, checksum-verified AzCopy.

The pinned release lives in tests/azcopy_version.json. This script downloads it from the
GitHub release (or uses --azcopy), refuses an archive whose SHA-256 differs from the pin, and
runs the smoke test twice against a server it starts and always stops:

  1. blob + file, flat namespace
  2. blob + dfs, with devstoreaccount1 as a hierarchical-namespace account

The servers run with --skip-api-version-check: AzCopy sends an x-ms-version newer than the
service baselines, which strict mode refuses by design (ADR-0038, ADR-0045).

    python tests/azcopy_ci.py --binary target/debug/azuifer
"""

import argparse
import hashlib
import json
import platform
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PIN = HERE / "azcopy_version.json"
ADMIN_PORT = 10005


def platform_key():
    system = {"Linux": "linux", "Darwin": "darwin", "Windows": "windows"}.get(platform.system())
    machine = {"x86_64": "amd64", "AMD64": "amd64", "arm64": "arm64", "aarch64": "arm64"}.get(platform.machine())
    if not system or not machine:
        raise SystemExit(f"no pinned AzCopy for {platform.system()} {platform.machine()}; pass --azcopy")
    return f"{system}-{machine}"


def pinned_asset(pin, key):
    asset = pin["assets"].get(key)
    if asset is None:
        raise SystemExit(f"no pinned AzCopy for {key}; pass --azcopy")
    url = f"https://github.com/Azure/azure-storage-azcopy/releases/download/v{pin['version']}/{asset['name']}"
    return asset["name"], url, asset["sha256"]


def verify_sha256(data, expected, name):
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise SystemExit(f"{name}: SHA-256 {actual} does not match the pinned {expected}")


def extract(archive, name, target):
    path = target / name
    path.write_bytes(archive)
    if name.endswith(".zip"):
        with zipfile.ZipFile(path) as bundle:
            bundle.extractall(target)
    else:
        with tarfile.open(path) as bundle:
            if sys.version_info >= (3, 12):
                bundle.extractall(target, filter="data")
            else:
                bundle.extractall(target)
    found = sorted(p for p in target.rglob("azcopy*") if p.is_file() and p.stem == "azcopy")
    if not found:
        raise SystemExit(f"{name} has no azcopy binary")
    binary = found[0]
    binary.chmod(0o755)
    return binary


def fetch_azcopy(target):
    pin = json.loads(PIN.read_text(encoding="utf-8"))
    name, url, sha256 = pinned_asset(pin, platform_key())
    print(f"downloading {url}", flush=True)
    with urllib.request.urlopen(url, timeout=120) as response:
        archive = response.read()
    verify_sha256(archive, sha256, name)
    return extract(archive, name, target)


def run_pass(binary, label, server_args, smoke_args, azcopy, log):
    command = [
        str(binary), "serve", "--in-memory", "--memory-limit", "1073741824", "--skip-api-version-check",
        "--admin-port", str(ADMIN_PORT), *server_args,
    ]
    with open(log, "ab") as sink:
        server = subprocess.Popen(command, stdout=sink, stderr=subprocess.STDOUT)
        try:
            for _ in range(60):
                if server.poll() is not None:
                    raise SystemExit(f"{label}: server exited with {server.returncode}; see {log}")
                try:
                    urllib.request.urlopen(f"http://127.0.0.1:{ADMIN_PORT}/readyz", timeout=1)
                    break
                except OSError:
                    time.sleep(1)
            else:
                raise SystemExit(f"{label}: server did not become ready; see {log}")
            print(f"=== {label}", flush=True)
            return subprocess.run(
                [sys.executable, str(HERE / "azcopy_smoke.py"), "--azcopy", str(azcopy), *smoke_args]
            ).returncode
        finally:
            server.terminate()
            try:
                server.wait(timeout=20)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", required=True, help="path to the azuifer binary")
    parser.add_argument("--azcopy", help="use this AzCopy instead of downloading the pinned release")
    options = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="azcopy-ci-") as scratch:
        scratch = Path(scratch)
        azcopy = Path(options.azcopy) if options.azcopy else fetch_azcopy(scratch)
        log = scratch / "azuifer.log"
        codes = [
            run_pass(options.binary, "blob and files, flat namespace",
                     ["--services", "blob,file"], ["--skip-dfs"], azcopy, log),
            run_pass(options.binary, "dfs, hierarchical namespace",
                     ["--services", "blob,dfs", "--hns-accounts", "devstoreaccount1"],
                     ["--skip-blob", "--skip-files", "--dfs-cross-blob"], azcopy, log),
        ]
        if any(codes):
            print(log.read_text(errors="replace")[-3000:])
        return max(codes)


if __name__ == "__main__":
    sys.exit(main())
