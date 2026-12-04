"""Checks and publishes the workspace crates to crates.io in dependency waves (ADR-0081).

`check` validates the wave order against `cargo metadata` and every packaged `.crate`
archive. `publish` uploads each wave idempotently, skipping versions already in the
sparse index and waiting for each wave to become visible before the next one.
"""

import argparse
import json
import os
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path

if __package__:
    from . import release
else:
    import release

WAVES = (
    ("azuifer-core",),
    ("azuifer-blob", "azuifer-files", "azuifer-queue", "azuifer-table"),
    ("azuifer",),
)
MAX_CRATE_BYTES = 10 * 1024 * 1024
REQUIRED_FILES = ("Cargo.toml", "README.md", "LICENSE-MIT", "LICENSE-APACHE")
INDEX = "https://index.crates.io"
USER_AGENT = "azuifer-release (https://github.com/monk-eee/azuifer)"


def check_waves(metadata):
    """Every workspace member is in exactly one wave, after the members it depends on."""
    members = {package["id"]: package for package in metadata["packages"] if package["id"] in metadata["workspace_members"]}
    names = {package["name"] for package in members.values()}
    wave_of = {name: index for index, wave in enumerate(WAVES) for name in wave}
    if set(wave_of) != names or sum(map(len, WAVES)) != len(wave_of):
        raise ValueError(f"publish waves {sorted(wave_of)} do not match workspace members {sorted(names)}")
    for package in members.values():
        for dependency in package["dependencies"]:
            if dependency["name"] not in names or dependency.get("kind") == "dev":
                continue
            if dependency.get("req") in (None, "*"):
                raise ValueError(f"{package['name']} depends on {dependency['name']} without a version requirement")
            if wave_of[dependency["name"]] >= wave_of[package["name"]]:
                raise ValueError(f"{package['name']} must publish in a later wave than {dependency['name']}")


def check_archive(path, name, version):
    """The archive is under the crates.io upload limit and carries the README and licenses."""
    size = path.stat().st_size
    if size >= MAX_CRATE_BYTES:
        raise ValueError(f"{path.name} is {size} bytes; crates.io accepts less than {MAX_CRATE_BYTES}")
    with tarfile.open(path, "r:gz") as archive:
        files = set(archive.getnames())
    missing = [file for file in REQUIRED_FILES if f"{name}-{version}/{file}" not in files]
    if missing:
        raise ValueError(f"{path.name} is missing {', '.join(missing)}")
    return size


def index_url(name):
    name = name.lower()
    if len(name) <= 2:
        prefix = str(len(name))
    elif len(name) == 3:
        prefix = f"3/{name[0]}"
    else:
        prefix = f"{name[:2]}/{name[2:4]}"
    return f"{INDEX}/{prefix}/{name}"


def fetch_index(name):
    request = urllib.request.Request(index_url(name), headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        if error.code in (403, 404):
            return ""
        raise


def is_indexed(name, version, fetch=fetch_index):
    return any(json.loads(line).get("vers") == version for line in fetch(name).splitlines() if line.strip())


def wait_until_indexed(name, version, fetch=fetch_index, attempts=60, delay=5, sleep=time.sleep):
    for attempt in range(attempts):
        if is_indexed(name, version, fetch):
            return
        if attempt + 1 < attempts:
            sleep(delay)
    raise TimeoutError(f"{name}@{version} did not appear in the crates.io sparse index")


def publish(version, dry_run, run=subprocess.run, fetch=fetch_index, wait=wait_until_indexed, log=print):
    """Publishes the waves in order; a rerun skips what crates.io already has."""
    for index, wave in enumerate(WAVES, start=1):
        log(f"=== Wave {index}: {', '.join(wave)} ===")
        uploaded = []
        for name in wave:
            if is_indexed(name, version, fetch):
                log(f"Skipping {name}@{version}: already on crates.io")
                continue
            if dry_run and index > 1:
                # Later waves need earlier waves on crates.io; `cargo package --workspace` already verified them.
                log(f"Verified {name}@{version} archive; skipping dry-run until wave {index - 1} is published")
                continue
            command = ["cargo", "publish", "-p", name, "--locked", "--registry", "crates-io"]
            if dry_run:
                command.append("--dry-run")
            log(" ".join(command))
            run(command, check=True)
            uploaded.append(name)
        if not dry_run:
            for name in uploaded:
                wait(name, version, fetch)
                log(f"Indexed on crates.io: {name}@{version}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    check = commands.add_parser("check", help="validate the wave order and the packaged .crate archives")
    check.add_argument("--directory", type=Path, required=True, help="directory holding the packaged .crate files")
    run = commands.add_parser("publish", help="publish the waves to crates.io in order")
    run.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    try:
        version = release.version()
        if args.command == "check":
            metadata = json.loads(
                subprocess.check_output(["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=release.ROOT)
            )
            check_waves(metadata)
            for name in (name for wave in WAVES for name in wave):
                path = args.directory / f"{name}-{version}.crate"
                print(f"{path.name}: {check_archive(path, name, version)} bytes")
        else:
            if not args.dry_run and not os.environ.get("CARGO_REGISTRY_TOKEN"):
                raise ValueError("CARGO_REGISTRY_TOKEN is not set")
            publish(version, args.dry_run)
    except (OSError, ValueError, TimeoutError, subprocess.CalledProcessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
