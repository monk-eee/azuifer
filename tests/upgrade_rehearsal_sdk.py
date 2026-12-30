#!/usr/bin/env python3
"""Upgrade rehearsal: a released binary's data directory under this build.

    python -m venv target/sdkenv
    target/sdkenv/bin/pip install azure-storage-blob azure-storage-queue azure-storage-file-share \
        azure-storage-file-datalake azure-data-tables
    target/sdkenv/bin/python tests/upgrade_rehearsal_sdk.py [--binary target/debug/azuifer]
                                                         [--from-version v0.1.0|v0.2.0|v0.3.0|v0.5.3]
                                                         [--old-binary PATH] [--cache-dir DIR]

Without `--old-binary` the script downloads the selected release (default v0.1.0) from GitHub
and checks its SHA-256 against `packaging/fixtures/<version>/SHA256SUMS`.

What it does:

1. Starts a fresh data directory with the current build to learn the newest `PRAGMA user_version`
   of each store.
2. Starts the selected release on another directory and populates Blob (block, page and append blobs, a
   snapshot, versions, tags, a copy and an infinite lease), Data Lake (a tree with ACLs), Queue,
   Table and Files (a share snapshot) through the official SDKs, then records a fingerprint of
   everything it can read back: sizes, ETags, times, metadata, SHA-256 of every byte.
3. Stops the release, starts the current build on the same directory and requires the same
   fingerprint, every store at the newest schema, and the payload digests computed from the
   seeded generator rather than from what the release returned.
4. Restarts once more and requires the schema and row counts not to change.
5. Exercises features that arrived after v0.1.0 on the old data: Data Lake soft delete and
   `Undelete Path` of a file and a subtree, the version-level immutability flag reported as
   absent, the held lease, and new writes beside the old ones.

With `--from-version v0.2.0` or newer, it also persists encryption scopes, CPK blobs and a deleted DFS
path over verified TLS; checkpoints and restores mutations in all five services on the upgraded
directory, then exports and validates a seed bundle. Export exclusions are checked explicitly.

`*.localhost` must resolve to the loopback address (Windows and macOS do; on Linux add the
`testaccount.dfs.localhost` and `testaccount.blob.localhost` names to /etc/hosts). This is a
compatibility run, not part of `cargo test`. It exits non-zero on the first failure.
"""

import argparse
import base64
import hashlib
import json
import os
import platform
import random
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from download_retry import fetch
import upgrade_rehearsal_features as features
from azure.core.exceptions import HttpResponseError
from azure.data.tables import EdmType, EntityProperty, TableServiceClient
from azure.storage.blob import (
    BlobBlock,
    BlobServiceClient,
    BlobSasPermissions,
    ContentSettings as BlobContentSettings,
    RetentionPolicy,
    generate_blob_sas,
)
from azure.storage.filedatalake import DataLakeServiceClient
from azure.storage.fileshare import (
    ContentSettings as FileContentSettings,
    ShareClient,
    ShareServiceClient,
)
from azure.storage.queue import QueueServiceClient
from sdk_v030.run import fixture_admin_headers

ROOT = Path(__file__).resolve().parent.parent
ACCOUNT = "testaccount"
KEY = base64.b64encode(bytes(range(32))).decode()
MIB = 1024 * 1024
ACL = "user::rwx,user:11111111-2222-3333-4444-555555555555:r-x,group::r-x,mask::rwx,other::---"
PASSED = []


def check(name, condition, detail=""):
    if not condition:
        raise AssertionError(f"{name} failed {detail}")
    PASSED.append(name)
    print(f"ok  {name}")


def payload(label, size):
    return random.Random(label).randbytes(size)


def digest(data):
    return hashlib.sha256(data).hexdigest()


# ---- the release archive -------------------------------------------------------------------

def release_target(release):
    machine = platform.machine().lower()
    arm = machine in ("arm64", "aarch64")
    if sys.platform.startswith("linux"):
        # Linux archives were musl builds up to v0.3.0 and are glibc builds in v0.5.3.
        libc = "gnu" if release == "v0.5.3" else "musl"
        return ("aarch64" if arm else "x86_64") + f"-unknown-linux-{libc}", "tar.gz"
    if sys.platform == "darwin":
        return ("aarch64" if arm else "x86_64") + "-apple-darwin", "tar.gz"
    if sys.platform == "win32":
        return ("aarch64" if arm else "x86_64") + "-pc-windows-msvc", "zip"
    raise SystemExit(f"no release asset for {sys.platform}")


def pinned_checksum(asset, release):
    checksums = ROOT / "packaging" / "fixtures" / release / "SHA256SUMS"
    for line in checksums.read_text(encoding="ascii").splitlines():
        value, _, name = line.partition("  ")
        if name == asset:
            return value
    raise SystemExit(f"{asset} is not pinned in {checksums}")


def fetch_old_binary(cache, release):
    target, suffix = release_target(release)
    asset = f"azuifer-{release[1:]}-{target}.{suffix}"
    cache.mkdir(parents=True, exist_ok=True)
    archive = cache / asset
    if not archive.exists():
        archive.write_bytes(fetch(f"https://github.com/monk-eee/azuifer/releases/download/{release}/{asset}"))
    actual = hashlib.sha256(archive.read_bytes()).hexdigest()
    if actual != pinned_checksum(asset, release):
        archive.unlink()
        raise SystemExit(f"{asset}: SHA-256 {actual} does not match the pinned checksum")
    check("release archive matches the pinned checksum", True)
    unpacked = cache / f"{release}-{target}"
    shutil.rmtree(unpacked, ignore_errors=True)
    unpacked.mkdir()
    if suffix == "zip":
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(unpacked)
    else:
        with tarfile.open(archive) as bundle:
            bundle.extractall(unpacked, filter="data")
    binary = next(path for path in unpacked.rglob("azuifer*") if path.stem == "azuifer" and path.suffix in ("", ".exe"))
    binary.chmod(0o755)
    return str(binary)


# ---- the server under test -----------------------------------------------------------------

RUNNING = []


def environment():
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("AZUIFER_", "AZURITE_"))}
    env["AZUIFER_ACCOUNT_NAME"] = ACCOUNT
    env["AZUIFER_ACCOUNT_KEY"] = KEY
    return env


class Server:
    def __init__(self, binary, location, *, tls=False, checkpoints=False, legacy_writer=False):
        command = [
            binary, "serve", "--location", str(location), "--port", "0", "--admin-port", "0",
            "--services", "blob,queue,table,dfs,file", "--hns-accounts", ACCOUNT,
            "--versioning-accounts", ACCOUNT, "--shutdown-on-stdin-eof",
        ]
        if legacy_writer:
            command.append("--skip-api-version-check")
        if tls:
            command.append("--tls-generate")
        if checkpoints:
            command.append("--admin-checkpoints")
        env = environment()
        self.admin_headers = fixture_admin_headers(env)
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.DEVNULL, env=env, text=True)
        RUNNING.append(self.process)
        self.urls = {}
        self.ca = True
        while True:
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError("server exited during startup (a store refused the data directory?)")
            name, _, value = line.strip().partition("=")
            if name == "tls_cert":
                self.ca = value
            elif name.endswith("_url"):
                self.urls[name[:-4]] = value
            if name == "admin_url":
                break

    def connection(self, service):
        endpoint = {"blob": "BlobEndpoint", "queue": "QueueEndpoint", "table": "TableEndpoint",
                    "file": "FileEndpoint"}[service]
        protocol = self.urls[service].partition(":")[0]
        return (f"DefaultEndpointsProtocol={protocol};AccountName={ACCOUNT};AccountKey={KEY};"
                f"{endpoint}={self.urls[service]}/{ACCOUNT};")

    def blob(self):
        return BlobServiceClient.from_connection_string(self.connection("blob"), connection_verify=self.ca)

    def queue(self):
        return QueueServiceClient.from_connection_string(self.connection("queue"), connection_verify=self.ca)

    def table(self):
        return TableServiceClient.from_connection_string(self.connection("table"), connection_verify=self.ca)

    def files(self):
        return ShareServiceClient.from_connection_string(self.connection("file"), connection_verify=self.ca)

    def dfs(self):
        port = self.urls["dfs"].rsplit(":", 1)[1]
        protocol = self.urls["dfs"].partition(":")[0]
        return DataLakeServiceClient(f"{protocol}://{ACCOUNT}.dfs.localhost:{port}",
                                     credential={"account_name": ACCOUNT, "account_key": KEY},
                                     connection_verify=self.ca)

    def stop(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            raise AssertionError("the server did not stop after standard input closed")
        RUNNING.remove(self.process)
        check("server exits cleanly", self.process.returncode == 0, str(self.process.returncode))


def stores(location):
    base = Path(location)
    return {"blob+dfs": base / "metadata.sqlite3", "file": base / "file" / "metadata.sqlite3",
            "queue": base / "queue" / "queue.sqlite3", "table": base / "table" / "table.sqlite3"}


def database_state(location):
    """`user_version`, schema text and row counts of every store, read while the server is stopped."""
    state = {}
    for name, path in stores(location).items():
        db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            tables = [row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
            state[name] = {
                "user_version": db.execute("PRAGMA user_version").fetchone()[0],
                "schema": [list(row) for row in db.execute(
                    "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY type, name")],
                "rows": {table: db.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0] for table in tables},
            }
        finally:
            db.close()
    return state


def versions(state):
    return {name: value["user_version"] for name, value in state.items()}


# ---- populate the released binary ---------------------------------------------------------

def populate_blob(server, release):
    service = server.blob()
    container = service.create_container("rehearsal", metadata={"purpose": "upgrade"})

    block = container.get_blob_client("block/large.bin")
    parts = [payload("block-part-%d" % n, MIB + n * 1000) for n in range(3)]
    ids = [base64.b64encode(f"block-{n:04d}".encode()).decode() for n in range(3)]
    for part, block_id in zip(parts, ids):
        block.stage_block(block_id, part)
    block.commit_block_list(
        [BlobBlock(block_id=block_id) for block_id in ids],
        content_settings=BlobContentSettings(content_type="application/x-rehearsal", content_language="en"),
        metadata={"origin": release, "Mixed": "Case"})
    block.set_blob_tags({"env": "rehearsal", "stage": "one"})
    snapshot = block.create_snapshot()["snapshot"]
    block.upload_blob(payload("block-v2", 2 * MIB), overwrite=True,
                      content_settings=BlobContentSettings(content_type="application/x-rehearsal-two"),
                      metadata={"origin": release, "generation": "2"})
    block.set_blob_tags({"env": "rehearsal", "stage": "two"})

    page = container.get_blob_client("page/disk.img")
    page.create_page_blob(MIB, metadata={"kind": "page"})
    page.upload_page(payload("page-a", 4096), offset=0, length=4096)
    page.upload_page(payload("page-b", 1024), offset=64 * 1024, length=1024)

    append = container.get_blob_client("append/log.txt")
    append.create_append_blob(metadata={"kind": "append"})
    for n in range(3):
        append.append_block(payload("append-%d" % n, 500 + n))

    held = container.get_blob_client("lease/held.txt")
    held.upload_blob(payload("held", 777), overwrite=True)
    held.acquire_lease()

    sas = generate_blob_sas(ACCOUNT, "rehearsal", "block/large.bin", account_key=KEY,
                            permission=BlobSasPermissions(read=True),
                            expiry=datetime(2100, 1, 1, tzinfo=timezone.utc))
    container.get_blob_client("copy/dest.bin").start_copy_from_url(f"{block.url}?{sas}")
    return snapshot


def populate_dfs(server, release):
    fs = server.dfs().create_file_system("lake", metadata={"origin": release})
    sub = fs.create_directory("docs/sub", metadata={"kind": "folder"})
    fs.get_file_client("docs/sub/big.bin").upload_data(payload("dfs-big", 2 * MIB + 123), overwrite=True,
                                                       chunk_size=MIB)
    fs.get_file_client("docs/old.txt").upload_data(payload("dfs-old", 321), overwrite=True,
                                                   metadata={"kept": "yes"})
    fs.get_directory_client("docs").set_access_control(acl=ACL)
    sub.set_access_control(acl=ACL)
    fs.get_file_client("docs/old.txt").set_access_control(acl="user::rw-,group::r--,other::---")
    fs.get_file_client("docs/sub/big.bin").set_access_control(permissions="0640")


def populate_queue(server):
    queue = server.queue().create_queue("rehearsal-q", metadata={"purpose": "upgrade"})
    for text in ("alpha", "beta", "gamma"):
        queue.send_message(text)


def populate_table(server):
    table = server.table().create_table("rehearsal")
    table.create_entity({
        "PartitionKey": "p1", "RowKey": "r1", "Text": "hello", "Count": 7, "Flag": True, "Ratio": 1.5,
        "When": datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc), "Blob": b"\x00\x01\xfe",
        "Big": EntityProperty(2**40, EdmType.INT64), "Id": uuid.UUID("12345678-1234-5678-1234-567812345678")})
    table.create_entity({"PartitionKey": "p2", "RowKey": "r2", "Text": "second"})
    table.create_entity({"PartitionKey": "p2", "RowKey": "r3", "Text": "third", "Count": 3})


def populate_files(server, release):
    share = server.files().create_share("rehearsal-share", quota=2, metadata={"purpose": "upgrade"})
    docs = share.create_directory("Docs")
    nested = docs.create_subdirectory("2026")
    data = nested.get_file_client("Data.bin")
    data.upload_file(payload("files-data", 3 * MIB + 17),
                     content_settings=FileContentSettings(content_type="application/x-rehearsal"),
                     metadata={"origin": release})
    sparse = docs.get_file_client("sparse.bin")
    sparse.create_file(MIB)
    sparse.upload_range(payload("files-sparse", 2048), offset=8192, length=2048)
    snapshot = share.create_snapshot()["snapshot"]
    sparse.upload_range(payload("files-sparse-two", 512), offset=8192, length=512)
    return snapshot


# ---- fingerprint ---------------------------------------------------------------------------

def jsonable(value):
    return json.loads(json.dumps(value, default=str, sort_keys=True))


def attributes(obj, names):
    return {name: getattr(obj, name, None) for name in names}


def observe_blob(server):
    container = server.blob().get_container_client("rehearsal")
    properties = container.get_container_properties()
    out = {"container": {**attributes(properties, ["name", "etag", "last_modified", "public_access", "metadata"]),
                         "lease": attributes(properties.lease, ["status", "state", "duration"])},
           "items": []}
    listed = container.list_blobs(include=["snapshots", "versions", "metadata", "tags", "copy"])
    for item in sorted(listed, key=lambda b: (b.name, str(b.snapshot), str(b.version_id))):
        client = container.get_blob_client(
            item.name, snapshot=item.snapshot,
            version_id=None if item.snapshot or item.is_current_version else item.version_id)
        record = attributes(item, ["name", "snapshot", "version_id", "is_current_version", "blob_type", "etag",
                                   "last_modified", "size", "metadata", "tags", "append_blob_committed_block_count",
                                   "page_blob_sequence_number"])
        record["content_type"] = item.content_settings.content_type
        record["content_md5"] = item.content_settings.content_md5 and bytes(item.content_settings.content_md5).hex()
        record["lease"] = attributes(item.lease, ["status", "state", "duration"])
        record["copy"] = attributes(item.copy, ["id", "status", "source", "progress"])
        record["sha256"] = digest(client.download_blob().readall())
        if item.blob_type == "PageBlob":
            ranges, cleared = client.get_page_ranges()
            record["ranges"] = [ranges, cleared]
        if item.blob_type == "BlockBlob" and not item.snapshot:
            committed, uncommitted = client.get_block_list("all")
            record["blocks"] = [[b.id, b.size] for b in committed], [[b.id, b.size] for b in uncommitted]
        out["items"].append(record)
    out["containers"] = [attributes(c, ["name", "etag", "metadata"])
                         for c in server.blob().list_containers(include_metadata=True)]
    return jsonable(out)


def observe_dfs(server):
    fs = server.dfs().get_file_system_client("lake")
    out = {"properties": attributes(fs.get_file_system_properties(), ["name", "etag", "last_modified", "metadata"]),
           "paths": []}
    for path in sorted(fs.get_paths(recursive=True), key=lambda p: p.name):
        client = (fs.get_directory_client if path.is_directory else fs.get_file_client)(path.name)
        record = attributes(path, ["name", "is_directory", "content_length", "etag", "last_modified", "owner",
                                   "group", "permissions"])
        control = client.get_access_control()
        record["acl"] = {key: control.get(key) for key in ("acl", "owner", "group", "permissions")}
        # Azure marks an extended ACL with a trailing "+"; builds before D-05 left it off.
        record["acl"]["permissions"] = (record["acl"]["permissions"] or "").rstrip("+")
        record["metadata"] = client.get_file_properties().metadata if not path.is_directory else \
            client.get_directory_properties().metadata
        if not path.is_directory:
            record["sha256"] = digest(client.download_file().readall())
        out["paths"].append(record)
    return jsonable(out)


def observe_queue(server):
    queue = server.queue().get_queue_client("rehearsal-q")
    properties = queue.get_queue_properties()
    return jsonable({
        "metadata": properties.metadata, "count": properties.approximate_message_count,
        "messages": [attributes(m, ["id", "content", "inserted_on", "expires_on", "dequeue_count", "next_visible_on"])
                     for m in queue.peek_messages(max_messages=32)],
        "queues": [q.name for q in server.queue().list_queues()]})


def observe_table(server):
    table = server.table().get_table_client("rehearsal")

    def plain(value):
        if isinstance(value, EntityProperty):
            return ["EntityProperty", str(value.edm_type), str(value.value)]
        if isinstance(value, bytes):
            return ["bytes", value.hex()]
        return [type(value).__name__, str(value)]

    entities = sorted(table.list_entities(), key=lambda e: (e["PartitionKey"], e["RowKey"]))
    return jsonable({
        "tables": sorted(t.name for t in server.table().list_tables()),
        "entities": [{"values": {k: plain(v) for k, v in e.items()}, "etag": e.metadata.get("etag")}
                     for e in entities]})


def observe_share(client):
    out = {"properties": attributes(client.get_share_properties(), ["name", "etag", "last_modified", "quota",
                                                                     "metadata", "snapshot"]),
           "entries": []}

    def walk(directory, prefix):
        for entry in sorted(directory.list_directories_and_files(), key=lambda e: e.name):
            path = f"{prefix}{entry.name}"
            if entry.is_directory:
                child = directory.get_subdirectory_client(entry.name)
                properties = child.get_directory_properties()
                out["entries"].append({"path": path, **attributes(properties, ["etag", "last_modified", "metadata"])})
                walk(child, path + "/")
            else:
                file = directory.get_file_client(entry.name)
                properties = file.get_file_properties()
                out["entries"].append({
                    "path": path, **attributes(properties, ["size", "etag", "last_modified", "metadata"]),
                    "content_type": properties.content_settings.content_type,
                    "ranges": file.get_ranges(), "sha256": digest(file.download_file().readall())})

    walk(client.get_directory_client(""), "")
    return jsonable(out)


def observe_files(server, snapshot):
    service = server.files()
    live = service.get_share_client("rehearsal-share")
    snap = ShareClient.from_connection_string(server.connection("file"), "rehearsal-share", snapshot=snapshot,
                                               connection_verify=server.ca)
    listed = [attributes(s, ["name", "snapshot", "metadata"]) for s in
              service.list_shares(include_snapshots=True, include_metadata=True)]
    return jsonable({"shares": sorted(listed, key=lambda s: (s["name"], str(s["snapshot"]))),
                     "live": observe_share(live), "snapshot": observe_share(snap)})


def observe(server, snapshots):
    result = {"blob": observe_blob(server), "dfs": observe_dfs(server), "queue": observe_queue(server),
              "table": observe_table(server), "files": observe_files(server, snapshots["files"])}
    if "v020" in snapshots:
        result["v020"] = jsonable(features.observe(server))
    return result


def differences(expected, actual, path="$"):
    if type(expected) is not type(actual):
        return [f"{path}: {expected!r} != {actual!r}"]
    if isinstance(expected, dict):
        found = []
        for key in sorted(set(expected) | set(actual)):
            if key not in expected or key not in actual:
                found.append(f"{path}.{key}: present on one side only")
            else:
                found += differences(expected[key], actual[key], f"{path}.{key}")
        return found
    if isinstance(expected, list):
        if len(expected) != len(actual):
            return [f"{path}: {len(expected)} entries != {len(actual)}"]
        return [d for n, (e, a) in enumerate(zip(expected, actual)) for d in differences(e, a, f"{path}[{n}]")]
    return [] if expected == actual else [f"{path}: {expected!r} != {actual!r}"]


def same_fingerprint(name, expected, actual):
    found = differences(expected, actual)
    check(name, not found, "\n  " + "\n  ".join(found[:20]))


def find(items, name, **match):
    for item in items:
        if item.get("name", item.get("path")) == name and all(item.get(k) == v for k, v in match.items()):
            return item
    raise AssertionError(f"no entry {name} {match}")


# ---- checks ---------------------------------------------------------------------------------

def check_payloads(fingerprint, snapshots):
    """Compare bytes with the seeded generator, not with what the release returned."""
    items = fingerprint["blob"]["items"]
    parts = b"".join(payload("block-part-%d" % n, MIB + n * 1000) for n in range(3))
    check("block blob snapshot holds the first generation",
          find(items, "block/large.bin", snapshot=snapshots["blob"])["sha256"] == digest(parts))
    check("block blob current holds the second generation",
          find(items, "block/large.bin", snapshot=None, is_current_version=True)["sha256"]
          == digest(payload("block-v2", 2 * MIB)))
    page = bytearray(MIB)
    page[0:4096] = payload("page-a", 4096)
    page[64 * 1024:64 * 1024 + 1024] = payload("page-b", 1024)
    check("page blob bytes", find(items, "page/disk.img", snapshot=None, is_current_version=True)["sha256"] == digest(bytes(page)))
    check("append blob bytes", find(items, "append/log.txt", snapshot=None, is_current_version=True)["sha256"]
          == digest(b"".join(payload("append-%d" % n, 500 + n) for n in range(3))))
    check("the copy equals its source when it was copied",
          find(items, "copy/dest.bin", snapshot=None, is_current_version=True)["sha256"] == digest(payload("block-v2", 2 * MIB))
          and find(items, "copy/dest.bin", snapshot=None, is_current_version=True)["copy"]["status"] == "success")
    paths = fingerprint["dfs"]["paths"]
    check("Data Lake file bytes", find(paths, "docs/sub/big.bin")["sha256"]
          == digest(payload("dfs-big", 2 * MIB + 123)))
    check("Data Lake file bytes (small)", find(paths, "docs/old.txt")["sha256"] == digest(payload("dfs-old", 321)))
    check("Files bytes", find(fingerprint["files"]["live"]["entries"], "Docs/2026/Data.bin")["sha256"]
          == digest(payload("files-data", 3 * MIB + 17)))
    sparse = bytearray(MIB)
    sparse[8192:8192 + 2048] = payload("files-sparse", 2048)
    check("Files snapshot keeps the first generation of the sparse file",
          find(fingerprint["files"]["snapshot"]["entries"], "Docs/sparse.bin")["sha256"] == digest(bytes(sparse)))
    check("Queue keeps its messages in order",
          [m["content"] for m in fingerprint["queue"]["messages"]] == ["alpha", "beta", "gamma"])
    check("Table keeps its entities", [e["values"]["RowKey"][1] for e in fingerprint["table"]["entities"]]
          == ["r1", "r2", "r3"])


def expect_error(code, action):
    try:
        action()
    except HttpResponseError as error:
        return error.error_code == code
    return False


def check_new_features(server, fingerprint, release):
    blob = server.blob()
    for name in ("rehearsal", "lake"):
        flag = blob.get_container_client(name).get_container_properties().immutable_storage_with_versioning_enabled
        check(f"container {name} reports no version-level immutability", not flag)
    listed = {c.name: c for c in blob.list_containers()}
    check("List Containers reports no version-level immutability on old containers",
          not any(getattr(c, "immutable_storage_with_versioning_enabled", False) for c in listed.values()))

    held = blob.get_container_client("rehearsal").get_blob_client("lease/held.txt")
    check("the infinite lease still refuses a write without its id",
          expect_error("LeaseIdMissing", lambda: held.upload_blob(b"no lease", overwrite=True)))
    lease = held.get_blob_properties().lease
    check("the lease is still held", (lease.state, lease.duration) == ("leased", "infinite"))

    fresh = blob.get_container_client("rehearsal").get_blob_client("after/upgrade.txt")
    fresh.upload_blob(b"written after the upgrade", overwrite=True, metadata={"era": "new"})
    check("a new write beside the old data reads back", fresh.download_blob().readall() == b"written after the upgrade")

    blob.set_service_properties(delete_retention_policy=RetentionPolicy(enabled=True, days=1))
    fs = server.dfs().get_file_system_client("lake")
    before = {p["name"]: p for p in fingerprint["dfs"]["paths"]}

    fs.get_file_client("docs/old.txt").delete_file()
    deleted = {p.name: p for p in fs.list_deleted_paths()}
    check(f"a file written by {release} is soft-deleted", "docs/old.txt" in deleted and deleted["docs/old.txt"].deletion_id)
    check("the soft-deleted file is gone from the live tree",
          "docs/old.txt" not in [p.name for p in fs.get_paths(recursive=True)])
    fs._undelete_path("docs/old.txt", deleted["docs/old.txt"].deletion_id)

    fs.get_directory_client("docs/sub").delete_directory()
    deleted = {p.name: p for p in fs.list_deleted_paths()}
    check(f"a directory tree written by {release} is soft-deleted", "docs/sub" in deleted)
    fs._undelete_path("docs/sub", deleted["docs/sub"].deletion_id)

    restored = {p["name"]: p for p in observe_dfs(server)["paths"]}
    for name in ("docs/old.txt", "docs/sub", "docs/sub/big.bin"):
        same_fingerprint(f"undeleted {name} equals its {release} self", before[name], restored[name])
    check("the undeleted file is also readable through Blob",
          blob.get_blob_client("lake", "docs/sub/big.bin").download_blob().readall()
          == payload("dfs-big", 2 * MIB + 123))


# ---- main -----------------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--binary", default=str(ROOT / "target" / "debug" / ("azuifer.exe" if os.name == "nt" else "azuifer")))
    parser.add_argument("--from-version", choices=("v0.1.0", "v0.2.0", "v0.3.0", "v0.5.3"), default="v0.1.0")
    parser.add_argument("--old-binary", help="a source release binary; downloaded and verified when omitted")
    parser.add_argument("--cache-dir", default=str(ROOT / "target" / "upgrade-rehearsal"))
    options = parser.parse_args()
    binary = options.binary
    release = options.from_version
    modern = release != "v0.1.0"
    old_binary = options.old_binary or fetch_old_binary(Path(options.cache_dir), release)

    scratch_dir = tempfile.TemporaryDirectory(prefix="azuifer-upgrade-")
    try:
        scratch = Path(scratch_dir.name)

        fresh = scratch / "fresh"
        fresh.mkdir()
        server = Server(binary, fresh)
        server.stop()
        fresh_state = database_state(fresh)
        newest = versions(fresh_state)
        check("every store reports a schema version", all(v > 0 for v in newest.values()), str(newest))

        data = scratch / "data"
        data.mkdir()
        server = Server(old_binary, data, tls=modern, legacy_writer=True)
        snapshots = {"blob": populate_blob(server, release)}
        populate_dfs(server, release)
        populate_queue(server)
        populate_table(server)
        snapshots["files"] = populate_files(server, release)
        if modern:
            snapshots["v020"] = features.populate(server)
        baseline = observe(server, snapshots)
        same_fingerprint(f"{release} reads its own data the same way twice", baseline, observe(server, snapshots))
        server.stop()
        old = versions(database_state(data))
        if modern:
            check("no source schema is newer than this build",
                  all(old[name] <= newest[name] for name in newest), f"{old} vs {newest}")
        else:
            check("the populated directory is older than this build", old["blob+dfs"] < newest["blob+dfs"],
                  f"{old} vs {newest}")
        check_payloads(baseline, snapshots)

        server = Server(binary, data, tls=modern)
        upgraded = observe(server, snapshots)
        server.stop()
        same_fingerprint("every object reads back unchanged under this build", baseline, upgraded)
        first = database_state(data)
        check("every store is at the newest schema", versions(first) == newest, f"{versions(first)} vs {newest}")
        check("every store has the fresh build's schema",
              all(first[name]["schema"] == fresh_state[name]["schema"] for name in newest))

        server = Server(binary, data, tls=modern)
        again = observe(server, snapshots)
        server.stop()
        same_fingerprint("a second restart reads the same data", baseline, again)
        second = database_state(data)
        check("a second restart changes no schema and no row count", second == first)

        server = Server(binary, data, tls=modern, checkpoints=modern)
        if modern:
            features.checkpoint(server)
            same_fingerprint("checkpoint restores every service and source-release feature", baseline, observe(server, snapshots))
            features.undelete(server, snapshots["v020"])
            check(f"the {release} deleted path survives upgrade and checkpoint restore", True)
        check_new_features(server, baseline, release)
        server.stop()
        if modern:
            features.export_bundle(binary, data, scratch / "bundle", environment())
            check("the upgraded directory exports a valid seed bundle with documented exclusions", True)
    finally:
        for process in RUNNING:
            process.kill()
            process.wait()
        scratch_dir.cleanup()

    print(f"{len(PASSED)} checks passed")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        import traceback

        traceback.print_exc()
        sys.exit(1)
