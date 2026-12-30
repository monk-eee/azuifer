"""v0.2.0 persisted features and v0.3.0 operations on the shared upgrade rehearsal's data."""

import base64
import hashlib
import json
import ssl
import subprocess
import tomllib
import urllib.request

from azure.core.exceptions import HttpResponseError
from azure.storage.blob import ContainerEncryptionScope, CustomerProvidedEncryptionKey, RetentionPolicy

SCOPED = b"v0.2.0 scope bytes\x00\xff"
KEYED = b"v0.2.0 CPK bytes\x01\xfe"
DELETED = b"v0.2.0 deleted DFS bytes\x02\xfd"
DELETED_PATH = "deleted-v020.bin"
SCOPE = "scope-v020"


def cpk():
    raw = bytes(range(32, 64))
    return CustomerProvidedEncryptionKey(
        key_value=base64.b64encode(raw).decode(),
        key_hash=base64.b64encode(hashlib.sha256(raw).digest()).decode(),
    )


def populate(server):
    service = server.blob()
    scoped = service.create_container(
        "scoped-rehearsal",
        container_encryption_scope=ContainerEncryptionScope(
            default_encryption_scope=SCOPE, prevent_encryption_scope_override=True),
        metadata={"era": "v020"},
    )
    scoped.upload_blob("scoped.bin", SCOPED, metadata={"kind": "scoped"})
    keyed = service.create_container("cpk-rehearsal")
    keyed.upload_blob("keyed.bin", KEYED, metadata={"kind": "cpk"}, cpk=cpk())
    service.set_service_properties(delete_retention_policy=RetentionPolicy(enabled=True, days=1))
    file = server.dfs().get_file_system_client("lake").get_file_client(DELETED_PATH)
    file.upload_data(DELETED, overwrite=True, metadata={"era": "v020", "state": "deleted"})
    properties = file.get_file_properties()
    file.delete_file()
    return {"etag": properties.etag, "metadata": properties.metadata}


def observe(server):
    service = server.blob()
    container = service.get_container_client("scoped-rehearsal")
    scope = container.get_container_properties().encryption_scope
    assert (scope.default_encryption_scope, scope.prevent_encryption_scope_override) == (SCOPE, True)
    records = {"scope": [scope.default_encryption_scope, scope.prevent_encryption_scope_override]}
    retention = service.get_service_properties()["delete_retention_policy"]
    assert retention.enabled and retention.days == 1
    for name, body, key in (("scoped", SCOPED, None), ("keyed", KEYED, cpk())):
        client = (container.get_blob_client("scoped.bin") if key is None else
                  service.get_blob_client("cpk-rehearsal", "keyed.bin"))
        options = {"cpk": key} if key else {}
        assert client.download_blob(**options).readall() == body, name
        props = client.get_blob_properties(**options)
        assert props.server_encrypted
        assert props.encryption_key_sha256 == key.key_hash if key else props.encryption_scope == SCOPE
        records[name] = {
            "etag": props.etag, "metadata": props.metadata, "last_modified": props.last_modified,
            "scope": props.encryption_scope, "key_hash": props.encryption_key_sha256,
            "sha256": hashlib.sha256(body).hexdigest(),
        }
        if key:
            try:
                client.download_blob().readall()
            except HttpResponseError as error:
                assert error.status_code == 409 and error.error_code == "BlobUsesCustomerSpecifiedEncryption"
            else:
                raise AssertionError("CPK blob was readable without its key")
    fs = server.dfs().get_file_system_client("lake")
    deleted = list(fs.list_deleted_paths())
    assert len(deleted) == 1 and deleted[0].name == DELETED_PATH and deleted[0].deletion_id
    records["deleted"] = {"name": deleted[0].name, "deletion_id": deleted[0].deletion_id}
    assert DELETED_PATH not in [p.name for p in fs.get_paths()]
    return records


def admin(server, path, status):
    request = urllib.request.Request(f"{server.urls['admin']}/_admin/checkpoints/from-v020{path}",
                                     method="POST", headers=server.admin_headers)
    context = ssl.create_default_context(cafile=server.ca)
    with urllib.request.urlopen(request, context=context, timeout=60) as response:
        assert response.status == status, response.read()


def checkpoint(server):
    admin(server, "", 201)
    blob = server.blob().get_blob_client("rehearsal", "checkpoint-mutation")
    blob.upload_blob(b"mutation")
    file = server.dfs().get_file_system_client("lake").get_file_client("checkpoint-mutation")
    file.upload_data(b"mutation", overwrite=True)
    queue = server.queue().get_queue_client("rehearsal-q")
    queue.clear_messages()
    queue.send_message("mutation")
    table = server.table().get_table_client("rehearsal")
    table.update_entity({"PartitionKey": "p1", "RowKey": "r1", "Text": "mutation"})
    share_file = server.files().get_share_client("rehearsal-share").get_file_client("Docs/2026/Data.bin")
    share_file.upload_file(b"mutation")
    assert blob.download_blob().readall() == file.download_file().readall() == b"mutation"
    assert [m.content for m in queue.peek_messages()] == ["mutation"]
    assert table.get_entity("p1", "r1")["Text"] == "mutation"
    assert share_file.download_file().readall() == b"mutation"
    admin(server, "/restore", 204)


def undelete(server, expected):
    fs = server.dfs().get_file_system_client("lake")
    deleted = next(p for p in fs.list_deleted_paths() if p.name == DELETED_PATH)
    fs._undelete_path(DELETED_PATH, deleted.deletion_id)
    file = fs.get_file_client(DELETED_PATH)
    props = file.get_file_properties()
    assert {"etag": props.etag, "metadata": props.metadata} == expected
    assert file.download_file().readall() == DELETED
    assert server.blob().get_blob_client("lake", DELETED_PATH).download_blob().readall() == DELETED


def export_bundle(binary, location, out, env):
    config = out.with_suffix(".toml")
    config.write_text(
        f"[[accounts]]\nname = {json.dumps(env['AZUIFER_ACCOUNT_NAME'])}\n"
        f"keys = [{json.dumps(env['AZUIFER_ACCOUNT_KEY'])}]\nhns = true\nversioning = true\n",
        encoding="utf-8",
    )
    for args in (
        ["seed", "export", "--config", str(config), "--location", str(location), "--out", str(out)],
        ["config", "validate", "--config", str(out / "azuifer.toml")],
    ):
        done = subprocess.run([binary, *args], env=env, capture_output=True, text=True, timeout=180)
        assert done.returncode == 0, (args, done.stdout, done.stderr)
        print(done.stdout)
    account, = tomllib.loads((out / "azuifer.toml").read_text(encoding="utf-8"))["accounts"]
    assert account["name"] == env["AZUIFER_ACCOUNT_NAME"]
    assert {"rehearsal", "scoped-rehearsal", "cpk-rehearsal", "lake"} <= {c["name"] for c in account["containers"]}
    assert [q["name"] for q in account["queues"]] == ["rehearsal-q"]
    assert [t["name"] for t in account["tables"]] == ["rehearsal"]
    assert [s["name"] for s in account["shares"]] == ["rehearsal-share"]
    containers = {c["name"]: c for c in account["containers"]}
    scoped, = containers["scoped-rehearsal"]["blobs"]
    assert (out / scoped["file"]).read_bytes() == SCOPED
    assert not containers["cpk-rehearsal"].get("blobs"), "export must omit CPK payloads"
    exported = {b["name"] for b in containers["rehearsal"]["blobs"]}
    assert not {"append/log.txt", "page/disk.img"} & exported, "export must omit page and append blobs"
