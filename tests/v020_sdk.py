#!/usr/bin/env python3
"""Official Python SDK checks of the v0.2.0 protocol features against Azuifer.

    pip install azure-storage-blob azure-storage-queue azure-storage-file-share azure-data-tables requests
    python tests/v020_sdk.py [--binary target/debug/azuifer]

Starts the built binary itself. Covers:

- ADR-0064: container encryption scopes and customer-provided encryption keys (CPK).
  The Blob SDK sends CPK headers only over HTTPS, so these run against `--tls-generate`.
- ADR-0066: Get User Delegation Key and user delegation SAS on Queue and FileREST.
  The Python Table SDK has no delegation API, so Table is covered by
  `cargo test --test tls_auth_http` and the other SDK probes.
- ADR-0063: `POST /_admin/reset?reseed=true` over a seeded `azuifer.toml` (ADR-0062).

Exits non-zero if any check fails. It is a compatibility run, not part of `cargo test`.
"""

import argparse
import base64
import hashlib
import os
import sys
import tempfile
import traceback
import uuid
from datetime import datetime, timedelta, timezone

import requests
from azure.core.credentials import AzureNamedKeyCredential
from azure.core.exceptions import HttpResponseError, ResourceNotFoundError
from azure.data.tables import TableServiceClient
from azure.storage.blob import (
    BlobServiceClient,
    ContainerEncryptionScope,
    CustomerProvidedEncryptionKey,
)
from azure.storage.fileshare import FileSasPermissions, ShareFileClient, ShareServiceClient, generate_file_sas
from azure.storage.queue import QueueClient, QueueSasPermissions, QueueServiceClient, generate_queue_sas
from tls_auth_sdk import ACCOUNT, OID, TID, Server, UnsignedJwtCredential, code

PUBLIC_DEV_KEY = (
    "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
)
CREDENTIAL = {"account_name": ACCOUNT, "account_key": PUBLIC_DEV_KEY}

CHECKS = []


def check(function):
    CHECKS.append(function)
    return function


def unique(prefix):
    return prefix + uuid.uuid4().hex[:8]


def cpk():
    raw = os.urandom(32)
    return CustomerProvidedEncryptionKey(
        key_value=base64.b64encode(raw).decode(),
        key_hash=base64.b64encode(hashlib.sha256(raw).digest()).decode(),
    )


def expect_error(status, error_code, action):
    try:
        action()
    except HttpResponseError as error:
        assert error.status_code == status and code(error) == error_code, (
            error.status_code,
            code(error),
        )
    else:
        raise AssertionError(f"expected {status} {error_code}")


def blob_service(ctx):
    return BlobServiceClient(
        ctx.tls.endpoint("blob"), credential=CREDENTIAL, connection_verify=ctx.tls.ca
    )


# ADR-0064: encryption scopes and customer-provided keys.


@check
def container_default_scope_is_reported_by_properties_and_listing(ctx):
    service = blob_service(ctx)
    name = unique("scoped")
    container = service.create_container(
        name,
        container_encryption_scope=ContainerEncryptionScope(
            default_encryption_scope="scopea", prevent_encryption_scope_override=True
        ),
    )
    scope = container.get_container_properties().encryption_scope
    assert scope.default_encryption_scope == "scopea"
    assert scope.prevent_encryption_scope_override is True
    listed = next(c for c in service.list_containers() if c.name == name)
    assert listed.encryption_scope.default_encryption_scope == "scopea"
    assert listed.encryption_scope.prevent_encryption_scope_override is True

    plain = service.create_container(unique("plain"))
    default = plain.get_container_properties().encryption_scope
    assert default.default_encryption_scope == "$account-encryption-key"
    assert default.prevent_encryption_scope_override is False
    container.delete_container()
    plain.delete_container()


@check
def blobs_inherit_the_default_scope_and_a_denied_override_is_rejected(ctx):
    service = blob_service(ctx)
    container = service.create_container(
        unique("deny"),
        container_encryption_scope=ContainerEncryptionScope(
            default_encryption_scope="scopea", prevent_encryption_scope_override=True
        ),
    )
    blob = container.get_blob_client("inherits.txt")
    blob.upload_blob(b"scoped bytes")
    properties = blob.get_blob_properties()
    assert properties.encryption_scope == "scopea" and properties.server_encrypted
    assert blob.download_blob().readall() == b"scoped bytes"

    other = container.get_blob_client("other.txt")
    expect_error(
        403,
        "RequestForbiddenByContainerEncryptionPolicy",
        lambda: other.upload_blob(b"x", encryption_scope="scopeb"),
    )
    expect_error(
        403,
        "RequestForbiddenByContainerEncryptionPolicy",
        lambda: other.upload_blob(b"x", cpk=cpk()),
    )
    container.delete_container()


@check
def an_override_is_allowed_when_the_container_does_not_deny_it(ctx):
    service = blob_service(ctx)
    container = service.create_container(
        unique("allow"),
        container_encryption_scope=ContainerEncryptionScope(default_encryption_scope="scopea"),
    )
    blob = container.get_blob_client("override.txt")
    blob.upload_blob(b"override bytes", encryption_scope="scopeb")
    assert blob.get_blob_properties().encryption_scope == "scopeb"
    container.delete_container()


@check
def cpk_blob_round_trips_with_the_key_and_reports_its_digest(ctx):
    service = blob_service(ctx)
    container = service.create_container(unique("cpk"))
    key = cpk()
    blob = container.get_blob_client("secret.txt")
    blob.upload_blob(b"keyed bytes", cpk=key)
    properties = blob.get_blob_properties(cpk=key)
    assert properties.encryption_key_sha256 == key.key_hash
    assert properties.server_encrypted
    assert blob.download_blob(cpk=key).readall() == b"keyed bytes"
    blob.set_blob_metadata({"owner": "sdk"}, cpk=key)
    assert blob.get_blob_properties(cpk=key).metadata == {"owner": "sdk"}
    assert [b.name for b in container.list_blobs()] == ["secret.txt"]
    container.delete_container()


@check
def cpk_blob_refuses_a_missing_or_wrong_key(ctx):
    service = blob_service(ctx)
    container = service.create_container(unique("wrong"))
    key = cpk()
    blob = container.get_blob_client("secret.txt")
    blob.upload_blob(b"keyed bytes", cpk=key)
    expect_error(409, "BlobUsesCustomerSpecifiedEncryption", lambda: blob.download_blob().readall())
    expect_error(
        409, "BlobCustomerSpecifiedEncryptionMismatch", lambda: blob.download_blob(cpk=cpk()).readall()
    )
    expect_error(409, "BlobUsesCustomerSpecifiedEncryption", lambda: blob.set_blob_metadata({"a": "b"}))

    plain = container.get_blob_client("plain.txt")
    plain.upload_blob(b"plain bytes")
    expect_error(
        409, "BlobDoesNotUseCustomerSpecifiedEncryption", lambda: plain.download_blob(cpk=key).readall()
    )
    container.delete_container()


# ADR-0066: user delegation keys and SAS on Queue and FileREST.


def delegation_window():
    start = datetime.now(timezone.utc) - timedelta(minutes=1)
    return start, datetime.now(timezone.utc) + timedelta(hours=2)


def sas_expiry():
    return datetime.now(timezone.utc) + timedelta(hours=1)


@check
def queue_user_delegation_sas_signed_with_a_delegation_key(ctx):
    service = QueueServiceClient(
        ctx.tls.endpoint("queue"), credential=ctx.bearer, connection_verify=ctx.tls.ca
    )
    name = unique("deleg")
    service.create_queue(name).send_message("seed message")
    start, expiry = delegation_window()
    key = service.get_user_delegation_key(start=start, expiry=expiry)
    assert key.signed_oid == OID and key.signed_tid == TID and key.signed_service == "q"
    assert len(base64.b64decode(key.value)) == 32

    def sas_client(permission):
        token = generate_queue_sas(
            ACCOUNT, name, user_delegation_key=key, permission=permission, expiry=sas_expiry()
        )
        return QueueClient.from_queue_url(
            f"{ctx.tls.endpoint('queue')}/{name}?{token}", connection_verify=ctx.tls.ca
        )

    reader = sas_client(QueueSasPermissions(read=True))
    assert [m.content for m in reader.peek_messages()] == ["seed message"]
    expect_error(
        403, "AuthorizationPermissionMismatch", lambda: reader.send_message("not allowed")
    )
    sas_client(QueueSasPermissions(add=True)).send_message("added by sas")
    assert len(list(service.get_queue_client(name).peek_messages(max_messages=5))) == 2
    service.delete_queue(name)


@check
def file_user_delegation_sas_signed_with_a_delegation_key(ctx):
    service = ShareServiceClient(
        ctx.tls.endpoint("file"),
        credential=ctx.bearer,
        token_intent="backup",
        connection_verify=ctx.tls.ca,
    )
    share_name = unique("deleg")
    share = service.create_share(share_name)
    share.get_file_client("a.txt").upload_file(b"delegated file")
    start, expiry = delegation_window()
    key = service.get_user_delegation_key(start=start, expiry=expiry)
    assert key.signed_oid == OID and key.signed_service == "f"

    def sas_file(permission):
        token = generate_file_sas(
            ACCOUNT,
            share_name,
            ["a.txt"],
            user_delegation_key=key,
            permission=permission,
            expiry=sas_expiry(),
        )
        return ShareFileClient.from_file_url(
            f"{ctx.tls.endpoint('file')}/{share_name}/a.txt?{token}", connection_verify=ctx.tls.ca
        )

    reader = sas_file(FileSasPermissions(read=True))
    assert reader.download_file().readall() == b"delegated file"
    expect_error(403, "AuthorizationPermissionMismatch", lambda: reader.delete_file())
    share.delete_share()


@check
def delegation_keys_are_isolated_per_service(ctx):
    queues = QueueServiceClient(
        ctx.tls.endpoint("queue"), credential=ctx.bearer, connection_verify=ctx.tls.ca
    )
    shares = ShareServiceClient(
        ctx.tls.endpoint("file"),
        credential=ctx.bearer,
        token_intent="backup",
        connection_verify=ctx.tls.ca,
    )
    share_name = unique("iso")
    share = shares.create_share(share_name)
    share.get_file_client("a.txt").upload_file(b"isolated")
    start, expiry = delegation_window()
    queue_key = queues.get_user_delegation_key(start=start, expiry=expiry)
    token = generate_file_sas(
        ACCOUNT,
        share_name,
        ["a.txt"],
        user_delegation_key=queue_key,
        permission=FileSasPermissions(read=True),
        expiry=sas_expiry(),
    )
    replay = ShareFileClient.from_file_url(
        f"{ctx.tls.endpoint('file')}/{share_name}/a.txt?{token}", connection_verify=ctx.tls.ca
    )
    try:
        replay.download_file().readall()
    except HttpResponseError as error:
        assert error.status_code == 403, error.status_code
    else:
        raise AssertionError("a queue delegation key must not authorize a file SAS")
    share.delete_share()


# ADR-0063: live reset that re-applies ADR-0062 seeds.

SEED_TOML = f"""
[[accounts]]
name = "{ACCOUNT}"
keys = ["{PUBLIC_DEV_KEY}"]
containers = ["seeded"]
queues = ["seeded-queue"]
tables = ["SeededTable"]
shares = ["seeded-share"]
"""


def reset_clients(server):
    return {
        "blob": BlobServiceClient(server.endpoint("blob"), credential=CREDENTIAL),
        "queue": QueueServiceClient(server.endpoint("queue"), credential=CREDENTIAL),
        "table": TableServiceClient(
            server.endpoint("table"), credential=AzureNamedKeyCredential(ACCOUNT, PUBLIC_DEV_KEY)
        ),
        "file": ShareServiceClient(server.endpoint("file"), credential=CREDENTIAL),
    }


def seeded_names(clients):
    return {
        "blob": {c.name for c in clients["blob"].list_containers()},
        "queue": {q.name for q in clients["queue"].list_queues()},
        "table": {t.name for t in clients["table"].list_tables()},
        "file": {s.name for s in clients["file"].list_shares()},
    }


@check
def live_reset_with_reseed_wipes_user_data_and_keeps_seeded_resources(ctx):
    with tempfile.TemporaryDirectory() as directory:
        config = os.path.join(directory, "azuifer.toml")
        with open(config, "w", encoding="utf-8") as handle:
            handle.write(SEED_TOML)
        server = Server(ctx.binary, "--config", config, "--admin-reset")
        try:
            admin = server.urls["admin"]
            assert requests.get(f"{admin}/status", headers=server.admin_headers, timeout=10).json()["admin_reset"] is True
            clients = reset_clients(server)
            baseline = seeded_names(clients)
            assert baseline == {
                "blob": {"seeded"},
                "queue": {"seeded-queue"},
                "table": {"SeededTable"},
                "file": {"seeded-share"},
            }, baseline

            clients["blob"].create_container("userdata").get_blob_client("b.txt").upload_blob(b"user")
            clients["blob"].get_container_client("seeded").get_blob_client("kept.txt").upload_blob(b"user")
            clients["queue"].create_queue("userqueue").send_message("user")
            clients["queue"].get_queue_client("seeded-queue").send_message("user")
            clients["table"].create_table("UserTable")
            clients["table"].get_table_client("SeededTable").create_entity(
                {"PartitionKey": "p", "RowKey": "r"}
            )
            clients["file"].create_share("usershare")
            clients["file"].get_share_client("seeded-share").get_file_client("f.txt").upload_file(b"user")

            response = requests.post(f"{admin}/_admin/reset", headers=server.admin_headers, params={"reseed": "true"}, timeout=30)
            assert response.status_code == 200, response.text
            assert response.json()["reseeded"] is True, response.text

            assert seeded_names(clients) == baseline
            seeded = clients["blob"].get_container_client("seeded")
            assert list(seeded.list_blobs()) == []
            try:
                clients["blob"].get_container_client("userdata").get_container_properties()
            except ResourceNotFoundError:
                pass
            else:
                raise AssertionError("user container survived the reset")
            assert list(clients["queue"].get_queue_client("seeded-queue").peek_messages()) == []
            assert list(clients["table"].get_table_client("SeededTable").list_entities()) == []
            assert list(clients["file"].get_share_client("seeded-share").list_directories_and_files()) == []

            # Seeded resources are usable immediately, without a restart.
            seeded.get_blob_client("fresh.txt").upload_blob(b"after reset")
            assert seeded.get_blob_client("fresh.txt").download_blob().readall() == b"after reset"
            clients["queue"].get_queue_client("seeded-queue").send_message("after reset")
            clients["table"].get_table_client("SeededTable").create_entity(
                {"PartitionKey": "p", "RowKey": "r"}
            )

            bare = requests.post(f"{admin}/_admin/reset", headers=server.admin_headers, timeout=30).json()
            assert bare["reseeded"] is False, bare
            assert seeded_names(clients) == {"blob": set(), "queue": set(), "table": set(), "file": set()}
        finally:
            server.stop()


class Context:
    def __init__(self, binary, tls):
        self.binary = binary
        self.tls = tls
        self.bearer = UnsignedJwtCredential()


def main():
    parser = argparse.ArgumentParser()
    default = os.path.join(os.path.dirname(__file__), "..", "target", "debug", "azuifer")
    parser.add_argument("--binary", default=default + (".exe" if os.name == "nt" else ""))
    args = parser.parse_args()
    tls = Server(args.binary, "--tls-generate", "--oauth", "basic")
    ctx = Context(args.binary, tls)
    failures = 0
    try:
        for function in CHECKS:
            try:
                function(ctx)
                print(f"PASS {function.__name__}")
            except Exception:
                failures += 1
                print(f"FAIL {function.__name__}")
                traceback.print_exc()
    finally:
        tls.stop()
    print(f"{len(CHECKS) - failures} passed, {failures} failed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
