"""Official Python SDK operations for run.py; no Azure account required."""

import base64
import hashlib
import os
from datetime import datetime, timedelta, timezone

from azure.core.credentials import AzureSasCredential
from azure.core.exceptions import HttpResponseError
from azure.data.tables import EdmType, TableClient
from azure.storage.blob import BlobClient, BlobServiceClient, RetentionPolicy, generate_account_sas
from azure.storage.filedatalake import CustomerProvidedEncryptionKey, DataLakeServiceClient, EncryptionScopeOptions
from azure.storage.fileshare import ShareFileClient
from azure.storage.queue import QueueClient


def run():
    env = os.environ
    account, key = env["V030_ACCOUNT"], env["V030_KEY"]
    credential = {"account_name": account, "account_key": key}
    options = {"connection_verify": env["V030_CA"], "retry_total": 0}
    data = base64.b64decode(env["V030_BYTES"])
    blobs = BlobServiceClient(env["V030_BLOB"], credential=credential, **options)
    vault = blobs.get_container_client("vault")
    source, done, abort = (vault.get_blob_client(n) for n in ("seed.bin", "done", "abort"))
    if env["V030_PHASE"] == "completed":
        assert done.get_blob_properties().copy.status == "success" and done.download_blob().readall() == data
        assert abort.get_blob_properties().copy.status == "aborted" and abort.get_blob_properties().size == 0
        return
    sas = generate_account_sas(account, key, services="bqtf", resource_types="o", permission="r",
                               expiry=datetime.now(timezone.utc) + timedelta(hours=1))
    assert BlobClient.from_blob_url(source.url, credential=sas, **options).download_blob().readall() == data
    assert vault.get_container_properties().immutable_storage_with_versioning_enabled is True
    assert not blobs.get_container_client("lake").get_container_properties().immutable_storage_with_versioning_enabled
    queue = QueueClient(env["V030_QUEUE"], "jobs", credential=sas, **options)
    assert [m.content for m in queue.peek_messages()] == ["fixture-job"]
    table = TableClient(env["V030_TABLE"], "Items", credential=AzureSasCredential(sas), **options)
    units = table.get_entity("p", "r")["Units"]
    assert units.value == 5_000_000_000 and units.edm_type == EdmType.INT64
    file = ShareFileClient(env["V030_FILE"], "docs", "nested/seed.bin", credential=sas, **options)
    assert file.download_file().readall() == data
    if env["V030_PHASE"] == "restored":
        assert not done.exists()
        return
    assert env["V030_PHASE"] == "initial"
    blobs.set_service_properties(delete_retention_policy=RetentionPolicy(enabled=True, days=1))
    dfs = DataLakeServiceClient(env["V030_DFS"], credential=credential, **options)
    scoped = dfs.create_file_system("scoped", encryption_scope_options=EncryptionScopeOptions("scopea"))
    assert scoped.get_file_system_properties().encryption_scope.default_encryption_scope == "scopea"
    scoped_file = scoped.create_file("inherits")
    assert scoped_file.get_file_properties().encryption_scope == "scopea"

    fs = dfs.get_file_system_client("lake")
    path = fs.get_file_client("keyed")
    raw = os.urandom(32)
    cpk = CustomerProvidedEncryptionKey(base64.b64encode(raw).decode(), base64.b64encode(hashlib.sha256(raw).digest()).decode())
    path.create_file(cpk=cpk)
    path.append_data(data, 0, len(data), cpk=cpk)
    path.flush_data(len(data), cpk=cpk)
    assert path.download_file(cpk=cpk).readall() == data
    try:
        path.download_file().readall()
    except HttpResponseError as error:
        assert error.status_code == 409 and error.response.headers["x-ms-error-code"] == "BlobUsesCustomerSpecifiedEncryption"
    else:
        raise AssertionError("Data Lake returned CPK bytes without the key")
    path.delete_file()
    deleted, = [p for p in fs.list_deleted_paths() if p.name == "keyed"]
    assert deleted.deletion_id
    # Python 12.26.1 only exposes the real path-restore implementation privately.
    fs._undelete_path("keyed", deleted.deletion_id)
    assert path.download_file(cpk=cpk).readall() == data
    for target in (done, abort):
        started = target.start_copy_from_url(source.url)
        props = target.get_blob_properties()
        assert started["copy_status"] == props.copy.status == "pending" and props.size == 0
        assert props.copy.id == started["copy_id"]
        if target is abort:
            abort.abort_copy(started["copy_id"])


if __name__ == "__main__":
    run()
