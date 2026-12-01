// Invoked by tests/sdk_v030/run.py with the generated CA in NODE_EXTRA_CA_CERTS.
const assert = require("node:assert/strict");
const { randomBytes, createHash } = require("node:crypto");
const { BlobClient, BlobServiceClient, AccountSASPermissions, StorageSharedKeyCredential, generateAccountSASQueryParameters } = require("@azure/storage-blob");
const { DataLakeServiceClient } = require("@azure/storage-file-datalake");
const { ShareServiceClient } = require("@azure/storage-file-share");
const { QueueServiceClient } = require("@azure/storage-queue");
const { TableClient, AzureSASCredential } = require("@azure/data-tables");

async function run(env) {
  const cred = new StorageSharedKeyCredential(env.V030_ACCOUNT, env.V030_KEY);
  const data = Buffer.from(env.V030_BYTES, "base64");
  const blobs = new BlobServiceClient(env.V030_BLOB, cred);
  const vault = blobs.getContainerClient("vault");
  const [source, done, abort] = ["seed.bin", "done", "abort"].map(n => vault.getBlobClient(n));
  if (env.V030_PHASE === "completed") {
    assert.equal((await done.getProperties()).copyStatus, "success");
    assert.deepEqual(await done.downloadToBuffer(), data);
    const stopped = await abort.getProperties();
    assert.equal(stopped.copyStatus, "aborted");
    assert.equal(stopped.contentLength, 0);
    return;
  }
  const sas = generateAccountSASQueryParameters({ services: "bqtf", resourceTypes: "o",
    permissions: AccountSASPermissions.parse("r"), expiresOn: new Date(Date.now() + 3600000) }, cred).toString();
  assert.deepEqual(await new BlobClient(`${source.url}?${sas}`).downloadToBuffer(), data);
  assert.equal((await vault.getProperties()).isImmutableStorageWithVersioningEnabled, true);
  assert.notEqual((await blobs.getContainerClient("lake").getProperties()).isImmutableStorageWithVersioningEnabled, true);
  const queue = new QueueServiceClient(`${env.V030_QUEUE}?${sas}`).getQueueClient("jobs");
  assert.deepEqual((await queue.peekMessages()).peekedMessageItems.map(m => m.messageText), ["fixture-job"]);
  const table = new TableClient(env.V030_TABLE, "Items", new AzureSASCredential(sas));
  assert.equal((await table.getEntity("p", "r")).Units, 5000000000n);
  const file = new ShareServiceClient(`${env.V030_FILE}?${sas}`).getShareClient("docs").getDirectoryClient("nested").getFileClient("seed.bin");
  assert.deepEqual(await file.downloadToBuffer(), data);
  if (env.V030_PHASE === "restored") {
    assert.equal(await done.exists(), false);
    return;
  }
  assert.equal(env.V030_PHASE, "initial");
  await blobs.setProperties({ deleteRetentionPolicy: { enabled: true, days: 1 } });
  const dfs = new DataLakeServiceClient(env.V030_DFS, cred);
  const scoped = dfs.getFileSystemClient("scoped");
  await scoped.create({ fileSystemEncryptionScope: { defaultEncryptionScope: "scopea" } });
  assert.equal((await scoped.getProperties()).defaultEncryptionScope, "scopea");
  const inherits = scoped.getFileClient("inherits");
  await inherits.create();
  assert.equal((await inherits.getProperties()).encryptionScope, "scopea");

  const fs = dfs.getFileSystemClient("lake"), path = fs.getFileClient("keyed");
  const raw = randomBytes(32);
  const cpk = { customerProvidedKey: { encryptionKey: raw.toString("base64"),
    encryptionKeySha256: createHash("sha256").update(raw).digest("base64"), encryptionAlgorithm: "AES256" } };
  await path.create(cpk);
  await path.append(data, 0, data.length, cpk);
  await path.flush(data.length, cpk);
  async function readKeyed() {
    const chunks = [];
    for await (const chunk of (await path.read(0, undefined, cpk)).readableStreamBody) chunks.push(chunk);
    assert.deepEqual(Buffer.concat(chunks), data);
  }
  await readKeyed();
  await assert.rejects(() => path.read(), e => e.statusCode === 409 && e.code === "BlobUsesCustomerSpecifiedEncryption");
  await path.delete();
  // The JS SDK's cloud endpoint mapping does not translate *.dfs.localhost to Blob.
  const deletedFs = new DataLakeServiceClient(env.V030_BLOB, cred).getFileSystemClient("lake");
  const deleted = [];
  for await (const item of deletedFs.listDeletedPaths()) if (item.name === "keyed") deleted.push(item);
  assert.equal(deleted.length, 1);
  assert.ok(deleted[0].deletionId);
  await deletedFs.undeletePath("keyed", deleted[0].deletionId);
  await readKeyed();

  for (const target of [done, abort]) {
    const poller = await target.beginCopyFromURL(source.url);
    const props = await target.getProperties();
    assert.equal(props.copyStatus, "pending");
    assert.equal(props.contentLength, 0);
    assert.ok(props.copyId);
    assert.equal(props.copyId, poller.getOperationState().copyId);
    if (target === abort) await abort.abortCopyFromURL(props.copyId);
  }
}

run(process.env).catch(e => { console.error(e); process.exitCode = 1; });
