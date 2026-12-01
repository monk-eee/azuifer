// JavaScript SDK checks of the v0.2.0 features: container encryption scopes and customer-provided
// keys (ADR-0064) and Queue user delegation SAS (ADR-0066). Run `node v020_probe.js` after building
// the binary. It starts its own `--tls-generate --oauth basic` server because the SDKs send CPK
// headers and bearer tokens only over HTTPS. The generated development certificate is trusted by
// disabling verification for this process only. The JavaScript Share and Table SDKs expose no
// `getUserDelegationKey`, so those delegation paths are covered by the other SDK probes.
const { spawn } = require("node:child_process");
const crypto = require("node:crypto");
const path = require("node:path");
const assert = require("node:assert/strict");
const { BlobServiceClient, StorageSharedKeyCredential } = require("@azure/storage-blob");
const { QueueServiceClient, QueueClient, QueueSASPermissions, generateQueueSASQueryParameters } = require("@azure/storage-queue");

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const account = "devstoreaccount1";
const key = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
const oid = "11111111-2222-3333-4444-555555555555";
const tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const sfx = crypto.randomBytes(4).toString("hex");

function startServer() {
  const exe = process.platform === "win32" ? "azuifer.exe" : "azuifer";
  const binary = process.env.AZUIFER_BINARY || path.join(__dirname, "..", "..", "target", "debug", exe);
  const child = spawn(binary, ["serve", "--port", "0", "--admin-port", "0", "--in-memory", "--skip-api-version-check",
    "--tls-generate", "--oauth", "basic", "--shutdown-on-stdin-eof"], { stdio: ["pipe", "pipe", "ignore"] });
  return new Promise((resolve, reject) => {
    const urls = {};
    let buffered = "";
    child.on("error", reject);
    child.stdout.on("data", (chunk) => {
      buffered += chunk;
      const lines = buffered.split("\n");
      buffered = lines.pop();
      for (const line of lines) {
        const [name, ...rest] = line.trim().split("=");
        if (name.endsWith("_url")) urls[name.slice(0, -4)] = rest.join("=");
        if (name === "admin_url") resolve({ child, urls });
      }
    });
  });
}

const b64 = (value) => Buffer.from(typeof value === "string" ? value : JSON.stringify(value)).toString("base64url");
const bearer = {
  async getToken() {
    const now = Math.floor(Date.now() / 1000);
    const claims = { iss: `https://sts.windows.net/${tid}/`, aud: "https://storage.azure.com", iat: now, nbf: now - 60, exp: now + 3600, oid, tid };
    return { token: `${b64({ alg: "none", typ: "JWT" })}.${b64(claims)}.`, expiresOnTimestamp: (now + 3600) * 1000 };
  },
};

function cpk() {
  const raw = crypto.randomBytes(32);
  return { encryptionKey: raw.toString("base64"), encryptionKeySha256: crypto.createHash("sha256").update(raw).digest("base64"), encryptionAlgorithm: "AES256" };
}

async function rejects(status, code, action) {
  try { await action(); } catch (e) {
    assert.equal(e.statusCode, status, `status ${e.statusCode}: ${e.message}`);
    assert.equal(e.details && e.details.errorCode || e.code, code);
    return;
  }
  assert.fail(`expected ${status} ${code}`);
}

let failures = 0;
async function step(name, fn) {
  try { await fn(); console.log("PASS " + name); }
  catch (e) { failures++; console.log("FAIL " + name + ": " + String(e && e.message || e).replace(/\s+/g, " ").slice(0, 400)); }
}

(async () => {
  const { child, urls } = await startServer();
  try {
    const blobs = new BlobServiceClient(`${urls.blob}/${account}`, new StorageSharedKeyCredential(account, key));
    await step("blob: container default scope, deny override, and inheritance", async () => {
      const container = blobs.getContainerClient("scoped" + sfx);
      await container.create({ containerEncryptionScope: { defaultEncryptionScope: "scopea", preventEncryptionScopeOverride: true } });
      const props = await container.getProperties();
      assert.equal(props.defaultEncryptionScope, "scopea");
      assert.equal(props.denyEncryptionScopeOverride, true);
      let listed;
      for await (const item of blobs.listContainers()) if (item.name === container.containerName) listed = item;
      assert.equal(listed.properties.defaultEncryptionScope, "scopea");
      assert.equal(listed.properties.preventEncryptionScopeOverride, true);

      const blob = container.getBlockBlobClient("inherits.txt");
      await blob.upload("scoped", 6);
      const blobProps = await blob.getProperties();
      assert.equal(blobProps.encryptionScope, "scopea");
      assert.equal(blobProps.isServerEncrypted, true);
      await rejects(403, "RequestForbiddenByContainerEncryptionPolicy", () => container.getBlockBlobClient("other.txt").upload("x", 1, { encryptionScope: "scopeb" }));
      await container.delete();
    });

    await step("blob: customer-provided key round trip and refusals", async () => {
      const container = blobs.getContainerClient("cpk" + sfx);
      await container.create();
      const customerProvidedKey = cpk();
      const blob = container.getBlockBlobClient("secret.txt");
      await blob.upload("keyed bytes", 11, { customerProvidedKey });
      const props = await blob.getProperties({ customerProvidedKey });
      assert.equal(props.encryptionKeySha256, customerProvidedKey.encryptionKeySha256);
      assert.equal(props.isServerEncrypted, true);
      assert.equal((await blob.downloadToBuffer(undefined, undefined, { customerProvidedKey })).toString(), "keyed bytes");
      await blob.setMetadata({ owner: "sdk" }, { customerProvidedKey });
      assert.equal((await blob.getProperties({ customerProvidedKey })).metadata.owner, "sdk");
      await rejects(409, "BlobUsesCustomerSpecifiedEncryption", () => blob.downloadToBuffer());
      await rejects(409, "BlobCustomerSpecifiedEncryptionMismatch", () => blob.downloadToBuffer(undefined, undefined, { customerProvidedKey: cpk() }));
      await container.delete();
    });

    await step("queue: user delegation SAS signed with a delegation key", async () => {
      const service = new QueueServiceClient(`${urls.queue}/${account}`, bearer);
      const name = "deleg" + sfx;
      await service.getQueueClient(name).create();
      await service.getQueueClient(name).sendMessage("seed message");
      const startsOn = new Date(Date.now() - 60000);
      const delegation = await service.getUserDelegationKey(startsOn, new Date(Date.now() + 7200000));
      assert.equal(delegation.signedObjectId, oid);
      assert.equal(delegation.signedService, "q");
      const sas = (permissions) => generateQueueSASQueryParameters(
        { queueName: name, permissions: QueueSASPermissions.parse(permissions), startsOn, expiresOn: new Date(Date.now() + 3600000) },
        delegation, account).toString();
      const reader = new QueueClient(`${urls.queue}/${account}/${name}?${sas("r")}`);
      const peeked = await reader.peekMessages();
      assert.equal(peeked.peekedMessageItems[0].messageText, "seed message");
      await rejects(403, "AuthorizationPermissionMismatch", () => reader.sendMessage("not allowed"));
      await new QueueClient(`${urls.queue}/${account}/${name}?${sas("a")}`).sendMessage("added by sas");
      assert.equal((await service.getQueueClient(name).peekMessages({ numberOfMessages: 5 })).peekedMessageItems.length, 2);
      await service.getQueueClient(name).delete();
    });
  } finally {
    child.stdin.end();
  }
  console.log(failures === 0 ? "ALL PASSED" : failures + " FAILED");
  process.exit(failures === 0 ? 0 : 1);
})();
