"use strict";
const {
  BlobServiceClient,
  BlobClient,
  StorageSharedKeyCredential: BKey,
  BlobSASPermissions,
  AccountSASPermissions,
  AccountSASServices,
  AccountSASResourceTypes,
  generateBlobSASQueryParameters,
  generateAccountSASQueryParameters,
} = require("@azure/storage-blob");
const {
  QueueServiceClient,
  StorageSharedKeyCredential: QKey,
} = require("@azure/storage-queue");
const {
  TableServiceClient,
  TableClient,
  AzureNamedKeyCredential: TKey,
} = require("@azure/data-tables");
const {
  ShareServiceClient,
  StorageSharedKeyCredential: FKey,
} = require("@azure/storage-file-share");

async function expectStatus(fn, expected, label, check) {
  try {
    await fn();
    check(false, `${label}: expected HTTP ${expected}, succeeded`);
  } catch (e) {
    const code = e.statusCode ?? e.status ?? e.details?.statusCode;
    const allowed = Array.isArray(expected) ? expected : [expected];
    check(allowed.includes(code), `${label}: expected HTTP ${allowed.join("/")}, got ${code} (${e.code || e.message})`);
  }
}

async function runParityProbes({ account, key, sfx, blobSvc, qsvc, tsvc, dsvc, step, check, toBuf }) {
  const secBlobSvc = new BlobServiceClient(`http://127.0.0.1:10000/${account}-secondary`, new BKey(account, key));
  const secQueueSvc = new QueueServiceClient(`http://127.0.0.1:10001/${account}-secondary`, new QKey(account, key));
  const secTableSvc = new TableServiceClient(`http://127.0.0.1:10002/${account}-secondary`, new TKey(account, key), { allowInsecureConnection: true });

  // ADR-0051 + ADR-0052: Secondary read-only endpoints across Blob, Queue, Table + Queue visibility cap
  await step("parity(ADR-0051/52): secondary read-only endpoints, service stats & queue visibility cap", async () => {
    const cName = "jp51-" + sfx;
    const c = blobSvc.getContainerClient(cName);
    await c.create();
    await c.getBlockBlobClient("item.txt").upload("geo-read", 8);

    const bStats = await secBlobSvc.getStatistics();
    check(bStats.geoReplication?.status === "live", `blob geo status=${bStats.geoReplication?.status}`);
    await expectStatus(() => blobSvc.getStatistics(), 400, "primary blob stats", check);

    const secRead = (await secBlobSvc.getContainerClient(cName).getBlobClient("item.txt").downloadToBuffer()).toString();
    check(secRead === "geo-read", `secondary blob read=${secRead}`);
    await expectStatus(
      () => secBlobSvc.getContainerClient(cName).getBlockBlobClient("deny.txt").upload("x", 1),
      403, "secondary blob write", check
    );

    const qName = "jpq51-" + sfx;
    const q = qsvc.getQueueClient(qName);
    await q.create();
    const sent = await q.sendMessage("cap-me", { messageTimeToLive: 4 });

    // @azure/storage-queue 12.32.0 looks for root <QueueServiceStats> instead of Azure's <StorageServiceStats>;
    // verify the wire response via onResponse while still exercising the official SDK call.
    let qStatsRaw = null;
    await secQueueSvc.getStatistics({ onResponse: (raw) => { qStatsRaw = raw; } });
    check(qStatsRaw && qStatsRaw.status === 200 && String(qStatsRaw.bodyAsText).includes("<Status>live</Status>"),
      `queue stats wire status=${qStatsRaw?.status}`);
    await expectStatus(() => qsvc.getStatistics(), 400, "primary queue stats", check);

    const peeked = await secQueueSvc.getQueueClient(qName).peekMessages({ numberOfMessages: 1 });
    check(peeked.peekedMessageItems.length === 1 && peeked.peekedMessageItems[0].messageText === "cap-me", "secondary queue peek");
    await expectStatus(() => secQueueSvc.getQueueClient(qName).receiveMessages({ numberOfMessages: 1 }), 403, "secondary queue receive", check);
    await expectStatus(() => secQueueSvc.getQueueClient(qName).sendMessage("deny"), 403, "secondary queue send", check);

    const rec = (await q.receiveMessages({ numberOfMessages: 1, visibilityTimeout: 2 })).receivedMessageItems[0];
    const upd = await q.updateMessage(rec.messageId, rec.popReceipt, "extended", 60);
    // Live Azure (Q-11) sets nextVisibleOn = now + visibilitytimeout without clamping to expiresOn.
    check(upd.nextVisibleOn.getTime() > sent.expiresOn.getTime(),
      `visibility extends past expiry: next=${upd.nextVisibleOn.toISOString()} exp=${sent.expiresOn.toISOString()}`);

    const tName = "Jpt51" + sfx;
    await tsvc.createTable(tName);
    const tc = new TableClient(`http://127.0.0.1:10002/${account}`, tName, new TKey(account, key), { allowInsecureConnection: true });
    await tc.createEntity({ partitionKey: "pk", rowKey: "rk", v: "geo" });

    const tStats = await secTableSvc.getStatistics();
    check(tStats.geoReplication?.status === "live", `table geo status=${tStats.geoReplication?.status}`);
    await expectStatus(() => tsvc.getStatistics(), 400, "primary table stats", check);

    const secTc = new TableClient(`http://127.0.0.1:10002/${account}-secondary`, tName, new TKey(account, key), { allowInsecureConnection: true });
    const row = await secTc.getEntity("pk", "rk");
    check(row.v === "geo", "secondary table read");
    await expectStatus(() => secTc.createEntity({ partitionKey: "pk", rowKey: "deny" }), [403, 405], "secondary table write", check);

    await tsvc.deleteTable(tName);
    await q.delete();
    await c.delete();
  });

  // ADR-0052: Set Blob Tier on snapshots, historical versions & batch tiering
  await step("parity(ADR-0052): Set Blob Tier on snapshots, versions & BlobBatchClient", async () => {
    const c = blobSvc.getContainerClient("jp52-" + sfx);
    await c.create();
    const b = c.getBlockBlobClient("tiered.txt");
    const r1 = await b.upload("version-1", 9);
    const snap = (await b.createSnapshot()).snapshot;
    await b.upload("version-2", 9);

    const snapClient = b.withSnapshot(snap);
    const verClient = b.withVersion(r1.versionId);
    await snapClient.setAccessTier("Cool");
    check((await snapClient.getProperties()).accessTier === "Cool", "snapshot tier=Cool");
    check((await b.getProperties()).accessTier !== "Cool", "base blob tier unchanged");

    const batch = blobSvc.getBlobBatchClient();
    const batchRes = await batch.setBlobsAccessTier([snapClient, verClient], "Cold");
    check(batchRes.subResponsesSucceededCount === 2, `batch tier succeeded=${batchRes.subResponsesSucceededCount}`);
    check((await snapClient.getProperties()).accessTier === "Cold", "snapshot tier=Cold via batch");
    check((await verClient.getProperties()).accessTier === "Cold", "version tier=Cold via batch");

    await verClient.setAccessTier("Archive");
    check((await verClient.getProperties()).accessTier === "Archive", "version tier=Archive");
    await expectStatus(() => verClient.downloadToBuffer(), 409, "download archived version", check);
    await expectStatus(() => verClient.setAccessTier("Hot"), 409, "rehydrate archived historical version", check);

    await c.delete();
  });

  // ADR-0053: List Containers include=system ($logs) & List Blobs include=deletedwithversions (hasVersionsOnly)
  await step("parity(ADR-0053): include=system ($logs) & include=deletedwithversions (hasVersionsOnly)", async () => {
    await blobSvc.getContainerClient("$logs").createIfNotExists();
    const plain = [];
    for await (const item of blobSvc.listContainers()) plain.push(item.name);
    check(!plain.includes("$logs"), "plain listContainers omits $logs");

    const withSys = [];
    for await (const item of blobSvc.listContainers({ includeSystem: true })) withSys.push(item.name);
    check(withSys.includes("$logs"), "includeSystem returns $logs");

    const c = blobSvc.getContainerClient("jp53-" + sfx);
    await c.create();
    const b = c.getBlockBlobClient("history.txt");
    const r1 = await b.upload("v1", 2);
    await b.upload("v2", 2);
    await b.delete();

    let found = null;
    for await (const item of c.listBlobsFlat({ includeDeletedWithVersions: true })) {
      if (item.name === "history.txt") found = item;
    }
    check(found && found.hasVersionsOnly === true, `hasVersionsOnly=${found?.hasVersionsOnly}`);
    check((await b.withVersion(r1.versionId).downloadToBuffer()).toString() === "v1", "historical version readable");
    await c.delete();
  });

  // ADR-0054: DFS WORM immutability enforcement on HNS files
  await step("parity(ADR-0054): DFS WORM immutability blocks rename & delete until cleared", async () => {
    const fsName = "jp54-" + sfx;
    const fs = dsvc.getFileSystemClient(fsName);
    await fs.create();
    const dir = fs.getDirectoryClient("guarded");
    await dir.create();
    const f = dir.getFileClient("locked.txt");
    await f.create();
    await f.append("worm-data", 0, 9, { flush: true });

    const blob = blobSvc.getContainerClient(fsName).getBlobClient("guarded/locked.txt");
    await blob.setImmutabilityPolicy({
      expiriesOn: new Date(Date.now() + 10 * 60 * 1000),
      policyMode: "Unlocked",
    });

    await expectStatus(() => f.move("guarded/moved.txt"), 409, "DFS rename on WORM file", check);
    await expectStatus(() => f.delete(), 409, "DFS delete on WORM file", check);
    await expectStatus(() => dir.delete(true), 409, "DFS recursive delete of WORM parent", check);

    await blob.deleteImmutabilityPolicy();
    await dir.delete(true);
    await fs.delete();
  });

  // ADR-0055: AllowPermanentDelete + deletetype=permanent via SDK-signed sp=y SAS
  await step("parity(ADR-0055): AllowPermanentDelete & deletetype=permanent on soft-deleted snapshot", async () => {
    const origProps = await blobSvc.getProperties();
    const acctSas = generateAccountSASQueryParameters({
      services: AccountSASServices.parse("b").toString(),
      resourceTypes: AccountSASResourceTypes.parse("s").toString(),
      permissions: AccountSASPermissions.parse("rw"),
      expiresOn: new Date(Date.now() + 10 * 60 * 1000),
    }, new BKey(account, key)).toString();
    const propsUrl = `http://127.0.0.1:10000/${account}?restype=service&comp=properties&${acctSas}`;
    try {
      const enableXml =
        "<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>7</Days><AllowPermanentDelete>true</AllowPermanentDelete></DeleteRetentionPolicy></StorageServiceProperties>";
      const putRes = await fetch(propsUrl, {
        method: "PUT",
        headers: { "Content-Type": "application/xml" },
        body: enableXml,
      });
      check(putRes.status === 202, `set AllowPermanentDelete expected 202 got ${putRes.status}`);

      const c = blobSvc.getContainerClient("jp55-" + sfx);
      await c.create();
      const b = c.getBlockBlobClient("perm.txt");
      await b.upload("soft-then-hard", 14);
      const snap = (await b.createSnapshot()).snapshot;

      const sas = generateBlobSASQueryParameters({
        containerName: c.containerName,
        blobName: b.name,
        snapshotTime: snap,
        permissions: BlobSASPermissions.from({ delete: true, permanentDelete: true }),
        expiresOn: new Date(Date.now() + 10 * 60 * 1000),
      }, new BKey(account, key)).toString();
      check(sas.includes("sr=bs") && sas.includes("y"), `expected sr=bs & y in '${sas}'`);

      const permUrl = `${b.url}?snapshot=${encodeURIComponent(snap)}&deletetype=permanent&${sas}`;
      const liveRes = await fetch(permUrl, { method: "DELETE" });
      check(liveRes.status === 409, `live snapshot permanent delete expected 409 got ${liveRes.status}`);

      await b.withSnapshot(snap).delete();
      const permRes = await fetch(permUrl, { method: "DELETE" });
      check(permRes.status === 202, `soft-deleted snapshot permanent delete expected 202 got ${permRes.status}`);
      check(permRes.headers.get("x-ms-delete-type-permanent") === "true", `x-ms-delete-type-permanent=${permRes.headers.get("x-ms-delete-type-permanent")}`);

      await c.delete();
    } finally {
      await blobSvc.setProperties({
        ...origProps,
        deleteRetentionPolicy: { enabled: false },
      });
    }
  });

  // ADR-0056: Query Blob Contents SQL extensions
  await step("parity(ADR-0056): Query Blob Contents SQL extensions", async () => {
    const c = blobSvc.getContainerClient("jp56-" + sfx);
    await c.create();
    const bb = c.getBlockBlobClient("events.jsonl");
    const jsonl = [
      JSON.stringify({ id: 1, name: "  alice_1  ", score: 95, ts: "2026-01-15T10:30:00Z" }),
      JSON.stringify({ id: 2, name: "bob%2", score: null, ts: "2026-01-20T12:00:00Z" }),
      JSON.stringify({ id: 3, name: "carol", ts: "2026-01-25T08:00:00Z" }),
    ].join("\n") + "\n";
    await bb.upload(jsonl, Buffer.byteLength(jsonl));

    const queryOpts = {
      inputTextConfiguration: { kind: "json", recordSeparator: "\n" },
      outputTextConfiguration: { kind: "json", recordSeparator: "\n" },
    };
    const q1 = `SELECT id,
      TRIM(BOTH ' ' FROM name) AS trimmed,
      SUBSTRING(TRIM(BOTH ' ' FROM name) FROM 1 FOR 5) AS short_name,
      CASE WHEN score IS MISSING THEN 'absent' WHEN score IS NULL THEN 'null' WHEN score >= 90 THEN 'high' ELSE 'low' END AS bucket,
      EXTRACT(DAY FROM TO_TIMESTAMP(ts)) AS day_num,
      DATE_DIFF('day', TO_TIMESTAMP('2026-01-10T00:00:00Z'), TO_TIMESTAMP(ts)) AS delta_days,
      DATE_ADD('day', 2, TO_TIMESTAMP(ts)) AS plus_two,
      UTCNOW() AS now_ts
      FROM BlobStorage`;
    const r1 = await bb.query(q1, queryOpts);
    const lines1 = (await toBuf(r1.readableStreamBody)).toString().trim().split("\n").map((l) => JSON.parse(l));
    check(lines1.length === 3, `query1 rows=${lines1.length}`);
    check(lines1[0].trimmed === "alice_1", "TRIM");
    check(lines1[0].short_name === "alice", "SUBSTRING");
    check(lines1[0].bucket === "high", "CASE high");
    check(lines1[0].day_num === 15, "EXTRACT DAY");
    check(lines1[0].delta_days === 5, "DATE_DIFF DAY");
    check(String(lines1[0].plus_two).startsWith("2026-01-17"), "DATE_ADD DAY");
    check(Boolean(lines1[0].now_ts), "UTCNOW");
    check(lines1[1].bucket === "null", "IS NULL");
    check(lines1[2].bucket === "absent", "IS MISSING");

    const q2 = `SELECT id FROM BlobStorage WHERE TRIM(BOTH ' ' FROM name) LIKE '%\\_1' ESCAPE '\\'`;
    const r2 = await bb.query(q2, queryOpts);
    const lines2 = (await toBuf(r2.readableStreamBody)).toString().trim().split("\n").map((l) => JSON.parse(l));
    check(lines2.length === 1 && lines2[0].id === 1, "LIKE ESCAPE");

    await c.delete();
  });

  // ADR-0057: FileREST x-ms-allow-trailing-dot vs x-ms-source-allow-trailing-dot isolation
  await step("parity(ADR-0057): FileREST source vs destination trailing-dot isolation", async () => {
    const shareName = "jpf57-" + sfx;
    const keepBoth = new ShareServiceClient(`http://127.0.0.1:10004/${account}`, new FKey(account, key), {
      allowTrailingDot: true,
      allowSourceTrailingDot: true,
    });
    const stripSource = new ShareServiceClient(`http://127.0.0.1:10004/${account}`, new FKey(account, key), {
      allowTrailingDot: true,
      allowSourceTrailingDot: false,
    });

    const share = keepBoth.getShareClient(shareName);
    await share.create();
    const root = share.rootDirectoryClient;
    const plain = root.getFileClient("item");
    const dotted = root.getFileClient("item.");
    await plain.create(5);
    await plain.uploadRange("plain", 0, 5);
    await dotted.create(6);
    await dotted.uploadRange("dotted", 0, 6);

    const dstStripped = stripSource.getShareClient(shareName).rootDirectoryClient.getFileClient("copy-stripped.");
    await dstStripped.startCopyFromURL(dotted.url);
    check((await dstStripped.downloadToBuffer()).toString() === "plain", "allowSourceTrailingDot=false strips source dot");

    const dstKept = root.getFileClient("copy-kept.");
    await dstKept.startCopyFromURL(dotted.url);
    check((await dstKept.downloadToBuffer()).toString() === "dotted", "allowSourceTrailingDot=true preserves source dot");

    await share.delete();
  });

  // ADR-0058: Snapshot SAS (sr=bs) & Version SAS (sr=bv) + sp=x vs sp=d
  await step("parity(ADR-0058): sr=bs snapshot SAS, sr=bv version SAS & sp=x delete-version", async () => {
    const c = blobSvc.getContainerClient("jp58-" + sfx);
    await c.create();
    const b = c.getBlockBlobClient("scoped.txt");
    const v1 = (await b.upload("v1-body", 7)).versionId;
    const snap = (await b.createSnapshot()).snapshot;
    const v2 = (await b.upload("v2-body", 7)).versionId;

    const bsSas = generateBlobSASQueryParameters({
      containerName: c.containerName,
      blobName: b.name,
      snapshotTime: snap,
      permissions: BlobSASPermissions.parse("rd"),
      expiresOn: new Date(Date.now() + 10 * 60 * 1000),
    }, new BKey(account, key)).toString();
    check(bsSas.includes("sr=bs"), `expected sr=bs in '${bsSas}'`);

    const bsSnap = new BlobClient(`${b.url}?snapshot=${encodeURIComponent(snap)}&${bsSas}`);
    check((await bsSnap.downloadToBuffer()).toString() === "v1-body", "sr=bs reads target snapshot");
    const bsBase = new BlobClient(`${b.url}?${bsSas}`);
    await expectStatus(() => bsBase.downloadToBuffer(), 403, "sr=bs rejects base blob", check);
    await bsSnap.delete();

    const bvRdSas = generateBlobSASQueryParameters({
      containerName: c.containerName,
      blobName: b.name,
      versionId: v1,
      permissions: BlobSASPermissions.parse("rd"),
      expiresOn: new Date(Date.now() + 10 * 60 * 1000),
    }, new BKey(account, key)).toString();
    check(bvRdSas.includes("sr=bv"), `expected sr=bv in '${bvRdSas}'`);

    const bvClient = new BlobClient(`${b.url}?versionid=${encodeURIComponent(v1)}&${bvRdSas}`);
    check((await bvClient.downloadToBuffer()).toString() === "v1-body", "sr=bv reads target version");
    const bvOther = new BlobClient(`${b.url}?versionid=${encodeURIComponent(v2)}&${bvRdSas}`);
    await expectStatus(() => bvOther.downloadToBuffer(), 403, "sr=bv rejects other version", check);
    const bvBase = new BlobClient(`${b.url}?${bvRdSas}`);
    await expectStatus(() => bvBase.downloadToBuffer(), 403, "sr=bv rejects base blob", check);
    await expectStatus(() => bvClient.delete(), 403, "sr=bv with sp=d rejects version delete", check);

    const bvXSas = generateBlobSASQueryParameters({
      containerName: c.containerName,
      blobName: b.name,
      versionId: v1,
      permissions: BlobSASPermissions.from({ deleteVersion: true }),
      expiresOn: new Date(Date.now() + 10 * 60 * 1000),
    }, new BKey(account, key)).toString();
    check(bvXSas.includes("sp=x"), `expected sp=x in '${bvXSas}'`);
    await new BlobClient(`${b.url}?versionid=${encodeURIComponent(v1)}&${bvXSas}`).delete();

    await c.delete();
  });

  // Live-verified ADLS Gen2 wire checks (PR #84)
  await step("parity(DFS live-aligned): listFileSystems etag, unset expiryTime, CRC64 read & dir guards", async () => {
    const fsName = "jp84-" + sfx;
    const fs = dsvc.getFileSystemClient(fsName);
    await fs.create();

    let listedFs = null;
    for await (const item of dsvc.listFileSystems()) {
      if (item.name === fsName) listedFs = item;
    }
    check(Boolean(listedFs && listedFs.properties?.etag), "listFileSystems parses etag");

    const dir = fs.getDirectoryClient("d");
    await dir.create();
    const f = dir.getFileClient("crc.bin");
    await f.create();
    await f.append("0123456789abcdef", 0, 16, { flush: true });

    let unsetItem = null;
    for await (const p of fs.listPaths({ path: "d", recursive: true })) {
      if (p.name === "d/crc.bin") unsetItem = p;
    }
    check(Boolean(unsetItem) && unsetItem.expiresOn === undefined, `unset expiryTime parses as undefined (got ${unsetItem?.expiresOn})`);

    const readRes = await f.read(4, 8, { rangeGetContentCrc64: true });
    check((await toBuf(readRes.readableStreamBody)).toString() === "456789ab", "CRC64 ranged read body");
    check(Boolean(readRes.contentCrc64), "CRC64 response header parsed");

    // WD-047: Append on existing directory returns 404 PathNotFound
    await expectStatus(() => fs.getFileClient("d").append("x", 0, 1), 404, "append on existing directory", check);
    // WD-049: Set Path Expiry on existing directory returns 400 ExpiryNotSupportedForDirectory
    await expectStatus(() => fs.getFileClient("d").setExpiry("RelativeToNow", { timeToExpireInMs: 60000 }), 400, "set expiry on existing directory", check);

    await fs.delete();
  });
}

module.exports = { runParityProbes };
