using System.Security.Cryptography;
using System.Text;
using Azure;
using Azure.Data.Tables;
using Azure.Storage;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Blobs.Specialized;
using Azure.Storage.Blobs.Batch;
using Azure.Storage.Files.DataLake;
using Azure.Storage.Files.DataLake.Models;
using Azure.Storage.Files.Shares;
using Azure.Storage.Files.Shares.Models;
using Azure.Storage.Queues;
using Azure.Storage.Sas;

if (args is ["v030"])
{
    await V030Probes.RunAsync();
    return 0;
}

const string account = "devstoreaccount1";
const string key = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
var cred = new StorageSharedKeyCredential(account, key);
var failures = 0;
var only = args.Length > 0 ? args[0] : "";

async Task Step(string name, Func<Task> body)
{
    if (only != "" && !name.StartsWith(only)) return;
    try { await body(); Console.WriteLine($"PASS {name}"); }
    catch (Exception e)
    {
        failures++;
        var msg = e.Message.Replace("\n", " ").Replace("\r", "");
        Console.WriteLine($"FAIL {name}: {e.GetType().Name}: {msg[..Math.Min(400, msg.Length)]}");
    }
}
void Check(bool ok, string what) { if (!ok) throw new Exception("check failed: " + what); }

var rnd = new Random(5);
byte[] Bytes(int n) { var b = new byte[n]; rnd.NextBytes(b); return b; }
byte[] Crc64Nvme(byte[] data)
{
    ulong crc = ulong.MaxValue;
    foreach (var b in data)
    {
        crc ^= b;
        for (int i = 0; i < 8; i++) crc = (crc & 1) != 0 ? (crc >> 1) ^ 0x9A6C9329AC4BC9B5UL : crc >> 1;
    }
    return BitConverter.GetBytes(crc ^ ulong.MaxValue);
}
var suffix = Guid.NewGuid().ToString("N")[..8];
var admin = new HttpClient { BaseAddress = new Uri("http://127.0.0.1:10005") };
admin.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer",
    Environment.GetEnvironmentVariable("AZUIFER_ADMIN_TOKEN") ?? throw new InvalidOperationException("Set AZUIFER_ADMIN_TOKEN for the admin probe"));

// ---------------- Blob
var blobSvc = new BlobServiceClient(new Uri("http://127.0.0.1:10000" + $"/{account}"), cred);
var container = blobSvc.GetBlobContainerClient("dn" + suffix);
await Step("blob: create container", async () => await container.CreateAsync(metadata: new Dictionary<string, string> { ["k"] = "v" }));
await Step("blob: container properties and metadata", async () =>
{
    var p = (await container.GetPropertiesAsync()).Value;
    Check(p.Metadata["k"] == "v", "metadata");
});
await Step("blob: upload and download small block blob", async () =>
{
    var data = Bytes(5000);
    var b = container.GetBlobClient("small.bin");
    await b.UploadAsync(new BinaryData(data), overwrite: true);
    var dl = (await b.DownloadContentAsync()).Value.Content.ToArray();
    Check(dl.SequenceEqual(data), "bytes");
});
await Step("blob: parallel chunked upload 20 MiB and ranged download", async () =>
{
    var data = Bytes(20 * 1024 * 1024);
    var b = container.GetBlobClient("big.bin");
    await b.UploadAsync(new MemoryStream(data), new BlobUploadOptions { TransferOptions = new StorageTransferOptions { MaximumTransferSize = 4 * 1024 * 1024, InitialTransferSize = 4 * 1024 * 1024, MaximumConcurrency = 4 } });
    var r = (await b.DownloadAsync(new HttpRange(1000, 5000))).Value;
    var ms = new MemoryStream(); await r.Content.CopyToAsync(ms);
    Check(ms.ToArray().SequenceEqual(data.Skip(1000).Take(5000)), "range");
    var full = new MemoryStream(); await b.DownloadToAsync(full);
    Check(full.ToArray().SequenceEqual(data), "full");
});
await Step("blob: list flat and hierarchical", async () =>
{
    await container.GetBlobClient("dir/a.txt").UploadAsync(new BinaryData("a"), overwrite: true);
    var names = new List<string>();
    await foreach (var i in container.GetBlobsAsync()) names.Add(i.Name);
    Check(names.Contains("dir/a.txt") && names.Count >= 3, "flat " + string.Join(",", names));
    var hier = new List<string>();
    await foreach (var i in container.GetBlobsByHierarchyAsync(BlobTraits.None, BlobStates.None, "/", null, default)) hier.Add(i.IsPrefix ? i.Prefix : i.Blob.Name);
    Check(hier.Contains("dir/"), "hier " + string.Join(",", hier));
});
await Step("blob: metadata, properties, headers", async () =>
{
    var b = container.GetBlobClient("small.bin");
    await b.SetMetadataAsync(new Dictionary<string, string> { ["x"] = "1" });
    await b.SetHttpHeadersAsync(new BlobHttpHeaders { ContentType = "text/x-test", CacheControl = "no-cache" });
    var p = (await b.GetPropertiesAsync()).Value;
    Check(p.Metadata["x"] == "1" && p.ContentType == "text/x-test", "props");
});
await Step("blob: snapshot listing", async () =>
{
    var b = container.GetBlobClient("small.bin");
    var snap = (await b.CreateSnapshotAsync()).Value;
    var found = false;
    await foreach (var i in container.GetBlobsAsync(new GetBlobsOptions { States = BlobStates.Snapshots })) if (i.Snapshot == snap.Snapshot) found = true;
    Check(found, "snapshot listed");
    await b.WithSnapshot(snap.Snapshot).DeleteAsync();
});
await Step("blob: lease acquire, renew, release", async () =>
{
    var b = container.GetBlobClient("small.bin");
    var lease = b.GetBlobLeaseClient();
    await lease.AcquireAsync(TimeSpan.FromSeconds(30));
    await lease.RenewAsync();
    await lease.ReleaseAsync();
});
await Step("blob: tags and find by tags", async () =>
{
    var b = container.GetBlobClient("small.bin");
    await b.SetTagsAsync(new Dictionary<string, string> { ["color"] = "blue" });
    var t = (await b.GetTagsAsync()).Value.Tags;
    Check(t["color"] == "blue", "tags");
    var n = 0;
    await foreach (var x in blobSvc.FindBlobsByTagsAsync("\"color\"='blue'")) n++;
    Check(n >= 1, "find");
});
await Step("blob: page blob write/read ranges", async () =>
{
    var p = container.GetPageBlobClient("page.vhd");
    await p.CreateAsync(4096);
    await p.UploadPagesAsync(new MemoryStream(Bytes(1024)), 512);
    var ranges = (await p.GetPageRangesAsync()).Value.PageRanges.ToList();
    Check(ranges.Count == 1 && ranges[0].Offset == 512, "ranges");
});
await Step("blob: append blob", async () =>
{
    var a = container.GetAppendBlobClient("log.txt");
    await a.CreateAsync();
    await a.AppendBlockAsync(new MemoryStream(Encoding.UTF8.GetBytes("hello ")));
    await a.AppendBlockAsync(new MemoryStream(Encoding.UTF8.GetBytes("world")));
    var s = (await a.DownloadContentAsync()).Value.Content.ToString();
    Check(s == "hello world", s);
});
await Step("blob: service SAS and account SAS", async () =>
{
    var b = container.GetBlobClient("small.bin");
    var uri = b.GenerateSasUri(BlobSasPermissions.Read, DateTimeOffset.UtcNow.AddHours(1));
    var viaSas = new BlobClient(uri);
    Check((await viaSas.GetPropertiesAsync()).Value.ContentLength == 5000, "sas read");
    var acct = blobSvc.GenerateAccountSasUri(AccountSasPermissions.All, DateTimeOffset.UtcNow.AddHours(1), AccountSasResourceTypes.All);
    var svc2 = new BlobServiceClient(acct);
    await foreach (var c in svc2.GetBlobContainersAsync()) { break; }
});
await Step("blob: server-side copy", async () =>
{
    var dst = container.GetBlobClient("copy.bin");
    var src = container.GetBlobClient("small.bin").GenerateSasUri(BlobSasPermissions.Read, DateTimeOffset.UtcNow.AddHours(1));
    var op = await dst.StartCopyFromUriAsync(src);
    await op.WaitForCompletionAsync();
    Check((await dst.GetPropertiesAsync()).Value.ContentLength == 5000, "copy len");
});
await Step("blob: batch delete", async () =>
{
    var batch = blobSvc.GetBlobBatchClient();
    var uris = new[] { container.GetBlobClient("copy.bin").Uri, container.GetBlobClient("log.txt").Uri };
    await batch.DeleteBlobsAsync(uris);
});
await Step("blob: conditional request fails with 409", async () =>
{
    var b = container.GetBlobClient("small.bin");
    try { await b.UploadAsync(new BinaryData("x"), new BlobUploadOptions { Conditions = new BlobRequestConditions { IfNoneMatch = ETag.All } }); throw new Exception("expected failure"); }
    catch (RequestFailedException e) { Check(e.Status == 409 && e.ErrorCode == "BlobAlreadyExists", e.ErrorCode ?? "?"); }
});
await Step("blob: From-URL source MD5 and sealed append copy (ADR-0036)", async () =>
{
    var srcBytes = Encoding.UTF8.GetBytes("checksum-verified-block");
    var src = container.GetBlockBlobClient("src-url.bin");
    await src.UploadAsync(new MemoryStream(srcBytes));
    var srcSas = src.GenerateSasUri(BlobSasPermissions.Read, DateTimeOffset.UtcNow.AddHours(1));
    var dst = container.GetBlockBlobClient("dst-url.bin");
    var blockId = Convert.ToBase64String(Encoding.UTF8.GetBytes("blk00001"));
    var badMd5 = MD5.HashData(Encoding.UTF8.GetBytes("wrong-bytes"));
    try
    {
        await dst.StageBlockFromUriAsync(srcSas, blockId, new StageBlockFromUriOptions { SourceContentHash = badMd5 });
        throw new Exception("expected Md5Mismatch");
    }
    catch (RequestFailedException e) { Check(e.Status == 400 && e.ErrorCode == "Md5Mismatch", e.ErrorCode ?? "?"); }
    await dst.StageBlockFromUriAsync(srcSas, blockId, new StageBlockFromUriOptions { SourceContentHash = MD5.HashData(srcBytes) });
    await dst.CommitBlockListAsync(new[] { blockId });
    Check((await dst.DownloadContentAsync()).Value.Content.ToArray().SequenceEqual(srcBytes), "staged bytes");

    var srcAppend = container.GetAppendBlobClient("src-append.log");
    await srcAppend.CreateAsync();
    await srcAppend.AppendBlockAsync(new MemoryStream(Encoding.UTF8.GetBytes("sealed-log")));
    var srcAppendSas = srcAppend.GenerateSasUri(BlobSasPermissions.Read, DateTimeOffset.UtcNow.AddHours(1));
    var dstAppend = container.GetAppendBlobClient("dst-sealed.log");
    var copy = await dstAppend.StartCopyFromUriAsync(srcAppendSas, new BlobCopyFromUriOptions { ShouldSealDestination = true });
    await copy.WaitForCompletionAsync();
    Check((await dstAppend.GetPropertiesAsync()).Value.IsSealed, "destination sealed");
    try
    {
        await dstAppend.AppendBlockAsync(new MemoryStream(Encoding.UTF8.GetBytes("more")));
        throw new Exception("expected BlobIsSealed");
    }
    catch (RequestFailedException e) { Check(e.Status == 409 && e.ErrorCode == "BlobIsSealed", $"{e.Status} {e.ErrorCode}"); }
});
await Step("blob: per-version WORM immutability policy and legal hold (ADR-0039)", async () =>
{
    var b = container.GetBlobClient("worm-ver.txt");
    var v1Info = (await b.UploadAsync(new BinaryData("v1"), overwrite: true)).Value;
    var v1Id = v1Info.VersionId;
    Check(!string.IsNullOrEmpty(v1Id), "v1 versionId");
    await b.UploadAsync(new BinaryData("v2"), overwrite: true);

    var v1 = b.WithVersion(v1Id);
    var until = DateTimeOffset.UtcNow.AddHours(1);
    await v1.SetImmutabilityPolicyAsync(new BlobImmutabilityPolicy { ExpiresOn = until, PolicyMode = BlobImmutabilityPolicyMode.Unlocked });
    await v1.SetLegalHoldAsync(true);
    var props = (await v1.GetPropertiesAsync()).Value;
    Check(props.ImmutabilityPolicy.PolicyMode == BlobImmutabilityPolicyMode.Unlocked && props.ImmutabilityPolicy.ExpiresOn != null && props.HasLegalHold, "v1 WORM props");
    Check(!(await b.GetPropertiesAsync()).Value.HasLegalHold, "current v2 unaffected");

    try { await v1.DeleteAsync(); throw new Exception("expected WORM refusal"); }
    catch (RequestFailedException e) { Check(e.Status == 409, $"status {e.Status} {e.ErrorCode}"); }

    await v1.DeleteImmutabilityPolicyAsync();
    try { await v1.DeleteAsync(); throw new Exception("expected legal hold refusal"); }
    catch (RequestFailedException e) { Check(e.Status == 409 && e.ErrorCode == "BlobImmutableDueToLegalHold", $"{e.Status} {e.ErrorCode}"); }

    await v1.SetLegalHoldAsync(false);
    await v1.DeleteAsync();
});
await Step("blob: creation-time immutability policy and legal hold (ADR-0041)", async () =>
{
    var b = container.GetBlobClient("worm-create.txt");
    var until = DateTimeOffset.UtcNow.AddHours(1);
    await b.UploadAsync(new BinaryData("protected"), new BlobUploadOptions
    {
        ImmutabilityPolicy = new BlobImmutabilityPolicy { ExpiresOn = until, PolicyMode = BlobImmutabilityPolicyMode.Unlocked },
        LegalHold = true,
    });
    var props = (await b.GetPropertiesAsync()).Value;
    Check(props.ImmutabilityPolicy.PolicyMode == BlobImmutabilityPolicyMode.Unlocked && props.ImmutabilityPolicy.ExpiresOn != null && props.HasLegalHold, "WORM props set by the upload itself");
    try { await b.DeleteAsync(); throw new Exception("expected a refused delete"); }
    catch (RequestFailedException e) { Check(e.Status == 409 && (e.ErrorCode == "BlobImmutableDueToPolicy" || e.ErrorCode == "BlobImmutableDueToLegalHold"), $"{e.Status} {e.ErrorCode}"); }
    await b.SetLegalHoldAsync(false);
    try { await b.DeleteAsync(); throw new Exception("expected a refused delete"); }
    catch (RequestFailedException e) { Check(e.Status == 409 && e.ErrorCode == "BlobImmutableDueToPolicy", $"{e.Status} {e.ErrorCode}"); }
    await b.DeleteImmutabilityPolicyAsync();
    await b.DeleteAsync();
});
await Step("blob: SDK retry policy recovers from one injected 503 (ADR-0042)", async () =>
{
    var b = container.GetBlobClient("fault-retry.txt");
    try
    {
        var rule = new StringContent($"{{\"service\":\"blob\",\"method\":\"PUT\",\"path_prefix\":\"/{account}/{container.Name}/fault-retry.txt\",\"remaining\":1,\"status\":503,\"error_code\":\"ServerBusy\",\"retry_after_secs\":0}}", Encoding.UTF8, "application/json");
        Check((int)(await admin.PostAsync("/_admin/faults", rule)).StatusCode == 201, "fault rule accepted");
        await b.UploadAsync(new BinaryData("after retry"), overwrite: true);
        Check((await b.DownloadContentAsync()).Value.Content.ToString() == "after retry", "uploaded after the retry");
        var left = await admin.GetStringAsync("/_admin/faults");
        Check(left.Contains("\"rules\":[]"), "the single-use rule expired: " + left);
    }
    finally { await admin.DeleteAsync("/_admin/faults"); }
});
await Step("blob: delete container", async () => await container.DeleteAsync());

// ---------------- Queue
var qsvc = new QueueServiceClient(new Uri($"http://127.0.0.1:10001/{account}"), cred);
var queue = qsvc.GetQueueClient("dnq" + suffix);
await Step("queue: create, send, peek, receive, update, delete", async () =>
{
    await queue.CreateAsync();
    await queue.SendMessageAsync("one");
    await queue.SendMessageAsync("two");
    var peek = (await queue.PeekMessagesAsync(2)).Value;
    Check(peek.Length == 2, "peek");
    var got = (await queue.ReceiveMessagesAsync(1, TimeSpan.FromSeconds(30))).Value;
    Check(got.Length == 1 && got[0].MessageText == "one", "receive");
    await queue.UpdateMessageAsync(got[0].MessageId, got[0].PopReceipt, "uno", TimeSpan.FromSeconds(1));
    await Task.Delay(1500);
    var again = (await queue.ReceiveMessagesAsync(1)).Value;
    Check(again[0].MessageText == "uno" || again[0].MessageText == "two", "after update");
    await queue.DeleteMessageAsync(again[0].MessageId, again[0].PopReceipt);
    var props = (await queue.GetPropertiesAsync()).Value;
    Check(props.ApproximateMessagesCount >= 1, "count");
    await queue.DeleteAsync();
});

// ---------------- Table
var tsvc = new TableServiceClient(new Uri($"http://127.0.0.1:10002/{account}"), new TableSharedKeyCredential(account, key));
var table = tsvc.GetTableClient("dnt" + suffix);
await Step("table: create, insert, get, query, update, delete", async () =>
{
    await table.CreateAsync();
    await table.AddEntityAsync(new TableEntity("p", "r1") { ["n"] = 1, ["s"] = "alpha", ["d"] = 2.5, ["b"] = true, ["dt"] = DateTimeOffset.UtcNow, ["g"] = Guid.NewGuid(), ["bin"] = new byte[] { 1, 2, 3 }, ["l"] = 1L << 40 });
    await table.AddEntityAsync(new TableEntity("p", "r2") { ["n"] = 2, ["s"] = "beta" });
    var e = (await table.GetEntityAsync<TableEntity>("p", "r1")).Value;
    Check(e.GetInt32("n") == 1 && e.GetInt64("l") == 1L << 40 && e.GetBinary("bin").Length == 3, "get");
    var q = table.Query<TableEntity>(x => x.PartitionKey == "p" && x.GetInt32("n") > 1).ToList();
    Check(q.Count == 1 && q[0].RowKey == "r2", "query");
    e["s"] = "gamma";
    await table.UpdateEntityAsync(e, e.ETag, TableUpdateMode.Replace);
    await table.UpsertEntityAsync(new TableEntity("p", "r3") { ["n"] = 3 });
    await table.DeleteEntityAsync("p", "r2");
});
await Step("table: transaction batch", async () =>
{
    var actions = new List<TableTransactionAction>
    {
        new(TableTransactionActionType.Add, new TableEntity("b", "1") { ["v"] = 1 }),
        new(TableTransactionActionType.Add, new TableEntity("b", "2") { ["v"] = 2 }),
        new(TableTransactionActionType.UpsertReplace, new TableEntity("b", "3") { ["v"] = 3 }),
    };
    var r = await table.SubmitTransactionAsync(actions);
    Check(r.Value.Count == 3, "batch result");
    var changed = (await table.GetEntityAsync<TableEntity>("b", "2")).Value;
    var stale = changed.ETag;
    changed["v"] = 20;
    await table.UpdateEntityAsync(changed, stale, TableUpdateMode.Replace);
    try
    {
        await table.SubmitTransactionAsync(new List<TableTransactionAction>
        {
            new(TableTransactionActionType.Add, new TableEntity("b", "rolledBack") { ["v"] = 4 }),
            new(TableTransactionActionType.UpdateReplace, new TableEntity("b", "2") { ["v"] = 99 }, stale),
        });
        throw new InvalidOperationException("expected the stale ETag to roll back the transaction");
    }
    catch (TableTransactionFailedException e)
    {
        Check(e.Status == 412 && e.ErrorCode == "UpdateConditionNotSatisfied", "stale transaction status");
        Check(e.FailedTransactionActionIndex == 1, "failed action index");
    }
    Check(!(await table.GetEntityIfExistsAsync<TableEntity>("b", "rolledBack")).HasValue, "no partial insert");
    Check((await table.GetEntityAsync<TableEntity>("b", "2")).Value.GetInt32("v") == 20, "failed action did not overwrite");
});
await Step("table: RowKey order is UTF-16 code units (ADR-0049)", async () =>
{
    await table.AddEntityAsync(new TableEntity("u", "\uE000"));
    await table.AddEntityAsync(new TableEntity("u", "\U0001F600"));
    await table.AddEntityAsync(new TableEntity("u", "a"));
    var keys = table.Query<TableEntity>(x => x.PartitionKey == "u").Select(x => x.RowKey).ToList();
    Check(keys.SequenceEqual(new[] { "a", "\U0001F600", "\uE000" }), string.Join(",", keys.Select(k => string.Join("+", k.Select(c => ((int)c).ToString("X"))))));
});
await Step("table: list tables and delete", async () =>
{
    var found = false;
    await foreach (var t in tsvc.QueryAsync()) if (t.Name == table.Name) found = true;
    Check(found, "listed");
    await table.DeleteAsync();
});

// ---------------- Files
var fsvc = new ShareServiceClient(new Uri($"http://127.0.0.1:10004/{account}"), cred);
var share = fsvc.GetShareClient("dns" + suffix);
await Step("files: share, directory, file upload and download", async () =>
{
    await share.CreateAsync();
    var dir = share.GetDirectoryClient("d1");
    await dir.CreateAsync();
    var f = dir.GetFileClient("f.bin");
    var data = Bytes(300000);
    await f.CreateAsync(data.Length);
    await f.UploadRangeAsync(new HttpRange(0, data.Length), new MemoryStream(data));
    var dl = (await f.DownloadAsync()).Value.Content;
    var ms = new MemoryStream(); await dl.CopyToAsync(ms);
    Check(ms.ToArray().SequenceEqual(data), "bytes");
    var names = new List<string>();
    await foreach (var i in dir.GetFilesAndDirectoriesAsync()) names.Add(i.Name);
    Check(names.Contains("f.bin"), "list");
});
await Step("files: metadata, ranges, Put Range From URL CRC64, delete share (ADR-0037)", async () =>
{
    var f = share.GetDirectoryClient("d1").GetFileClient("f.bin");
    await f.SetMetadataAsync(new Dictionary<string, string> { ["a"] = "b" });
    var props = (await f.GetPropertiesAsync()).Value;
    Check(props.Metadata["a"] == "b", "meta");
    var ranges = (await f.GetRangeListAsync(new HttpRange())).Value.Ranges.ToList();
    Check(ranges.Count >= 1, "ranges");

    var srcData = Encoding.UTF8.GetBytes("files-range-from-url");
    var srcFile = share.GetDirectoryClient("d1").GetFileClient("src-range.bin");
    await srcFile.CreateAsync(srcData.Length);
    await srcFile.UploadRangeAsync(new HttpRange(0, srcData.Length), new MemoryStream(srcData));
    var readSas = srcFile.GenerateSasUri(ShareFileSasPermissions.Read, DateTimeOffset.UtcNow.AddHours(1));
    var writeSas = srcFile.GenerateSasUri(ShareFileSasPermissions.Write, DateTimeOffset.UtcNow.AddHours(1));
    var dstFile = share.GetDirectoryClient("d1").GetFileClient("dst-range.bin");
    await dstFile.CreateAsync(srcData.Length);
    try
    {
        await dstFile.UploadRangeFromUriAsync(writeSas, new HttpRange(0, srcData.Length), new HttpRange(0, srcData.Length));
        throw new Exception("expected 403 CannotVerifyCopySource");
    }
    catch (RequestFailedException e) { Check(e.Status == 403 && e.ErrorCode == "CannotVerifyCopySource", e.ErrorCode ?? "?"); }
    var res = await dstFile.UploadRangeFromUriAsync(readSas, new HttpRange(0, srcData.Length), new HttpRange(0, srcData.Length), new ShareFileUploadRangeFromUriOptions { FileLastWrittenMode = FileLastWrittenMode.Preserve });
    Check(res.GetRawResponse().Headers.TryGetValue("x-ms-content-crc64", out var crcHdr) && crcHdr == Convert.ToBase64String(Crc64Nvme(srcData)), $"x-ms-content-crc64 header ({crcHdr})");
    var ms = new MemoryStream();
    await (await dstFile.DownloadAsync()).Value.Content.CopyToAsync(ms);
    Check(ms.ToArray().SequenceEqual(srcData), "range-from-url bytes");
    await share.DeleteAsync();
});

await Step("files nfs: share, posix properties, hard and symbolic links", async () =>
{
    var nfs = fsvc.GetShareClient("nfs" + suffix);
    await nfs.CreateAsync(new ShareCreateOptions { Protocols = ShareProtocols.Nfs, RootSquash = ShareRootSquash.RootSquash });
    var shareProps = (await nfs.GetPropertiesAsync()).Value;
    Check(shareProps.Protocols == ShareProtocols.Nfs, "nfs protocol");
    Check(shareProps.RootSquash == ShareRootSquash.RootSquash, "root squash");
    var dir = nfs.GetDirectoryClient("d");
    await dir.CreateAsync(new ShareDirectoryCreateOptions { PosixProperties = new FilePosixProperties { Owner = "3", Group = "4" } });
    var dposix = (await dir.GetPropertiesAsync()).Value.PosixProperties;
    Check(dposix.Owner == "3" && dposix.Group == "4" && dposix.FileType == NfsFileType.Directory, "directory posix");
    var f = dir.GetFileClient("f.txt");
    await f.CreateAsync(5, new ShareFileCreateOptions { PosixProperties = new FilePosixProperties { Owner = "7", Group = "8", FileMode = NfsFileMode.ParseOctalFileMode("0640") } });
    await f.UploadRangeAsync(new HttpRange(0, 5), new MemoryStream(System.Text.Encoding.ASCII.GetBytes("hello")));
    var posix = (await f.GetPropertiesAsync()).Value.PosixProperties;
    Check(posix.Owner == "7" && posix.Group == "8" && posix.LinkCount == 1 && posix.FileType == NfsFileType.Regular, "file posix");
    Check(posix.FileMode.ToOctalFileMode() == "0640", "file mode " + posix.FileMode.ToOctalFileMode());
    var l = dir.GetFileClient("l.txt");
    await l.CreateHardLinkAsync("d/f.txt");
    Check((await l.GetPropertiesAsync()).Value.PosixProperties.LinkCount == 2, "link count 2");
    var text = new StreamReader((await l.DownloadAsync()).Value.Content).ReadToEnd();
    Check(text == "hello", "link bytes");
    var sym = nfs.GetRootDirectoryClient().GetFileClient("sym");
    await sym.CreateSymbolicLinkAsync("d/f.txt", new ShareFileCreateSymbolicLinkOptions { Owner = "9" });
    Check((await sym.GetSymbolicLinkAsync()).Value.LinkText == "d/f.txt", "symlink text");
    var sp = (await sym.GetPropertiesAsync()).Value.PosixProperties;
    Check(sp.FileType == NfsFileType.SymLink && sp.Owner == "9", "symlink posix");
    string refused = "";
    try { await sym.DownloadAsync(); } catch (Azure.RequestFailedException e) { refused = e.ErrorCode ?? ""; }
    Check(refused == "XNfs4FileTypeUnsupportedException", "symlink bytes refused: " + refused);
    await f.DeleteAsync();
    Check((await l.GetPropertiesAsync()).Value.PosixProperties.LinkCount == 1, "count after delete");
    await nfs.DeleteAsync();
});

await Step("files: names with U+FFFE and U+FFFF list back decoded (ADR-0046)", async () =>
{
    var sh = fsvc.GetShareClient("dnx" + suffix);
    await sh.CreateAsync();
    var dir = sh.GetRootDirectoryClient();
    var names = new[] { "a\uFFFEb.txt", "c\uFFFFd.txt", "plain.txt" };
    foreach (var n in names) await dir.GetFileClient(n).CreateAsync(1);
    var listed = new List<string>();
    await foreach (var i in dir.GetFilesAndDirectoriesAsync()) listed.Add(i.Name);
    foreach (var n in names) Check(listed.Contains(n), "missing " + n + " in " + string.Join(",", listed.Select(x => string.Join("+", x.Select(c => ((int)c).ToString("X"))))));
    await sh.DeleteAsync();
});

await Step("files: service properties round trip", async () =>
{
    var props = (await fsvc.GetPropertiesAsync()).Value;
    Check(!props.HourMetrics.Enabled, "default hour metrics are disabled");
    props.Cors = new List<ShareCorsRule> { new ShareCorsRule { AllowedOrigins = "http://app.example", AllowedMethods = "GET,PUT", AllowedHeaders = "*", ExposedHeaders = "x-ms-*", MaxAgeInSeconds = 60 } };
    await fsvc.SetPropertiesAsync(props);
    var again = (await fsvc.GetPropertiesAsync()).Value;
    Check(again.Cors.Count == 1 && again.Cors[0].AllowedOrigins == "http://app.example", "cors kept");
});
// ---------------- DFS
var dsvc = new DataLakeServiceClient(new Uri($"http://127.0.0.1:10003/{account}"), cred);
var fs = dsvc.GetFileSystemClient("dnf" + suffix);
await Step("dfs: create filesystem, directory, file", async () =>
{
    await fs.CreateAsync();
    var dir = fs.GetDirectoryClient("dir1");
    await dir.CreateAsync();
    var file = dir.GetFileClient("hello.txt");
    await file.CreateAsync();
    await file.AppendAsync(new MemoryStream(Encoding.UTF8.GetBytes("hello dfs")), 0);
    await file.FlushAsync(9);
    var content = (await file.ReadContentAsync()).Value.Content.ToString();
    Check(content == "hello dfs", content);
});
await Step("dfs: upload 8 MiB with chunking and read back", async () =>
{
    var data = Bytes(8 * 1024 * 1024);
    var file = fs.GetFileClient("dir1/big.bin");
    await file.UploadAsync(new MemoryStream(data), new DataLakeFileUploadOptions { TransferOptions = new StorageTransferOptions { MaximumTransferSize = 2 * 1024 * 1024, InitialTransferSize = 2 * 1024 * 1024, MaximumConcurrency = 4 } });
    var ms = new MemoryStream(); await file.ReadToAsync(ms);
    Check(ms.ToArray().SequenceEqual(data), "bytes");
});
await Step("dfs: get properties, list paths recursive", async () =>
{
    var p = (await fs.GetFileClient("dir1/hello.txt").GetPropertiesAsync()).Value;
    Check(p.ContentLength == 9, "len");
    var names = new List<string>();
    await foreach (var i in fs.GetPathsAsync(null, true, false, default)) names.Add(i.Name);
    Check(names.Contains("dir1/hello.txt") && names.Contains("dir1"), string.Join(",", names));
});
await Step("dfs: access control get/set", async () =>
{
    var dir = fs.GetDirectoryClient("dir1");
    await dir.GetAccessControlAsync();
    await dir.SetPermissionsAsync(PathPermissions.ParseSymbolicPermissions("rwxr-x---"));
    var again = (await dir.GetAccessControlAsync()).Value;
    Check(again.Permissions.Owner == (RolePermissions.Read | RolePermissions.Write | RolePermissions.Execute) && again.Permissions.Group == (RolePermissions.Read | RolePermissions.Execute) && again.Permissions.Other == RolePermissions.None, again.Permissions.ToString());
    await dir.SetAccessControlListAsync(PathAccessControlExtensions.ParseAccessControlList("user::rwx,group::r-x,other::---,user:11111111-1111-1111-1111-111111111111:r-x,mask::r-x"));
});
await Step("dfs: rename file and directory", async () =>
{
    await fs.GetFileClient("dir1/hello.txt").RenameAsync("dir1/renamed.txt");
    await fs.GetDirectoryClient("dir1").RenameAsync("dir2");
    var names = new List<string>();
    await foreach (var i in fs.GetPathsAsync(null, true, false, default)) names.Add(i.Name);
    Check(names.Contains("dir2/renamed.txt") && !names.Contains("dir1"), string.Join(",", names));
});
await Step("dfs: blob API sees the same bytes", async () =>
{
    var bc = new BlobServiceClient(new Uri($"http://127.0.0.1:10000/{account}"), cred).GetBlobContainerClient(fs.Name).GetBlobClient("dir2/renamed.txt");
    var s = (await bc.DownloadContentAsync()).Value.Content.ToString();
    Check(s == "hello dfs", s);
});
await Step("dfs: set path expiry, listPaths timestamps, and NeverExpire (ADR-0035)", async () =>
{
    var f = fs.GetFileClient("dir2/renamed.txt");
    await f.ScheduleDeletionAsync(new DataLakeFileScheduleDeletionOptions(TimeSpan.FromSeconds(60), DataLakeFileExpirationOrigin.Now));
    var props = (await f.GetPropertiesAsync()).Value;
    Check(props.ExpiresOn > DateTimeOffset.UtcNow, $"HEAD reports ExpiresOn ({props.ExpiresOn})");
    PathItem? listed = null;
    await foreach (var item in fs.GetPathsAsync("dir2", true, false, default))
    {
        if (item.Name == "dir2/renamed.txt") listed = item;
    }
    Check(listed != null && listed.CreatedOn != null && listed.ExpiresOn != null, "List Paths reports CreatedOn and ExpiresOn");
    await f.ScheduleDeletionAsync(new DataLakeFileScheduleDeletionOptions());
    Check((await f.GetPropertiesAsync()).Value.ExpiresOn == default, "NeverExpire clears ExpiresOn");
});
await Step("dfs: single-request append with flush=true reads back at once (ADR-0050)", async () =>
{
    var f = fs.GetFileClient("dir2/flushed.txt");
    await f.CreateAsync();
    await f.AppendAsync(new MemoryStream(Encoding.UTF8.GetBytes("one request")), 0, new DataLakeFileAppendOptions { Flush = true });
    Check((await f.GetPropertiesAsync()).Value.ContentLength == 11, "length after a flushing append");
    Check((await f.ReadContentAsync()).Value.Content.ToString() == "one request", "DFS bytes");
    var bc = new BlobServiceClient(new Uri($"http://127.0.0.1:10000/{account}"), cred).GetBlobContainerClient(fs.Name).GetBlobClient("dir2/flushed.txt");
    Check((await bc.DownloadContentAsync()).Value.Content.ToString() == "one request", "Blob bytes");
});
await Step("dfs: lease, delete directory recursive, delete filesystem", async () =>
{
    var lease = fs.GetFileClient("dir2/renamed.txt").GetDataLakeLeaseClient();
    await lease.AcquireAsync(TimeSpan.FromSeconds(20));
    await lease.ReleaseAsync();
    await fs.GetDirectoryClient("dir2").DeleteAsync(recursive: true);
    await fs.DeleteAsync();
});

await ParityProbes.RunAsync(account, key, Guid.NewGuid().ToString("N")[..8], cred, blobSvc, qsvc, tsvc, dsvc, Step, Check);
await V020Probes.RunAsync(Guid.NewGuid().ToString("N")[..8], Step, Check);

Console.WriteLine(failures == 0 ? "ALL PASSED" : $"{failures} FAILED");
return failures == 0 ? 0 : 1;
