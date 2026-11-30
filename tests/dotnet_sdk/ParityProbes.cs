using System.Net;
using System.Text;
using System.Text.Json;
using Azure;
using Azure.Data.Tables;
using Azure.Storage;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Blobs.Specialized;
using Azure.Storage.Files.DataLake;
using Azure.Storage.Files.DataLake.Models;
using Azure.Storage.Files.Shares;
using Azure.Storage.Queues;
using Azure.Storage.Sas;

static class ParityProbes
{
    public static async Task RunAsync(
        string account,
        string key,
        string sfx,
        StorageSharedKeyCredential cred,
        BlobServiceClient blobSvc,
        QueueServiceClient queueSvc,
        TableServiceClient tableSvc,
        DataLakeServiceClient dfsSvc,
        Func<string, Func<Task>, Task> step,
        Action<bool, string> check)
    {
        var secondaryBlobSvc = new BlobServiceClient(new Uri($"http://127.0.0.1:10000/{account}-secondary"), cred);
        var secondaryQueueSvc = new QueueServiceClient(new Uri($"http://127.0.0.1:10001/{account}-secondary"), cred);
        var secondaryTableSvc = new TableServiceClient(new Uri($"http://127.0.0.1:10002/{account}-secondary"), new TableSharedKeyCredential(account, key));

        // ADR-0051 + ADR-0052: Secondary read-only endpoints across Blob, Queue, Table + Queue visibility cap
        await step("parity(ADR-0051/52): secondary read-only endpoints, service stats & queue visibility cap", async () =>
        {
            var cName = "p51-" + sfx;
            var c = blobSvc.GetBlobContainerClient(cName);
            await c.CreateAsync();
            await c.GetBlobClient("item.txt").UploadAsync(BinaryData.FromString("geo-read"), overwrite: true);

            var blobStats = (await secondaryBlobSvc.GetStatisticsAsync()).Value;
            check(blobStats.GeoReplication.Status == BlobGeoReplicationStatus.Live, $"blob geo status={blobStats.GeoReplication.Status}");
            await ExpectStatusAsync(() => blobSvc.GetStatisticsAsync(), 400, "primary blob stats", check);

            var secRead = (await secondaryBlobSvc.GetBlobContainerClient(cName).GetBlobClient("item.txt").DownloadContentAsync()).Value.Content.ToString();
            check(secRead == "geo-read", $"secondary blob read={secRead}");
            await ExpectStatusAsync(
                () => secondaryBlobSvc.GetBlobContainerClient(cName).GetBlobClient("deny.txt").UploadAsync(BinaryData.FromString("x"), overwrite: true),
                403, "secondary blob write", check);

            var qName = "pq51-" + sfx;
            var q = queueSvc.GetQueueClient(qName);
            await q.CreateAsync();
            var sent = (await q.SendMessageAsync("cap-me", timeToLive: TimeSpan.FromSeconds(4))).Value;

            var qStats = (await secondaryQueueSvc.GetStatisticsAsync()).Value;
            check(qStats.GeoReplication.Status == Azure.Storage.Queues.Models.QueueGeoReplicationStatus.Live, $"queue geo status={qStats.GeoReplication.Status}");
            await ExpectStatusAsync(() => queueSvc.GetStatisticsAsync(), 400, "primary queue stats", check);

            var peeked = (await secondaryQueueSvc.GetQueueClient(qName).PeekMessagesAsync(1)).Value;
            check(peeked.Length == 1 && peeked[0].Body.ToString() == "cap-me", "secondary queue peek");
            await ExpectStatusAsync(() => secondaryQueueSvc.GetQueueClient(qName).ReceiveMessagesAsync(1), 403, "secondary queue receive", check);
            await ExpectStatusAsync(() => secondaryQueueSvc.GetQueueClient(qName).SendMessageAsync("deny"), 403, "secondary queue send", check);

            var rec = (await q.ReceiveMessagesAsync(1, TimeSpan.FromSeconds(2))).Value[0];
            var upd = (await q.UpdateMessageAsync(rec.MessageId, rec.PopReceipt, "extended", TimeSpan.FromSeconds(60))).Value;
            // Live Azure (Q-11) sets NextVisibleOn = now + visibilitytimeout without clamping to ExpirationTime.
            check(upd.NextVisibleOn > sent.ExpirationTime, $"visibility extends past expiry: next={upd.NextVisibleOn:O} exp={sent.ExpirationTime:O}");

            var tName = "Pt51" + sfx;
            await tableSvc.CreateTableAsync(tName);
            await tableSvc.GetTableClient(tName).AddEntityAsync(new TableEntity("pk", "rk") { ["v"] = "geo" });

            // Azure.Data.Tables automatically targets `{account}-secondary` for GetStatisticsAsync().
            var tStats = (await tableSvc.GetStatisticsAsync()).Value;
            check(tStats.GeoReplication.Status == Azure.Data.Tables.Models.TableGeoReplicationStatus.Live, $"table geo status={tStats.GeoReplication.Status}");

            var tRow = (await secondaryTableSvc.GetTableClient(tName).GetEntityAsync<TableEntity>("pk", "rk")).Value;
            check((string)tRow["v"] == "geo", "secondary table read");
            await ExpectAnyStatusAsync(
                () => secondaryTableSvc.GetTableClient(tName).AddEntityAsync(new TableEntity("pk", "deny")),
                new[] { 403, 405 }, "secondary table write", check);

            await tableSvc.DeleteTableAsync(tName);
            await q.DeleteAsync();
            await c.DeleteAsync();
        });

        // ADR-0052: Set Blob Tier on snapshots, historical versions & batch tiering
        await step("parity(ADR-0052): Set Blob Tier on snapshots, versions & BlobBatchClient", async () =>
        {
            var c = blobSvc.GetBlobContainerClient("p52-" + sfx);
            await c.CreateAsync();
            var b = c.GetBlobClient("tiered.txt");
            var v1 = (await b.UploadAsync(BinaryData.FromString("version-1"), overwrite: true)).Value.VersionId;
            var snap = (await b.CreateSnapshotAsync()).Value.Snapshot;
            await b.UploadAsync(BinaryData.FromString("version-2"), overwrite: true);

            var snapClient = b.WithSnapshot(snap);
            var verClient = b.WithVersion(v1);
            await snapClient.SetAccessTierAsync(AccessTier.Cool);
            check((await snapClient.GetPropertiesAsync()).Value.AccessTier == "Cool", "snapshot tier=Cool");
            check((await b.GetPropertiesAsync()).Value.AccessTier != "Cool", "base blob tier unchanged");

            await verClient.SetAccessTierAsync(AccessTier.Cold);
            check((await verClient.GetPropertiesAsync()).Value.AccessTier == "Cold", "version tier=Cold");

            // Azure.Storage.Blobs.Batch SetBlobsAccessTierAsync strips URI query strings, so batch-tier base blobs.
            var b2 = c.GetBlobClient("tiered-batch.txt");
            await b2.UploadAsync(BinaryData.FromString("batch-body"), overwrite: true);
            var batch = blobSvc.GetBlobBatchClient();
            var batchRes = await batch.SetBlobsAccessTierAsync(new[] { b.Uri, b2.Uri }, AccessTier.Cool);
            check(batchRes.All(r => r.Status == 200), "batch tier set on base blobs");
            check((await b2.GetPropertiesAsync()).Value.AccessTier == "Cool", "base blob tier=Cool via batch");

            await verClient.SetAccessTierAsync(AccessTier.Archive);
            check((await verClient.GetPropertiesAsync()).Value.AccessTier == "Archive", "version tier=Archive");
            await ExpectStatusAsync(() => verClient.DownloadContentAsync(), 409, "download archived version", check);
            await ExpectStatusAsync(() => verClient.SetAccessTierAsync(AccessTier.Hot), 409, "rehydrate archived historical version", check);

            await c.DeleteAsync();
        });

        // ADR-0053: List Containers include=system ($logs) & List Blobs include=deletedwithversions (HasVersionsOnly)
        await step("parity(ADR-0053): include=system ($logs) & include=deletedwithversions (HasVersionsOnly)", async () =>
        {
            await blobSvc.GetBlobContainerClient("$logs").CreateIfNotExistsAsync();
            var plain = new List<string>();
            await foreach (var item in blobSvc.GetBlobContainersAsync()) plain.Add(item.Name);
            check(!plain.Contains("$logs"), "plain ListContainers omits $logs");

            var withSys = new List<string>();
            await foreach (var item in blobSvc.GetBlobContainersAsync(BlobContainerTraits.None, BlobContainerStates.System)) withSys.Add(item.Name);
            check(withSys.Contains("$logs"), "include=system returns $logs");

            var c = blobSvc.GetBlobContainerClient("p53-" + sfx);
            await c.CreateAsync();
            var b = c.GetBlobClient("history.txt");
            var v1 = (await b.UploadAsync(BinaryData.FromString("v1"), overwrite: true)).Value.VersionId;
            await b.UploadAsync(BinaryData.FromString("v2"), overwrite: true);
            await b.DeleteAsync();

            BlobItem? found = null;
            await foreach (var item in c.GetBlobsAsync(new GetBlobsOptions { States = BlobStates.DeletedWithVersions }))
            {
                if (item.Name == "history.txt") found = item;
            }
            check(found != null && found.HasVersionsOnly == true, $"HasVersionsOnly={found?.HasVersionsOnly}");
            check((await b.WithVersion(v1).DownloadContentAsync()).Value.Content.ToString() == "v1", "historical version readable");
            await c.DeleteAsync();
        });

        // ADR-0054: DFS WORM immutability enforcement on HNS files
        await step("parity(ADR-0054): DFS WORM immutability blocks rename & delete until cleared", async () =>
        {
            var fsName = "p54-" + sfx;
            var fs = dfsSvc.GetFileSystemClient(fsName);
            await fs.CreateAsync();
            var dir = fs.GetDirectoryClient("guarded");
            await dir.CreateAsync();
            var f = dir.GetFileClient("locked.txt");
            await f.CreateAsync();
            await f.AppendAsync(new MemoryStream(Encoding.UTF8.GetBytes("worm-data")), 0, new DataLakeFileAppendOptions { Flush = true });

            var blob = blobSvc.GetBlobContainerClient(fsName).GetBlobClient("guarded/locked.txt");
            await blob.SetImmutabilityPolicyAsync(new BlobImmutabilityPolicy
            {
                ExpiresOn = DateTimeOffset.UtcNow.AddMinutes(10),
                PolicyMode = BlobImmutabilityPolicyMode.Unlocked
            });

            await ExpectStatusAsync(() => f.RenameAsync("guarded/moved.txt"), 409, "DFS rename on WORM file", check);
            await ExpectStatusAsync(() => f.DeleteAsync(), 409, "DFS delete on WORM file", check);
            await ExpectStatusAsync(() => dir.DeleteAsync(recursive: true), 409, "DFS recursive delete of WORM parent", check);

            await blob.DeleteImmutabilityPolicyAsync();
            await dir.DeleteAsync(recursive: true);
            await fs.DeleteAsync();
        });

        // ADR-0055: DeleteRetentionPolicy.AllowPermanentDelete + permanent delete with SDK-signed sp=y SAS
        await step("parity(ADR-0055): AllowPermanentDelete & deletetype=permanent on soft-deleted snapshot", async () =>
        {
            var origProps = (await blobSvc.GetPropertiesAsync()).Value;
            var acctSasBuilder = new AccountSasBuilder
            {
                Services = AccountSasServices.Blobs,
                ResourceTypes = AccountSasResourceTypes.Service,
                ExpiresOn = DateTimeOffset.UtcNow.AddMinutes(10)
            };
            acctSasBuilder.SetPermissions(AccountSasPermissions.Read | AccountSasPermissions.Write);
            var acctSas = acctSasBuilder.ToSasQueryParameters(cred).ToString();
            var propsUri = new Uri($"http://127.0.0.1:10000/{account}?restype=service&comp=properties&{acctSas}");
            using var http = new HttpClient();

            try
            {
                const string enableXml =
                    "<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>7</Days><AllowPermanentDelete>true</AllowPermanentDelete></DeleteRetentionPolicy></StorageServiceProperties>";
                using (var putRes = await http.PutAsync(propsUri, new StringContent(enableXml, Encoding.UTF8, "application/xml")))
                {
                    check((int)putRes.StatusCode == 202, $"set AllowPermanentDelete expected 202 got {(int)putRes.StatusCode}");
                }

                var c = blobSvc.GetBlobContainerClient("p55-" + sfx);
                await c.CreateAsync();
                var b = c.GetBlobClient("perm.txt");
                await b.UploadAsync(BinaryData.FromString("soft-then-hard"), overwrite: true);
                var snap = (await b.CreateSnapshotAsync()).Value.Snapshot;

                // Mint Snapshot SAS with sp=dy (Delete + PermanentDelete) via .NET SDK
                var sas = new BlobSasBuilder
                {
                    BlobContainerName = c.Name,
                    BlobName = b.Name,
                    Snapshot = snap,
                    Resource = "bs",
                    ExpiresOn = DateTimeOffset.UtcNow.AddMinutes(10)
                };
                sas.SetPermissions(SnapshotSasPermissions.Delete | SnapshotSasPermissions.PermanentDelete);
                var sasQuery = sas.ToSasQueryParameters(cred).ToString();
                var snapUri = new Uri($"{b.Uri}?snapshot={Uri.EscapeDataString(snap)}&deletetype=permanent&{sasQuery}");

                // Live snapshot permanent delete must be refused with 409
                using (var liveRes = await http.DeleteAsync(snapUri))
                {
                    check((int)liveRes.StatusCode == 409, $"live snapshot permanent delete expected 409 got {(int)liveRes.StatusCode}");
                }

                // Soft-delete the snapshot first, then permanently delete it with the SDK-minted sp=y SAS
                await b.WithSnapshot(snap).DeleteAsync();
                using (var permRes = await http.DeleteAsync(snapUri))
                {
                    check((int)permRes.StatusCode == 202, $"soft-deleted snapshot permanent delete expected 202 got {(int)permRes.StatusCode}");
                    var permHdr = permRes.Headers.TryGetValues("x-ms-delete-type-permanent", out var vals) ? string.Join(",", vals) : "";
                    check(permHdr == "true", $"x-ms-delete-type-permanent={permHdr}");
                }

                await c.DeleteAsync();
            }
            finally
            {
                origProps.DeleteRetentionPolicy = new BlobRetentionPolicy { Enabled = false };
                await blobSvc.SetPropertiesAsync(origProps);
            }
        });

        // ADR-0056: Query Blob Contents SQL extensions (CASE, IS MISSING/NULL, TRIM/SUBSTRING, LIKE ESCAPE, date/time)
        await step("parity(ADR-0056): Query Blob Contents SQL extensions", async () =>
        {
            var c = blobSvc.GetBlobContainerClient("p56-" + sfx);
            await c.CreateAsync();
            var bb = c.GetBlockBlobClient("events.jsonl");
            var jsonl = string.Join("\n", new[]
            {
                """{"id":1,"name":"  alice_1  ","score":95,"ts":"2026-01-15T10:30:00Z"}""",
                """{"id":2,"name":"bob%2","score":null,"ts":"2026-01-20T12:00:00Z"}""",
                """{"id":3,"name":"carol","ts":"2026-01-25T08:00:00Z"}"""
            }) + "\n";
            await bb.UploadAsync(new MemoryStream(Encoding.UTF8.GetBytes(jsonl)));

            var opts = new BlobQueryOptions
            {
                InputTextConfiguration = new BlobQueryJsonTextOptions { RecordSeparator = "\n" },
                OutputTextConfiguration = new BlobQueryJsonTextOptions { RecordSeparator = "\n" }
            };

            var q1 = """
                SELECT id,
                       TRIM(BOTH ' ' FROM name) AS trimmed,
                       SUBSTRING(TRIM(BOTH ' ' FROM name), 0, 5) AS short_name,
                       score,
                       EXTRACT(DAY FROM TO_TIMESTAMP(ts)) AS day_num,
                       DATE_DIFF(day, TO_TIMESTAMP('2026-01-10T00:00:00Z'), TO_TIMESTAMP(ts)) AS delta_days,
                       DATE_ADD(day, 2, TO_TIMESTAMP(ts)) AS plus_two,
                       UTCNOW() AS now_ts
                FROM BlobStorage
                """;
            var res1 = (await bb.QueryAsync(q1, opts)).Value;
            using var r1 = new StreamReader(res1.Content);
            var lines1 = (await r1.ReadToEndAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            check(lines1.Length == 3, $"query1 rows={lines1.Length}");
            var doc1 = JsonDocument.Parse(lines1[0]).RootElement;
            var doc2 = JsonDocument.Parse(lines1[1]).RootElement;
            var doc3 = JsonDocument.Parse(lines1[2]).RootElement;
            check(doc1.GetProperty("trimmed").GetString() == "alice_1", "TRIM");
            check(doc1.GetProperty("short_name").GetString() == "alice", "SUBSTRING");
            check(doc1.GetProperty("score").GetInt32() == 95, "score present");
            check(doc1.GetProperty("day_num").GetInt32() == 15, "EXTRACT DAY");
            check(doc1.GetProperty("delta_days").GetInt32() == 5, "DATE_DIFF DAY");
            check(doc1.GetProperty("plus_two").GetString()!.StartsWith("2026-01-17"), "DATE_ADD DAY");
            check(!string.IsNullOrEmpty(doc1.GetProperty("now_ts").GetString()), "UTCNOW");
            check(doc2.GetProperty("score").ValueKind == JsonValueKind.Null, "explicit null kept");
            check(!doc3.TryGetProperty("score", out _), "missing key omitted");

            var q2 = """SELECT id FROM BlobStorage WHERE TRIM(BOTH ' ' FROM name) LIKE '%\_1' ESCAPE '\' OR score IS MISSING""";
            var res2 = (await bb.QueryAsync(q2, opts)).Value;
            using var r2 = new StreamReader(res2.Content);
            var lines2 = (await r2.ReadToEndAsync()).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            check(lines2.Length == 2
                && JsonDocument.Parse(lines2[0]).RootElement.GetProperty("id").GetInt32() == 1
                && JsonDocument.Parse(lines2[1]).RootElement.GetProperty("id").GetInt32() == 3, "LIKE ESCAPE + IS MISSING");

            await c.DeleteAsync();
        });

        // ADR-0057: FileREST x-ms-allow-trailing-dot vs x-ms-source-allow-trailing-dot isolation
        await step("parity(ADR-0057): FileREST source vs destination trailing-dot isolation", async () =>
        {
            var shareName = "pf57-" + sfx;
            var keepBoth = new ShareServiceClient(new Uri($"http://127.0.0.1:10004/{account}"), cred, new ShareClientOptions
            {
                AllowTrailingDot = true,
                AllowSourceTrailingDot = true
            });
            var stripSource = new ShareServiceClient(new Uri($"http://127.0.0.1:10004/{account}"), cred, new ShareClientOptions
            {
                AllowTrailingDot = true,
                AllowSourceTrailingDot = false
            });

            var share = keepBoth.GetShareClient(shareName);
            await share.CreateAsync();
            var root = share.GetRootDirectoryClient();
            var plain = root.GetFileClient("item");
            var dotted = root.GetFileClient("item.");
            await plain.CreateAsync(5);
            await plain.UploadRangeAsync(new HttpRange(0, 5), new MemoryStream(Encoding.UTF8.GetBytes("plain")));
            await dotted.CreateAsync(6);
            await dotted.UploadRangeAsync(new HttpRange(0, 6), new MemoryStream(Encoding.UTF8.GetBytes("dotted")));

            // Copy from "item." with AllowSourceTrailingDot=false strips the source dot -> copies "plain"!
            var dstStripped = stripSource.GetShareClient(shareName).GetRootDirectoryClient().GetFileClient("copy-stripped.");
            await dstStripped.StartCopyAsync(dotted.Uri);
            var bodyStripped = await ReadStreamAsync((await dstStripped.DownloadAsync()).Value.Content);
            check(bodyStripped == "plain", $"AllowSourceTrailingDot=false copied '{bodyStripped}'");

            // Copy from "item." with AllowSourceTrailingDot=true preserves the source dot -> copies "dotted"!
            var dstKept = root.GetFileClient("copy-kept.");
            await dstKept.StartCopyAsync(dotted.Uri);
            var bodyKept = await ReadStreamAsync((await dstKept.DownloadAsync()).Value.Content);
            check(bodyKept == "dotted", $"AllowSourceTrailingDot=true copied '{bodyKept}'");

            await share.DeleteAsync();
        });

        // ADR-0058: Snapshot SAS (sr=bs) & Version SAS (sr=bv) + sp=x vs sp=d enforcement
        await step("parity(ADR-0058): sr=bs snapshot SAS, sr=bv version SAS & sp=x delete-version", async () =>
        {
            var c = blobSvc.GetBlobContainerClient("p58-" + sfx);
            await c.CreateAsync();
            var b = c.GetBlobClient("scoped.txt");
            var v1 = (await b.UploadAsync(BinaryData.FromString("v1-body"), overwrite: true)).Value.VersionId;
            var snap = (await b.CreateSnapshotAsync()).Value.Snapshot;
            var v2 = (await b.UploadAsync(BinaryData.FromString("v2-body"), overwrite: true)).Value.VersionId;

            // Snapshot SAS (sr=bs)
            var bsBuilder = new BlobSasBuilder
            {
                BlobContainerName = c.Name,
                BlobName = b.Name,
                Snapshot = snap,
                Resource = "bs",
                ExpiresOn = DateTimeOffset.UtcNow.AddMinutes(10)
            };
            bsBuilder.SetPermissions(SnapshotSasPermissions.Read | SnapshotSasPermissions.Delete);
            var bsSas = bsBuilder.ToSasQueryParameters(cred).ToString();
            check(bsSas.Contains("sr=bs"), $"expected sr=bs in '{bsSas}'");

            var bsSnapClient = new BlobClient(new Uri($"{b.Uri}?snapshot={Uri.EscapeDataString(snap)}&{bsSas}"));
            check((await bsSnapClient.DownloadContentAsync()).Value.Content.ToString() == "v1-body", "sr=bs reads target snapshot");
            var bsBaseClient = new BlobClient(new Uri($"{b.Uri}?{bsSas}"));
            await ExpectStatusAsync(() => bsBaseClient.DownloadContentAsync(), 403, "sr=bs rejects base blob", check);
            await bsSnapClient.DeleteAsync();

            // Version SAS (sr=bv) with read + sp=d (Delete, NOT DeleteBlobVersion) -> read succeeds, delete fails 403
            var bvReadDel = new BlobSasBuilder
            {
                BlobContainerName = c.Name,
                BlobName = b.Name,
                BlobVersionId = v1,
                Resource = "bv",
                ExpiresOn = DateTimeOffset.UtcNow.AddMinutes(10)
            };
            bvReadDel.SetPermissions("rd");
            var bvRdSas = bvReadDel.ToSasQueryParameters(cred).ToString();
            check(bvRdSas.Contains("sr=bv"), $"expected sr=bv in '{bvRdSas}'");

            var bvClient = new BlobClient(new Uri($"{b.Uri}?versionid={Uri.EscapeDataString(v1)}&{bvRdSas}"));
            check((await bvClient.DownloadContentAsync()).Value.Content.ToString() == "v1-body", "sr=bv reads target version");
            var bvWrongVer = new BlobClient(new Uri($"{b.Uri}?versionid={Uri.EscapeDataString(v2)}&{bvRdSas}"));
            await ExpectStatusAsync(() => bvWrongVer.DownloadContentAsync(), 403, "sr=bv rejects other version", check);
            var bvBase = new BlobClient(new Uri($"{b.Uri}?{bvRdSas}"));
            await ExpectStatusAsync(() => bvBase.DownloadContentAsync(), 403, "sr=bv rejects base blob", check);
            await ExpectStatusAsync(() => bvClient.DeleteAsync(), 403, "sr=bv with sp=d rejects version delete", check);

            // Version SAS (sr=bv) with BlobVersionSasPermissions.Delete (sp=x) -> delete succeeds
            var bvDelVer = new BlobSasBuilder
            {
                BlobContainerName = c.Name,
                BlobName = b.Name,
                BlobVersionId = v1,
                Resource = "bv",
                ExpiresOn = DateTimeOffset.UtcNow.AddMinutes(10)
            };
            bvDelVer.SetPermissions(BlobVersionSasPermissions.Delete);
            var bvXSas = bvDelVer.ToSasQueryParameters(cred).ToString();
            check(bvXSas.Contains("sp=x"), $"expected sp=x in '{bvXSas}'");
            await new BlobClient(new Uri($"{b.Uri}?versionid={Uri.EscapeDataString(v1)}&{bvXSas}")).DeleteAsync();

            await c.DeleteAsync();
        });

        // Live-verified ADLS Gen2 wire checks (PR #84: ListFileSystems etag, expiryTime="0", CRC64 range read, dir guards)
        await step("parity(DFS live-aligned): listFileSystems etag, unset expiryTime, CRC64 read & dir guards", async () =>
        {
            var fsName = "p84-" + sfx;
            var fs = dfsSvc.GetFileSystemClient(fsName);
            await fs.CreateAsync();

            FileSystemItem? listedFs = null;
            await foreach (var item in dfsSvc.GetFileSystemsAsync())
            {
                if (item.Name == fsName) listedFs = item;
            }
            check(listedFs != null && listedFs.Properties.ETag != default, "ListFileSystems parses etag");

            var dir = fs.GetDirectoryClient("d");
            await dir.CreateAsync();
            var f = dir.GetFileClient("crc.bin");
            await f.CreateAsync();
            await f.AppendAsync(new MemoryStream(Encoding.UTF8.GetBytes("0123456789abcdef")), 0, new DataLakeFileAppendOptions { Flush = true });

            PathItem? unsetItem = null;
            await foreach (var p in fs.GetPathsAsync("d", true, false, default))
            {
                if (p.Name == "d/crc.bin") unsetItem = p;
            }
            check(unsetItem != null && unsetItem.ExpiresOn == null, $"unset expiryTime parses as null (got {unsetItem?.ExpiresOn})");

            // .NET StorageChecksumAlgorithm.MD5 sends x-ms-range-get-content-md5 (StorageCrc64 sends XSM/1.0 structured body).
            var readRes = (await f.ReadStreamingAsync(new DataLakeFileReadOptions
            {
                Range = new HttpRange(4, 8),
                TransferValidation = new DownloadTransferValidationOptions
                {
                    ChecksumAlgorithm = StorageChecksumAlgorithm.MD5,
                    AutoValidateChecksum = true
                }
            })).Value;
            var slice = await ReadStreamAsync(readRes.Content);
            check(slice == "456789ab", $"MD5 ranged read='{slice}'");

            // WD-047: Append on existing directory returns 404 PathNotFound
            await ExpectStatusAsync(
                () => fs.GetFileClient("d").AppendAsync(new MemoryStream(Encoding.UTF8.GetBytes("x")), 0),
                404, "append on existing directory", check);

            // WD-049: Set Path Expiry on existing directory returns 400 ExpiryNotSupportedForDirectory
            await ExpectStatusAsync(
                () => fs.GetFileClient("d").ScheduleDeletionAsync(new DataLakeFileScheduleDeletionOptions(TimeSpan.FromSeconds(60), DataLakeFileExpirationOrigin.Now)),
                400, "set expiry on existing directory", check);

            await fs.DeleteAsync();
        });
    }

    private static async Task<string> ReadStreamAsync(Stream stream)
    {
        using var sr = new StreamReader(stream, Encoding.UTF8);
        return await sr.ReadToEndAsync();
    }

    private static async Task ExpectStatusAsync(Func<Task> action, int expectedStatus, string label, Action<bool, string> check)
    {
        try
        {
            await action();
            check(false, $"{label}: expected HTTP {expectedStatus}, succeeded");
        }
        catch (RequestFailedException ex)
        {
            check(ex.Status == expectedStatus, $"{label}: expected HTTP {expectedStatus}, got {ex.Status} ({ex.ErrorCode})");
        }
    }

    private static async Task ExpectAnyStatusAsync(Func<Task> action, int[] expectedStatuses, string label, Action<bool, string> check)
    {
        try
        {
            await action();
            check(false, $"{label}: expected HTTP {string.Join("/", expectedStatuses)}, succeeded");
        }
        catch (RequestFailedException ex)
        {
            check(expectedStatuses.Contains(ex.Status), $"{label}: expected HTTP {string.Join("/", expectedStatuses)}, got {ex.Status} ({ex.ErrorCode})");
        }
    }
}
