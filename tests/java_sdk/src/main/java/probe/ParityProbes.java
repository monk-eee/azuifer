package probe;

import com.azure.core.credential.AzureNamedKeyCredential;
import com.azure.core.exception.HttpResponseException;
import com.azure.core.util.BinaryData;
import com.azure.core.util.Context;
import com.azure.data.tables.TableClient;
import com.azure.data.tables.TableServiceClient;
import com.azure.data.tables.TableServiceClientBuilder;
import com.azure.data.tables.models.TableEntity;
import com.azure.storage.blob.BlobClient;
import com.azure.storage.blob.BlobClientBuilder;
import com.azure.storage.blob.BlobContainerClient;
import com.azure.storage.blob.BlobServiceClient;
import com.azure.storage.blob.BlobServiceClientBuilder;
import com.azure.storage.blob.batch.BlobBatchClient;
import com.azure.storage.blob.batch.BlobBatchClientBuilder;
import com.azure.storage.blob.models.AccessTier;
import com.azure.storage.blob.models.BlobContainerItem;
import com.azure.storage.blob.models.BlobContainerListDetails;
import com.azure.storage.blob.models.BlobImmutabilityPolicy;
import com.azure.storage.blob.models.BlobImmutabilityPolicyMode;
import com.azure.storage.blob.models.BlobItem;
import com.azure.storage.blob.models.BlobListDetails;
import com.azure.storage.blob.models.BlobQueryJsonSerialization;
import com.azure.storage.blob.models.BlobRetentionPolicy;
import com.azure.storage.blob.models.BlobServiceProperties;
import com.azure.storage.blob.models.ListBlobContainersOptions;
import com.azure.storage.blob.models.ListBlobsOptions;
import com.azure.storage.blob.options.BlobParallelUploadOptions;
import com.azure.storage.blob.options.BlobQueryOptions;
import com.azure.storage.blob.sas.BlobSasPermission;
import com.azure.storage.blob.sas.BlobServiceSasSignatureValues;
import com.azure.storage.blob.specialized.BlobClientBase;
import com.azure.storage.blob.specialized.BlockBlobClient;
import com.azure.storage.common.StorageSharedKeyCredential;
import com.azure.storage.common.sas.AccountSasPermission;
import com.azure.storage.common.sas.AccountSasResourceType;
import com.azure.storage.common.sas.AccountSasService;
import com.azure.storage.common.sas.AccountSasSignatureValues;
import com.azure.storage.file.datalake.DataLakeDirectoryClient;
import com.azure.storage.file.datalake.DataLakeFileClient;
import com.azure.storage.file.datalake.DataLakeFileSystemClient;
import com.azure.storage.file.datalake.DataLakeServiceClient;
import com.azure.storage.file.datalake.models.FileExpirationOffset;
import com.azure.storage.file.datalake.models.FileRange;
import com.azure.storage.file.datalake.models.FileSystemItem;
import com.azure.storage.file.datalake.models.ListPathsOptions;
import com.azure.storage.file.datalake.models.PathItem;
import com.azure.storage.file.datalake.options.DataLakeFileAppendOptions;
import com.azure.storage.file.datalake.options.FileScheduleDeletionOptions;
import com.azure.storage.file.share.ShareClient;
import com.azure.storage.file.share.ShareDirectoryClient;
import com.azure.storage.file.share.ShareFileClient;
import com.azure.storage.file.share.ShareServiceClient;
import com.azure.storage.file.share.ShareServiceClientBuilder;
import com.azure.storage.queue.QueueClient;
import com.azure.storage.queue.QueueServiceClient;
import com.azure.storage.queue.QueueServiceClientBuilder;
import com.azure.storage.queue.models.QueueMessageItem;
import com.azure.storage.queue.models.SendMessageResult;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

final class ParityProbes {
    private ParityProbes() {}

    static void run(
        String host,
        String account,
        String key,
        String sfx,
        StorageSharedKeyCredential cred,
        BlobServiceClient blobSvc,
        QueueServiceClient qsvc,
        TableServiceClient tsvc,
        DataLakeServiceClient dsvc
    ) {
        BlobServiceClient secBlobSvc = new BlobServiceClientBuilder()
            .endpoint("http://" + host + ":10000/" + account + "-secondary")
            .credential(cred)
            .buildClient();
        QueueServiceClient secQueueSvc = new QueueServiceClientBuilder()
            .endpoint("http://" + host + ":10001/" + account + "-secondary")
            .credential(cred)
            .buildClient();
        TableServiceClient secTableSvc = new TableServiceClientBuilder()
            .endpoint("http://" + host + ":10002/" + account + "-secondary")
            .credential(new AzureNamedKeyCredential(account, key))
            .buildClient();

        // ADR-0051 + ADR-0052: Secondary read-only endpoints across Blob, Queue, Table + Queue visibility cap
        Probe.step("parity(ADR-0051/52): secondary read-only endpoints, service stats & queue visibility cap", () -> {
            String cName = "jvp51-" + sfx;
            BlobContainerClient c = blobSvc.getBlobContainerClient(cName);
            c.create();
            c.getBlobClient("item.txt").upload(BinaryData.fromString("geo-read"), true);

            var bStats = secBlobSvc.getStatistics();
            Probe.check("live".equalsIgnoreCase(String.valueOf(bStats.getGeoReplication().getStatus())),
                "blob geo status=" + bStats.getGeoReplication().getStatus());
            expectStatus(blobSvc::getStatistics, 400, "primary blob stats");

            String secRead = secBlobSvc.getBlobContainerClient(cName).getBlobClient("item.txt").downloadContent().toString();
            Probe.check("geo-read".equals(secRead), "secondary blob read=" + secRead);
            expectStatus(() -> secBlobSvc.getBlobContainerClient(cName).getBlobClient("deny.txt")
                .upload(BinaryData.fromString("x"), true), 403, "secondary blob write");

            String qName = "jvpq51-" + sfx;
            QueueClient q = qsvc.getQueueClient(qName);
            q.create();
            SendMessageResult sent = q.sendMessageWithResponse("cap-me", null, Duration.ofSeconds(4), null, Context.NONE).getValue();

            // azure-storage-queue 12.32.2 expects root <QueueServiceStatistics> instead of Azure's <StorageServiceStats>;
            // accept either a future fixed SDK response or a 200 HttpResponseException whose body carries <Status>live</Status>.
            try {
                var qStats = secQueueSvc.getStatistics();
                Probe.check("live".equalsIgnoreCase(String.valueOf(qStats.getGeoReplication().getStatus())),
                    "queue geo status=" + qStats.getGeoReplication().getStatus());
            } catch (HttpResponseException e) {
                int code = e.getResponse() == null ? -1 : e.getResponse().getStatusCode();
                String body = e.getResponse() == null ? "" : e.getResponse().getBodyAsString().block();
                Probe.check(code == 200 && body != null && body.contains("<StorageServiceStats>") && body.contains("<Status>live</Status>"),
                    "queue stats wire status=" + code + " body=" + body);
            }
            expectStatus(qsvc::getStatistics, 400, "primary queue stats");

            var peeked = secQueueSvc.getQueueClient(qName).peekMessages(1, null, Context.NONE).iterator().next();
            Probe.check("cap-me".equals(peeked.getBody().toString()), "secondary queue peek");
            expectStatus(() -> secQueueSvc.getQueueClient(qName).receiveMessages(1).iterator().hasNext(), 403, "secondary queue receive");
            expectStatus(() -> secQueueSvc.getQueueClient(qName).sendMessage("deny"), 403, "secondary queue send");

            QueueMessageItem rec = q.receiveMessages(1, Duration.ofSeconds(2), null, Context.NONE).iterator().next();
            var upd = q.updateMessage(rec.getMessageId(), rec.getPopReceipt(), "extended", Duration.ofSeconds(60));
            // Live Azure (Q-11) sets TimeNextVisible = now + visibilitytimeout without clamping to ExpirationTime.
            Probe.check(upd.getTimeNextVisible().isAfter(sent.getExpirationTime()),
                "visibility extends past expiry: next=" + upd.getTimeNextVisible() + " exp=" + sent.getExpirationTime());

            String tName = "Jvpt51" + sfx;
            tsvc.createTable(tName);
            tsvc.getTableClient(tName).createEntity(new TableEntity("pk", "rk").addProperty("v", "geo"));

            var tStats = secTableSvc.getStatistics();
            Probe.check("live".equalsIgnoreCase(String.valueOf(tStats.getGeoReplication().getStatus())),
                "table geo status=" + tStats.getGeoReplication().getStatus());
            expectStatus(tsvc::getStatistics, 400, "primary table stats");

            TableClient secTc = secTableSvc.getTableClient(tName);
            Probe.check("geo".equals(secTc.getEntity("pk", "rk").getProperty("v")), "secondary table read");
            expectAnyStatus(() -> secTc.createEntity(new TableEntity("pk", "deny")), new int[]{403, 405}, "secondary table write");

            tsvc.deleteTable(tName);
            q.delete();
            c.delete();
        });

        // ADR-0052: Set Blob Tier on snapshots, historical versions & BlobBatchClient
        Probe.step("parity(ADR-0052): Set Blob Tier on snapshots, versions & BlobBatchClient", () -> {
            BlobContainerClient c = blobSvc.getBlobContainerClient("jvp52-" + sfx);
            c.create();
            BlobClient b = c.getBlobClient("tiered.txt");
            String v1 = b.uploadWithResponse(new BlobParallelUploadOptions(BinaryData.fromString("version-1")), null, Context.NONE)
                .getValue().getVersionId();
            BlobClientBase snapClient = b.createSnapshot();
            b.upload(BinaryData.fromString("version-2"), true);
            BlobClientBase verClient = b.getVersionClient(v1);

            snapClient.setAccessTier(AccessTier.COOL);
            Probe.check(AccessTier.COOL.equals(snapClient.getProperties().getAccessTier()), "snapshot tier=Cool");
            Probe.check(!AccessTier.COOL.equals(b.getProperties().getAccessTier()), "base blob tier unchanged");

            verClient.setAccessTier(AccessTier.COLD);
            Probe.check(AccessTier.COLD.equals(verClient.getProperties().getAccessTier()), "version tier=Cold");

            BlobClient b2 = c.getBlobClient("tiered-batch.txt");
            b2.upload(BinaryData.fromString("batch-body"), true);
            BlobBatchClient batch = new BlobBatchClientBuilder(blobSvc).buildClient();
            int okCount = 0;
            for (var r : batch.setBlobsAccessTier(List.of(b.getBlobUrl(), b2.getBlobUrl()), AccessTier.COOL)) {
                if (r.getStatusCode() == 200) okCount++;
            }
            Probe.check(okCount == 2, "batch tier okCount=" + okCount);
            Probe.check(AccessTier.COOL.equals(b2.getProperties().getAccessTier()), "base blob tier=Cool via batch");

            verClient.setAccessTier(AccessTier.ARCHIVE);
            Probe.check(AccessTier.ARCHIVE.equals(verClient.getProperties().getAccessTier()), "version tier=Archive");
            expectStatus(verClient::downloadContent, 409, "download archived version");
            expectStatus(() -> verClient.setAccessTier(AccessTier.HOT), 409, "rehydrate archived historical version");

            c.delete();
        });

        // ADR-0053: List Containers include=system ($logs) & List Blobs include=deletedwithversions (hasVersionsOnly)
        Probe.step("parity(ADR-0053): include=system ($logs) & include=deletedwithversions (hasVersionsOnly)", () -> {
            blobSvc.getBlobContainerClient("$logs").createIfNotExists();
            List<String> plain = new ArrayList<>();
            for (BlobContainerItem item : blobSvc.listBlobContainers()) plain.add(item.getName());
            Probe.check(!plain.contains("$logs"), "plain listBlobContainers omits $logs");

            List<String> withSys = new ArrayList<>();
            for (BlobContainerItem item : blobSvc.listBlobContainers(
                new ListBlobContainersOptions().setDetails(new BlobContainerListDetails().setRetrieveSystemContainers(true)), null)) {
                withSys.add(item.getName());
            }
            Probe.check(withSys.contains("$logs"), "include=system returns $logs");

            BlobContainerClient c = blobSvc.getBlobContainerClient("jvp53-" + sfx);
            c.create();
            BlobClient b = c.getBlobClient("history.txt");
            String v1 = b.uploadWithResponse(new BlobParallelUploadOptions(BinaryData.fromString("v1")), null, Context.NONE)
                .getValue().getVersionId();
            b.upload(BinaryData.fromString("v2"), true);
            b.delete();

            BlobItem found = null;
            for (BlobItem item : c.listBlobs(
                new ListBlobsOptions().setDetails(new BlobListDetails().setRetrieveDeletedBlobsWithVersions(true)), null)) {
                if ("history.txt".equals(item.getName())) found = item;
            }
            Probe.check(found != null && Boolean.TRUE.equals(found.hasVersionsOnly()), "hasVersionsOnly=" + (found == null ? null : found.hasVersionsOnly()));
            Probe.check("v1".equals(b.getVersionClient(v1).downloadContent().toString()), "historical version readable");
            c.delete();
        });

        // ADR-0054: DFS WORM immutability enforcement on HNS files
        Probe.step("parity(ADR-0054): DFS WORM immutability blocks rename & delete until cleared", () -> {
            String fsName = "jvp54-" + sfx;
            DataLakeFileSystemClient fs = dsvc.getFileSystemClient(fsName);
            fs.create();
            DataLakeDirectoryClient dir = fs.createDirectory("guarded");
            DataLakeFileClient f = dir.createFile("locked.txt");
            byte[] payload = "worm-data".getBytes(StandardCharsets.UTF_8);
            f.appendWithResponse(new ByteArrayInputStream(payload), 0, payload.length,
                new DataLakeFileAppendOptions().setFlush(true), null, Context.NONE);

            BlobClient blob = blobSvc.getBlobContainerClient(fsName).getBlobClient("guarded/locked.txt");
            blob.setImmutabilityPolicy(new BlobImmutabilityPolicy()
                .setExpiryTime(OffsetDateTime.now().plusMinutes(10))
                .setPolicyMode(BlobImmutabilityPolicyMode.UNLOCKED));

            expectStatus(() -> f.rename(null, "guarded/moved.txt"), 409, "DFS rename on WORM file");
            expectStatus(f::delete, 409, "DFS delete on WORM file");
            expectStatus(() -> dir.deleteWithResponse(true, null, null, Context.NONE), 409, "DFS recursive delete of WORM parent");

            blob.deleteImmutabilityPolicy();
            dir.deleteWithResponse(true, null, null, Context.NONE);
            fs.delete();
        });

        // ADR-0055: AllowPermanentDelete + deletetype=permanent with SDK-signed sp=dy SAS
        Probe.step("parity(ADR-0055): AllowPermanentDelete & deletetype=permanent on soft-deleted snapshot", () -> {
            BlobServiceProperties origProps = blobSvc.getProperties();
            String acctSas = blobSvc.generateAccountSas(new AccountSasSignatureValues(
                OffsetDateTime.now().plusMinutes(10),
                AccountSasPermission.parse("rw"),
                AccountSasService.parse("b"),
                AccountSasResourceType.parse("s")
            ));
            HttpClient http = HttpClient.newHttpClient();
            URI propsUri = URI.create("http://" + host + ":10000/" + account + "?restype=service&comp=properties&" + acctSas);
            try {
                String enableXml = "<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>7</Days><AllowPermanentDelete>true</AllowPermanentDelete></DeleteRetentionPolicy></StorageServiceProperties>";
                var putRes = http.send(HttpRequest.newBuilder(propsUri)
                    .header("Content-Type", "application/xml")
                    .PUT(HttpRequest.BodyPublishers.ofString(enableXml))
                    .build(), HttpResponse.BodyHandlers.ofString());
                Probe.check(putRes.statusCode() == 202, "set AllowPermanentDelete status=" + putRes.statusCode());

                BlobContainerClient c = blobSvc.getBlobContainerClient("jvp55-" + sfx);
                c.create();
                BlobClient b = c.getBlobClient("perm.txt");
                b.upload(BinaryData.fromString("soft-then-hard"), true);
                BlobClientBase snapClient = b.createSnapshot();
                String snap = snapClient.getSnapshotId();

                String snapSas = snapClient.generateSas(new BlobServiceSasSignatureValues(
                    OffsetDateTime.now().plusMinutes(10),
                    new BlobSasPermission().setDeletePermission(true).setPermanentDeletePermission(true)
                ));
                Probe.check(snapSas.contains("sr=bs") && snapSas.contains("y"), "expected sr=bs & y in " + snapSas);

                URI permUri = URI.create(b.getBlobUrl() + "?snapshot=" + URLEncoder.encode(snap, StandardCharsets.UTF_8)
                    + "&deletetype=permanent&" + snapSas);
                var liveRes = http.send(HttpRequest.newBuilder(permUri).DELETE().build(), HttpResponse.BodyHandlers.ofString());
                Probe.check(liveRes.statusCode() == 409, "live snapshot permanent delete expected 409 got " + liveRes.statusCode());

                snapClient.delete();
                var permRes = http.send(HttpRequest.newBuilder(permUri).DELETE().build(), HttpResponse.BodyHandlers.ofString());
                Probe.check(permRes.statusCode() == 202, "soft-deleted snapshot permanent delete expected 202 got " + permRes.statusCode());
                Probe.check("true".equals(permRes.headers().firstValue("x-ms-delete-type-permanent").orElse("")),
                    "x-ms-delete-type-permanent=" + permRes.headers().firstValue("x-ms-delete-type-permanent").orElse(""));

                c.delete();
            } finally {
                origProps.setDeleteRetentionPolicy(new BlobRetentionPolicy().setEnabled(false));
                blobSvc.setProperties(origProps);
            }
        });

        // ADR-0056: Query Blob Contents SQL extensions
        Probe.step("parity(ADR-0056): Query Blob Contents SQL extensions", () -> {
            BlobContainerClient c = blobSvc.getBlobContainerClient("jvp56-" + sfx);
            c.create();
            BlockBlobClient bb = c.getBlobClient("events.jsonl").getBlockBlobClient();
            String jsonl = "{\"id\":1,\"name\":\"  alice_1  \",\"score\":95,\"ts\":\"2026-01-15T10:30:00Z\"}\n"
                + "{\"id\":2,\"name\":\"bob%2\",\"score\":null,\"ts\":\"2026-01-20T12:00:00Z\"}\n"
                + "{\"id\":3,\"name\":\"carol\",\"ts\":\"2026-01-25T08:00:00Z\"}\n";
            bb.upload(BinaryData.fromString(jsonl), true);

            BlobQueryJsonSerialization jsonSer = new BlobQueryJsonSerialization().setRecordSeparator('\n');
            String q1 = "SELECT id, "
                + "TRIM(BOTH ' ' FROM name) AS trimmed, "
                + "SUBSTRING(TRIM(BOTH ' ' FROM name) FROM 1 FOR 5) AS short_name, "
                + "CASE WHEN score IS MISSING THEN 'absent' WHEN score IS NULL THEN 'null' WHEN score >= 90 THEN 'high' ELSE 'low' END AS bucket, "
                + "EXTRACT(DAY FROM TO_TIMESTAMP(ts)) AS day_num, "
                + "DATE_DIFF('day', TO_TIMESTAMP('2026-01-10T00:00:00Z'), TO_TIMESTAMP(ts)) AS delta_days, "
                + "DATE_ADD('day', 2, TO_TIMESTAMP(ts)) AS plus_two, "
                + "UTCNOW() AS now_ts "
                + "FROM BlobStorage";
            String out1;
            try (InputStream in = bb.openQueryInputStreamWithResponse(
                new BlobQueryOptions(q1).setInputSerialization(jsonSer).setOutputSerialization(jsonSer)).getValue()) {
                out1 = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
            String[] lines1 = out1.trim().split("\n");
            Probe.check(lines1.length == 3, "query1 rows=" + lines1.length);
            Probe.check(lines1[0].contains("\"trimmed\":\"alice_1\"") && lines1[0].contains("\"short_name\":\"alice\"")
                && lines1[0].contains("\"bucket\":\"high\"") && lines1[0].contains("\"day_num\":15")
                && lines1[0].contains("\"delta_days\":5") && lines1[0].contains("\"plus_two\":\"2026-01-17")
                && lines1[0].contains("\"now_ts\":\""), "row1=" + lines1[0]);
            Probe.check(lines1[1].contains("\"bucket\":\"null\""), "row2=" + lines1[1]);
            Probe.check(lines1[2].contains("\"bucket\":\"absent\""), "row3=" + lines1[2]);

            String q2 = "SELECT id FROM BlobStorage WHERE TRIM(BOTH ' ' FROM name) LIKE '%\\_1' ESCAPE '\\'";
            String out2;
            try (InputStream in = bb.openQueryInputStreamWithResponse(
                new BlobQueryOptions(q2).setInputSerialization(jsonSer).setOutputSerialization(jsonSer)).getValue()) {
                out2 = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            }
            String[] lines2 = out2.trim().split("\n");
            Probe.check(lines2.length == 1 && lines2[0].contains("\"id\":1"), "LIKE ESCAPE=" + out2);

            c.delete();
        });

        // ADR-0057: FileREST x-ms-allow-trailing-dot vs x-ms-source-allow-trailing-dot isolation
        Probe.step("parity(ADR-0057): FileREST source vs destination trailing-dot isolation", () -> {
            String fileEndpoint = System.getenv().getOrDefault("AZUIFER_FILE_ENDPOINT", "http://" + account + ".file.localhost");
            ShareServiceClient keepBoth = new ShareServiceClientBuilder()
                .endpoint(fileEndpoint).credential(cred)
                .allowTrailingDot(true).allowSourceTrailingDot(true)
                .buildClient();
            ShareServiceClient stripSource = new ShareServiceClientBuilder()
                .endpoint(fileEndpoint).credential(cred)
                .allowTrailingDot(true).allowSourceTrailingDot(false)
                .buildClient();

            String shareName = "jvpf57-" + sfx;
            ShareClient share = keepBoth.getShareClient(shareName);
            share.create();
            ShareDirectoryClient root = share.getRootDirectoryClient();
            ShareFileClient plain = root.getFileClient("item");
            ShareFileClient dotted = root.getFileClient("item.");
            plain.create(5);
            plain.upload(new ByteArrayInputStream("plain".getBytes(StandardCharsets.UTF_8)), 5);
            dotted.create(6);
            dotted.upload(new ByteArrayInputStream("dotted".getBytes(StandardCharsets.UTF_8)), 6);

            ShareFileClient dstStripped = stripSource.getShareClient(shareName).getRootDirectoryClient().getFileClient("copy-stripped.");
            dstStripped.beginCopy(dotted.getFileUrl(), (java.util.Map<String, String>) null, Duration.ofMillis(50)).waitForCompletion();
            ByteArrayOutputStream outStripped = new ByteArrayOutputStream();
            dstStripped.download(outStripped);
            Probe.check("plain".equals(outStripped.toString(StandardCharsets.UTF_8)),
                "allowSourceTrailingDot=false copied " + outStripped.toString(StandardCharsets.UTF_8));

            ShareFileClient dstKept = root.getFileClient("copy-kept.");
            dstKept.beginCopy(dotted.getFileUrl(), (java.util.Map<String, String>) null, Duration.ofMillis(50)).waitForCompletion();
            ByteArrayOutputStream outKept = new ByteArrayOutputStream();
            dstKept.download(outKept);
            Probe.check("dotted".equals(outKept.toString(StandardCharsets.UTF_8)),
                "allowSourceTrailingDot=true copied " + outKept.toString(StandardCharsets.UTF_8));

            share.delete();
        });

        // ADR-0058: Snapshot SAS (sr=bs) & Version SAS (sr=bv) + sp=x vs sp=d
        Probe.step("parity(ADR-0058): sr=bs snapshot SAS, sr=bv version SAS & sp=x delete-version", () -> {
            BlobContainerClient c = blobSvc.getBlobContainerClient("jvp58-" + sfx);
            c.create();
            BlobClient b = c.getBlobClient("scoped.txt");
            String v1 = b.uploadWithResponse(new BlobParallelUploadOptions(BinaryData.fromString("v1-body")), null, Context.NONE)
                .getValue().getVersionId();
            BlobClientBase snapClient = b.createSnapshot();
            String snap = snapClient.getSnapshotId();
            String v2 = b.uploadWithResponse(new BlobParallelUploadOptions(BinaryData.fromString("v2-body")), null, Context.NONE)
                .getValue().getVersionId();

            String bsSas = snapClient.generateSas(new BlobServiceSasSignatureValues(
                OffsetDateTime.now().plusMinutes(10), BlobSasPermission.parse("rd")));
            Probe.check(bsSas.contains("sr=bs"), "expected sr=bs in " + bsSas);
            BlobClient bsSnap = new BlobClientBuilder().endpoint(b.getBlobUrl()).snapshot(snap).sasToken(bsSas).buildClient();
            Probe.check("v1-body".equals(bsSnap.downloadContent().toString()), "sr=bs reads target snapshot");
            BlobClient bsBase = new BlobClientBuilder().endpoint(b.getBlobUrl()).sasToken(bsSas).buildClient();
            expectStatus(bsBase::downloadContent, 403, "sr=bs rejects base blob");
            bsSnap.delete();

            String bvRdSas = b.getVersionClient(v1).generateSas(new BlobServiceSasSignatureValues(
                OffsetDateTime.now().plusMinutes(10), BlobSasPermission.parse("rd")));
            Probe.check(bvRdSas.contains("sr=bv"), "expected sr=bv in " + bvRdSas);
            BlobClient bvClient = new BlobClientBuilder().endpoint(b.getBlobUrl()).versionId(v1).sasToken(bvRdSas).buildClient();
            Probe.check("v1-body".equals(bvClient.downloadContent().toString()), "sr=bv reads target version");
            BlobClient bvOther = new BlobClientBuilder().endpoint(b.getBlobUrl()).versionId(v2).sasToken(bvRdSas).buildClient();
            expectStatus(bvOther::downloadContent, 403, "sr=bv rejects other version");
            BlobClient bvBase = new BlobClientBuilder().endpoint(b.getBlobUrl()).sasToken(bvRdSas).buildClient();
            expectStatus(bvBase::downloadContent, 403, "sr=bv rejects base blob");
            expectStatus(bvClient::delete, 403, "sr=bv with sp=d rejects version delete");

            String bvXSas = b.getVersionClient(v1).generateSas(new BlobServiceSasSignatureValues(
                OffsetDateTime.now().plusMinutes(10), new BlobSasPermission().setDeleteVersionPermission(true)));
            Probe.check(bvXSas.contains("sp=x"), "expected sp=x in " + bvXSas);
            new BlobClientBuilder().endpoint(b.getBlobUrl()).versionId(v1).sasToken(bvXSas).buildClient().delete();

            c.delete();
        });

        // Live-verified ADLS Gen2 wire checks (PR #84)
        Probe.step("parity(DFS live-aligned): listFileSystems etag, unset expiryTime, ranged MD5 read & dir guards", () -> {
            String fsName = "jvp84-" + sfx;
            DataLakeFileSystemClient fs = dsvc.getFileSystemClient(fsName);
            fs.create();

            FileSystemItem listedFs = null;
            for (FileSystemItem item : dsvc.listFileSystems()) {
                if (fsName.equals(item.getName())) listedFs = item;
            }
            Probe.check(listedFs != null && listedFs.getProperties() != null && listedFs.getProperties().getETag() != null,
                "listFileSystems parses etag");

            DataLakeDirectoryClient dir = fs.createDirectory("d");
            DataLakeFileClient f = dir.createFile("crc.bin");
            byte[] payload = "0123456789abcdef".getBytes(StandardCharsets.UTF_8);
            f.appendWithResponse(new ByteArrayInputStream(payload), 0, payload.length,
                new DataLakeFileAppendOptions().setFlush(true), null, Context.NONE);

            PathItem unsetItem = null;
            for (PathItem p : fs.listPaths(new ListPathsOptions().setPath("d").setRecursive(true), null)) {
                if ("d/crc.bin".equals(p.getName())) unsetItem = p;
            }
            Probe.check(unsetItem != null && unsetItem.getExpiryTime() == null,
                "unset expiryTime parses as null (got " + (unsetItem == null ? null : unsetItem.getExpiryTime()) + ")");

            ByteArrayOutputStream sliceOut = new ByteArrayOutputStream();
            var readRes = f.readWithResponse(sliceOut, new FileRange(4, 8L), null, null, true, null, Context.NONE);
            Probe.check("456789ab".equals(sliceOut.toString(StandardCharsets.UTF_8)), "MD5 ranged read body");
            Probe.check(readRes.getDeserializedHeaders().getContentMd5() != null, "MD5 ranged read header");

            // WD-047: Append on existing directory returns 404 PathNotFound
            expectStatus(() -> fs.getFileClient("d").append(new ByteArrayInputStream("x".getBytes(StandardCharsets.UTF_8)), 0, 1),
                404, "append on existing directory");

            // WD-049: Set Path Expiry on existing directory returns 400 ExpiryNotSupportedForDirectory
            expectStatus(() -> fs.getFileClient("d").scheduleDeletion(
                new FileScheduleDeletionOptions(Duration.ofSeconds(60), FileExpirationOffset.NOW)),
                400, "set expiry on existing directory");

            fs.delete();
        });
    }

    private static void expectStatus(Probe.Body action, int expected, String label) {
        expectAnyStatus(action, new int[]{expected}, label);
    }

    private static void expectAnyStatus(Probe.Body action, int[] expected, String label) {
        try {
            action.run();
            Probe.check(false, label + ": expected HTTP " + Arrays.toString(expected) + ", succeeded");
        } catch (HttpResponseException e) {
            int code = e.getResponse() == null ? -1 : e.getResponse().getStatusCode();
            boolean ok = false;
            for (int c : expected) if (c == code) ok = true;
            Probe.check(ok, label + ": expected HTTP " + Arrays.toString(expected) + ", got " + code + " (" + e.getMessage() + ")");
        } catch (Exception e) {
            throw new IllegalStateException(label + ": unexpected exception " + e, e);
        }
    }
}
