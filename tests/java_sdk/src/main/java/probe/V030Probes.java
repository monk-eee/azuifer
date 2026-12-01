package probe;

import com.azure.core.http.HttpClient;
import com.azure.core.http.netty.NettyAsyncHttpClientBuilder;
import com.azure.data.tables.TableClientBuilder;
import com.azure.storage.blob.BlobClientBuilder;
import com.azure.storage.blob.BlobServiceClientBuilder;
import com.azure.storage.blob.models.BlobRetentionPolicy;
import com.azure.storage.blob.models.BlobServiceProperties;
import com.azure.storage.blob.models.CopyStatusType;
import com.azure.storage.common.StorageSharedKeyCredential;
import com.azure.storage.common.sas.AccountSasPermission;
import com.azure.storage.common.sas.AccountSasResourceType;
import com.azure.storage.common.sas.AccountSasService;
import com.azure.storage.common.sas.AccountSasSignatureValues;
import com.azure.storage.file.datalake.DataLakeFileSystemClientBuilder;
import com.azure.storage.file.datalake.DataLakePathClientBuilder;
import com.azure.storage.file.datalake.models.CustomerProvidedKey;
import com.azure.storage.file.datalake.models.DataLakeStorageException;
import com.azure.storage.file.datalake.options.FileSystemEncryptionScopeOptions;
import com.azure.storage.file.share.ShareFileClientBuilder;
import com.azure.storage.queue.QueueClientBuilder;
import io.netty.handler.ssl.SslContextBuilder;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import static probe.Probe.check;

final class V030Probes {
    private static String env(String name) { return System.getenv("V030_" + name); }

    static void run() throws Exception {
        var ssl = SslContextBuilder.forClient().trustManager(new File(env("CA"))).build();
        HttpClient http = new NettyAsyncHttpClientBuilder(reactor.netty.http.client.HttpClient.create()
            .secure(spec -> spec.sslContext(ssl))).build();
        var cred = new StorageSharedKeyCredential(env("ACCOUNT"), env("KEY"));
        byte[] data = Base64.getDecoder().decode(env("BYTES"));
        var blobs = new BlobServiceClientBuilder().endpoint(env("BLOB")).credential(cred).httpClient(http).buildClient();
        var vault = blobs.getBlobContainerClient("vault");
        var source = vault.getBlobClient("seed.bin");
        var done = vault.getBlobClient("done");
        var abort = vault.getBlobClient("abort");
        if ("completed".equals(env("PHASE"))) {
            check(done.getProperties().getCopyStatus() == CopyStatusType.SUCCESS, "copy did not complete");
            check(Arrays.equals(done.downloadContent().toBytes(), data), "copy bytes");
            var stopped = abort.getProperties();
            check(stopped.getCopyStatus() == CopyStatusType.ABORTED && stopped.getBlobSize() == 0, "aborted copy delivered");
            return;
        }
        String sas = blobs.generateAccountSas(new AccountSasSignatureValues(OffsetDateTime.now().plusHours(1),
            AccountSasPermission.parse("r"), AccountSasService.parse("bqtf"), AccountSasResourceType.parse("o")));
        var reader = new BlobClientBuilder().endpoint(source.getBlobUrl()).sasToken(sas).httpClient(http).buildClient();
        check(Arrays.equals(reader.downloadContent().toBytes(), data), "SAS fixture bytes");
        check(Boolean.TRUE.equals(vault.getProperties().isImmutableStorageWithVersioningEnabled()), "version-level WORM flag");
        check(!Boolean.TRUE.equals(blobs.getBlobContainerClient("lake").getProperties().isImmutableStorageWithVersioningEnabled()), "unexpected WORM flag");
        var queue = new QueueClientBuilder().endpoint(env("QUEUE")).queueName("jobs").sasToken(sas).httpClient(http).buildClient();
        check("fixture-job".equals(queue.peekMessage().getMessageText()), "queue fixture");
        var table = new TableClientBuilder().endpoint(env("TABLE")).tableName("Items")
            .sasToken(sas).httpClient(http).buildClient();
        check(Long.valueOf(5000000000L).equals(table.getEntity("p", "r").getProperty("Units")), "typed table fixture");
        var file = new ShareFileClientBuilder().endpoint(env("FILE")).shareName("docs")
            .resourcePath("nested/seed.bin").sasToken(sas).httpClient(http).buildFileClient();
        var fileBytes = new ByteArrayOutputStream();
        file.download(fileBytes);
        check(Arrays.equals(fileBytes.toByteArray(), data), "file fixture bytes");
        if ("restored".equals(env("PHASE"))) {
            check(!done.exists(), "reset retained the runtime copy");
            return;
        }
        check("initial".equals(env("PHASE")), "unexpected probe phase");
        blobs.setProperties(new BlobServiceProperties().setDeleteRetentionPolicy(new BlobRetentionPolicy().setEnabled(true).setDays(1)));
        var scoped = new DataLakeFileSystemClientBuilder().endpoint(env("DFS")).fileSystemName("scoped").credential(cred)
            .fileSystemEncryptionScopeOptions(new FileSystemEncryptionScopeOptions().setDefaultEncryptionScope("scopea"))
            .httpClient(http).buildClient();
        scoped.create();
        check("scopea".equals(scoped.getProperties().getEncryptionScope()), "filesystem scope");
        check("scopea".equals(scoped.createFile("inherits").getProperties().getEncryptionScope()), "inherited scope");

        var fs = new DataLakeFileSystemClientBuilder().endpoint(env("DFS")).fileSystemName("lake").credential(cred)
            .httpClient(http).buildClient();
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        var cpk = new CustomerProvidedKey(raw);
        var keyed = new DataLakePathClientBuilder().endpoint(env("DFS")).fileSystemName("lake").pathName("keyed")
            .customerProvidedKey(cpk).credential(cred).httpClient(http).buildFileClient();
        keyed.create();
        keyed.append(new ByteArrayInputStream(data), 0, data.length);
        keyed.flush(data.length, true);
        check(cpk.getKeySha256().equals(keyed.getProperties().getEncryptionKeySha256()), "CPK digest");
        var bytes = new ByteArrayOutputStream();
        keyed.read(bytes);
        check(Arrays.equals(bytes.toByteArray(), data), "CPK bytes");
        try {
            fs.getFileClient("keyed").read(new ByteArrayOutputStream());
            throw new IllegalStateException("Data Lake returned CPK bytes without the key");
        } catch (DataLakeStorageException e) {
            check(e.getStatusCode() == 409 && "BlobUsesCustomerSpecifiedEncryption".equals(e.getErrorCode()), "missing CPK refusal");
        }
        keyed.delete();
        var deleted = fs.listDeletedPaths().stream().filter(p -> "keyed".equals(p.getPath())).toList();
        check(deleted.size() == 1 && !deleted.get(0).getDeletionId().isEmpty(), "deleted path and ID");
        fs.undeletePath("keyed", deleted.get(0).getDeletionId());
        bytes.reset();
        keyed.read(bytes);
        check(Arrays.equals(bytes.toByteArray(), data), "restored CPK bytes");

        for (var target : List.of(done, abort)) {
            var copy = target.beginCopy(source.getBlobUrl(), Duration.ofMillis(100)).poll().getValue();
            var props = target.getProperties();
            check(props.getCopyStatus() == CopyStatusType.PENDING && copy.getCopyId().equals(props.getCopyId())
                && props.getBlobSize() == 0, "held copy");
            if (target == abort) target.abortCopyFromUrl(copy.getCopyId());
        }
    }
}
