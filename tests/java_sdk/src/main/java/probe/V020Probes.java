package probe;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.util.BinaryData;
import com.azure.storage.blob.BlobClient;
import com.azure.storage.blob.BlobClientBuilder;
import com.azure.storage.blob.BlobContainerClient;
import com.azure.storage.blob.BlobServiceClient;
import com.azure.storage.blob.BlobServiceClientBuilder;
import com.azure.storage.blob.models.BlobContainerEncryptionScope;
import com.azure.storage.blob.models.BlobContainerItem;
import com.azure.storage.blob.models.BlobProperties;
import com.azure.storage.blob.models.BlobStorageException;
import com.azure.storage.blob.models.CustomerProvidedKey;
import com.azure.storage.blob.models.ListBlobContainersOptions;
import com.azure.storage.common.StorageSharedKeyCredential;
import com.azure.storage.queue.QueueClient;
import com.azure.storage.queue.QueueClientBuilder;
import com.azure.storage.queue.QueueServiceClient;
import com.azure.storage.queue.QueueServiceClientBuilder;
import com.azure.storage.queue.models.QueueStorageException;
import com.azure.storage.queue.models.UserDelegationKey;
import com.azure.storage.queue.sas.QueueSasPermission;
import com.azure.storage.queue.sas.QueueServiceSasSignatureValues;
import reactor.core.publisher.Mono;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.OffsetDateTime;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/**
 * v0.2.0 checks: container encryption scopes and customer-provided keys (ADR-0064) and Queue user
 * delegation SAS (ADR-0066). The SDKs send CPK headers and bearer tokens only over HTTPS, so this
 * starts its own `--tls-generate --oauth basic` server and trusts its generated development
 * certificate. The Java Share client cannot address a path-style endpoint on an ephemeral port
 * (see Probe.java), and the Java Table SDK has no user delegation API, so those delegation paths
 * are covered by the other SDK probes.
 */
final class V020Probes {
    private static final String OID = "11111111-2222-3333-4444-555555555555";
    private static final String TID = "72f988bf-86f1-41af-91ab-2d7cd011db47";

    private V020Probes() {}

    private static String b64url(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static final TokenCredential BEARER = request -> {
        long now = System.currentTimeMillis() / 1000;
        String claims = "{\"iss\":\"https://sts.windows.net/" + TID + "/\",\"aud\":\"https://storage.azure.com\","
            + "\"iat\":" + now + ",\"nbf\":" + (now - 60) + ",\"exp\":" + (now + 3600)
            + ",\"oid\":\"" + OID + "\",\"tid\":\"" + TID + "\"}";
        String token = b64url("{\"alg\":\"none\",\"typ\":\"JWT\"}") + "." + b64url(claims) + ".";
        return Mono.just(new AccessToken(token, OffsetDateTime.now().plusHours(1)));
    };

    private static com.azure.core.http.HttpClient trustingClient() throws Exception {
        io.netty.handler.ssl.SslContext ssl = io.netty.handler.ssl.SslContextBuilder.forClient()
            .trustManager(io.netty.handler.ssl.util.InsecureTrustManagerFactory.INSTANCE).build();
        reactor.netty.http.client.HttpClient netty = reactor.netty.http.client.HttpClient.create()
            .secure(spec -> spec.sslContext(ssl));
        return new com.azure.core.http.netty.NettyAsyncHttpClientBuilder(netty).build();
    }

    private static String binary() {
        String override = System.getenv("AZUIFER_BINARY");
        if (override != null && !override.isEmpty()) return override;
        String exe = System.getProperty("os.name").toLowerCase().contains("win") ? "azuifer.exe" : "azuifer";
        for (File dir = new File("").getAbsoluteFile(); dir != null; dir = dir.getParentFile()) {
            File candidate = new File(dir, "target/debug/" + exe);
            if (candidate.isFile()) return candidate.getPath();
        }
        throw new IllegalStateException("build target/debug/azuifer first");
    }

    private static CustomerProvidedKey newKey() {
        byte[] raw = new byte[32];
        new SecureRandom().nextBytes(raw);
        return new CustomerProvidedKey(Base64.getEncoder().encodeToString(raw));
    }

    private static void expectBlob(int status, String code, Runnable action) {
        try {
            action.run();
        } catch (BlobStorageException e) {
            Probe.check(e.getStatusCode() == status && code.equals(e.getErrorCode().toString()),
                "expected " + status + " " + code + " but got " + e.getStatusCode() + " " + e.getErrorCode());
            return;
        }
        throw new IllegalStateException("expected " + status + " " + code);
    }

    static void run(String account, String key, String sfx) throws Exception {
        ProcessBuilder builder = new ProcessBuilder(binary(), "serve", "--port", "0", "--admin-port", "0", "--in-memory",
            "--skip-api-version-check", "--tls-generate", "--oauth", "basic", "--shutdown-on-stdin-eof");
        builder.redirectError(ProcessBuilder.Redirect.DISCARD);
        Process server = builder.start();
        Map<String, String> urls = new HashMap<>();
        BufferedReader out = new BufferedReader(new InputStreamReader(server.getInputStream(), StandardCharsets.UTF_8));
        for (String line = out.readLine(); line != null; line = out.readLine()) {
            String[] parts = line.trim().split("=", 2);
            if (parts.length == 2 && parts[0].endsWith("_url")) urls.put(parts[0].substring(0, parts[0].length() - 4), parts[1]);
            if (parts[0].equals("admin_url")) break;
        }
        Thread drain = new Thread(() -> { try { while (out.readLine() != null) { } } catch (Exception ignored) { } });
        drain.setDaemon(true);
        drain.start();
        try {
            com.azure.core.http.HttpClient http = trustingClient();
            StorageSharedKeyCredential shared = new StorageSharedKeyCredential(account, key);
            String blobUrl = urls.get("blob") + "/" + account;

            Probe.step("v020(ADR-0064): container default scope, deny override, and inheritance", () -> {
                String name = "scoped" + sfx;
                BlobContainerClient container = new BlobServiceClientBuilder().endpoint(blobUrl).credential(shared).httpClient(http)
                    .blobContainerEncryptionScope(new BlobContainerEncryptionScope()
                        .setDefaultEncryptionScope("scopea").setEncryptionScopeOverridePrevented(true))
                    .buildClient().getBlobContainerClient(name);
                container.create();
                Probe.check("scopea".equals(container.getProperties().getDefaultEncryptionScope())
                    && Boolean.TRUE.equals(container.getProperties().isEncryptionScopeOverridePrevented()), "container properties");
                BlobServiceClient service = new BlobServiceClientBuilder().endpoint(blobUrl).credential(shared).httpClient(http).buildClient();
                BlobContainerItem listed = null;
                for (BlobContainerItem item : service.listBlobContainers(new ListBlobContainersOptions().setPrefix(name), null)) listed = item;
                Probe.check(listed != null && "scopea".equals(listed.getProperties().getDefaultEncryptionScope())
                    && Boolean.TRUE.equals(listed.getProperties().isEncryptionScopeOverridePrevented()), "list containers");

                BlobClient inherited = container.getBlobClient("inherits.txt");
                inherited.upload(BinaryData.fromString("scoped"));
                BlobProperties props = inherited.getProperties();
                Probe.check("scopea".equals(props.getEncryptionScope()) && Boolean.TRUE.equals(props.isServerEncrypted()), "inherited scope");

                BlobClient other = new BlobClientBuilder().endpoint(blobUrl).containerName(name).blobName("other.txt")
                    .credential(shared).httpClient(http).encryptionScope("scopeb").buildClient();
                expectBlob(403, "RequestForbiddenByContainerEncryptionPolicy", () -> other.upload(BinaryData.fromString("x")));
                container.delete();
            });

            Probe.step("v020(ADR-0064): customer-provided key round trip and refusals", () -> {
                String name = "cpk" + sfx;
                BlobContainerClient container = new BlobServiceClientBuilder().endpoint(blobUrl).credential(shared).httpClient(http)
                    .buildClient().getBlobContainerClient(name);
                container.create();
                CustomerProvidedKey cpk = newKey();
                java.util.function.Function<CustomerProvidedKey, BlobClient> with = k -> {
                    BlobClientBuilder b = new BlobClientBuilder().endpoint(blobUrl).containerName(name).blobName("secret.txt")
                        .credential(shared).httpClient(http);
                    return (k == null ? b : b.customerProvidedKey(k)).buildClient();
                };
                BlobClient keyed = with.apply(cpk);
                keyed.upload(BinaryData.fromString("keyed bytes"));
                BlobProperties props = keyed.getProperties();
                Probe.check(props.getEncryptionKeySha256() != null && Boolean.TRUE.equals(props.isServerEncrypted()), "CPK properties");
                Probe.check("keyed bytes".equals(keyed.downloadContent().toString()), "CPK bytes");
                keyed.setMetadata(Map.of("owner", "sdk"));
                Probe.check("sdk".equals(keyed.getProperties().getMetadata().get("owner")), "CPK metadata");
                expectBlob(409, "BlobUsesCustomerSpecifiedEncryption", () -> with.apply(null).downloadContent());
                expectBlob(409, "BlobCustomerSpecifiedEncryptionMismatch", () -> with.apply(newKey()).downloadContent());
                container.delete();
            });

            Probe.step("v020(ADR-0066): queue user delegation SAS signed with a delegation key", () -> {
                String queueUrl = urls.get("queue") + "/" + account;
                QueueServiceClient service = new QueueServiceClientBuilder().endpoint(queueUrl).credential(BEARER).httpClient(http).buildClient();
                String name = "deleg" + sfx;
                QueueClient queue = service.getQueueClient(name);
                queue.create();
                queue.sendMessage("seed message");
                OffsetDateTime start = OffsetDateTime.now().minusMinutes(1);
                UserDelegationKey delegation = service.getUserDelegationKey(start, OffsetDateTime.now().plusHours(2));
                Probe.check(OID.equals(delegation.getSignedObjectId()) && "q".equals(delegation.getSignedService()), "key identity");

                java.util.function.Function<QueueSasPermission, QueueClient> sas = permission -> {
                    QueueServiceSasSignatureValues values = new QueueServiceSasSignatureValues(OffsetDateTime.now().plusHours(1), permission)
                        .setStartTime(start);
                    String token = queue.generateUserDelegationSas(values, delegation);
                    return new QueueClientBuilder().endpoint(queueUrl).queueName(name).sasToken(token).httpClient(http).buildClient();
                };
                QueueClient reader = sas.apply(new QueueSasPermission().setReadPermission(true));
                Probe.check("seed message".equals(reader.peekMessage().getMessageText()), "peek with SAS");
                try {
                    reader.sendMessage("not allowed");
                    throw new IllegalStateException("a read-only SAS must not add messages");
                } catch (QueueStorageException e) {
                    Probe.check(e.getStatusCode() == 403 && "AuthorizationPermissionMismatch".equals(e.getErrorCode().toString()),
                        e.getStatusCode() + " " + e.getErrorCode());
                }
                sas.apply(new QueueSasPermission().setAddPermission(true)).sendMessage("added by sas");
                int count = 0;
                for (var ignored : queue.peekMessages(5, null, null)) count++;
                Probe.check(count == 2, "message added with SAS");
                queue.delete();
            });
        } finally {
            server.getOutputStream().close();
            server.waitFor();
        }
    }
}
