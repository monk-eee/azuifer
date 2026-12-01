using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.Storage;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Files.Shares;
using Azure.Storage.Files.Shares.Models;
using Azure.Storage.Queues;
using Azure.Storage.Queues.Models;
using Azure.Storage.Sas;

// v0.2.0 checks: container encryption scopes and customer-provided keys (ADR-0064) and user
// delegation SAS on Queue and FileREST (ADR-0066). The SDK sends CPK and bearer tokens only
// over HTTPS, so this starts its own `--tls-generate --oauth basic` server and accepts its
// generated development certificate. The .NET Table SDK has no user delegation API.
static class V020Probes
{
    const string Account = "devstoreaccount1";
    const string Key = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
    const string Oid = "11111111-2222-3333-4444-555555555555";
    const string Tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";

    sealed class UnsignedJwt : TokenCredential
    {
        static string B64(string json) => Convert.ToBase64String(Encoding.UTF8.GetBytes(json)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        public override AccessToken GetToken(TokenRequestContext context, CancellationToken token)
        {
            var now = DateTimeOffset.UtcNow;
            var claims = JsonSerializer.Serialize(new Dictionary<string, object>
            {
                ["iss"] = $"https://sts.windows.net/{Tid}/",
                ["aud"] = "https://storage.azure.com",
                ["iat"] = now.ToUnixTimeSeconds(),
                ["nbf"] = now.AddMinutes(-1).ToUnixTimeSeconds(),
                ["exp"] = now.AddHours(1).ToUnixTimeSeconds(),
                ["oid"] = Oid,
                ["tid"] = Tid,
            });
            return new AccessToken($"{B64("{\"alg\":\"none\",\"typ\":\"JWT\"}")}.{B64(claims)}.", now.AddHours(1));
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext context, CancellationToken token) => new(GetToken(context, token));
    }

    static T Trust<T>(T options) where T : ClientOptions
    {
        options.Transport = new Azure.Core.Pipeline.HttpClientTransport(new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
        });
        return options;
    }

    static string FindBinary()
    {
        var exe = OperatingSystem.IsWindows() ? "azuifer.exe" : "azuifer";
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "target", "debug", exe);
            if (File.Exists(candidate)) return candidate;
        }
        throw new FileNotFoundException("build target/debug/azuifer first");
    }

    static (Process Server, Dictionary<string, string> Urls) Start()
    {
        var info = new ProcessStartInfo(Environment.GetEnvironmentVariable("AZUIFER_BINARY") ?? FindBinary())
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in new[] { "serve", "--port", "0", "--admin-port", "0", "--in-memory", "--skip-api-version-check", "--tls-generate", "--oauth", "basic", "--shutdown-on-stdin-eof" })
            info.ArgumentList.Add(arg);
        var server = Process.Start(info)!;
        server.ErrorDataReceived += (_, _) => { };
        server.BeginErrorReadLine();
        var urls = new Dictionary<string, string>();
        string? line;
        while ((line = server.StandardOutput.ReadLine()) != null)
        {
            var parts = line.Trim().Split('=', 2);
            if (parts.Length == 2 && parts[0].EndsWith("_url")) urls[parts[0][..^4]] = parts[1];
            if (parts[0] == "admin_url") break;
        }
        Task.Run(() => { while (server.StandardOutput.ReadLine() != null) { } });
        return (server, urls);
    }

    static async Task<string> Code(Func<Task> action, int status)
    {
        try { await action(); }
        catch (RequestFailedException e) when (e.Status == status) { return e.ErrorCode ?? ""; }
        throw new Exception($"expected HTTP {status}");
    }

    static CustomerProvidedKey NewKey() => new(RandomNumberGenerator.GetBytes(32));

    public static async Task RunAsync(string sfx, Func<string, Func<Task>, Task> step, Action<bool, string> check)
    {
        var (server, urls) = Start();
        try
        {
            var shared = new StorageSharedKeyCredential(Account, Key);
            var blobs = new BlobServiceClient(new Uri($"{urls["blob"]}/{Account}"), shared, Trust(new BlobClientOptions()));

            await step("v020(ADR-0064): container default scope, deny override, and inheritance", async () =>
            {
                var container = blobs.GetBlobContainerClient("scoped" + sfx);
                await container.CreateAsync(encryptionScopeOptions: new BlobContainerEncryptionScopeOptions { DefaultEncryptionScope = "scopea", PreventEncryptionScopeOverride = true });
                var props = (await container.GetPropertiesAsync()).Value;
                check(props.DefaultEncryptionScope == "scopea" && props.PreventEncryptionScopeOverride == true, "container properties");
                BlobContainerItem? listed = null;
                await foreach (var item in blobs.GetBlobContainersAsync(prefix: container.Name)) listed = item;
                check(listed?.Properties.DefaultEncryptionScope == "scopea" && listed.Properties.PreventEncryptionScopeOverride == true, "list containers");

                var blob = container.GetBlobClient("inherits.txt");
                await blob.UploadAsync(BinaryData.FromString("scoped"));
                var blobProps = (await blob.GetPropertiesAsync()).Value;
                check(blobProps.EncryptionScope == "scopea" && blobProps.IsServerEncrypted, "inherited scope");

                var override_ = new BlobServiceClient(new Uri($"{urls["blob"]}/{Account}"), shared, Trust(new BlobClientOptions { EncryptionScope = "scopeb" }));
                var rejected = await Code(() => override_.GetBlobContainerClient(container.Name).GetBlobClient("other.txt").UploadAsync(BinaryData.FromString("x")), 403);
                check(rejected == "RequestForbiddenByContainerEncryptionPolicy", rejected);
                await container.DeleteAsync();
            });

            await step("v020(ADR-0064): customer-provided key round trip and refusals", async () =>
            {
                var container = blobs.GetBlobContainerClient("cpk" + sfx);
                await container.CreateAsync();
                var key = NewKey();
                BlobClient With(CustomerProvidedKey? cpk) => new(new Uri($"{urls["blob"]}/{Account}/{container.Name}/secret.txt"), shared,
                    Trust(new BlobClientOptions { CustomerProvidedKey = cpk }));
                var keyed = With(key);
                await keyed.UploadAsync(BinaryData.FromString("keyed bytes"));
                var props = (await keyed.GetPropertiesAsync()).Value;
                check(props.EncryptionKeySha256 == key.EncryptionKeyHash && props.IsServerEncrypted, "CPK properties");
                check((await keyed.DownloadContentAsync()).Value.Content.ToString() == "keyed bytes", "CPK bytes");
                await keyed.SetMetadataAsync(new Dictionary<string, string> { ["owner"] = "sdk" });
                check((await keyed.GetPropertiesAsync()).Value.Metadata["owner"] == "sdk", "CPK metadata");
                var missing = await Code(async () => await With(null).DownloadContentAsync(), 409);
                check(missing == "BlobUsesCustomerSpecifiedEncryption", missing);
                var wrong = await Code(async () => await With(NewKey()).DownloadContentAsync(), 409);
                check(wrong == "BlobCustomerSpecifiedEncryptionMismatch", wrong);
                await container.DeleteAsync();
            });

            await step("v020(ADR-0066): queue user delegation SAS signed with a delegation key", async () =>
            {
                var service = new QueueServiceClient(new Uri($"{urls["queue"]}/{Account}"), new UnsignedJwt(), Trust(new QueueClientOptions()));
                var queue = service.GetQueueClient("deleg" + sfx);
                await queue.CreateAsync();
                await queue.SendMessageAsync("seed message");
                var startsOn = DateTimeOffset.UtcNow.AddMinutes(-1);
                var delegation = (await service.GetUserDelegationKeyAsync(new QueueGetUserDelegationKeyOptions(DateTimeOffset.UtcNow.AddHours(2)) { StartsOn = startsOn })).Value;
                check(delegation.SignedObjectId == Oid && delegation.SignedService == "q", "key identity");

                QueueClient Sas(QueueSasPermissions permissions)
                {
                    var sas = new QueueSasBuilder(permissions, DateTimeOffset.UtcNow.AddHours(1)) { QueueName = queue.Name, StartsOn = startsOn };
                    var query = sas.ToSasQueryParameters(delegation, Account).ToString();
                    return new QueueClient(new Uri($"{urls["queue"]}/{Account}/{queue.Name}?{query}"), Trust(new QueueClientOptions()));
                }

                var reader = Sas(QueueSasPermissions.Read);
                check((await reader.PeekMessagesAsync(5)).Value.Single().MessageText == "seed message", "peek with SAS");
                var denied = await Code(async () => await reader.SendMessageAsync("not allowed"), 403);
                check(denied == "AuthorizationPermissionMismatch", denied);
                await Sas(QueueSasPermissions.Add).SendMessageAsync("added by sas");
                check((await queue.PeekMessagesAsync(5)).Value.Length == 2, "message added with SAS");
                await queue.DeleteAsync();
            });

            await step("v020(ADR-0066): file user delegation SAS signed with a delegation key", async () =>
            {
                var options = Trust(new ShareClientOptions { ShareTokenIntent = ShareTokenIntent.Backup });
                var service = new ShareServiceClient(new Uri($"{urls["file"]}/{Account}"), new UnsignedJwt(), options);
                var share = service.GetShareClient("deleg" + sfx);
                await share.CreateAsync();
                var file = share.GetRootDirectoryClient().GetFileClient("a.txt");
                var data = Encoding.UTF8.GetBytes("delegated file");
                await file.CreateAsync(data.Length);
                await file.UploadAsync(new MemoryStream(data));
                var startsOn = DateTimeOffset.UtcNow.AddMinutes(-1);
                var delegation = (await service.GetUserDelegationKeyAsync(new ShareGetUserDelegationKeyOptions(DateTimeOffset.UtcNow.AddHours(2)) { StartsOn = startsOn })).Value;
                check(delegation.SignedObjectId == Oid && delegation.SignedService == "f", "key identity");
                var sas = new ShareSasBuilder(ShareFileSasPermissions.Read, DateTimeOffset.UtcNow.AddHours(1)) { ShareName = share.Name, FilePath = "a.txt", StartsOn = startsOn };
                var query = sas.ToSasQueryParameters(delegation, Account).ToString();
                var reader = new ShareFileClient(new Uri($"{urls["file"]}/{Account}/{share.Name}/a.txt?{query}"), Trust(new ShareClientOptions()));
                var bytes = new MemoryStream();
                await (await reader.DownloadAsync()).Value.Content.CopyToAsync(bytes);
                check(bytes.ToArray().SequenceEqual(data), "file bytes with SAS");
                var denied = await Code(async () => await reader.DeleteAsync(), 403);
                check(denied == "AuthorizationPermissionMismatch", denied);
                await share.DeleteAsync();
            });
        }
        finally
        {
            server.StandardInput.Close();
            if (!server.WaitForExit(10000)) server.Kill();
        }
    }
}
