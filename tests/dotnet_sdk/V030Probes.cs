using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Azure;
using Azure.Core;
using Azure.Core.Pipeline;
using Azure.Data.Tables;
using Azure.Storage;
using Azure.Storage.Blobs;
using Azure.Storage.Blobs.Models;
using Azure.Storage.Files.DataLake;
using Azure.Storage.Files.DataLake.Models;
using Azure.Storage.Files.Shares;
using Azure.Storage.Queues;
using Azure.Storage.Sas;
using CopyStatus = Azure.Storage.Blobs.Models.CopyStatus;

static class V030Probes
{
    static string Env(string key) => Environment.GetEnvironmentVariable($"V030_{key}")
        ?? throw new InvalidOperationException($"missing V030_{key}");

    static void Check(bool ok, string message)
    {
        if (!ok) throw new InvalidOperationException(message);
    }

    public static async Task RunAsync()
    {
        using var ca = X509Certificate2.CreateFromPem(File.ReadAllText(Env("CA")));
        using var http = new HttpClient(new HttpClientHandler
        {
            UseProxy = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
                cert != null && (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == 0
                && cert.RawData.AsSpan().SequenceEqual(ca.RawData),
        });
        var transport = new HttpClientTransport(http);
        var account = Env("ACCOUNT");
        var key = Env("KEY");
        var cred = new StorageSharedKeyCredential(account, key);
        var data = Convert.FromBase64String(Env("BYTES"));
        var blobs = new BlobServiceClient(new Uri(Env("BLOB")), cred, new BlobClientOptions { Transport = transport });
        var vault = blobs.GetBlobContainerClient("vault");
        var source = vault.GetBlobClient("seed.bin");
        var done = vault.GetBlobClient("done");
        var abort = vault.GetBlobClient("abort");
        if (Env("PHASE") == "completed")
        {
            Check((await done.GetPropertiesAsync()).Value.CopyStatus == CopyStatus.Success, "copy did not complete");
            Check((await done.DownloadContentAsync()).Value.Content.ToArray().SequenceEqual(data), "copy bytes");
            var stopped = (await abort.GetPropertiesAsync()).Value;
            Check(stopped.CopyStatus == CopyStatus.Aborted && stopped.ContentLength == 0, "aborted copy delivered");
            return;
        }
        var signed = new AccountSasBuilder { Services = AccountSasServices.All, ResourceTypes = AccountSasResourceTypes.Object,
            ExpiresOn = DateTimeOffset.UtcNow.AddHours(1) };
        signed.SetPermissions(AccountSasPermissions.Read);
        var sas = new AzureSasCredential(signed.ToSasQueryParameters(cred).ToString());
        var reader = new BlobClient(source.Uri, sas, new BlobClientOptions { Transport = transport });
        Check((await reader.DownloadContentAsync()).Value.Content.ToArray().SequenceEqual(data), "SAS fixture bytes");
        Check((await vault.GetPropertiesAsync()).Value.HasImmutableStorageWithVersioning == true, "version-level WORM flag");
        Check((await blobs.GetBlobContainerClient("lake").GetPropertiesAsync()).Value.HasImmutableStorageWithVersioning != true, "unexpected WORM flag");
        var queue = new QueueClient(new Uri($"{Env("QUEUE")}/jobs"), sas, new QueueClientOptions { Transport = transport });
        Check((await queue.PeekMessagesAsync(2)).Value.Single().MessageText == "fixture-job", "queue fixture");
        var table = new TableClient(new Uri($"{Env("TABLE")}/Items"), sas,
            new TableClientOptions { Transport = transport });
        Check((await table.GetEntityAsync<TableEntity>("p", "r")).Value.GetInt64("Units") == 5000000000L, "typed entity");
        var file = new ShareFileClient(new Uri($"{Env("FILE")}/docs/nested/seed.bin"), sas,
            new ShareClientOptions { Transport = transport });
        using var bytes = new MemoryStream();
        using (var stream = (await file.DownloadAsync()).Value.Content) await stream.CopyToAsync(bytes);
        Check(bytes.ToArray().SequenceEqual(data), "file fixture bytes");
        if (Env("PHASE") == "restored")
        {
            Check(!(await done.ExistsAsync()).Value, "reset retained the runtime copy");
            return;
        }
        Check(Env("PHASE") == "initial", "unexpected probe phase");
        var properties = (await blobs.GetPropertiesAsync()).Value;
        properties.DeleteRetentionPolicy = new BlobRetentionPolicy { Enabled = true, Days = 1 };
        await blobs.SetPropertiesAsync(properties);
        var dfs = new DataLakeServiceClient(new Uri(Env("DFS")), cred, new DataLakeClientOptions { Transport = transport });
        var scoped = dfs.GetFileSystemClient("scoped");
        await scoped.CreateAsync(new DataLakeFileSystemCreateOptions {
            EncryptionScopeOptions = new DataLakeFileSystemEncryptionScopeOptions { DefaultEncryptionScope = "scopea" }
        });
        Check((await scoped.GetPropertiesAsync()).Value.DefaultEncryptionScope == "scopea", "filesystem scope");
        var inherits = (await scoped.CreateFileAsync("inherits")).Value;
        Check((await inherits.GetPropertiesAsync()).Value.EncryptionScope == "scopea", "inherited scope");

        var cpk = new DataLakeCustomerProvidedKey(RandomNumberGenerator.GetBytes(32));
        var fs = dfs.GetFileSystemClient("lake");
        var keyed = new DataLakeFileClient(fs.GetFileClient("keyed").Uri, cred,
            new DataLakeClientOptions { Transport = transport, CustomerProvidedKey = cpk });
        await keyed.CreateAsync();
        await keyed.AppendAsync(new MemoryStream(data), 0);
        await keyed.FlushAsync(data.Length);
        Check((await keyed.GetPropertiesAsync()).Value.EncryptionKeySha256 == cpk.EncryptionKeyHash, "CPK digest");
        Check((await keyed.ReadContentAsync()).Value.Content.ToArray().SequenceEqual(data), "CPK bytes");
        try
        {
            await fs.GetFileClient("keyed").ReadContentAsync();
            throw new InvalidOperationException("CPK read without key succeeded");
        }
        catch (RequestFailedException e) when (e.Status == 409 && e.ErrorCode == "BlobUsesCustomerSpecifiedEncryption") { }
        await keyed.DeleteAsync();
        var deleted = new List<PathDeletedItem>();
        await foreach (var item in fs.GetDeletedPathsAsync()) if (item.Path == "keyed") deleted.Add(item);
        var id = deleted.Single().DeletionId;
        Check(!string.IsNullOrEmpty(id), "missing deletion ID");
        await fs.UndeletePathAsync("keyed", id);
        Check((await keyed.ReadContentAsync()).Value.Content.ToArray().SequenceEqual(data), "restored CPK bytes");

        foreach (var target in new[] { done, abort })
        {
            var copy = await target.StartCopyFromUriAsync(source.Uri);
            var props = (await target.GetPropertiesAsync()).Value;
            Check(props.CopyStatus == CopyStatus.Pending && props.CopyId == copy.Id && props.ContentLength == 0, "held copy");
            if (target == abort) await abort.AbortCopyFromUriAsync(copy.Id);
        }
    }
}
