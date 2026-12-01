package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/data/aztables"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	blobservice "github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/service"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake"
	dlfile "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/file"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/filesystem"
	dlservice "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/service"
	azfile "github.com/Azure/azure-sdk-for-go/sdk/storage/azfile/file"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azqueue"
)

func sdkValue[T any](value T, err error) T {
	if err != nil {
		panic(err)
	}
	return value
}

func TestV030(t *testing.T) {
	phase := os.Getenv("V030_PHASE")
	if phase == "" {
		t.Skip("run with tests/sdk_v030/run.py")
	}
	ctx := t.Context()
	env := func(key string) string { return os.Getenv("V030_" + key) }
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(sdkValue(os.ReadFile(env("CA")))) {
		t.Fatal("invalid Azuifer certificate")
	}
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	defer httpClient.CloseIdleConnections()
	options := azcore.ClientOptions{Transport: httpClient}
	key := env("KEY")
	data := sdkValue(base64.StdEncoding.DecodeString(env("BYTES")))
	blobs := sdkValue(azblob.NewClientWithSharedKeyCredential(env("BLOB"),
		sdkValue(azblob.NewSharedKeyCredential(account, key)), &azblob.ClientOptions{ClientOptions: options}))
	vault := blobs.ServiceClient().NewContainerClient("vault")
	source, done, abort := vault.NewBlobClient("seed.bin"), vault.NewBlobClient("done"), vault.NewBlobClient("abort")
	read := func(body io.ReadCloser) []byte {
		defer body.Close()
		return sdkValue(io.ReadAll(body))
	}
	if phase == "completed" {
		p := sdkValue(done.GetProperties(ctx, nil))
		if p.CopyStatus == nil || *p.CopyStatus != blob.CopyStatusTypeSuccess ||
			!bytes.Equal(read(sdkValue(done.DownloadStream(ctx, nil)).Body), data) {
			t.Fatal("completed copy status or bytes")
		}
		p = sdkValue(abort.GetProperties(ctx, nil))
		if p.CopyStatus == nil || *p.CopyStatus != blob.CopyStatusTypeAborted || *p.ContentLength != 0 {
			t.Fatal("aborted copy delivered")
		}
		return
	}
	signed := sdkValue((aztables.AccountSASSignatureValues{
		ExpiryTime: time.Now().Add(time.Hour), Permissions: "r", Services: "bqtf", ResourceTypes: "o",
	}).Sign(sdkValue(aztables.NewSharedKeyCredential(account, key))))
	sas := "?" + signed.Encode()
	reader := sdkValue(blob.NewClientWithNoCredential(source.URL()+sas, &blob.ClientOptions{ClientOptions: options}))
	if !bytes.Equal(read(sdkValue(reader.DownloadStream(ctx, nil)).Body), data) {
		t.Fatal("SAS fixture bytes")
	}
	if flag := sdkValue(vault.GetProperties(ctx, nil)).IsImmutableStorageWithVersioningEnabled; flag == nil || !*flag {
		t.Fatal("missing version-level WORM flag")
	}
	if flag := sdkValue(blobs.ServiceClient().NewContainerClient("lake").GetProperties(ctx, nil)).IsImmutableStorageWithVersioningEnabled; flag != nil && *flag {
		t.Fatal("unexpected WORM flag on plain container")
	}
	qs := sdkValue(azqueue.NewServiceClientWithNoCredential(env("QUEUE")+sas, &azqueue.ClientOptions{ClientOptions: options}))
	msgs := sdkValue(qs.NewQueueClient("jobs").PeekMessages(ctx, nil)).Messages
	if len(msgs) != 1 || *msgs[0].MessageText != "fixture-job" {
		t.Fatal("queue fixture")
	}
	ts := sdkValue(aztables.NewServiceClientWithNoCredential(env("TABLE")+sas, &aztables.ClientOptions{ClientOptions: options}))
	row := sdkValue(ts.NewClient("Items").GetEntity(ctx, "p", "r", nil))
	var entity aztables.EDMEntity
	if err := json.Unmarshal(row.Value, &entity); err != nil || entity.Properties["Units"] != aztables.EDMInt64(5000000000) {
		t.Fatalf("typed table fixture: %v", err)
	}
	file := sdkValue(azfile.NewClientWithNoCredential(env("FILE")+"/docs/nested/seed.bin"+sas, &azfile.ClientOptions{ClientOptions: options}))
	if !bytes.Equal(read(sdkValue(file.DownloadStream(ctx, nil)).Body), data) {
		t.Fatal("file fixture bytes")
	}
	if phase == "restored" {
		_, err := done.GetProperties(ctx, nil)
		if err := requireCode(err, 404, "BlobNotFound"); err != nil {
			t.Fatal(err)
		}
		return
	}
	if phase != "initial" {
		t.Fatalf("unexpected phase %s", phase)
	}
	sdkValue(blobs.ServiceClient().SetProperties(ctx, &blobservice.SetPropertiesOptions{
		DeleteRetentionPolicy: &blobservice.RetentionPolicy{Enabled: to.Ptr(true), Days: to.Ptr(int32(1))},
	}))
	dfs := sdkValue(dlservice.NewClientWithSharedKeyCredential(env("DFS"), sdkValue(azdatalake.NewSharedKeyCredential(account, key)),
		&dlservice.ClientOptions{ClientOptions: options}))
	scoped := dfs.NewFileSystemClient("scoped")
	sdkValue(scoped.Create(ctx, &filesystem.CreateOptions{CPKScopeInfo: &filesystem.CPKScopeInfo{DefaultEncryptionScope: to.Ptr("scopea")}}))
	inherits := scoped.NewFileClient("inherits")
	sdkValue(inherits.Create(ctx, nil))
	def := sdkValue(scoped.GetProperties(ctx, nil)).DefaultEncryptionScope
	scope := sdkValue(inherits.GetProperties(ctx, nil)).EncryptionScope
	if def == nil || *def != "scopea" || scope == nil || *scope != "scopea" {
		t.Fatal("filesystem and inherited encryption scopes")
	}
	fs := dfs.NewFileSystemClient("lake")
	path := fs.NewFileClient("keyed")
	raw := make([]byte, 32)
	sdkValue(rand.Read(raw))
	hash := sha256.Sum256(raw)
	cpk := &dlfile.CPKInfo{EncryptionKey: to.Ptr(base64.StdEncoding.EncodeToString(raw)),
		EncryptionKeySHA256: to.Ptr(base64.StdEncoding.EncodeToString(hash[:])), EncryptionAlgorithm: to.Ptr(dlfile.EncryptionAlgorithmTypeAES256)}
	sdkValue(path.Create(ctx, &dlfile.CreateOptions{CPKInfo: cpk}))
	sdkValue(path.AppendData(ctx, 0, streaming.NopCloser(bytes.NewReader(data)), &dlfile.AppendDataOptions{CPKInfo: cpk}))
	sdkValue(path.FlushData(ctx, int64(len(data)), &dlfile.FlushDataOptions{CPKInfo: cpk}))
	digest := sdkValue(path.GetProperties(ctx, &dlfile.GetPropertiesOptions{CPKInfo: cpk})).EncryptionKeySHA256
	if digest == nil || *digest != *cpk.EncryptionKeySHA256 ||
		!bytes.Equal(read(sdkValue(path.DownloadStream(ctx, &dlfile.DownloadStreamOptions{CPKInfo: cpk})).Body), data) {
		t.Fatal("CPK digest or bytes")
	}
	_, err := path.DownloadStream(ctx, nil)
	// azdatalake maps Blob error names in responses to their Path equivalents.
	if err := requireCode(err, 409, "PathUsesCustomerSpecifiedEncryption"); err != nil {
		t.Fatal(err)
	}
	sdkValue(path.Delete(ctx, nil))
	// azdatalake v1.7.1 has a list-deleted pager but no public path-restore operation.
	page := sdkValue(fs.NewListDeletedPathsPager(nil).NextPage(ctx))
	items := page.Segment.PathItems
	if len(items) != 1 || *items[0].Name != "keyed" || items[0].DeletionID == nil || *items[0].DeletionID == "" {
		t.Fatal("deleted path or deletion ID")
	}
	for _, target := range []*blob.Client{done, abort} {
		copy := sdkValue(target.StartCopyFromURL(ctx, source.URL(), nil))
		p := sdkValue(target.GetProperties(ctx, nil))
		if p.CopyStatus == nil || *p.CopyStatus != blob.CopyStatusTypePending || *p.ContentLength != 0 ||
			p.CopyID == nil || copy.CopyID == nil || *p.CopyID != *copy.CopyID {
			t.Fatal("held copy status or ID")
		}
		if target == abort {
			sdkValue(target.AbortCopyFromURL(ctx, *copy.CopyID, nil))
		}
	}
}
