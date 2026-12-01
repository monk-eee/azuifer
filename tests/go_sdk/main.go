// Runs the Go Azure Storage SDKs against Azuifer. Start the server with
// --services blob,queue,table,file,dfs --hns-accounts devstoreaccount1.
// Use an IP address as the host: the Go SDKs read any other host name as host-style
// and misread the account in a path-style URL as the container.
package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/data/aztables"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/lease"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/sas"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake"
	dlfile "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/file"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/filesystem"
	dlservice "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/service"
	azfilefile "github.com/Azure/azure-sdk-for-go/sdk/storage/azfile/file"
	filesas "github.com/Azure/azure-sdk-for-go/sdk/storage/azfile/sas"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azfile/service"
	sharepkg "github.com/Azure/azure-sdk-for-go/sdk/storage/azfile/share"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azqueue"
)

const account = "devstoreaccount1"

var failures = 0
var only string

func step(name string, fn func() error) {
	if only != "" && !strings.HasPrefix(name, only) {
		return
	}
	if err := fn(); err != nil {
		failures++
		msg := strings.Join(strings.Fields(err.Error()), " ")
		if len(msg) > 400 {
			msg = msg[:400]
		}
		fmt.Println("FAIL " + name + ": " + msg)
		return
	}
	fmt.Println("PASS " + name)
}

func check(ok bool, what string) error {
	if !ok {
		return fmt.Errorf("check failed: %s", what)
	}
	return nil
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func crc64Nvme(data []byte) uint64 {
	crc := ^uint64(0)
	for _, b := range data {
		crc ^= uint64(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0x9A6C9329AC4BC9B5
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

func main() {
	if len(os.Args) > 1 {
		only = os.Args[1]
	}
	host := os.Getenv("AZUIFER_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	key := envOr("AZUIFER_ACCOUNT_KEY", "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==")
	ctx := context.Background()
	sfx := fmt.Sprintf("%x", random(4))

	// ---- Blob
	cred, err := azblob.NewSharedKeyCredential(account, key)
	if err != nil {
		panic(err)
	}
	bc, err := azblob.NewClientWithSharedKeyCredential(fmt.Sprintf("http://%s:10000/%s", host, account), cred, nil)
	if err != nil {
		panic(err)
	}
	container := "go" + sfx
	step("blob: create container with metadata", func() error {
		_, err := bc.CreateContainer(ctx, container, &azblob.CreateContainerOptions{Metadata: map[string]*string{"k": to.Ptr("v")}})
		return err
	})
	step("blob: upload, download and ranged download", func() error {
		data := random(5000)
		if _, err := bc.UploadBuffer(ctx, container, "small.bin", data, nil); err != nil {
			return err
		}
		buf := make([]byte, len(data))
		if _, err := bc.DownloadBuffer(ctx, container, "small.bin", buf, nil); err != nil {
			return err
		}
		if err := check(bytes.Equal(buf, data), "bytes"); err != nil {
			return err
		}
		part := make([]byte, 200)
		if _, err := bc.DownloadBuffer(ctx, container, "small.bin", part, &azblob.DownloadBufferOptions{Range: blob.HTTPRange{Offset: 100, Count: 200}}); err != nil {
			return err
		}
		return check(bytes.Equal(part, data[100:300]), "range")
	})
	step("blob: parallel chunked upload 20 MiB", func() error {
		data := random(20 * 1024 * 1024)
		if _, err := bc.UploadBuffer(ctx, container, "big.bin", data, &azblob.UploadBufferOptions{BlockSize: 4 * 1024 * 1024, Concurrency: 4}); err != nil {
			return err
		}
		buf := make([]byte, len(data))
		if _, err := bc.DownloadBuffer(ctx, container, "big.bin", buf, &azblob.DownloadBufferOptions{BlockSize: 4 * 1024 * 1024, Concurrency: 4}); err != nil {
			return err
		}
		return check(bytes.Equal(buf, data), "bytes")
	})
	step("blob: list flat and hierarchical", func() error {
		if _, err := bc.UploadBuffer(ctx, container, "dir/a.txt", []byte("a"), nil); err != nil {
			return err
		}
		pager := bc.NewListBlobsFlatPager(container, nil)
		found := false
		for pager.More() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, item := range page.Segment.BlobItems {
				if *item.Name == "dir/a.txt" {
					found = true
				}
			}
		}
		if err := check(found, "flat"); err != nil {
			return err
		}
		cc := bc.ServiceClient().NewContainerClient(container)
		hp := cc.NewListBlobsHierarchyPager("/", nil)
		prefix := false
		for hp.More() {
			page, err := hp.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, p := range page.Segment.BlobPrefixes {
				if *p.Name == "dir/" {
					prefix = true
				}
			}
		}
		return check(prefix, "hierarchy")
	})
	step("blob: metadata, headers, snapshot, lease, tags", func() error {
		b := bc.ServiceClient().NewContainerClient(container).NewBlockBlobClient("small.bin")
		if _, err := b.SetMetadata(ctx, map[string]*string{"x": to.Ptr("1")}, nil); err != nil {
			return err
		}
		if _, err := b.SetHTTPHeaders(ctx, blob.HTTPHeaders{BlobContentType: to.Ptr("text/x-test")}, nil); err != nil {
			return err
		}
		props, err := b.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(*props.ContentType == "text/x-test" && len(props.Metadata) == 1, "props"); err != nil {
			return err
		}
		if _, err := b.CreateSnapshot(ctx, nil); err != nil {
			return err
		}
		lc, err := lease.NewBlobClient(b, nil)
		if err != nil {
			return err
		}
		if _, err := lc.AcquireLease(ctx, 30, nil); err != nil {
			return err
		}
		if _, err := lc.RenewLease(ctx, nil); err != nil {
			return err
		}
		if _, err := lc.ReleaseLease(ctx, nil); err != nil {
			return err
		}
		if _, err := b.SetTags(ctx, map[string]string{"color": "blue"}, nil); err != nil {
			return err
		}
		tags, err := b.GetTags(ctx, nil)
		if err != nil {
			return err
		}
		return check(len(tags.BlobTagSet) == 1, "tags")
	})
	step("blob: SAS and server-side copy", func() error {
		b := bc.ServiceClient().NewContainerClient(container).NewBlockBlobClient("small.bin")
		url, err := b.GetSASURL(sas.BlobPermissions{Read: true}, time.Now().Add(time.Hour), nil)
		if err != nil {
			return err
		}
		dst := bc.ServiceClient().NewContainerClient(container).NewBlockBlobClient("copy.bin")
		if _, err := dst.StartCopyFromURL(ctx, url, nil); err != nil {
			return err
		}
		props, err := dst.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		return check(*props.ContentLength == 5000, "copy length")
	})
	step("blob: From-URL source MD5 and sealed append copy (ADR-0036)", func() error {
		cc := bc.ServiceClient().NewContainerClient(container)
		srcBytes := []byte("checksum-verified-block")
		src := cc.NewBlockBlobClient("src-url.bin")
		if _, err := src.Upload(ctx, streaming.NopCloser(bytes.NewReader(srcBytes)), nil); err != nil {
			return err
		}
		srcSas, err := src.GetSASURL(sas.BlobPermissions{Read: true}, time.Now().Add(time.Hour), nil)
		if err != nil {
			return err
		}
		dst := cc.NewBlockBlobClient("dst-url.bin")
		blockID := base64.StdEncoding.EncodeToString([]byte("blk00001"))
		goodMd5 := md5.Sum(srcBytes)
		badMd5 := md5.Sum([]byte("wrong-bytes"))
		if _, err := dst.StageBlockFromURL(ctx, blockID, srcSas, &blockblob.StageBlockFromURLOptions{
			Range:                   blob.HTTPRange{Offset: 0, Count: int64(len(srcBytes))},
			SourceContentValidation: blob.SourceContentValidationTypeMD5(badMd5[:]),
		}); err == nil {
			return fmt.Errorf("expected Md5Mismatch")
		} else {
			var respErr *azcore.ResponseError
			if !errors.As(err, &respErr) || respErr.StatusCode != 400 || respErr.ErrorCode != "Md5Mismatch" {
				return fmt.Errorf("unexpected error on bad MD5: %w", err)
			}
		}
		if _, err := dst.StageBlockFromURL(ctx, blockID, srcSas, &blockblob.StageBlockFromURLOptions{
			Range:                   blob.HTTPRange{Offset: 0, Count: int64(len(srcBytes))},
			SourceContentValidation: blob.SourceContentValidationTypeMD5(goodMd5[:]),
		}); err != nil {
			return err
		}
		if _, err := dst.CommitBlockList(ctx, []string{blockID}, nil); err != nil {
			return err
		}
		got := make([]byte, len(srcBytes))
		if _, err := dst.DownloadBuffer(ctx, got, nil); err != nil {
			return err
		}
		if err := check(bytes.Equal(got, srcBytes), "staged bytes"); err != nil {
			return err
		}

		srcAppend := cc.NewAppendBlobClient("src-append.log")
		if _, err := srcAppend.Create(ctx, nil); err != nil {
			return err
		}
		if _, err := srcAppend.AppendBlock(ctx, streaming.NopCloser(bytes.NewReader([]byte("sealed-log"))), nil); err != nil {
			return err
		}
		appendSas, err := srcAppend.GetSASURL(sas.BlobPermissions{Read: true}, time.Now().Add(time.Hour), nil)
		if err != nil {
			return err
		}
		dstAppend := cc.NewAppendBlobClient("dst-sealed.log")
		if _, err := dstAppend.StartCopyFromURL(ctx, appendSas, &blob.StartCopyFromURLOptions{SealBlob: to.Ptr(true)}); err != nil {
			return err
		}
		props, err := dstAppend.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(props.IsSealed != nil && *props.IsSealed, "destination sealed"); err != nil {
			return err
		}
		if _, err := dstAppend.AppendBlock(ctx, streaming.NopCloser(bytes.NewReader([]byte("more"))), nil); err == nil {
			return fmt.Errorf("expected BlobIsSealed")
		} else {
			var respErr *azcore.ResponseError
			if !errors.As(err, &respErr) || respErr.StatusCode != 409 || respErr.ErrorCode != "BlobIsSealed" {
				return fmt.Errorf("unexpected error on sealed append: %w", err)
			}
		}
		return nil
	})
	step("blob: per-version WORM immutability policy and legal hold (ADR-0039)", func() error {
		cc := bc.ServiceClient().NewContainerClient(container)
		bb := cc.NewBlockBlobClient("worm-ver.txt")
		v1Res, err := bb.Upload(ctx, streaming.NopCloser(bytes.NewReader([]byte("v1"))), nil)
		if err != nil {
			return err
		}
		if err := check(v1Res.VersionID != nil && *v1Res.VersionID != "", "v1 versionID"); err != nil {
			return err
		}
		if _, err := bb.Upload(ctx, streaming.NopCloser(bytes.NewReader([]byte("v2"))), nil); err != nil {
			return err
		}
		v1, err := bb.WithVersionID(*v1Res.VersionID)
		if err != nil {
			return err
		}
		until := time.Now().UTC().Add(time.Hour)
		if _, err := v1.SetImmutabilityPolicy(ctx, until, &blob.SetImmutabilityPolicyOptions{
			Mode: to.Ptr(blob.ImmutabilityPolicySettingUnlocked),
		}); err != nil {
			return err
		}
		if _, err := v1.SetLegalHold(ctx, true, nil); err != nil {
			return err
		}
		props, err := v1.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(props.ImmutabilityPolicyMode != nil && *props.ImmutabilityPolicyMode == blob.ImmutabilityPolicyModeUnlocked && props.ImmutabilityPolicyExpiresOn != nil && props.LegalHold != nil && *props.LegalHold, "v1 WORM props"); err != nil {
			return err
		}
		v2Props, err := bb.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(v2Props.LegalHold == nil || !*v2Props.LegalHold, "v2 unaffected"); err != nil {
			return err
		}
		if _, err := v1.Delete(ctx, nil); err == nil {
			return fmt.Errorf("expected WORM refusal")
		} else {
			var respErr *azcore.ResponseError
			if !errors.As(err, &respErr) || respErr.StatusCode != 409 {
				return fmt.Errorf("unexpected error on WORM delete: %w", err)
			}
		}
		if _, err := v1.DeleteImmutabilityPolicy(ctx, nil); err != nil {
			return err
		}
		if _, err := v1.Delete(ctx, nil); err == nil {
			return fmt.Errorf("expected legal hold refusal")
		} else {
			var respErr *azcore.ResponseError
			if !errors.As(err, &respErr) || respErr.StatusCode != 409 || respErr.ErrorCode != "BlobImmutableDueToLegalHold" {
				return fmt.Errorf("unexpected error on legal hold delete: %w", err)
			}
		}
		if _, err := v1.SetLegalHold(ctx, false, nil); err != nil {
			return err
		}
		_, err = v1.Delete(ctx, nil)
		return err
	})
	step("blob: delete container", func() error {
		_, err := bc.DeleteContainer(ctx, container, nil)
		return err
	})

	// ---- Queue
	step("queue: lifecycle", func() error {
		qkey, err := azqueue.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		qs, err := azqueue.NewServiceClientWithSharedKeyCredential(fmt.Sprintf("http://%s:10001/%s", host, account), qkey, nil)
		if err != nil {
			return err
		}
		q := qs.NewQueueClient("goq" + sfx)
		if _, err := q.Create(ctx, nil); err != nil {
			return err
		}
		if _, err := q.EnqueueMessage(ctx, "one", nil); err != nil {
			return err
		}
		if _, err := q.EnqueueMessage(ctx, "two", nil); err != nil {
			return err
		}
		peek, err := q.PeekMessages(ctx, &azqueue.PeekMessagesOptions{NumberOfMessages: to.Ptr(int32(2))})
		if err != nil {
			return err
		}
		if err := check(len(peek.Messages) == 2, "peek"); err != nil {
			return err
		}
		got, err := q.DequeueMessage(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(len(got.Messages) == 1 && *got.Messages[0].MessageText == "one", "dequeue"); err != nil {
			return err
		}
		id, initial := *got.Messages[0].MessageID, *got.Messages[0].PopReceipt
		updated, err := q.UpdateMessage(ctx, id, initial, "uno", &azqueue.UpdateMessageOptions{VisibilityTimeout: to.Ptr(int32(60))})
		if err != nil {
			return err
		}
		if err := check(updated.PopReceipt != nil && *updated.PopReceipt != initial, "update rotates the receipt"); err != nil {
			return err
		}
		if _, err := q.DeleteMessage(ctx, id, initial, nil); err == nil {
			return fmt.Errorf("stale receipt deleted a message")
		} else {
			var response *azcore.ResponseError
			if !errors.As(err, &response) || response.StatusCode != 404 || response.ErrorCode != "MessageNotFound" {
				return fmt.Errorf("stale receipt: %w", err)
			}
		}
		hidden, err := q.PeekMessages(ctx, &azqueue.PeekMessagesOptions{NumberOfMessages: to.Ptr(int32(2))})
		if err != nil {
			return err
		}
		if err := check(len(hidden.Messages) == 1 && *hidden.Messages[0].MessageText == "two", "updated message is hidden"); err != nil {
			return err
		}
		visible, err := q.UpdateMessage(ctx, id, *updated.PopReceipt, "uno", &azqueue.UpdateMessageOptions{VisibilityTimeout: to.Ptr(int32(0))})
		if err != nil {
			return err
		}
		peek, err = q.PeekMessages(ctx, &azqueue.PeekMessagesOptions{NumberOfMessages: to.Ptr(int32(2))})
		if err != nil {
			return err
		}
		found := false
		for _, message := range peek.Messages {
			found = found || (*message.MessageID == id && *message.MessageText == "uno")
		}
		if err := check(found && visible.PopReceipt != nil, "updated message becomes visible"); err != nil {
			return err
		}
		if _, err := q.DeleteMessage(ctx, id, *visible.PopReceipt, nil); err != nil {
			return err
		}
		_, err = q.Delete(ctx, nil)
		return err
	})

	// ---- Table
	step("table: crud, query, transaction", func() error {
		tcred, err := aztables.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		ts, err := aztables.NewServiceClientWithSharedKey(fmt.Sprintf("http://%s:10002/%s", host, account), tcred, nil)
		if err != nil {
			return err
		}
		name := "got" + sfx
		if _, err := ts.CreateTable(ctx, name, nil); err != nil {
			return err
		}
		tc := ts.NewClient(name)
		entity := []byte(`{"PartitionKey":"p","RowKey":"r1","n":1,"s":"alpha"}`)
		if _, err := tc.AddEntity(ctx, entity, nil); err != nil {
			return err
		}
		resp, err := tc.GetEntity(ctx, "p", "r1", nil)
		if err != nil {
			return err
		}
		if err := check(strings.Contains(string(resp.Value), "alpha"), "get"); err != nil {
			return err
		}
		filter := "PartitionKey eq 'p'"
		pager := tc.NewListEntitiesPager(&aztables.ListEntitiesOptions{Filter: &filter})
		count := 0
		for pager.More() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				return err
			}
			count += len(page.Entities)
		}
		if err := check(count == 1, "query"); err != nil {
			return err
		}
		actions := []aztables.TransactionAction{
			{ActionType: aztables.TransactionTypeAdd, Entity: []byte(`{"PartitionKey":"b","RowKey":"1","v":1}`)},
			{ActionType: aztables.TransactionTypeAdd, Entity: []byte(`{"PartitionKey":"b","RowKey":"2","v":2}`)},
		}
		if _, err := tc.SubmitTransaction(ctx, actions, nil); err != nil {
			return err
		}
		_, err = ts.DeleteTable(ctx, name, nil)
		return err
	})

	// ---- Files
	step("files: share, directory, file", func() error {
		fkey, err := service.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		fs, err := service.NewClientWithSharedKeyCredential(fmt.Sprintf("http://%s:10004/%s", host, account), fkey, nil)
		if err != nil {
			return err
		}
		share := fs.NewShareClient("gos" + sfx)
		if _, err := share.Create(ctx, nil); err != nil {
			return err
		}
		dir := share.NewDirectoryClient("d1")
		if _, err := dir.Create(ctx, nil); err != nil {
			return err
		}
		f := dir.NewFileClient("f.bin")
		data := random(300000)
		if _, err := f.Create(ctx, int64(len(data)), nil); err != nil {
			return err
		}
		if err := f.UploadBuffer(ctx, data, nil); err != nil {
			return err
		}
		buf := make([]byte, len(data))
		if _, err := f.DownloadBuffer(ctx, buf, nil); err != nil {
			return err
		}
		if err := check(bytes.Equal(buf, data), "bytes"); err != nil {
			return err
		}
		// ADR-0037: Put Range From URL source CRC64 mismatch vs match.
		srcData := []byte("files-range-from-url")
		srcFile := dir.NewFileClient("src-range.bin")
		if _, err := srcFile.Create(ctx, int64(len(srcData)), nil); err != nil {
			return err
		}
		if err := srcFile.UploadBuffer(ctx, srcData, nil); err != nil {
			return err
		}
		srcSas, err := srcFile.GetSASURL(filesas.FilePermissions{Read: true}, time.Now().Add(time.Hour), nil)
		if err != nil {
			return err
		}
		dstFile := dir.NewFileClient("dst-range.bin")
		if _, err := dstFile.Create(ctx, int64(len(srcData)), nil); err != nil {
			return err
		}
		badCrc := crc64Nvme([]byte("wrong-range-bytes!!!"))
		goodCrc := crc64Nvme(srcData)
		if _, err := dstFile.UploadRangeFromURL(ctx, srcSas, 0, 0, int64(len(srcData)), &azfilefile.UploadRangeFromURLOptions{
			SourceContentValidation: azfilefile.SourceContentValidationTypeCRC64(badCrc),
		}); err == nil {
			return fmt.Errorf("expected Crc64Mismatch")
		} else {
			var respErr *azcore.ResponseError
			if !errors.As(err, &respErr) || respErr.StatusCode != 400 || respErr.ErrorCode != "Crc64Mismatch" {
				return fmt.Errorf("unexpected error on bad CRC64: %w", err)
			}
		}
		zeroed := make([]byte, len(srcData))
		if _, err := dstFile.DownloadBuffer(ctx, zeroed, nil); err != nil {
			return err
		}
		if err := check(bytes.Equal(zeroed, make([]byte, len(srcData))), "mismatched CRC64 left destination zeroed"); err != nil {
			return err
		}
		if _, err := dstFile.UploadRangeFromURL(ctx, srcSas, 0, 0, int64(len(srcData)), &azfilefile.UploadRangeFromURLOptions{
			SourceContentValidation: azfilefile.SourceContentValidationTypeCRC64(goodCrc),
		}); err != nil {
			return err
		}
		copied := make([]byte, len(srcData))
		if _, err := dstFile.DownloadBuffer(ctx, copied, nil); err != nil {
			return err
		}
		if err := check(bytes.Equal(copied, srcData), "matched CRC64 copied range bytes"); err != nil {
			return err
		}
		_, err = share.Delete(ctx, nil)
		return err
	})

	step("files: NFS share, hard link, symbolic link", func() error {
		fkey, err := service.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		fs, err := service.NewClientWithSharedKeyCredential(fmt.Sprintf("http://%s:10004/%s", host, account), fkey, nil)
		if err != nil {
			return err
		}
		nfs := fs.NewShareClient("gon" + sfx)
		if _, err := nfs.Create(ctx, &sharepkg.CreateOptions{EnabledProtocols: to.Ptr("NFS")}); err != nil {
			return err
		}
		root := nfs.NewRootDirectoryClient()
		target := root.NewFileClient("target.bin")
		data := random(5000)
		if _, err := target.Create(ctx, int64(len(data)), nil); err != nil {
			return err
		}
		if err := target.UploadBuffer(ctx, data, nil); err != nil {
			return err
		}
		hard := root.NewFileClient("hard.bin")
		if _, err := hard.CreateHardLink(ctx, "target.bin", nil); err != nil {
			return err
		}
		buf := make([]byte, len(data))
		if _, err := hard.DownloadBuffer(ctx, buf, nil); err != nil {
			return err
		}
		if err := check(bytes.Equal(buf, data), "hard link shares the bytes"); err != nil {
			return err
		}
		sym := root.NewFileClient("sym.bin")
		if _, err := sym.CreateSymbolicLink(ctx, "target.bin", nil); err != nil {
			return err
		}
		got, err := sym.GetSymbolicLink(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(got.LinkText != nil && *got.LinkText == "target.bin", "link text"); err != nil {
			return err
		}
		_, err = nfs.Delete(ctx, nil)
		return err
	})

	// ---- DFS
	step("dfs: filesystem, directory, file, rename", func() error {
		dcred, err := azdatalake.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		ds, err := dlservice.NewClientWithSharedKeyCredential(fmt.Sprintf("http://%s:%s/%s", host, envOr("AZUIFER_DFS_PORT", "10003"), account), dcred, nil)
		if err != nil {
			return err
		}
		name := "gof" + sfx
		fsc := ds.NewFileSystemClient(name)
		if _, err := fsc.Create(ctx, nil); err != nil {
			return err
		}
		dir := fsc.NewDirectoryClient("dir1")
		if _, err := dir.Create(ctx, nil); err != nil {
			return err
		}
		f := fsc.NewFileClient("dir1/hello.txt")
		if _, err := f.Create(ctx, nil); err != nil {
			return err
		}
		if err := f.UploadBuffer(ctx, []byte("hello dfs"), nil); err != nil {
			return err
		}
		resp, err := f.DownloadStream(ctx, nil)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(resp.Body)
		if err := check(string(body) == "hello dfs", "read "+string(body)); err != nil {
			return err
		}
		if _, err := f.Rename(ctx, "dir1/renamed.txt", nil); err != nil {
			return err
		}
		pager := fsc.NewListPathsPager(true, &filesystem.ListPathsOptions{})
		names := []string{}
		for pager.More() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, p := range page.Paths {
				names = append(names, *p.Name)
			}
		}
		if err := check(strings.Contains(strings.Join(names, ","), "dir1/renamed.txt"), strings.Join(names, ",")); err != nil {
			return err
		}
		// ADR-0035: Set Path Expiry, HEAD ExpiresOn, List Paths FILETIME fields, and NeverExpire.
		renamed := fsc.NewFileClient("dir1/renamed.txt")
		if _, err := renamed.SetExpiry(ctx, dlfile.SetExpiryValues{
			ExpiryType: dlfile.SetExpiryTypeRelativeToNow,
			ExpiresOn:  "60000",
		}, nil); err != nil {
			return err
		}
		props, err := renamed.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(props.ExpiresOn != nil, "HEAD reports ExpiresOn"); err != nil {
			return err
		}
		var sawExpiry, sawCreated bool
		expPager := fsc.NewListPathsPager(true, &filesystem.ListPathsOptions{Prefix: to.Ptr("dir1")})
		for expPager.More() {
			page, err := expPager.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, p := range page.Paths {
				if p.Name != nil && *p.Name == "dir1/renamed.txt" {
					sawCreated = p.CreationTime != nil && *p.CreationTime != ""
					sawExpiry = p.ExpiryTime != nil && *p.ExpiryTime != ""
				}
			}
		}
		if err := check(sawCreated && sawExpiry, "List Paths reports creationTime and expiryTime"); err != nil {
			return err
		}
		if _, err := renamed.SetExpiry(ctx, dlfile.SetExpiryValues{ExpiryType: dlfile.SetExpiryTypeNeverExpire}, nil); err != nil {
			return err
		}
		cleared, err := renamed.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(cleared.ExpiresOn == nil, "NeverExpire clears ExpiresOn"); err != nil {
			return err
		}
		_, err = fsc.Delete(ctx, nil)
		return err
	})

	step("dfs: create with an expiry", func() error {
		dcred, err := azdatalake.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		ds, err := dlservice.NewClientWithSharedKeyCredential(fmt.Sprintf("http://%s:%s/%s", host, envOr("AZUIFER_DFS_PORT", "10003"), account), dcred, nil)
		if err != nil {
			return err
		}
		fsc := ds.NewFileSystemClient("goe" + sfx)
		if _, err := fsc.Create(ctx, nil); err != nil {
			return err
		}
		f := fsc.NewFileClient("ttl.txt")
		opts := &dlfile.CreateOptions{Expiry: dlfile.CreateExpiryValues{ExpiryType: dlfile.CreateExpiryTypeRelativeToNow, ExpiresOn: "4000"}}
		if _, err := f.Create(ctx, opts); err != nil {
			return err
		}
		if err := f.UploadBuffer(ctx, []byte("short lived"), nil); err != nil {
			return err
		}
		if _, err := f.GetProperties(ctx, nil); err != nil {
			return fmt.Errorf("present before the deadline: %w", err)
		}
		time.Sleep(5 * time.Second)
		if _, err := f.GetProperties(ctx, nil); err == nil {
			return fmt.Errorf("the file outlived its deadline")
		}
		_, err = fsc.Delete(ctx, nil)
		return err
	})

	runADRProbes(ctx, host, sfx, key, bc)
	runV020Probes(ctx, sfx, key)

	if failures == 0 {
		fmt.Println("ALL PASSED")
	} else {
		fmt.Printf("%d FAILED\n", failures)
		os.Exit(1)
	}
}
