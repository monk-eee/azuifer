package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake"
	dlfile "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/file"
	dlservice "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/service"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azfile/service"
)

// runADRProbes covers the behavior added by ADR-0041, ADR-0042, ADR-0046, ADR-0049 and
// ADR-0050 that the Go SDK can drive. The server must run with --fault-injection.
func runADRProbes(ctx context.Context, host, sfx, key string, bc *azblob.Client) {
	container := "gow" + sfx
	step("blob: ADR probes create container", func() error {
		_, err := bc.CreateContainer(ctx, container, nil)
		return err
	})
	cc := bc.ServiceClient().NewContainerClient(container)

	step("blob: creation-time immutability policy and legal hold (ADR-0041)", func() error {
		bb := cc.NewBlockBlobClient("worm-create.txt")
		if _, err := bb.Upload(ctx, streaming.NopCloser(bytes.NewReader([]byte("protected"))), &blockblob.UploadOptions{
			ImmutabilityPolicyMode:       to.Ptr(blob.ImmutabilityPolicySettingUnlocked),
			ImmutabilityPolicyExpiryTime: to.Ptr(time.Now().UTC().Add(time.Hour)),
			LegalHold:                    to.Ptr(true),
		}); err != nil {
			return err
		}
		props, err := bb.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(props.ImmutabilityPolicyMode != nil && *props.ImmutabilityPolicyMode == blob.ImmutabilityPolicyModeUnlocked && props.ImmutabilityPolicyExpiresOn != nil && props.LegalHold != nil && *props.LegalHold, "WORM props set by the upload itself"); err != nil {
			return err
		}
		refused := func(code string) error {
			_, err := bb.Delete(ctx, nil)
			var respErr *azcore.ResponseError
			if err == nil || !errors.As(err, &respErr) || respErr.StatusCode != 409 || (code == "" && !strings.HasPrefix(respErr.ErrorCode, "BlobImmutableDue")) || (code != "" && respErr.ErrorCode != code) {
				return fmt.Errorf("expected a 409 refusal %q, got %v", code, err)
			}
			return nil
		}
		if err := refused(""); err != nil {
			return err
		}
		if _, err := bb.SetLegalHold(ctx, false, nil); err != nil {
			return err
		}
		if err := refused("BlobImmutableDueToPolicy"); err != nil {
			return err
		}
		if _, err := bb.DeleteImmutabilityPolicy(ctx, nil); err != nil {
			return err
		}
		_, err = bb.Delete(ctx, nil)
		return err
	})

	step("blob: SDK retry policy recovers from one injected 503 (ADR-0042)", func() error {
		faults := fmt.Sprintf("http://%s:10005/_admin/faults", host)
		token := os.Getenv("AZUIFER_ADMIN_TOKEN")
		if token == "" {
			return errors.New("set AZUIFER_ADMIN_TOKEN for the admin probe")
		}
		admin := func(method string, body io.Reader) (*http.Response, error) {
			req, err := http.NewRequestWithContext(ctx, method, faults, body)
			if err != nil {
				return nil, err
			}
			req.Header.Set("Authorization", "Bearer "+token)
			if body != nil {
				req.Header.Set("Content-Type", "application/json")
			}
			return http.DefaultClient.Do(req)
		}
		defer func() {
			if resp, err := admin(http.MethodDelete, nil); err == nil {
				resp.Body.Close()
			}
		}()
		rule := fmt.Sprintf(`{"service":"blob","method":"PUT","path_prefix":"/%s/%s/fault-retry.txt","remaining":1,"status":503,"error_code":"ServerBusy","retry_after_secs":0}`, account, container)
		created, err := admin(http.MethodPost, strings.NewReader(rule))
		if err != nil {
			return err
		}
		created.Body.Close()
		if err := check(created.StatusCode == 201, fmt.Sprintf("fault rule accepted %d", created.StatusCode)); err != nil {
			return err
		}
		bb := cc.NewBlockBlobClient("fault-retry.txt")
		if _, err := bb.Upload(ctx, streaming.NopCloser(bytes.NewReader([]byte("after retry"))), nil); err != nil {
			return fmt.Errorf("the retry policy did not recover: %w", err)
		}
		dl, err := bb.DownloadStream(ctx, nil)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(dl.Body)
		if err := check(string(body) == "after retry", "uploaded after the retry"); err != nil {
			return err
		}
		left, err := admin(http.MethodGet, nil)
		if err != nil {
			return err
		}
		defer left.Body.Close()
		text, _ := io.ReadAll(left.Body)
		return check(strings.Contains(strings.ReplaceAll(string(text), " ", ""), `"rules":[]`), "the single-use rule expired: "+string(text))
	})

	step("blob: ADR probes delete container", func() error {
		_, err := bc.DeleteContainer(ctx, container, nil)
		return err
	})

	step("table: RowKey order is UTF-16 code units (ADR-0049)", func() error {
		tcred, err := aztables.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		ts, err := aztables.NewServiceClientWithSharedKey(fmt.Sprintf("http://%s:10002/%s", host, account), tcred, nil)
		if err != nil {
			return err
		}
		name := "gou" + sfx
		if _, err := ts.CreateTable(ctx, name, nil); err != nil {
			return err
		}
		tc := ts.NewClient(name)
		for _, rowKey := range []string{"\uE000", "\U0001F600", "a"} {
			entity, err := json.Marshal(map[string]string{"PartitionKey": "u", "RowKey": rowKey})
			if err != nil {
				return err
			}
			if _, err := tc.AddEntity(ctx, entity, nil); err != nil {
				return err
			}
		}
		var keys []string
		pager := tc.NewListEntitiesPager(nil)
		for pager.More() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, raw := range page.Entities {
				var e struct{ RowKey string }
				if err := json.Unmarshal(raw, &e); err != nil {
					return err
				}
				keys = append(keys, e.RowKey)
			}
		}
		want := []string{"a", "\U0001F600", "\uE000"}
		if err := check(fmt.Sprintf("%q", keys) == fmt.Sprintf("%q", want), fmt.Sprintf("got %q", keys)); err != nil {
			return err
		}
		_, err = ts.DeleteTable(ctx, name, nil)
		return err
	})

	step("files: names with U+FFFE and U+FFFF list back decoded (ADR-0046)", func() error {
		fkey, err := service.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		fs, err := service.NewClientWithSharedKeyCredential(fmt.Sprintf("http://%s:10004/%s", host, account), fkey, nil)
		if err != nil {
			return err
		}
		share := fs.NewShareClient("gox" + sfx)
		if _, err := share.Create(ctx, nil); err != nil {
			return err
		}
		root := share.NewRootDirectoryClient()
		names := []string{"a\uFFFEb.txt", "c\uFFFFd.txt", "plain.txt"}
		for _, n := range names {
			if _, err := root.NewFileClient(n).Create(ctx, 1, nil); err != nil {
				return fmt.Errorf("create %q: %w", n, err)
			}
		}
		listed := map[string]bool{}
		pager := root.NewListFilesAndDirectoriesPager(nil)
		for pager.More() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, f := range page.Segment.Files {
				listed[*f.Name] = true
			}
		}
		for _, n := range names {
			if err := check(listed[n], fmt.Sprintf("missing %q in %v", n, listed)); err != nil {
				return err
			}
		}
		_, err = share.Delete(ctx, nil)
		return err
	})

	step("dfs: single-request append with flush=true reads back at once (ADR-0050)", func() error {
		dcred, err := azdatalake.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		ds, err := dlservice.NewClientWithSharedKeyCredential(fmt.Sprintf("http://%s:%s/%s", host, envOr("AZUIFER_DFS_PORT", "10003"), account), dcred, nil)
		if err != nil {
			return err
		}
		fsc := ds.NewFileSystemClient("gof2" + sfx)
		if _, err := fsc.Create(ctx, nil); err != nil {
			return err
		}
		f := fsc.NewFileClient("flushed.txt")
		if _, err := f.Create(ctx, nil); err != nil {
			return err
		}
		if _, err := f.AppendData(ctx, 0, streaming.NopCloser(strings.NewReader("one request")), &dlfile.AppendDataOptions{Flush: to.Ptr(true)}); err != nil {
			return err
		}
		props, err := f.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(props.ContentLength != nil && *props.ContentLength == 11, "length after a flushing append"); err != nil {
			return err
		}
		resp, err := f.DownloadStream(ctx, nil)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(resp.Body)
		if err := check(string(body) == "one request", "DFS bytes "+string(body)); err != nil {
			return err
		}
		viaBlob, err := bc.DownloadStream(ctx, "gof2"+sfx, "flushed.txt", nil)
		if err != nil {
			return err
		}
		blobBody, _ := io.ReadAll(viaBlob.Body)
		if err := check(string(blobBody) == "one request", "Blob bytes "+string(blobBody)); err != nil {
			return err
		}
		_, err = fsc.Delete(ctx, nil)
		return err
	})

	runParityProbes(ctx, host, sfx, key, bc)
}
