package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/sas"
	blobservice "github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/service"
	dlfile "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/file"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/filesystem"
	dlservice "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/service"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azfile/service"
)

func runParitySasAndDfsProbes(ctx context.Context, host, sfx, key string, bcred *azblob.SharedKeyCredential, bc *azblob.Client, dsvc *dlservice.Client) {
	// ADR-0055: AllowPermanentDelete + native Go BlobDeleteType=Permanent on soft-deleted snapshot
	step("parity(ADR-0055): AllowPermanentDelete & native BlobDeleteType=Permanent", func() error {
		acctQps, err := sas.AccountSignatureValues{
			Protocol:      sas.ProtocolHTTPSandHTTP,
			ExpiryTime:    time.Now().UTC().Add(10 * time.Minute),
			Permissions:   (&sas.AccountPermissions{Read: true, Write: true}).String(),
			ResourceTypes: (&sas.AccountResourceTypes{Service: true}).String(),
		}.SignWithSharedKey(bcred)
		if err != nil {
			return err
		}
		propsURL := fmt.Sprintf("http://%s:10000/%s?restype=service&comp=properties&%s", host, account, acctQps.Encode())
		defer func() {
			_, _ = bc.ServiceClient().SetProperties(ctx, &blobservice.SetPropertiesOptions{
				DeleteRetentionPolicy: &blobservice.RetentionPolicy{Enabled: to.Ptr(false)},
			})
		}()

		enableXML := "<StorageServiceProperties><DeleteRetentionPolicy><Enabled>true</Enabled><Days>7</Days><AllowPermanentDelete>true</AllowPermanentDelete></DeleteRetentionPolicy></StorageServiceProperties>"
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, propsURL, strings.NewReader(enableXML))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/xml")
		putRes, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		putRes.Body.Close()
		if err := check(putRes.StatusCode == 202, fmt.Sprintf("set AllowPermanentDelete status=%d", putRes.StatusCode)); err != nil {
			return err
		}

		cName := "gop55-" + sfx
		if _, err := bc.CreateContainer(ctx, cName, nil); err != nil {
			return err
		}
		bb := bc.ServiceClient().NewContainerClient(cName).NewBlockBlobClient("perm.txt")
		if _, err := bb.UploadBuffer(ctx, []byte("soft-then-hard"), nil); err != nil {
			return err
		}
		snapRes, err := bb.CreateSnapshot(ctx, nil)
		if err != nil {
			return err
		}
		snap := *snapRes.Snapshot
		snapTime, err := time.Parse(blob.SnapshotTimeFormat, snap)
		if err != nil {
			return err
		}

		// Mint Snapshot SAS with sp=dy (Delete + PermanentDelete) via Go SDK and pass directly to azblob/blob.Client
		snapQps, err := sas.BlobSignatureValues{
			Protocol:      sas.ProtocolHTTPSandHTTP,
			ExpiryTime:    time.Now().UTC().Add(10 * time.Minute),
			ContainerName: cName,
			BlobName:      "perm.txt",
			SnapshotTime:  snapTime,
			Permissions:   (&sas.BlobPermissions{Delete: true, PermanentDelete: true}).String(),
		}.SignWithSharedKey(bcred)
		if err != nil {
			return err
		}
		encoded := snapQps.Encode()
		if err := check(strings.Contains(encoded, "sr=bs") && strings.Contains(encoded, "y"), "expected sr=bs & y in "+encoded); err != nil {
			return err
		}

		snapSasClient, err := blob.NewClientWithNoCredential(fmt.Sprintf("%s?snapshot=%s&%s", bb.URL(), url.QueryEscape(snap), encoded), nil)
		if err != nil {
			return err
		}
		// Live snapshot permanent delete must be refused with 409
		_, err = snapSasClient.Delete(ctx, &blob.DeleteOptions{BlobDeleteType: to.Ptr(blob.DeleteTypePermanent)})
		if err := expectHTTPStatus(err, "live snapshot permanent delete", 409); err != nil {
			return err
		}

		// Soft-delete snapshot first, then permanently delete using native Go BlobDeleteType=Permanent
		snapShared, err := bb.WithSnapshot(snap)
		if err != nil {
			return err
		}
		if _, err := snapShared.Delete(ctx, nil); err != nil {
			return err
		}
		if _, err := snapSasClient.Delete(ctx, &blob.DeleteOptions{BlobDeleteType: to.Ptr(blob.DeleteTypePermanent)}); err != nil {
			return fmt.Errorf("permanent delete failed: %w", err)
		}

		_, err = bc.DeleteContainer(ctx, cName, nil)
		return err
	})

	// ADR-0056: Query Blob Contents SQL extensions (azblob v1.8.3 has no Query wrapper; sign with SDK Blob SAS)
	step("parity(ADR-0056): Query Blob Contents SQL extensions via SDK-signed SAS", func() error {
		cName := "gop56-" + sfx
		if _, err := bc.CreateContainer(ctx, cName, nil); err != nil {
			return err
		}
		bb := bc.ServiceClient().NewContainerClient(cName).NewBlockBlobClient("events.jsonl")
		jsonl := "{\"id\":1,\"name\":\"  alice_1  \",\"score\":95,\"ts\":\"2026-01-15T10:30:00Z\"}\n" +
			"{\"id\":2,\"name\":\"bob%2\",\"score\":null,\"ts\":\"2026-01-20T12:00:00Z\"}\n" +
			"{\"id\":3,\"name\":\"carol\",\"ts\":\"2026-01-25T08:00:00Z\"}\n"
		if _, err := bb.UploadBuffer(ctx, []byte(jsonl), nil); err != nil {
			return err
		}
		qps, err := sas.BlobSignatureValues{
			Protocol:      sas.ProtocolHTTPSandHTTP,
			ExpiryTime:    time.Now().UTC().Add(10 * time.Minute),
			ContainerName: cName,
			BlobName:      "events.jsonl",
			Permissions:   (&sas.BlobPermissions{Read: true}).String(),
		}.SignWithSharedKey(bcred)
		if err != nil {
			return err
		}
		expr := "SELECT id, TRIM(BOTH ' ' FROM name) AS trimmed, SUBSTRING(TRIM(BOTH ' ' FROM name) FROM 1 FOR 5) AS short_name, " +
			"CASE WHEN score IS MISSING THEN 'absent' WHEN score IS NULL THEN 'null' WHEN score &gt;= 90 THEN 'high' ELSE 'low' END AS bucket, " +
			"EXTRACT(DAY FROM TO_TIMESTAMP(ts)) AS day_num, DATE_DIFF('day', TO_TIMESTAMP('2026-01-10T00:00:00Z'), TO_TIMESTAMP(ts)) AS delta_days, " +
			"DATE_ADD('day', 2, TO_TIMESTAMP(ts)) AS plus_two, UTCNOW() AS now_ts FROM BlobStorage WHERE TRIM(BOTH ' ' FROM name) LIKE '%\\_1' ESCAPE '\\' OR score IS MISSING"
		xmlBody := "<QueryRequest><QueryType>SQL</QueryType><Expression>" + expr + "</Expression>" +
			"<InputSerialization><Format><Type>json</Type><JsonTextConfiguration><RecordSeparator>\n</RecordSeparator></JsonTextConfiguration></Format></InputSerialization>" +
			"<OutputSerialization><Format><Type>json</Type><JsonTextConfiguration><RecordSeparator>\n</RecordSeparator></JsonTextConfiguration></Format></OutputSerialization></QueryRequest>"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s?comp=query&%s", bb.URL(), qps.Encode()), strings.NewReader(xmlBody))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/xml")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return err
		}
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err := check(resp.StatusCode == 200, fmt.Sprintf("query status=%d body=%s", resp.StatusCode, string(raw))); err != nil {
			return err
		}
		text := string(raw)
		if err := check(strings.Contains(text, "com.microsoft.azure.storage.queryBlobContents.resultData") &&
			strings.Contains(text, `"trimmed":"alice_1"`) &&
			strings.Contains(text, `"short_name":"alice"`) &&
			strings.Contains(text, `"bucket":"high"`) &&
			strings.Contains(text, `"day_num":15`) &&
			strings.Contains(text, `"delta_days":5`) &&
			strings.Contains(text, `"plus_two":"2026-01-17`) &&
			strings.Contains(text, `"bucket":"absent"`), "query Avro payload mismatch"); err != nil {
			return err
		}
		_, err = bc.DeleteContainer(ctx, cName, nil)
		return err
	})

	// ADR-0057: FileREST x-ms-allow-trailing-dot vs x-ms-source-allow-trailing-dot isolation
	step("parity(ADR-0057): FileREST source vs destination trailing-dot isolation", func() error {
		fkey, err := service.NewSharedKeyCredential(account, key)
		if err != nil {
			return err
		}
		fileURL := fmt.Sprintf("http://%s:10004/%s", host, account)
		keepBoth, err := service.NewClientWithSharedKeyCredential(fileURL, fkey, &service.ClientOptions{
			AllowTrailingDot:       to.Ptr(true),
			AllowSourceTrailingDot: to.Ptr(true),
		})
		if err != nil {
			return err
		}
		stripSource, err := service.NewClientWithSharedKeyCredential(fileURL, fkey, &service.ClientOptions{
			AllowTrailingDot:       to.Ptr(true),
			AllowSourceTrailingDot: to.Ptr(false),
		})
		if err != nil {
			return err
		}
		shareName := "gopf57-" + sfx
		share := keepBoth.NewShareClient(shareName)
		if _, err := share.Create(ctx, nil); err != nil {
			return err
		}
		root := share.NewRootDirectoryClient()
		plain := root.NewFileClient("item")
		dotted := root.NewFileClient("item.")
		if _, err := plain.Create(ctx, 5, nil); err != nil {
			return err
		}
		if _, err := plain.UploadRange(ctx, 0, streaming.NopCloser(bytes.NewReader([]byte("plain"))), nil); err != nil {
			return err
		}
		if _, err := dotted.Create(ctx, 6, nil); err != nil {
			return err
		}
		if _, err := dotted.UploadRange(ctx, 0, streaming.NopCloser(bytes.NewReader([]byte("dotted"))), nil); err != nil {
			return err
		}

		dstStripped := stripSource.NewShareClient(shareName).NewRootDirectoryClient().NewFileClient("copy-stripped.")
		if _, err := dstStripped.StartCopyFromURL(ctx, dotted.URL(), nil); err != nil {
			return err
		}
		dl1, err := dstStripped.DownloadStream(ctx, nil)
		if err != nil {
			return err
		}
		b1, _ := io.ReadAll(dl1.Body)
		dl1.Body.Close()
		if err := check(string(b1) == "plain", "AllowSourceTrailingDot=false copied "+string(b1)); err != nil {
			return err
		}

		dstKept := root.NewFileClient("copy-kept.")
		if _, err := dstKept.StartCopyFromURL(ctx, dotted.URL(), nil); err != nil {
			return err
		}
		dl2, err := dstKept.DownloadStream(ctx, nil)
		if err != nil {
			return err
		}
		b2, _ := io.ReadAll(dl2.Body)
		dl2.Body.Close()
		if err := check(string(b2) == "dotted", "AllowSourceTrailingDot=true copied "+string(b2)); err != nil {
			return err
		}
		_, err = share.Delete(ctx, nil)
		return err
	})

	// ADR-0058: Snapshot SAS (sr=bs) & Version SAS (sr=bv) + sp=x vs sp=d
	step("parity(ADR-0058): sr=bs snapshot SAS, sr=bv version SAS & sp=x delete-version", func() error {
		cName := "gop58-" + sfx
		if _, err := bc.CreateContainer(ctx, cName, nil); err != nil {
			return err
		}
		bb := bc.ServiceClient().NewContainerClient(cName).NewBlockBlobClient("scoped.txt")
		up1, err := bb.UploadBuffer(ctx, []byte("v1-body"), nil)
		if err != nil {
			return err
		}
		v1 := *up1.VersionID
		snapRes, err := bb.CreateSnapshot(ctx, nil)
		if err != nil {
			return err
		}
		snap := *snapRes.Snapshot
		up2, err := bb.UploadBuffer(ctx, []byte("v2-body"), nil)
		if err != nil {
			return err
		}
		v2 := *up2.VersionID

		snapTime, err := time.Parse(blob.SnapshotTimeFormat, snap)
		if err != nil {
			return err
		}
		bsQps, err := sas.BlobSignatureValues{
			Protocol:      sas.ProtocolHTTPSandHTTP,
			ExpiryTime:    time.Now().UTC().Add(10 * time.Minute),
			ContainerName: cName,
			BlobName:      "scoped.txt",
			SnapshotTime:  snapTime,
			Permissions:   (&sas.BlobPermissions{Read: true, Delete: true}).String(),
		}.SignWithSharedKey(bcred)
		if err != nil {
			return err
		}
		bsEnc := bsQps.Encode()
		if err := check(strings.Contains(bsEnc, "sr=bs"), "expected sr=bs in "+bsEnc); err != nil {
			return err
		}
		bsSnap, err := blob.NewClientWithNoCredential(fmt.Sprintf("%s?snapshot=%s&%s", bb.URL(), url.QueryEscape(snap), bsEnc), nil)
		if err != nil {
			return err
		}
		dl, err := bsSnap.DownloadStream(ctx, nil)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(dl.Body)
		dl.Body.Close()
		if err := check(string(body) == "v1-body", "sr=bs reads target snapshot"); err != nil {
			return err
		}
		bsBase, err := blob.NewClientWithNoCredential(fmt.Sprintf("%s?%s", bb.URL(), bsEnc), nil)
		if err != nil {
			return err
		}
		_, err = bsBase.DownloadStream(ctx, nil)
		if err := expectHTTPStatus(err, "sr=bs rejects base blob", 403); err != nil {
			return err
		}
		if _, err := bsSnap.Delete(ctx, nil); err != nil {
			return err
		}

		bvRdQps, err := sas.BlobSignatureValues{
			Protocol:      sas.ProtocolHTTPSandHTTP,
			ExpiryTime:    time.Now().UTC().Add(10 * time.Minute),
			ContainerName: cName,
			BlobName:      "scoped.txt",
			BlobVersion:   v1,
			Permissions:   (&sas.BlobPermissions{Read: true, Delete: true}).String(),
		}.SignWithSharedKey(bcred)
		if err != nil {
			return err
		}
		bvRdEnc := bvRdQps.Encode()
		if err := check(strings.Contains(bvRdEnc, "sr=bv"), "expected sr=bv in "+bvRdEnc); err != nil {
			return err
		}
		bvClient, err := blob.NewClientWithNoCredential(fmt.Sprintf("%s?versionid=%s&%s", bb.URL(), url.QueryEscape(v1), bvRdEnc), nil)
		if err != nil {
			return err
		}
		dlv, err := bvClient.DownloadStream(ctx, nil)
		if err != nil {
			return err
		}
		vBody, _ := io.ReadAll(dlv.Body)
		dlv.Body.Close()
		if err := check(string(vBody) == "v1-body", "sr=bv reads target version"); err != nil {
			return err
		}
		bvOther, err := blob.NewClientWithNoCredential(fmt.Sprintf("%s?versionid=%s&%s", bb.URL(), url.QueryEscape(v2), bvRdEnc), nil)
		if err != nil {
			return err
		}
		_, err = bvOther.DownloadStream(ctx, nil)
		if err := expectHTTPStatus(err, "sr=bv rejects other version", 403); err != nil {
			return err
		}
		bvBase, err := blob.NewClientWithNoCredential(fmt.Sprintf("%s?%s", bb.URL(), bvRdEnc), nil)
		if err != nil {
			return err
		}
		_, err = bvBase.DownloadStream(ctx, nil)
		if err := expectHTTPStatus(err, "sr=bv rejects base blob", 403); err != nil {
			return err
		}
		_, err = bvClient.Delete(ctx, nil)
		if err := expectHTTPStatus(err, "sr=bv with sp=d rejects version delete", 403); err != nil {
			return err
		}

		bvXQps, err := sas.BlobSignatureValues{
			Protocol:      sas.ProtocolHTTPSandHTTP,
			ExpiryTime:    time.Now().UTC().Add(10 * time.Minute),
			ContainerName: cName,
			BlobName:      "scoped.txt",
			BlobVersion:   v1,
			Permissions:   (&sas.BlobPermissions{DeletePreviousVersion: true}).String(),
		}.SignWithSharedKey(bcred)
		if err != nil {
			return err
		}
		bvXEnc := bvXQps.Encode()
		if err := check(strings.Contains(bvXEnc, "sp=x"), "expected sp=x in "+bvXEnc); err != nil {
			return err
		}
		bvXClient, err := blob.NewClientWithNoCredential(fmt.Sprintf("%s?versionid=%s&%s", bb.URL(), url.QueryEscape(v1), bvXEnc), nil)
		if err != nil {
			return err
		}
		if _, err := bvXClient.Delete(ctx, nil); err != nil {
			return err
		}

		_, err = bc.DeleteContainer(ctx, cName, nil)
		return err
	})

	// Live-verified ADLS Gen2 wire checks (PR #84)
	step("parity(DFS live-aligned): listFileSystems etag, unset expiryTime, ranged MD5 read & dir guards", func() error {
		fsName := "gop84-" + sfx
		fs := dsvc.NewFileSystemClient(fsName)
		if _, err := fs.Create(ctx, nil); err != nil {
			return err
		}

		foundFs := false
		fsPager := dsvc.NewListFileSystemsPager(nil)
		for fsPager.More() {
			page, err := fsPager.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, item := range page.FileSystemItems {
				if item.Name != nil && *item.Name == fsName && item.Properties != nil && item.Properties.ETag != nil && *item.Properties.ETag != "" {
					foundFs = true
				}
			}
		}
		if err := check(foundFs, "ListFileSystems parses etag"); err != nil {
			return err
		}

		dir := fs.NewDirectoryClient("d")
		if _, err := dir.Create(ctx, nil); err != nil {
			return err
		}
		f := fs.NewFileClient("d/crc.bin")
		if _, err := f.Create(ctx, nil); err != nil {
			return err
		}
		if _, err := f.AppendData(ctx, 0, streaming.NopCloser(strings.NewReader("0123456789abcdef")), &dlfile.AppendDataOptions{Flush: to.Ptr(true)}); err != nil {
			return err
		}

		sawUnset := false
		pPager := fs.NewListPathsPager(true, &filesystem.ListPathsOptions{Prefix: to.Ptr("d")})
		for pPager.More() {
			page, err := pPager.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, p := range page.Paths {
				if p.Name != nil && *p.Name == "d/crc.bin" && (p.ExpiryTime == nil || *p.ExpiryTime == "0") {
					sawUnset = true
				}
			}
		}
		if err := check(sawUnset, "unset expiryTime listed cleanly"); err != nil {
			return err
		}

		dl, err := f.DownloadStream(ctx, &dlfile.DownloadStreamOptions{
			Range:              &dlfile.HTTPRange{Offset: 4, Count: 8},
			RangeGetContentMD5: to.Ptr(true),
		})
		if err != nil {
			return err
		}
		slice, _ := io.ReadAll(dl.Body)
		dl.Body.Close()
		if err := check(string(slice) == "456789ab" && len(dl.ContentMD5) == 16, "MD5 ranged read"); err != nil {
			return err
		}

		// WD-047: Append on existing directory returns 404 PathNotFound
		_, err = fs.NewFileClient("d").AppendData(ctx, 0, streaming.NopCloser(strings.NewReader("x")), nil)
		if err := expectHTTPStatus(err, "append on existing directory", 404); err != nil {
			return err
		}

		// WD-049: Set Path Expiry on existing directory returns 400 ExpiryNotSupportedForDirectory
		_, err = fs.NewFileClient("d").SetExpiry(ctx, dlfile.SetExpiryValues{
			ExpiryType: dlfile.SetExpiryTypeRelativeToNow,
			ExpiresOn:  "60000",
		}, nil)
		if err := expectHTTPStatus(err, "set expiry on existing directory", 400); err != nil {
			return err
		}

		_, err = fs.Delete(ctx, nil)
		return err
	})
}
