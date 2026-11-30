package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/data/aztables"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	blobservice "github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/service"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake"
	dlfile "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/file"
	dlservice "github.com/Azure/azure-sdk-for-go/sdk/storage/azdatalake/service"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azqueue"
)

func expectHTTPStatus(err error, label string, allowed ...int) error {
	if err == nil {
		return fmt.Errorf("%s: expected HTTP %v, succeeded", label, allowed)
	}
	var respErr *azcore.ResponseError
	if !errors.As(err, &respErr) {
		return fmt.Errorf("%s: expected ResponseError (%v), got %w", label, allowed, err)
	}
	for _, code := range allowed {
		if respErr.StatusCode == code {
			return nil
		}
	}
	return fmt.Errorf("%s: expected HTTP %v, got %d (%s)", label, allowed, respErr.StatusCode, respErr.ErrorCode)
}

func runParityProbes(ctx context.Context, host, sfx, key string, bc *azblob.Client) {
	bcred, err := azblob.NewSharedKeyCredential(account, key)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup: %v\n", err)
		return
	}
	secBlobSvc, err := blobservice.NewClientWithSharedKeyCredential(fmt.Sprintf("http://%s:10000/%s-secondary", host, account), bcred, nil)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup secBlobSvc: %v\n", err)
		return
	}
	qcred, err := azqueue.NewSharedKeyCredential(account, key)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup qcred: %v\n", err)
		return
	}
	qsvc, err := azqueue.NewServiceClientWithSharedKeyCredential(fmt.Sprintf("http://%s:10001/%s", host, account), qcred, nil)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup qsvc: %v\n", err)
		return
	}
	secQsvc, err := azqueue.NewServiceClientWithSharedKeyCredential(fmt.Sprintf("http://%s:10001/%s-secondary", host, account), qcred, nil)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup secQsvc: %v\n", err)
		return
	}
	tcred, err := aztables.NewSharedKeyCredential(account, key)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup tcred: %v\n", err)
		return
	}
	tsvc, err := aztables.NewServiceClientWithSharedKey(fmt.Sprintf("http://%s:10002/%s", host, account), tcred, nil)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup tsvc: %v\n", err)
		return
	}
	secTsvc, err := aztables.NewServiceClientWithSharedKey(fmt.Sprintf("http://%s:10002/%s-secondary", host, account), tcred, nil)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup secTsvc: %v\n", err)
		return
	}
	dcred, err := azdatalake.NewSharedKeyCredential(account, key)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup dcred: %v\n", err)
		return
	}
	dsvc, err := dlservice.NewClientWithSharedKeyCredential(fmt.Sprintf("http://%s:%s/%s", host, envOr("AZUIFER_DFS_PORT", "10003"), account), dcred, nil)
	if err != nil {
		failures++
		fmt.Printf("FAIL parity setup dsvc: %v\n", err)
		return
	}

	// ADR-0051 + ADR-0052: Secondary read-only endpoints across Blob, Queue, Table + Queue visibility cap
	step("parity(ADR-0051/52): secondary read-only endpoints, service stats & queue visibility cap", func() error {
		cName := "gop51-" + sfx
		if _, err := bc.CreateContainer(ctx, cName, nil); err != nil {
			return err
		}
		if _, err := bc.UploadBuffer(ctx, cName, "item.txt", []byte("geo-read"), nil); err != nil {
			return err
		}
		bStats, err := secBlobSvc.GetStatistics(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(bStats.GeoReplication != nil && bStats.GeoReplication.Status != nil && *bStats.GeoReplication.Status == blobservice.BlobGeoReplicationStatusLive, "blob geo live"); err != nil {
			return err
		}
		if _, err := bc.ServiceClient().GetStatistics(ctx, nil); err != nil {
			if err := expectHTTPStatus(err, "primary blob stats", 400); err != nil {
				return err
			}
		} else {
			return fmt.Errorf("primary blob stats succeeded unexpectedly")
		}

		dl, err := secBlobSvc.NewContainerClient(cName).NewBlobClient("item.txt").DownloadStream(ctx, nil)
		if err != nil {
			return err
		}
		secBody, _ := io.ReadAll(dl.Body)
		dl.Body.Close()
		if err := check(string(secBody) == "geo-read", "secondary blob read="+string(secBody)); err != nil {
			return err
		}
		_, err = secBlobSvc.NewContainerClient(cName).NewBlockBlobClient("deny.txt").UploadBuffer(ctx, []byte("x"), nil)
		if err := expectHTTPStatus(err, "secondary blob write", 403); err != nil {
			return err
		}

		qName := "gop51q-" + sfx
		q := qsvc.NewQueueClient(qName)
		if _, err := q.Create(ctx, nil); err != nil {
			return err
		}
		sent, err := q.EnqueueMessage(ctx, "cap-me", &azqueue.EnqueueMessageOptions{TimeToLive: to.Ptr(int32(4))})
		if err != nil {
			return err
		}
		qStats, err := secQsvc.GetStatistics(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(qStats.GeoReplication != nil && qStats.GeoReplication.Status != nil && *qStats.GeoReplication.Status == azqueue.GeoReplicationStatusLive, "queue geo live"); err != nil {
			return err
		}
		_, err = qsvc.GetStatistics(ctx, nil)
		if err := expectHTTPStatus(err, "primary queue stats", 400); err != nil {
			return err
		}
		peeked, err := secQsvc.NewQueueClient(qName).PeekMessage(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(len(peeked.Messages) == 1 && *peeked.Messages[0].MessageText == "cap-me", "secondary queue peek"); err != nil {
			return err
		}
		_, err = secQsvc.NewQueueClient(qName).DequeueMessage(ctx, nil)
		if err := expectHTTPStatus(err, "secondary queue dequeue", 403); err != nil {
			return err
		}
		_, err = secQsvc.NewQueueClient(qName).EnqueueMessage(ctx, "deny", nil)
		if err := expectHTTPStatus(err, "secondary queue enqueue", 403); err != nil {
			return err
		}

		rec, err := q.DequeueMessage(ctx, &azqueue.DequeueMessageOptions{VisibilityTimeout: to.Ptr(int32(2))})
		if err != nil {
			return err
		}
		upd, err := q.UpdateMessage(ctx, *rec.Messages[0].MessageID, *rec.Messages[0].PopReceipt, "extended", &azqueue.UpdateMessageOptions{VisibilityTimeout: to.Ptr(int32(60))})
		if err != nil {
			return err
		}
		exp := *sent.Messages[0].ExpirationTime
		// Live Azure (Q-11) sets TimeNextVisible = now + visibilitytimeout without clamping to ExpirationTime.
		if err := check(upd.TimeNextVisible.After(exp), fmt.Sprintf("visibility extends past expiry: next=%s exp=%s", upd.TimeNextVisible, exp)); err != nil {
			return err
		}

		tName := "Gopt51" + sfx
		if _, err := tsvc.CreateTable(ctx, tName, nil); err != nil {
			return err
		}
		entity, _ := json.Marshal(map[string]string{"PartitionKey": "pk", "RowKey": "rk", "v": "geo"})
		if _, err := tsvc.NewClient(tName).AddEntity(ctx, entity, nil); err != nil {
			return err
		}
		tStats, err := secTsvc.GetStatistics(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(tStats.GeoReplication != nil && tStats.GeoReplication.Status != nil && *tStats.GeoReplication.Status == aztables.GeoReplicationStatusLive, "table geo live"); err != nil {
			return err
		}
		_, err = tsvc.GetStatistics(ctx, nil)
		if err := expectHTTPStatus(err, "primary table stats", 400); err != nil {
			return err
		}
		gotEnt, err := secTsvc.NewClient(tName).GetEntity(ctx, "pk", "rk", nil)
		if err != nil {
			return err
		}
		if err := check(strings.Contains(string(gotEnt.Value), `"geo"`), "secondary table read"); err != nil {
			return err
		}
		denyEnt, _ := json.Marshal(map[string]string{"PartitionKey": "pk", "RowKey": "deny"})
		_, err = secTsvc.NewClient(tName).AddEntity(ctx, denyEnt, nil)
		if err := expectHTTPStatus(err, "secondary table write", 403, 405); err != nil {
			return err
		}

		if _, err := tsvc.DeleteTable(ctx, tName, nil); err != nil {
			return err
		}
		if _, err := q.Delete(ctx, nil); err != nil {
			return err
		}
		_, err = bc.DeleteContainer(ctx, cName, nil)
		return err
	})

	// ADR-0052: Set Blob Tier on snapshots, historical versions & BatchBuilder.SetTier (snapshot + version)
	step("parity(ADR-0052): Set Blob Tier on snapshots, versions & BatchBuilder", func() error {
		cName := "gop52-" + sfx
		if _, err := bc.CreateContainer(ctx, cName, nil); err != nil {
			return err
		}
		cc := bc.ServiceClient().NewContainerClient(cName)
		bb := cc.NewBlockBlobClient("tiered.txt")
		up1, err := bb.UploadBuffer(ctx, []byte("version-1"), nil)
		if err != nil {
			return err
		}
		v1 := *up1.VersionID
		snapRes, err := bb.CreateSnapshot(ctx, nil)
		if err != nil {
			return err
		}
		snap := *snapRes.Snapshot
		if _, err := bb.UploadBuffer(ctx, []byte("version-2"), nil); err != nil {
			return err
		}

		snapClient, err := bb.WithSnapshot(snap)
		if err != nil {
			return err
		}
		verClient, err := bb.WithVersionID(v1)
		if err != nil {
			return err
		}
		if _, err := snapClient.SetTier(ctx, blob.AccessTierCool, nil); err != nil {
			return err
		}
		sProps, err := snapClient.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(sProps.AccessTier != nil && *sProps.AccessTier == string(blob.AccessTierCool), "snapshot tier=Cool"); err != nil {
			return err
		}
		bProps, err := bb.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(bProps.AccessTier == nil || *bProps.AccessTier != string(blob.AccessTierCool), "base blob tier unchanged"); err != nil {
			return err
		}

		batchBuilder, err := bc.ServiceClient().NewBatchBuilder()
		if err != nil {
			return err
		}
		if err := batchBuilder.SetTier(cName, "tiered.txt", blob.AccessTierCold, &blobservice.BatchSetTierOptions{Snapshot: &snap}); err != nil {
			return err
		}
		if err := batchBuilder.SetTier(cName, "tiered.txt", blob.AccessTierCold, &blobservice.BatchSetTierOptions{VersionID: &v1}); err != nil {
			return err
		}
		batchRes, err := bc.ServiceClient().SubmitBatch(ctx, batchBuilder, nil)
		if err != nil {
			return err
		}
		if err := check(len(batchRes.Responses) == 2 && batchRes.Responses[0].Error == nil && batchRes.Responses[1].Error == nil, "batch tier snapshot + version"); err != nil {
			return err
		}
		sProps, err = snapClient.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		vProps, err := verClient.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if err := check(*sProps.AccessTier == string(blob.AccessTierCold) && *vProps.AccessTier == string(blob.AccessTierCold), "snapshot & version tier=Cold via batch"); err != nil {
			return err
		}

		if _, err := verClient.SetTier(ctx, blob.AccessTierArchive, nil); err != nil {
			return err
		}
		_, err = verClient.DownloadStream(ctx, nil)
		if err := expectHTTPStatus(err, "download archived version", 409); err != nil {
			return err
		}
		_, err = verClient.SetTier(ctx, blob.AccessTierHot, nil)
		if err := expectHTTPStatus(err, "rehydrate archived version", 409); err != nil {
			return err
		}

		_, err = bc.DeleteContainer(ctx, cName, nil)
		return err
	})

	// ADR-0053: List Containers include=system ($logs) & List Blobs include=deletedwithversions (HasVersionsOnly)
	step("parity(ADR-0053): include=system ($logs) & include=deletedwithversions (HasVersionsOnly)", func() error {
		_, _ = bc.CreateContainer(ctx, "$logs", nil)
		hasLogs := func(opts *blobservice.ListContainersOptions) (bool, error) {
			pager := bc.ServiceClient().NewListContainersPager(opts)
			for pager.More() {
				page, err := pager.NextPage(ctx)
				if err != nil {
					return false, err
				}
				for _, item := range page.ContainerItems {
					if item.Name != nil && *item.Name == "$logs" {
						return true, nil
					}
				}
			}
			return false, nil
		}
		plainHas, err := hasLogs(nil)
		if err != nil {
			return err
		}
		if err := check(!plainHas, "plain ListContainers omits $logs"); err != nil {
			return err
		}
		sysHas, err := hasLogs(&blobservice.ListContainersOptions{Include: blobservice.ListContainersInclude{System: true}})
		if err != nil {
			return err
		}
		if err := check(sysHas, "include=system returns $logs"); err != nil {
			return err
		}

		cName := "gop53-" + sfx
		if _, err := bc.CreateContainer(ctx, cName, nil); err != nil {
			return err
		}
		cc := bc.ServiceClient().NewContainerClient(cName)
		bb := cc.NewBlockBlobClient("history.txt")
		up1, err := bb.UploadBuffer(ctx, []byte("v1"), nil)
		if err != nil {
			return err
		}
		v1 := *up1.VersionID
		if _, err := bb.UploadBuffer(ctx, []byte("v2"), nil); err != nil {
			return err
		}
		if _, err := bb.Delete(ctx, nil); err != nil {
			return err
		}
		foundVersionsOnly := false
		pager := cc.NewListBlobsFlatPager(&container.ListBlobsFlatOptions{Include: container.ListBlobsInclude{DeletedWithVersions: true}})
		for pager.More() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				return err
			}
			for _, item := range page.Segment.BlobItems {
				if item.Name != nil && *item.Name == "history.txt" && item.HasVersionsOnly != nil && *item.HasVersionsOnly {
					foundVersionsOnly = true
				}
			}
		}
		if err := check(foundVersionsOnly, "HasVersionsOnly=true"); err != nil {
			return err
		}
		verClient, err := bb.WithVersionID(v1)
		if err != nil {
			return err
		}
		dl, err := verClient.DownloadStream(ctx, nil)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(dl.Body)
		dl.Body.Close()
		if err := check(string(body) == "v1", "historical version readable"); err != nil {
			return err
		}
		_, err = bc.DeleteContainer(ctx, cName, nil)
		return err
	})

	// ADR-0054: DFS WORM immutability enforcement on HNS files
	step("parity(ADR-0054): DFS WORM immutability blocks rename & delete until cleared", func() error {
		fsName := "gop54-" + sfx
		fs := dsvc.NewFileSystemClient(fsName)
		if _, err := fs.Create(ctx, nil); err != nil {
			return err
		}
		dir := fs.NewDirectoryClient("guarded")
		if _, err := dir.Create(ctx, nil); err != nil {
			return err
		}
		f := fs.NewFileClient("guarded/locked.txt")
		if _, err := f.Create(ctx, nil); err != nil {
			return err
		}
		if _, err := f.AppendData(ctx, 0, streaming.NopCloser(strings.NewReader("worm-data")), &dlfile.AppendDataOptions{Flush: to.Ptr(true)}); err != nil {
			return err
		}

		bClient := bc.ServiceClient().NewContainerClient(fsName).NewBlobClient("guarded/locked.txt")
		if _, err := bClient.SetImmutabilityPolicy(ctx, time.Now().UTC().Add(10*time.Minute), &blob.SetImmutabilityPolicyOptions{
			Mode: to.Ptr(blob.ImmutabilityPolicySettingUnlocked),
		}); err != nil {
			return err
		}

		_, err := f.Rename(ctx, "guarded/moved.txt", nil)
		if err := expectHTTPStatus(err, "DFS rename on WORM file", 409); err != nil {
			return err
		}
		_, err = f.Delete(ctx, nil)
		if err := expectHTTPStatus(err, "DFS delete on WORM file", 409); err != nil {
			return err
		}
		_, err = dir.Delete(ctx, nil)
		if err := expectHTTPStatus(err, "DFS recursive delete of WORM parent", 409); err != nil {
			return err
		}

		if _, err := bClient.DeleteImmutabilityPolicy(ctx, nil); err != nil {
			return err
		}
		if _, err := dir.Delete(ctx, nil); err != nil {
			return err
		}
		_, err = fs.Delete(ctx, nil)
		return err
	})

	runParitySasAndDfsProbes(ctx, host, sfx, key, bcred, bc, dsvc)
}
