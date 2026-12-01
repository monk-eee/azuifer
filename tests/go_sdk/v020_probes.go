package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/streaming"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blockblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azfile/service"
)

// The v0.2.0 checks cover container encryption scopes and customer-provided keys (ADR-0064) and
// FileREST user delegation SAS (ADR-0066). The SDK sends CPK headers and bearer tokens only over
// HTTPS, so they run against a private `--tls-generate --oauth basic` server whose generated
// development certificate is accepted. azqueue v1.0.1 and aztables v1.4.1 expose no user
// delegation API, so Queue and Table delegation is covered by the other SDK probes. azfile v1.7.2\n// signs a user delegation SAS with a Blob-style string-to-sign, unlike the documented Files layout\n// that the Python and .NET SDKs use, so only Get User Delegation Key is checked here.

const (
	v020Oid = "11111111-2222-3333-4444-555555555555"
	v020Tid = "72f988bf-86f1-41af-91ab-2d7cd011db47"
)

type unsignedJWT struct{}

func (unsignedJWT) GetToken(_ context.Context, _ policy.TokenRequestOptions) (azcore.AccessToken, error) {
	enc := func(v any) string {
		raw, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	now := time.Now()
	claims := map[string]any{
		"iss": "https://sts.windows.net/" + v020Tid + "/", "aud": "https://storage.azure.com",
		"iat": now.Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(time.Hour).Unix(),
		"oid": v020Oid, "tid": v020Tid,
	}
	token := enc(map[string]string{"alg": "none", "typ": "JWT"}) + "." + enc(claims) + "."
	return azcore.AccessToken{Token: token, ExpiresOn: now.Add(time.Hour)}, nil
}

func v020Binary() (string, error) {
	if path := os.Getenv("AZUIFER_BINARY"); path != "" {
		return path, nil
	}
	name := "azuifer"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for ; ; dir = filepath.Dir(dir) {
		candidate := filepath.Join(dir, "target", "debug", name)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		}
		if filepath.Dir(dir) == dir {
			return "", errors.New("build target/debug/azuifer first")
		}
	}
}

func startTLSServer() (*exec.Cmd, io.WriteCloser, map[string]string, error) {
	binary, err := v020Binary()
	if err != nil {
		return nil, nil, nil, err
	}
	cmd := exec.Command(binary, "serve", "--port", "0", "--admin-port", "0", "--in-memory",
		"--skip-api-version-check", "--tls-generate", "--oauth", "basic", "--shutdown-on-stdin-eof")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, nil, err
	}
	urls := map[string]string{}
	reader := bufio.NewReader(stdout)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return cmd, stdin, nil, fmt.Errorf("server did not report its listeners: %w", err)
		}
		name, value, _ := strings.Cut(strings.TrimSpace(line), "=")
		if strings.HasSuffix(name, "_url") {
			urls[strings.TrimSuffix(name, "_url")] = value
		}
		if name == "admin_url" {
			go io.Copy(io.Discard, reader)
			return cmd, stdin, urls, nil
		}
	}
}

func trustedTransport() azcore.ClientOptions {
	return azcore.ClientOptions{Transport: &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}}
}

func requireCode(err error, status int, code string) error {
	var response *azcore.ResponseError
	if !errors.As(err, &response) {
		return fmt.Errorf("expected HTTP %d %s, got %v", status, code, err)
	}
	if response.StatusCode != status || response.ErrorCode != code {
		return fmt.Errorf("expected HTTP %d %s, got %d %s", status, code, response.StatusCode, response.ErrorCode)
	}
	return nil
}

func newCPK() *blob.CPKInfo {
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	digest := sha256.Sum256(raw)
	return &blob.CPKInfo{
		EncryptionKey:       to.Ptr(base64.StdEncoding.EncodeToString(raw)),
		EncryptionKeySHA256: to.Ptr(base64.StdEncoding.EncodeToString(digest[:])),
		EncryptionAlgorithm: to.Ptr(blob.EncryptionAlgorithmTypeAES256),
	}
}

func runV020Probes(ctx context.Context, sfx, key string) {
	cmd, stdin, urls, err := startTLSServer()
	if err != nil {
		failures++
		fmt.Println("FAIL v020: start TLS server: " + err.Error())
		return
	}
	defer func() {
		stdin.Close()
		_ = cmd.Wait()
	}()

	cred, err := azblob.NewSharedKeyCredential(account, key)
	if err != nil {
		failures++
		fmt.Println("FAIL v020: credential: " + err.Error())
		return
	}
	bc, err := azblob.NewClientWithSharedKeyCredential(urls["blob"]+"/"+account, cred, &azblob.ClientOptions{ClientOptions: trustedTransport()})
	if err != nil {
		failures++
		fmt.Println("FAIL v020: blob client: " + err.Error())
		return
	}

	step("v020(ADR-0064): container default scope, deny override, and inheritance", func() error {
		name := "gosc" + sfx
		cc := bc.ServiceClient().NewContainerClient(name)
		if _, err := cc.Create(ctx, &container.CreateOptions{CPKScopeInfo: &container.CPKScopeInfo{
			DefaultEncryptionScope:         to.Ptr("scopea"),
			PreventEncryptionScopeOverride: to.Ptr(true),
		}}); err != nil {
			return err
		}
		props, err := cc.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if props.DefaultEncryptionScope == nil || *props.DefaultEncryptionScope != "scopea" ||
			props.DenyEncryptionScopeOverride == nil || !*props.DenyEncryptionScopeOverride {
			return fmt.Errorf("container properties lost the scope: %+v", props)
		}
		pager := bc.NewListContainersPager(&azblob.ListContainersOptions{Prefix: to.Ptr(name)})
		page, err := pager.NextPage(ctx)
		if err != nil {
			return err
		}
		if len(page.ContainerItems) != 1 || *page.ContainerItems[0].Properties.DefaultEncryptionScope != "scopea" ||
			!*page.ContainerItems[0].Properties.PreventEncryptionScopeOverride {
			return errors.New("list containers lost the scope")
		}

		inherited := cc.NewBlockBlobClient("inherits.txt")
		body := []byte("scoped")
		if _, err := inherited.Upload(ctx, streaming.NopCloser(bytes.NewReader(body)), nil); err != nil {
			return err
		}
		blobProps, err := inherited.GetProperties(ctx, nil)
		if err != nil {
			return err
		}
		if blobProps.EncryptionScope == nil || *blobProps.EncryptionScope != "scopea" || blobProps.IsServerEncrypted == nil || !*blobProps.IsServerEncrypted {
			return errors.New("blob did not inherit the container scope")
		}
		_, err = cc.NewBlockBlobClient("other.txt").Upload(ctx, streaming.NopCloser(bytes.NewReader(body)), &blockblob.UploadOptions{
			CPKScopeInfo: &blob.CPKScopeInfo{EncryptionScope: to.Ptr("scopeb")},
		})
		if err := requireCode(err, 403, "RequestForbiddenByContainerEncryptionPolicy"); err != nil {
			return err
		}
		_, err = cc.Delete(ctx, nil)
		return err
	})

	step("v020(ADR-0064): customer-provided key round trip and refusals", func() error {
		cc := bc.ServiceClient().NewContainerClient("gocpk" + sfx)
		if _, err := cc.Create(ctx, nil); err != nil {
			return err
		}
		secret := cc.NewBlockBlobClient("secret.txt")
		cpk := newCPK()
		if _, err := secret.Upload(ctx, streaming.NopCloser(bytes.NewReader([]byte("keyed bytes"))), &blockblob.UploadOptions{CPKInfo: cpk}); err != nil {
			return err
		}
		props, err := secret.GetProperties(ctx, &blob.GetPropertiesOptions{CPKInfo: cpk})
		if err != nil {
			return err
		}
		if props.EncryptionKeySHA256 == nil || *props.EncryptionKeySHA256 != *cpk.EncryptionKeySHA256 || props.IsServerEncrypted == nil || !*props.IsServerEncrypted {
			return errors.New("properties did not report the key digest")
		}
		download, err := secret.DownloadStream(ctx, &blob.DownloadStreamOptions{CPKInfo: cpk})
		if err != nil {
			return err
		}
		got, err := io.ReadAll(download.Body)
		if err != nil || string(got) != "keyed bytes" {
			return fmt.Errorf("download with the key returned %q, %v", got, err)
		}
		if _, err := secret.SetMetadata(ctx, map[string]*string{"owner": to.Ptr("sdk")}, &blob.SetMetadataOptions{CPKInfo: cpk}); err != nil {
			return err
		}
		if _, err = secret.DownloadStream(ctx, nil); requireCode(err, 409, "BlobUsesCustomerSpecifiedEncryption") != nil {
			return requireCode(err, 409, "BlobUsesCustomerSpecifiedEncryption")
		}
		_, err = secret.DownloadStream(ctx, &blob.DownloadStreamOptions{CPKInfo: newCPK()})
		if err := requireCode(err, 409, "BlobCustomerSpecifiedEncryptionMismatch"); err != nil {
			return err
		}
		_, err = cc.Delete(ctx, nil)
		return err
	})

	step("v020(ADR-0066): file Get User Delegation Key", func() error {
		fs, err := service.NewClient(urls["file"]+"/"+account, unsignedJWT{}, &service.ClientOptions{
			ClientOptions:     trustedTransport(),
			FileRequestIntent: to.Ptr(service.ShareTokenIntentBackup),
		})
		if err != nil {
			return err
		}
		format := "2006-01-02T15:04:05Z"
		start := time.Now().UTC().Add(-time.Minute)
		if _, err := fs.GetUserDelegationCredential(ctx, service.KeyInfo{
			Start:  to.Ptr(start.Format(format)),
			Expiry: to.Ptr(start.Add(2 * time.Hour).Format(format)),
		}, nil); err != nil {
			return err
		}
		return nil
	})
}
