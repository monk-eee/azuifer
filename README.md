# Azuifer

<p align="center">
  <img src="assets/azuifer_logo.jpg" alt="Azuifer fish mascot holding a storage cube" width="360">
</p>

[![CI](https://github.com/monk-eee/azuifer/actions/workflows/rust.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azuifer/actions/workflows/rust.yml)
[![Nightly quality](https://github.com/monk-eee/azuifer/actions/workflows/quality.yml/badge.svg?branch=main&event=schedule)](https://github.com/monk-eee/azuifer/actions/workflows/quality.yml)
[![API-Version Watch](https://github.com/monk-eee/azuifer/actions/workflows/sdk-version-watch.yml/badge.svg?branch=main&event=schedule)](https://github.com/monk-eee/azuifer/actions/workflows/sdk-version-watch.yml)
[![Release](https://github.com/monk-eee/azuifer/actions/workflows/release.yml/badge.svg?event=push)](https://github.com/monk-eee/azuifer/actions/workflows/release.yml)
[![Release version](https://img.shields.io/github/v/release/monk-eee/azuifer?label=release)](https://github.com/monk-eee/azuifer/releases)
[![GHCR](https://img.shields.io/badge/ghcr.io-monk--eee%2Fazuifer-blue?logo=docker&logoColor=white)](https://github.com/monk-eee/azuifer/pkgs/container/azuifer)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

**Run Azure Storage clients locally.** Azuifer is a high-fidelity Azure Storage emulator for Blob, Data Lake Storage Gen2 (DFS), Azure Files FileREST, Queue, and Table — part of the **[Azuniverse](https://github.com/monk-eee/azuniverse)** `az*` local Azure emulator family. It runs completely standalone without an Azuniverse host process.

**Wire compatibility is the goal.** The [conformance manifests](specs/conformance/) distinguish locally implemented operations, known differences, and the scenarios matched against real Azure. A matched scenario does not make an entire operation `exact`.

All five services run from one binary: Blob on port `10000`, Queue `10001`, Table `10002`, DFS `10003`, and Azure Files `10004`, with health, readiness, and metrics on `10005`. Use `--services` to run a subset. The primary runtime is a non-root Azure Linux container.

[Standalone usage](#run-locally) | [Interoperability & Azuniverse](#interoperability-with-azuniverse) | [GitHub Actions & Azure DevOps CI](#packages-and-ci) | [Connect an SDK](#connect-an-sdk) | [Supported operations](#what-works) | [Compatibility evidence](#verify-compatibility)

## Replace Azurite

In an existing Azurite Compose file, change the image and keep Azurite's own flags; Azuifer accepts them (the `azurite` word is needed because the image's entrypoint is `/azuifer`):

```yaml
services:
  azurite:
    image: ghcr.io/monk-eee/azuifer:0.7.0 # was mcr.microsoft.com/azure-storage/azurite
    command: ["azurite", "-l", "/data", "--blobHost", "0.0.0.0", "--queueHost", "0.0.0.0", "--tableHost", "0.0.0.0", "--loose"]
```

Or use the checked-in recipe, which needs no clone and no build: `docker compose -f packaging/compose.azurite.yaml up --wait`. Clients keep `UseDevelopmentStorage=true`. Set `AZUIFER_IMAGE` to run another image. Bare `azuifer azurite` still starts only Blob (`10000`), Queue (`10001`) and Table (`10002`).

Data Lake and Files are opt-in extras that Azurite does not have, available from `v0.4.0`: add `--with-dfs` (port `10003`) and `--with-files` (port `10004`) to the same command, and publish those two ports. They take their host from `--blobHost` unless `--dfsHost` or `--filesHost` says otherwise, and `--dfsPort` and `--filesPort` move them. The same `devstoreaccount1` key opens them, but `UseDevelopmentStorage=true` only names Blob, Queue and Table, so give Data Lake and Files clients explicit endpoints (`http://127.0.0.1:10003/devstoreaccount1`, `http://127.0.0.1:10004/devstoreaccount1`). Data Lake filesystem operations also need `AZUIFER_HNS_ACCOUNTS=devstoreaccount1`; `--with-dfs` does not turn on a hierarchical namespace by itself, because that changes how Blob names behave. See [Migrate from Azurite](docs/migrating-from-azurite.md).

## Packages and CI

Versioned packages are published from tagged releases (currently [`v0.7.0`](https://github.com/monk-eee/azuifer/releases/tag/v0.7.0)). No `latest` container tag is published; pin a version tag.

| Distribution / CI channel | Artifact or entry point | Platforms & verification |
| --- | --- | --- |
| **Homebrew (macOS & Linux)** | `brew install monk-eee/tap/azuifer` ([`azuifer.rb`](https://github.com/monk-eee/azuifer/releases/download/v0.7.0/azuifer.rb)) | Verified native binary for macOS and Linux (`arm64` and `x86_64`), audited in [`monk-eee/homebrew-tap`](https://github.com/monk-eee/homebrew-tap) |
| **crates.io & `cargo-binstall`** | `cargo install azuifer --locked` or `cargo binstall azuifer` | Published on [crates.io](https://crates.io/crates/azuifer) (`0.7.0`); `cargo-binstall` downloads the matching GitHub Release archive without compiling |
| **Container image (GHCR)** | [`ghcr.io/monk-eee/azuifer:0.7.0`](https://github.com/monk-eee/azuifer/pkgs/container/azuifer) | Multi-arch (`linux/amd64`, `linux/arm64`) distroless non-root Azure Linux 3.0 image with BuildKit SBOM, provenance, and signed GitHub build provenance |
| **GitHub Actions (native binary)** | [`monk-eee/azuifer@v0.7.0`](action.yml) (or [`monk-eee/azuifer/.github/actions/setup@v0.7.0`](.github/actions/setup/action.yml)) | Downloads the pinned release archive, enforces `SHA256SUMS`, adds `azuifer` to `PATH`, and optionally starts it and waits for `/readyz` (Linux, macOS, Windows on x64 & ARM64) |
| **GitHub Actions / ADO service container, Testcontainers, .NET Aspire, Compose & dev containers** | `ghcr.io/monk-eee/azuifer:0.7.0`, [packaging/compose.yaml](packaging/compose.yaml), [packaging/compose.azurite.yaml](packaging/compose.azurite.yaml) | Supports both native `serve` and drop-in `azurite` command modes; see [Integrations](docs/integrations.md) and [Testcontainers](docs/testcontainers.md) |
| **Standalone release archives** | [GitHub Releases (`v0.7.0`)](https://github.com/monk-eee/azuifer/releases/tag/v0.7.0) | Linux glibc 2.36+ (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`), macOS (`x86_64`, `aarch64`), Windows (`x86_64`, `aarch64`), plus `SHA256SUMS`, Cargo SPDX 2.3 SBOM (`azuifer-0.7.0-cargo.spdx.json`), and signed build provenance |
| **Docker Hub (opt-in)** | Configured via `DOCKERHUB_IMAGE` in [release.yml](.github/workflows/release.yml) | Optional mirror for forks/deployments; see [Releases](docs/releases.md#opt-in-to-docker-hub) |

### Verify a published package

```sh
# Verify the multi-arch GHCR container image provenance
gh attestation verify oci://ghcr.io/monk-eee/azuifer:0.7.0 --repo monk-eee/azuifer

# Verify a downloaded release archive or Homebrew formula
gh attestation verify azuifer-0.7.0-x86_64-unknown-linux-gnu.tar.gz --repo monk-eee/azuifer
```

### Use in GitHub Actions

**Option A — native binary (fastest, works on Linux, macOS, and Windows):** binds `127.0.0.1` so `UseDevelopmentStorage=true` works with no secret.

`UseDevelopmentStorage=true` uses a public key. On your own machine that means any website you visit can add queue messages and table rows, and with a CORS rule for `*` it can read and delete everything. Set `AZUIFER_ACCOUNT_KEY` for data that matters, and don't use a `*` rule with the public key ([details](docs/integrations.md#the-container-contract)).

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: monk-eee/azuifer@v0.7.0
        with:
          version: v0.7.0
          start: true
          args: --in-memory
      - name: Run integration tests
        env:
          AZURE_STORAGE_CONNECTION_STRING: UseDevelopmentStorage=true
        run: pytest tests/
```

**Option B — GHCR service container (Linux):**

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      azuifer:
        image: ghcr.io/monk-eee/azuifer:0.7.0
        env:
          AZUIFER_BIND: 0.0.0.0
          AZUIFER_IN_MEMORY: "true"
          AZUIFER_SKIP_API_VERSION_CHECK: "true"
          # The development key is public. Only this job can reach the container.
          AZUIFER_ALLOW_DEV_KEY_ON_BIND: "true"
        ports:
          - 10000:10000
          - 10001:10001
          - 10002:10002
          - 10005:10005
    steps:
      - uses: actions/checkout@v4
      - name: Wait for Azuifer
        run: curl --noproxy 127.0.0.1 --fail --retry 10 --retry-connrefused http://127.0.0.1:10005/readyz
      - name: Run integration tests
        env:
          AZURE_STORAGE_CONNECTION_STRING: UseDevelopmentStorage=true
        run: pytest tests/
```

The root [`action.yml`](action.yml) and older `monk-eee/azuifer/.github/actions/setup@<tag>` path run the same setup script with identical inputs and outputs; see [Integrations](docs/integrations.md#github-actions-native-binary).

### Use in Azure DevOps Pipelines

Run Azuifer as a sidecar service container on Microsoft-hosted Ubuntu agents (`azure-pipelines.yml`):

```yaml
trigger:
  - main

pool:
  vmImage: ubuntu-latest

resources:
  containers:
    - container: azuifer
      image: ghcr.io/monk-eee/azuifer:0.7.0
      env:
        AZUIFER_BIND: 0.0.0.0
        AZUIFER_IN_MEMORY: "true"
        AZUIFER_SKIP_API_VERSION_CHECK: "true"
        # The development key is public. Only this job can reach the container.
        AZUIFER_ALLOW_DEV_KEY_ON_BIND: "true"
      ports:
        - 10000:10000
        - 10001:10001
        - 10002:10002
        - 10005:10005

services:
  azuifer: azuifer

steps:
  - script: |
      curl --noproxy 127.0.0.1 --fail --retry 10 --retry-connrefused http://127.0.0.1:10005/readyz
    displayName: Wait for Azuifer
  - script: dotnet test
    displayName: Run integration tests
    env:
      AZURE_STORAGE_CONNECTION_STRING: UseDevelopmentStorage=true
```

For Testcontainers, .NET Aspire, Docker Compose, and dev containers, see the [integration recipes](docs/integrations.md).

### CI and release pipelines

| Workflow | Trigger | What it builds and verifies |
| --- | --- | --- |
| [Rust CI](.github/workflows/rust.yml) | PRs, pushes to `main`, [nightly on macOS](.github/workflows/mac-nightly.yml) if `main` changed, release gate | Docs/conformance/wire-ledger audits, `cargo fmt`, `cargo clippy -D warnings`, full workspace tests, [README command replay](CONTRIBUTING.md#replaying-documented-commands), benchmark smoke, release-packager & setup-action tests on Linux/Windows, and on macOS at night and for releases; LLVM coverage; `cargo-deny`; Azure Linux container + Compose + Azurite drop-in smoke + 4 Azure CLI releases; Python, .NET, JavaScript, Java, and Go Azure SDK suites |
| [Release](.github/workflows/release.yml) | `v*` tags, manual `workflow_dispatch` preview | A preview runs the full Rust CI gate, builds and smoke-tests 6 native archives (Linux glibc tested on Debian, Ubuntu, and Azure Linux), emits Cargo SPDX SBOM, `SHA256SUMS`, and `azuifer.rb`, and builds and tests the `linux/amd64` + `linux/arm64` Azure Linux image. A tag publishes exactly those files as the GitHub Release, with attestations, and the image to GHCR. crates.io ([publish-crates.yml](.github/workflows/publish-crates.yml), Trusted Publishing in the `crates-io` environment) and the Homebrew tap ([sync-homebrew-tap.yml](.github/workflows/sync-homebrew-tap.yml)) follow from the tag when enabled, or run by hand ([Releases](docs/releases.md#native-package-managers-cargo-binstall-and-homebrew)) |

## Run locally

### 1. Install and start standalone

**Native binary (no Docker required):**

```sh
brew install monk-eee/tap/azuifer
# or: cargo install azuifer --locked
azuifer serve --in-memory
curl --noproxy 127.0.0.1 --fail http://127.0.0.1:10005/readyz
```

Check what you installed. CI runs these against the build and compares the output ([CONTRIBUTING](CONTRIBUTING.md#replaying-documented-commands)):

<!-- replay -->
```console
$ azuifer --version
azuifer [version]
```

<!-- replay -->
```console
$ azuifer --help
Local Azure Storage data-plane emulator

Usage: azuifer [OPTIONS] <COMMAND>

Commands:
  serve
  azurite        Run in Azurite drop-in compatibility mode (Blob, Queue, and Table; ADR-0061)
  azurite-blob   Run Blob only with Azurite-compatible CLI flags (ADR-0061)
  azurite-queue  Run Queue only with Azurite-compatible CLI flags (ADR-0061)
  azurite-table  Run Table only with Azurite-compatible CLI flags (ADR-0061)
  config
  status         Show the status of a running instance
  init           Write a commented starter `azuifer.toml` (ADR-0065)
  doctor         Diagnose configuration, ports, and the data directory
  reset          Delete all emulator state under the storage location
  conformance
  seed           Move seed data in and out of a data directory (ADR-0073)
  help           Print this message or the help of the given subcommand(s)

Options:
...
```

`serve` prints each service's URL and then the admin URL, its last startup line. `/readyz` and `/healthz` on the admin port need no token:

<!-- replay -->
```console
$ azuifer serve --in-memory &
blob_url=http://127.0.0.1:10000
queue_url=http://127.0.0.1:10001
table_url=http://127.0.0.1:10002
dfs_url=http://127.0.0.1:10003
file_url=http://127.0.0.1:10004
admin_url=http://127.0.0.1:10005
$ curl -s http://127.0.0.1:10005/readyz
ready
$ curl -s http://127.0.0.1:10005/healthz
ok
```

**Or start the container** with Docker, OpenSSL and Azure CLI (`az`). No repository clone, Azure account, `az login`, or host Rust toolchain is needed. Use the same shell for both steps so the client gets the disposable key.

```sh
export AZUIFER_ACCOUNT_KEY="$(openssl rand -base64 32)"
export AZUIFER_ADMIN_TOKEN="$(openssl rand -hex 32)"
docker run --detach --rm --name azuifer-quickstart --read-only \
  -p 127.0.0.1:10000:10000 -p 127.0.0.1:10005:10005 \
  -e AZUIFER_ACCOUNT_KEY -e AZUIFER_ADMIN_TOKEN ghcr.io/monk-eee/azuifer:0.7.0 \
  serve --bind 0.0.0.0 --in-memory
curl --noproxy 127.0.0.1 --fail --retry 5 --retry-connrefused http://127.0.0.1:10005/readyz
```

To test an unreleased checkout instead, run `docker build -t azuifer:local .` from the repository root and substitute `azuifer:local` for `ghcr.io/monk-eee/azuifer:0.7.0`.

The readiness endpoint returns `ready`. Blob listens on port `10000`; health, readiness, and status are on `10005`. Both ports are published only on localhost. To reach Queue, Table, DFS, or Azure Files from the host, publish `10001` through `10004` the same way. Check the running instance with `docker exec azuifer-quickstart /azuifer status`, which reads the same `AZUIFER_ADMIN_TOKEN`. A read-only container with `--in-memory` has nowhere to write a generated token, so this run supplies one ([admin access](docs/admin-checkpoints.md#admin-access)).

Observability is opt-in and sends nothing unless you configure a destination: `--prometheus` serves `/metrics` on the admin port, `--otlp-endpoint http://collector:4317` (with `--otlp-protocol grpc|http`) exports traces and metrics, and `--log-format json|text` and `--log-file <path>` select the log output. `azuifer doctor` checks configuration, ports, and the data directory, and `azuifer reset --yes` deletes persisted state while the emulator is stopped. See the [Compose example](packaging/compose.yaml), the [Testcontainers guide](docs/testcontainers.md) and the [integration recipes](docs/integrations.md) for CI and local development. To replace Azurite, run the image with Azurite's command line (`azurite --blobHost 0.0.0.0 ...`), which Azuifer accepts, or use [packaging/compose.azurite.yaml](packaging/compose.azurite.yaml); the recipes show what .NET Aspire and Testcontainers need.

Since v0.7.0, metrics and other admin calls need the [admin token](docs/admin-checkpoints.md#admin-access). Health and readiness probes do not need a token; storage clients keep their existing credentials.

### 2. Upload and download a blob

```sh
export AZURE_STORAGE_CONNECTION_STRING="DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=$AZUIFER_ACCOUNT_KEY;BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;"
scratch="$(mktemp -d)"
printf 'hello Azuifer\n' > "$scratch/hello.txt"

az storage container create --name example --auth-mode key --output none
az storage blob upload --container-name example --name hello.txt \
  --file "$scratch/hello.txt" --overwrite false --auth-mode key --output none
az storage blob download --container-name example --name hello.txt \
  --file "$scratch/downloaded.txt" --auth-mode key --output none
cmp "$scratch/hello.txt" "$scratch/downloaded.txt" && printf 'Download matches the upload.\n'
```

This run keeps data in memory. To use a persistent Docker volume, add `--mount type=volume,source=azuifer-data,target=/data` before the image name and replace `--in-memory` with `--location /data`. Keep the same key and volume when recreating the container.

### 3. Optional: HTTPS and bearer tokens

Azure SDKs send bearer tokens only over HTTPS. Start Azuifer with a generated development certificate and reduced-validation bearer tokens, then trust the `tls_cert=` file it prints:

```sh
azuifer serve --in-memory --tls-generate --oauth basic
```

PEM and PFX certificates, validated tokens (`--oauth jwks`), and user-delegation SAS are described in the [Blob guide](docs/compatibility/blob.md#authentication).

## Connect an SDK

Leave the container running and reuse `AZURE_STORAGE_CONNECTION_STRING` from the quickstart. The endpoint includes the account name. Use your SDK's default version; you don't need to pin the client to the `2023-11-03` conformance baseline.

For example, with `azure-storage-blob` installed, read the same blob from Python:

```python
import os

from azure.storage.blob import BlobServiceClient

with BlobServiceClient.from_connection_string(os.environ["AZURE_STORAGE_CONNECTION_STRING"]) as service:
    blob = service.get_blob_client(container="example", blob="hello.txt")
    print(blob.download_blob().readall().decode(), end="")
```

Stop the container with `docker stop azuifer-quickstart` when you're done.

## Interoperability with Azuniverse

Azuifer is built on the shared **[Azuniverse](https://github.com/monk-eee/azuniverse)** platform crates (`0.4.x`) and composes with the rest of the `az*` family over standard Azure wire protocols — no shared database, no private Rust calls, and no mandatory orchestrator:

- **Entra ID RS256 OAuth + RBAC with [Azguard](https://github.com/monk-eee/azguard):** Point Azuifer at Azguard's live JWKS endpoint so unmodified Azure Storage SDKs using `DefaultAzureCredential` authenticate with real RS256 bearer tokens and auto-refresh across key rotations:

```sh
azuifer serve --in-memory --tls-generate \
  --oauth jwks \
  --oauth-jwks http://127.0.0.1:10050/contoso.local/discovery/v2.0/keys \
  --oauth-issuer "http://127.0.0.1:10050/<tenant-id>/,http://127.0.0.1:10050/<tenant-id>/v2.0" \
  --oauth-audience <storage-audience>
```

- **Client-side encryption with [Azcipher](https://github.com/monk-eee/azcipher):** Official Azure Storage Blob SDKs encrypt payloads locally and wrap/unwrap data keys against Azcipher's Key Vault REST API — see [Storage client-side encryption](https://github.com/monk-eee/azcipher/tree/main/examples/storage-cse).
- **Blob events to local webhooks:** With `--event-webhook`, Azuifer posts Azure's `Microsoft.Storage.BlobCreated` and `BlobDeleted` events in the Event Grid or CloudEvents 1.0 schema through the shared `azuniverse-events` crate (`=0.4.0`), with subject and type filters, retries and dead letters. It is off by default, and there is no separate Event Grid emulator: Azuifer posts to the webhook itself. See [Blob events](docs/compatibility/blob.md#blob-events).
- **One-command multi-service stack & Workbench UI:** Launch Azuifer alongside Azcipher, Azbus, Azguard, Azcrate, Azforge, and the optional `azuniverse` Workbench UI (`http://127.0.0.1:10010/ui`, with synchronized `TestClock`, Fault Studio, and Storage Explorer) using the [Azuniverse local stack guide](https://github.com/monk-eee/azuniverse/blob/main/docs/local-stack.md).

| Product | Azure service | Default ports | Role |
| --- | --- | --- | --- |
| **[Azuniverse](https://github.com/monk-eee/azuniverse)** | — | `10010` admin/UI, `10011` identity | Optional shared host and platform libraries: local CA, `TestClock` fan-out and the Workbench `/ui` |
| **Azuifer** *(this repo)* | Azure Storage | `10000`–`10004` data, `10005` admin | Emulates Blob, Queue, Table, Data Lake Storage Gen2 (DFS) and Azure Files |
| **[Azcipher](https://github.com/monk-eee/azcipher)** | Azure Key Vault | `10020` HTTPS, `10021` admin | Emulates secrets, keys and certificates over HTTPS |
| **[Azbus](https://github.com/monk-eee/azbus)** | Azure Service Bus | `10040` AMQP, `10041` HTTP, `10042` admin | Emulates queues, topics and subscriptions over AMQP 1.0, AtomPub and WebSockets |
| **[Azguard](https://github.com/monk-eee/azguard)** | Microsoft Entra ID | `10050` OIDC, `10051` admin | Issues OIDC, OAuth 2.0 and managed identity tokens that the other emulators validate |
| **[Azcrate](https://github.com/monk-eee/azcrate)** | Azure Container Registry | `10060` HTTPS, `10061` admin | Serves OCI Distribution v2 and the ACR `/acr/v1/*` APIs |
| **[Azforge](https://github.com/monk-eee/azforge)** | GitHub and Azure Repos | `10070` Git and APIs, `10071` admin | Serves Git smart HTTP and the GitHub and Azure Repos REST APIs |
| **[Azredit](https://github.com/monk-eee/azredit)** | Azure Cache for Redis | `6380` TLS | A Redis 6.0.20 fork with Entra sign-in, shipped as the Linux container `ghcr.io/monk-eee/azredit` |

For each product's latest release and the Azuniverse versions it pins, see the [family table](https://github.com/monk-eee/azuniverse#the-az-family).

## What works

Azuifer implements **157 of 159 recognized operations**. Blob Rename Container and Table Atom payloads are recognized rejection boundaries, not implemented features.

| Service | Available on Azuifer |
| --- | --- |
| Blob | Containers, block, page, and append blobs, snapshots, versions and soft delete (including soft-deleted containers), blob index tags, Submit Batch, leases, Set Blob Expiry, immutability policies and legal holds, page range diffs, incremental copy, Query Blob Contents (a SQL subset over delimited text and JSON), copy within the instance (external sources only when allowlisted), opt-in `BlobCreated` and `BlobDeleted` events to a local webhook, CORS, ACLs and public access, service properties, and a static website served from `{account}.web.localhost` |
| Queue | Queues, metadata, ACLs, service properties, and messages with visibility timeouts, pop receipts, and TTL |
| Table | Tables, ACLs, every entity operation, OData `$filter` and `$select`, paging, ETag concurrency, and atomic entity-group batches |
| Azure Files | Shares, snapshots, directories, files, ranges, rename, copy, leases, service properties, and SMB permissions including version-gated binary security descriptors. NFS shares support POSIX properties, hard links, and symbolic links over FileREST, not the NFS protocol. |
| Data Lake (DFS) | HNS filesystems with append and flush, reads with ranged MD5, Create Path and Set Path Expiry (`PUT ?comp=expiry`) with DFS `HEAD` and `List Paths` expiry visibility, atomic rename, recursive delete, leases, POSIX ACL inheritance and recursive ACL changes with traversal checks. Blob and DFS share content and ETags. |
| Authentication | Shared Key, Shared Key Lite (not on the DFS host), account and service SAS (including DFS directory SAS), user-delegation SAS, and bearer tokens (`--oauth`), over HTTP or HTTPS (`--tls-generate`, PEM, or PFX), at path-style or host-style endpoints. DFS applies data roles or POSIX ACLs |
| Storage | In-memory or SQLite metadata with persistent payloads, per service |
| Operations | `serve`, drop-in `azurite` (`azurite-blob`, `azurite-queue`, `azurite-table`, and opt-in `--with-dfs` / `--with-files`), `status`, `doctor`, `reset`, and `conformance export` commands; declarative startup seeding (`azuifer.toml`, [ADR-0062](docs/adr.d/0062-declarative-startup-resource-seeding.md)), data fixtures, checkpoints and `seed export` ([developer workflow](docs/fixture-seeding.md#from-a-new-project-to-a-shared-fixture-bundle)); opt-in `--fault-injection` and `--test-clock`; Prometheus `/metrics`, opt-in OpenTelemetry OTLP export, and Compose examples |

Each service guide lists the supported operations, limits, and known differences: [Blob](docs/compatibility/blob.md), [Queue](docs/compatibility/queue.md), [Table](docs/compatibility/table.md), [Azure Files](docs/compatibility/files.md), and [Data Lake](docs/compatibility/dfs.md). Blob and DFS see the same data and ETags on hierarchical namespace (HNS) accounts. The [product specification](docs/specs/azuifer.md) tracks the full set of operations.

## Verify compatibility

The [required CI check](https://github.com/monk-eee/azuifer/actions/workflows/rust.yml) runs the current pinned Azure CLI release and its three predecessors against fresh Azuifer containers. It checks bytes, ranges, metadata, rejected overwrites, ETags, and a hash-matching multipart transfer of **256 MiB + 1 byte**. It also checks `az storage fs` and uses the CLI image's Data Lake SDK to read CLI-uploaded bytes over the DFS endpoint. Each run publishes the image IDs and per-version outcomes as `azure-cli-compatibility`.

See [how to run the same matrix locally](docs/compatibility/blob.md#azure-cli). CI also runs official Azure SDK suites in [Python](.github/workflows/rust.yml), [.NET](tests/dotnet_sdk/Program.cs), [JavaScript](tests/js_sdk/probe.js), [Java](tests/java_sdk/src/main/java/probe/Probe.java), and [Go](tests/go_sdk/main.go). They exercise all five services, including NFS FileREST links and shared Blob/DFS workflows. The .NET, JavaScript, Java and Go jobs also start the server with `--fault-injection` and check, through each SDK, creation-time Blob immutability (ADR-0041), retry recovery from one injected `503` (ADR-0042), FileREST names with `U+FFFE` and `U+FFFF` (ADR-0046), Table UTF-16 `RowKey` order (ADR-0049) and a DFS append with `flush=true` (ADR-0050). Those jobs show client interoperability with Azuifer, not wire equivalence with Azure.

The [Azure contract harness](docs/compatibility/azure-contracts.md) has **187 reviewed Azure cassettes** and **1,585 of 1,646 planned exchanges matched**. The baseline recordings span all five services (Blob, DFS, FileREST, Queue, and Table). The [wire ledger](docs/compatibility/wire-discrepancies.json) tracks 138 pinned discrepancies between documentation, SDK behavior, and live responses. The regular Rust suite replays the fixtures without Azure credentials.

From the built binary, run `azuifer conformance export --format markdown` for the operation states and the matching evidence by service, operation, and auth mode. The default format is JSON. From the published container image:

```sh
docker run --rm ghcr.io/monk-eee/azuifer:0.7.0 conformance export --format markdown
```

## Build natively

Use Rustup and a C compiler for bundled SQLite: Command Line Tools on macOS, GCC or Clang on Linux, or MSVC Build Tools on Windows. From the repository root:

```sh
cargo run --locked -- serve --in-memory
```

Native runs use the same ports. Use `--location ./data` for persistence. The [version policy](docs/adr.d/0045-data-driven-api-version-policy.md) admits published request versions through `2026-12-06` for Blob and DFS, `2026-10-06` for Files and Queue, and `2023-11-03` for Table. `--skip-api-version-check` is an escape hatch for a preview client above its service's ceiling, not a way to enable unimplemented features. SDKs that accept `UseDevelopmentStorage=true` can use it with the loopback endpoints.

Request-header compatibility is separate from API-version admission; see the [Blob guide](docs/compatibility/blob.md) for the applicable rules.

## Project docs

| Start here | What you'll find |
| --- | --- |
| [Onboarding](ONBOARDING.md) | How the pieces fit together and where to contribute |
| [Architecture decision records](docs/adr.d/README.md) | Design choices, alternatives, and the evidence each choice will need |
| [Contributing](CONTRIBUTING.md) | How to propose, validate, and review changes |
| [Releases](docs/releases.md) | Native archives, `cargo-binstall`, Homebrew formula, GHCR Azure Linux images, and Docker Hub opt-in |
| [Changelog](CHANGELOG.md) | Release history and verified scope notes |
| [Integrations](docs/integrations.md) | GitHub Actions setup action, service containers, Testcontainers, .NET Aspire, Compose and dev containers |
| [Benchmarks](docs/benchmarks.md) | Local performance and memory regression reports across releases |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards and how to report conduct concerns privately |
| [Security policy](SECURITY.md) | How to report a security issue privately |
| [Agent instructions](AGENTS.md) | Constraints for automated contributors |

Azuifer is not affiliated with or endorsed by Microsoft. The repository is licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
