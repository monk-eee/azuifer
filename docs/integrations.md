# Integrate Azuifer with your tools

Recipes for running Azuifer in CI and in local development without a frontend: a GitHub Action, GitHub service containers, Testcontainers, .NET Aspire, Docker Compose, and dev containers. Every recipe starts the same server; the differences are who starts it and how your code finds it.

## Before you start

| | Native binary | Container |
| --- | --- | --- |
| Started by | The [setup action](#github-actions-native-binary) or `azuifer serve` | Docker, Testcontainers, Aspire or Compose |
| Binds | `127.0.0.1` by default | `0.0.0.0`, so the published ports work |
| Account key | The public development key works, so `UseDevelopmentStorage=true` works | `serve` needs `AZUIFER_ACCOUNT_KEY` and refuses the public key; the [`azurite` command](#replacing-azurite) accepts it |
| `--fault-injection`, `--test-clock`, `--oauth basic` | Available | Refused, because they need a loopback bind |

**Release status.** The examples pin [`v0.7.0`](https://github.com/monk-eee/azuifer/releases/tag/v0.7.0), which has six native archives, `SHA256SUMS`, and the public multi-arch image [`ghcr.io/monk-eee/azuifer:0.7.0`](https://github.com/monk-eee/azuifer/pkgs/container/azuifer) (see [Releases](releases.md)). No `latest` tag is published. To test unreleased commits from a local checkout instead, build with `docker build -t azuifer:local .` and substitute `azuifer:local`.

### The container contract

| Item | Value |
| --- | --- |
| Ports | Blob `10000`, Queue `10001`, Table `10002`, Data Lake (DFS) `10003`, Files `10004`, admin `10005` |
| Readiness | `GET /readyz` on `10005` returns `200` with `ready`; the image also has a `HEALTHCHECK` that runs `/azuifer status --ready` |
| Account | `devstoreaccount1` unless you set `AZUIFER_ACCOUNT_NAME` |
| Key | `AZUIFER_ACCOUNT_KEY`: Base64 that decodes to 32 through 64 bytes. Use a fresh one per run. |
| Settings without a command line | Settings have `AZUIFER_*` variables, listed by `azuifer serve --help`. A tool that cannot change the command (such as a GitHub service container) sets `AZUIFER_BIND=0.0.0.0`, `AZUIFER_IN_MEMORY=true` and `AZUIFER_SKIP_API_VERSION_CHECK=true`. |
| Endpoints | Path style: `http://<host>:<mapped port>/devstoreaccount1` |

`--skip-api-version-check` lets SDKs that send a newer `x-ms-version` than the Blob baseline (`2023-11-03`) work; leave it out to test a client pinned to the baseline. The [Testcontainers guide](testcontainers.md) has the full table and per-language details.

Fault injection (`/_admin/faults`) is not reachable in a container: `--fault-injection` requires a loopback bind, and a container must bind `0.0.0.0`. Use the native binary when a test needs injected faults.

**Names.** The table shows which names a request may use in its URL; the port does not matter ([ADR-0087](adr.d/0087-check-host-and-origin-headers.md)). Anything else gets `403`.

| Listener | Works without a flag | To add a name |
| --- | --- | --- |
| Storage, `10000` to `10004` | `localhost`, any IP address, names without a dot such as `azuifer`, private names (`*.localhost`, `*.internal` such as `host.docker.internal`, `*.local`, `*.test`, `*.home.arpa`), and `*.core.windows.net` | `--allow-host NAME` or `--allow-host "*.DOMAIN"`; `AZUIFER_ALLOW_HOST`; TOML `allow_host` |
| Admin, `10005` | `localhost`, `127.0.0.1` and `[::1]`; with `--bind 0.0.0.0`, as in a container, also any IP address, names without a dot and private names. `/healthz` and `/readyz` answer to any name, so probes and health checks need nothing. | `--allow-admin-host NAME`; `AZUIFER_ALLOW_ADMIN_HOST`; TOML `allow_admin_host` |

So containers, Compose services and scrapers need no flag. These do: a custom storage domain, Azure's government and China domains and `*.storage.azure.net`, Docker's `container.network` names, and `azuifer.my-namespace` in Kubernetes. `azuifer` and `azuifer.my-namespace.svc.cluster.local` don't. The variables take a comma-separated list. Only add names you control.

**Websites and the public key.** These checks are not authentication. The admin API refuses requests from other websites; the storage listeners treat them as Azure does, where only the account key and the CORS rules decide. The development key is public, so it protects nothing:

| Key and CORS rules | What any website you visit can do |
| --- | --- |
| Public key, no CORS rule (the default) | Add queue messages, hide existing ones for up to 7 days, create tables and add rows. The browser stops it from reading answers, overwriting and deleting. |
| Public key, a rule for every website: `AllowedOrigins` `*`, `http://*` or `https://*` | What the rule's methods and headers allow, up to reading, overwriting and deleting everything. Azuifer logs a warning when such a rule is used. |
| Your own key | Nothing without the key or a SAS |

Set `AZUIFER_ACCOUNT_KEY` if the data matters to you, and never combine the public key with a `*` rule; name your application's origin instead.

The request inspector is reachable: start the container with `--request-log-size 1000` (or `AZUIFER_REQUEST_LOG_SIZE=1000`) and read `http://127.0.0.1:10005/_admin/requests` to see the last requests your client made, with their status, `x-ms-error-code` and client request ID ([ADR-0070](adr.d/0070-admin-request-inspector.md)). Filter with `?service=blob&status=4xx&limit=20`. The buffer is in memory, holds paths and client IDs but never bodies or credentials, and is off by default. Since v0.7.0 every admin route except `/healthz` and `/readyz` needs the [admin token](admin-checkpoints.md#admin-access) as `Authorization: Bearer <token>`; set `AZUIFER_ADMIN_TOKEN` or `AZUIFER_ADMIN_TOKEN_FILE` on the container so you know it. Publish the admin port on `127.0.0.1` only.

## Replacing Azurite

For a side-by-side comparison, exact flag and account mappings, and a staged CI migration, see [Migrating from Azurite](migrating-from-azurite.md).

Azuifer's image has `ENTRYPOINT ["/azuifer"]`, so a tool that starts an Azurite container with `azurite --blobHost 0.0.0.0 ...` as its command runs `azuifer azurite --blobHost 0.0.0.0 ...` instead ([ADR-0061](adr.d/0061-azurite-drop-in-cli-and-env-compatibility.md)). The command accepts Azurite's flags, including `--blobHost`, `--queueHost`, `--tableHost`, the three ports, `--location`, `--inMemoryPersistence`, `--loose`, `--skipApiVersionCheck` and `--disableProductStyleUrl`, and reads `AZURITE_ACCOUNTS`. `azurite-blob`, `azurite-queue` and `azurite-table` start one service. It runs Blob, Queue and Table only; DFS and Files need `serve`.

Clients use the public development account, so `UseDevelopmentStorage=true` and `devstoreaccount1` work without a key.

**Security.** That key is public. Bare `azuifer serve --bind 0.0.0.0` still refuses it. The `azurite` command, `--allow-dev-key-on-bind` and `AZUIFER_ALLOW_DEV_KEY_ON_BIND=true` accept it on a non-loopback bind and log a `WARN` at startup. Use that only in an isolated container or private network, and publish the ports on `127.0.0.1`. `--oauth basic`, `--test-clock` and `--fault-injection` stay loopback-only even then.

`--loose` ignores only Azuifer's list of non-semantic headers. A client that relies on Azurite silently ignoring an unimplemented encryption, copy or immutability header still gets `501 NotImplemented`.

Set `AZUIFER_PROMETHEUS=true` to scrape `GET /metrics` on the admin listener in drop-in mode; the scraper sends the admin token. It is off by default. For example, `azuifer_http_requests_total{service="queue",status="201"}` counts Queue requests that returned HTTP `201`, separately from Blob and Table requests.

The tools below differ in what they override, so the swap is not the same one line for each.

## GitHub Actions: native binary

The [setup action](../.github/actions/setup/action.yml) downloads a release archive, checks its SHA-256 against the release's `SHA256SUMS`, puts `azuifer` on `PATH`, and can start it and wait until it is ready. It needs Python 3.9 or newer, which GitHub-hosted runners provide, and it supports Linux, macOS and Windows on x64 and ARM64.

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
          args: --in-memory --skip-api-version-check
      - run: dotnet test
        env:
          AZURE_STORAGE_CONNECTION_STRING: UseDevelopmentStorage=true
```

The server binds `127.0.0.1` on the default ports, so the public development key works and no secret is needed. Pin the action by tag or commit; the `version` input selects the release to install and is separate from the ref after `@`.

**Root action and GitHub Marketplace.** The repository root carries an [`action.yml`](../action.yml) with the same inputs, outputs and setup script as `.github/actions/setup`, plus the Marketplace name and branding. It ships from `v0.5.0`, so `uses: monk-eee/azuifer@<tag>` works for that release and later ones, and the release can be listed on GitHub Marketplace as **Set up Azuifer**. Releases before `v0.5.0` do not contain it; for those, use `monk-eee/azuifer/.github/actions/setup@<tag>`. That path stays supported in later releases, so existing pins keep working; a test keeps the two manifests' inputs and outputs identical.

| Input | Default | Meaning |
| --- | --- | --- |
| `version` | required | Release tag such as `v0.7.0`; a bare `0.7.0` also works. `latest` is refused. |
| `repository` | `monk-eee/azuifer` | Repository that publishes the release, as `owner/name`. Its release must be public. |
| `start` | `false` | Start `azuifer serve` in the background. |
| `args` | empty | Extra `serve` arguments, split like a shell command line. |
| `wait-ready` | `true` | With `start`, wait for `azuifer status --ready`. |
| `ready-timeout` | `60` | Seconds to wait before the step fails. |

Outputs: `version`, `install-dir`, and, with `start`, `pid` and `log-file`.

- **Checksums are mandatory.** A missing `SHA256SUMS` entry or a mismatch fails the step before anything is extracted or run. The step also confirms that the binary reports `azuifer <version>`. For provenance, see `gh attestation verify` in [Releases](releases.md).
- **Download retries.** The published action (from `v0.4.0`) makes at most three download attempts for HTTP `429`, `5xx`, `618` (`jwt:expired`) and transient connection errors, waiting one then two seconds between attempts. Retries are logged; an exhausted retry budget fails the step. Other HTTP failures, such as a missing asset, fail immediately.
- **Readiness.** The probe uses `--admin-port` from `args`, then `AZUIFER_ADMIN_PORT`, then `10005`. If a `--config` file changes the admin port, repeat it in `args`.
- **Lifetime.** Nothing stops the background server; the runner ends it with the job. If it fails to start, the step prints the tail of the log.
- **Install only.** Leave `start` off to use `azuifer` in later steps yourself, for example `azuifer serve --in-memory &`.

## GitHub Actions: service container

A `services:` block cannot change a container's command, so configure it with environment variables. This runs the image with the same settings as the commands above.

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
          # Test-only value, not a secret; any Base64 key of 32 to 64 bytes works.
          AZUIFER_ACCOUNT_KEY: dGVzdC1vbmx5LWF6dWlmZXItY2ktc2VydmljZS1rZXktMDE=
        ports:
          - 10000:10000
          - 10005:10005
    steps:
      - uses: actions/checkout@v4
      - run: curl --noproxy '*' --fail --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:10005/readyz
      - run: dotnet test
        env:
          AZURE_STORAGE_CONNECTION_STRING: DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=dGVzdC1vbmx5LWF6dWlmZXItY2ktc2VydmljZS1rZXktMDE=;BlobEndpoint=http://127.0.0.1:10000/devstoreaccount1;
```

Add `10001` to `10004` under `ports` for the other services. To use the public development account instead of a key, replace `AZUIFER_ACCOUNT_KEY` with `AZUIFER_ALLOW_DEV_KEY_ON_BIND: "true"` and `AZURE_STORAGE_CONNECTION_STRING` with `UseDevelopmentStorage=true`; the key is public, so do this only for a throwaway service the job alone can reach.

## Testcontainers

### .NET: `Testcontainers.Azurite`

Changing only the image does not work. `AzuriteBuilder` overrides the container entrypoint with `azurite`, which the Azuifer image does not contain (`exec: "azurite": executable file not found`), and waits for Azurite's own log lines, which Azuifer does not print. Two overrides fix both:

```csharp
using DotNet.Testcontainers.Builders;
using Testcontainers.Azurite;

await using var azurite = new AzuriteBuilder("ghcr.io/monk-eee/azuifer:0.7.0")
    .WithEntrypoint("/azuifer", "azurite")
    .WithInMemoryPersistence()
    .WithCommand("--loose", "--skipApiVersionCheck")
    .WithWaitStrategy(Wait.ForUnixContainer()
        .UntilCommandIsCompleted("/azuifer", "status", "--ready"))
    .Build();
await azurite.StartAsync();

var connectionString = azurite.GetConnectionString(); // Blob, Queue and Table, mapped ports
```

The builder keeps its default arguments (`--blobHost 0.0.0.0 --queueHost 0.0.0.0 --tableHost 0.0.0.0`), so the container runs `/azuifer azurite --blobHost 0.0.0.0 ... --inMemoryPersistence --loose --skipApiVersionCheck`. The readiness check runs inside the container because under `azurite` the admin listener stays on the container's loopback, so `/readyz` is not reachable through a mapped port. The image has no shell, so wait with a command like this one, not a shell script.

The connection string uses the public account. To use your own accounts, set `AZURITE_ACCOUNTS` with `.WithEnvironment(...)` and build the connection string yourself. The snippet above was run against a locally built image with the Blob, Queue and Table SDKs. `AZURITE_ACCOUNTS` is covered by the [container smoke test](../tests/azurite_drop_in_smoke.py) but not through Testcontainers.

### Other languages and the private-key form

The [Testcontainers guide](testcontainers.md) has complete examples for Java, .NET, Node.js, Python and Go that start `serve` with a private key. Each example:

- starts the image with `AZUIFER_ACCOUNT_KEY`, `serve --bind 0.0.0.0 --in-memory --skip-api-version-check`, and the six ports exposed;
- waits on `GET /readyz` on port `10005`;
- reads the mapped port from the container instead of hard-coding `10000`, so parallel tests do not collide;
- builds a blob client for `http://<host>:<mapped port>/devstoreaccount1` with the generated key.

## .NET Aspire

### Blob, Queue and Table: swap the emulator image

`RunAsEmulator` starts its container with `azurite -l /data --blobHost 0.0.0.0 --queueHost 0.0.0.0 --tableHost 0.0.0.0 --disableProductStyleUrl --skipApiVersionCheck` and connects with the public development account. Azuifer's `azurite` command accepts exactly that, so only the image changes:

```csharp
var storage = builder.AddAzureStorage("storage")
    .RunAsEmulator(emulator => emulator
        .WithImageRegistry("ghcr.io")
        .WithImage("monk-eee/azuifer", "0.7.0")
        .WithDataVolume());

var blobs = storage.AddBlobs("blobs");
var queues = storage.AddQueues("queues");
var tables = storage.AddTables("tables");
```

Set the registry separately. `RunAsEmulator` fixes it to `mcr.microsoft.com`, and `WithImage("ghcr.io/monk-eee/azuifer", ...)` alone leaves it there, so the reference becomes `mcr.microsoft.com/ghcr.io/monk-eee/azuifer`. Use `WithDataVolume()` for state; the image runs as user `65532`, so a bind mount from `WithDataBindMount()` must be writable by that user (not tested). `RunAsEmulator` throws for a storage resource with data lake enabled, so DFS needs the next recipe.

The image reference was confirmed by building the AppHost model with this code. The image was also run with `RunAsEmulator`'s arguments and a fresh named volume: it became healthy, logged the public-key `WARN`, and served a Blob container through the SDK. The AppHost itself was not started.

### All five services: a plain container

The recipe above runs Blob, Queue and Table. To get Data Lake (DFS) and Files too, add Azuifer as a plain container with its own key and hand your projects an ordinary connection string:

```csharp
using System.Security.Cryptography;

var builder = DistributedApplication.CreateBuilder(args);

// Base64 that decodes to 32 through 64 bytes; new for every run.
var key = builder.AddParameter(
    "azuifer-key",
    () => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
    secret: true);

var azuifer = builder.AddContainer("azuifer", "ghcr.io/monk-eee/azuifer", "0.7.0")
    .WithEnvironment("AZUIFER_BIND", "0.0.0.0")
    .WithEnvironment("AZUIFER_IN_MEMORY", "true")
    .WithEnvironment("AZUIFER_SKIP_API_VERSION_CHECK", "true")
    .WithEnvironment("AZUIFER_ACCOUNT_KEY", key)
    .WithHttpEndpoint(targetPort: 10000, name: "blob")
    .WithHttpEndpoint(targetPort: 10001, name: "queue")
    .WithHttpEndpoint(targetPort: 10002, name: "table")
    .WithHttpEndpoint(targetPort: 10003, name: "dfs")
    .WithHttpEndpoint(targetPort: 10004, name: "files")
    .WithHttpEndpoint(targetPort: 10005, name: "admin")
    .WithHttpHealthCheck("/readyz", endpointName: "admin");

var blobs = ReferenceExpression.Create(
    $"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey={key};BlobEndpoint={azuifer.GetEndpoint("blob")}/devstoreaccount1;");

builder.AddProject<Projects.Api>("api")
    .WithEnvironment("ConnectionStrings__blobs", blobs)
    .WaitFor(azuifer);

builder.Build().Run();
```

The `api` project reads `ConnectionStrings__blobs` like any storage connection string, for example `new BlobServiceClient(configuration.GetConnectionString("blobs"))`. Build the other services' endpoints the same way from `queue`, `table`, `dfs` and `files`; the DFS endpoint needs `AZUIFER_HNS_ACCOUNTS=devstoreaccount1` as an extra environment variable. This snippet was compiled against `Aspire.Hosting.AppHost` but is not run in CI. The `admin` endpoint serves `/readyz`, `/healthz` and, with the admin token, `/status`; `/_admin/faults` is not available in a container (see above).

## Docker Compose

[packaging/compose.yaml](../packaging/compose.yaml) runs the published image with persistent state and a healthcheck. It needs no clone and no build; set `AZUIFER_IMAGE` to run a different image, such as a local build:

```sh
export AZUIFER_ACCOUNT_KEY="$(openssl rand -base64 32)"
export AZUIFER_IMAGE=ghcr.io/monk-eee/azuifer:0.7.0
docker compose -f packaging/compose.yaml up --wait
```

For an existing Azurite Compose setup, [packaging/compose.azurite.yaml](../packaging/compose.azurite.yaml) runs the `azurite` command with Azurite's flags, `--loose`, `--skipApiVersionCheck` and a persistent `/data` volume, and publishes Blob, Queue and Table on `127.0.0.1` only:

```sh
export AZUIFER_IMAGE=ghcr.io/monk-eee/azuifer:0.7.0
docker compose -f packaging/compose.azurite.yaml up --wait
```

Clients then use `UseDevelopmentStorage=true`. It starts no DFS, Files or published admin port, so use `compose.yaml` when you need those or a private key. With `--with-dfs` and `--with-files` (from `v0.4.0`), you can add those flags to its `command` and publish `10003` and `10004` instead; see [Migrate from Azurite](migrating-from-azurite.md#add-data-lake-and-files). `python tests/compose_smoke.py --azurite` brings the file up, writes a blob, a queue message and a table entity, restarts the service, and reads them back; CI runs it.

To use Azuifer from your own Compose project with a private key, run the image and let your service wait for its healthcheck:

```yaml
services:
  azuifer:
    image: ghcr.io/monk-eee/azuifer:0.7.0
    environment:
      AZUIFER_BIND: 0.0.0.0
      AZUIFER_IN_MEMORY: "true"
      AZUIFER_SKIP_API_VERSION_CHECK: "true"
      AZUIFER_ACCOUNT_KEY: ${AZUIFER_ACCOUNT_KEY:?set AZUIFER_ACCOUNT_KEY to a Base64 key of 32 to 64 bytes}
      # A read-only in-memory container can't write a generated admin token.
      AZUIFER_ADMIN_TOKEN: ${AZUIFER_ADMIN_TOKEN:?set AZUIFER_ADMIN_TOKEN, for example with openssl rand -hex 32}
    ports:
      - "127.0.0.1:10000:10000"
      - "127.0.0.1:10005:10005"
    read_only: true
  app:
    build: .
    environment:
      AZURE_STORAGE_CONNECTION_STRING: DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=${AZUIFER_ACCOUNT_KEY};BlobEndpoint=http://azuifer:10000/devstoreaccount1;
    depends_on:
      azuifer:
        condition: service_healthy
```

Between containers the endpoint host is the service name, `azuifer`, not `localhost`.

## Dev containers

Run Azuifer as a Compose service next to your development container, so the code in the container reaches it by name. In `.devcontainer/devcontainer.json`:

```json
{
  "name": "my-app",
  "dockerComposeFile": "compose.yaml",
  "service": "app",
  "workspaceFolder": "/workspaces/my-app",
  "forwardPorts": ["azuifer:10000"],
  "postCreateCommand": "curl --fail --retry 10 --retry-connrefused --retry-delay 1 http://azuifer:10005/readyz"
}
```

and in `.devcontainer/compose.yaml`:

```yaml
services:
  app:
    image: mcr.microsoft.com/devcontainers/base:ubuntu
    command: sleep infinity
    volumes:
      - ..:/workspaces/my-app:cached
    environment:
      # Test-only key shared with the azuifer service below; not a secret.
      AZURE_STORAGE_CONNECTION_STRING: DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=dGVzdC1vbmx5LWF6dWlmZXItY2ktc2VydmljZS1rZXktMDE=;BlobEndpoint=http://azuifer:10000/devstoreaccount1;
    depends_on:
      azuifer:
        condition: service_healthy
  azuifer:
    image: ghcr.io/monk-eee/azuifer:0.7.0
    environment:
      AZUIFER_BIND: 0.0.0.0
      AZUIFER_IN_MEMORY: "true"
      AZUIFER_SKIP_API_VERSION_CHECK: "true"
      AZUIFER_ACCOUNT_KEY: dGVzdC1vbmx5LWF6dWlmZXItY2ktc2VydmljZS1rZXktMDE=
```

Add `10001` to `10004` to `forwardPorts` to reach the other services from your host.

## What is verified

| Recipe | Evidence |
| --- | --- |
| Setup action | The script's download, checksum, extraction, start and readiness logic is unit-tested in `packaging/test_setup_action.py`, including transient HTTP recovery and exhaustion, a tampered archive and a forged checksum file. Published checksums for [`v0.1.0`](../packaging/fixtures/v0.1.0/SHA256SUMS), [`v0.2.0`](../packaging/fixtures/v0.2.0/SHA256SUMS), [`v0.3.0`](../packaging/fixtures/v0.3.0/SHA256SUMS), [`v0.3.1`](../packaging/fixtures/v0.3.1/SHA256SUMS), [`v0.4.0`](../packaging/fixtures/v0.4.0/SHA256SUMS), [`v0.5.0`](../packaging/fixtures/v0.5.0/SHA256SUMS), [`v0.5.2`](../packaging/fixtures/v0.5.2/SHA256SUMS), [`v0.5.3`](../packaging/fixtures/v0.5.3/SHA256SUMS), [`v0.6.0`](../packaging/fixtures/v0.6.0/SHA256SUMS), [`v0.6.1`](../packaging/fixtures/v0.6.1/SHA256SUMS), [`v0.6.2`](../packaging/fixtures/v0.6.2/SHA256SUMS) and [`v0.7.0`](../packaging/fixtures/v0.7.0/SHA256SUMS) are pinned; offline tests cover every platform's archive selection and reject forged archives. The published `v0.4.0` action installed and started `azuifer 0.4.0` and passed readiness on GitHub-hosted Linux, macOS and Windows runners ([Release smoke run 47092282408](https://github.com/monk-eee/azuifer/actions/runs/47092282408)). Other setup-action platform mappings are covered offline. |
| Container settings | The environment-variable configuration, key requirement and healthcheck were run against a locally built image. The published `ghcr.io/monk-eee/azuifer:0.6.1` image starts, becomes ready and stores a blob on `linux/amd64` and `linux/arm64`, and its GitHub provenance attestation verifies ([run](https://github.com/monk-eee/azuifer/actions/runs/51479797468)). <!-- keep-version 0.6.1: dated evidence from a run against the published 0.6.1 image --> |
| Service container, Compose, dev container | Same container settings as above. The YAML has not run on GitHub-hosted runners or in a dev container. |
| Aspire | The `RunAsEmulator` swap compiles against `Aspire.Hosting.Azure.Storage`, its resolved image reference was inspected, and its arguments were run against the image. The AppHost itself was not started. The plain-container recipe compiles only. |
| Testcontainers.Azurite | The snippet was run against a locally built image with the Blob, Queue and Table SDKs. |
| `compose.azurite.yaml` | `tests/compose_smoke.py --azurite` runs in CI. |
| Testcontainers | See the [Testcontainers guide](testcontainers.md). |
