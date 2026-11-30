# Integrate Azuifer with your tools

Recipes for running Azuifer in CI and in local development without a frontend: a GitHub Action, GitHub service containers, Testcontainers, .NET Aspire, Docker Compose, and dev containers. Every recipe starts the same server; the differences are who starts it and how your code finds it.

## Before you start

| | Native binary | Container |
| --- | --- | --- |
| Started by | The [setup action](#github-actions-native-binary) or `azuifer serve` | Docker, Testcontainers, Aspire or Compose |
| Binds | `127.0.0.1` by default | `0.0.0.0`, so the published ports work |
| Account key | The public development key works, so `UseDevelopmentStorage=true` works | You must supply `AZUIFER_ACCOUNT_KEY`; the public key is refused |
| `--fault-injection`, `--test-clock`, `--oauth basic` | Available | Refused, because they need a loopback bind |

**Release status.** The recipes pin `0.1.0`, the version in [Cargo.toml](../Cargo.toml). The release archives, `SHA256SUMS` and the `ghcr.io/monk-eee/azuifer:0.1.0` image exist only after the tagged [release workflow](releases.md) has run, and a new GHCR package is private until you make it public. Until then, build the image with `docker build -t azuifer:latest .` and use that tag wherever `ghcr.io/monk-eee/azuifer:0.1.0` appears. No `latest` tag is published.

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

## GitHub Actions: native binary

The [setup action](../.github/actions/setup/action.yml) downloads a release archive, checks its SHA-256 against the release's `SHA256SUMS`, puts `azuifer` on `PATH`, and can start it and wait until it is ready. It needs Python 3.9 or newer, which GitHub-hosted runners provide, and it supports Linux, macOS and Windows on x64 and ARM64.

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: monk-eee/azuifer/.github/actions/setup@v0.1.0
        with:
          version: v0.1.0
          start: true
          args: --in-memory --skip-api-version-check
      - run: dotnet test
        env:
          AZURE_STORAGE_CONNECTION_STRING: UseDevelopmentStorage=true
```

The server binds `127.0.0.1` on the default ports, so the public development key works and no secret is needed. Pin the action by tag or commit; the `version` input selects the release to install and is separate from the ref after `@`.

| Input | Default | Meaning |
| --- | --- | --- |
| `version` | required | Release tag such as `v0.1.0`; a bare `0.1.0` also works. `latest` is refused. |
| `repository` | `monk-eee/azuifer` | Repository that publishes the release, as `owner/name`. Its release must be public. |
| `start` | `false` | Start `azuifer serve` in the background. |
| `args` | empty | Extra `serve` arguments, split like a shell command line. |
| `wait-ready` | `true` | With `start`, wait for `azuifer status --ready`. |
| `ready-timeout` | `60` | Seconds to wait before the step fails. |

Outputs: `version`, `install-dir`, and, with `start`, `pid` and `log-file`.

- **Checksums are mandatory.** A missing `SHA256SUMS` entry or a mismatch fails the step before anything is extracted or run. The step also confirms that the binary reports `azuifer <version>`. For provenance, see `gh attestation verify` in [Releases](releases.md).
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
        image: ghcr.io/monk-eee/azuifer:0.1.0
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

Add `10001` to `10004` under `ports` for the other services.

## Testcontainers

The [Testcontainers guide](testcontainers.md) has complete, copy-paste examples for Java, .NET, Node.js, Python and Go. Each one:

- starts `ghcr.io/monk-eee/azuifer:0.1.0` (or your local tag) with `AZUIFER_ACCOUNT_KEY`, `serve --bind 0.0.0.0 --in-memory --skip-api-version-check`, and the six ports exposed;
- waits on `GET /readyz` on port `10005`;
- reads the mapped port from the container instead of hard-coding `10000`, so parallel tests do not collide;
- builds a blob client for `http://<host>:<mapped port>/devstoreaccount1` with the generated key.

## .NET Aspire

Do not use `AddAzureStorage(...).RunAsEmulator(...)` with this image. `RunAsEmulator` starts the container with Azurite's command line (`azurite -l /data --blobHost 0.0.0.0 ...`) and connects with Azurite's public development key. Azuifer has no `azurite` command, and it refuses that key on a non-loopback bind. Add Azuifer as a plain container and hand your projects an ordinary connection string:

```csharp
using System.Security.Cryptography;

var builder = DistributedApplication.CreateBuilder(args);

// Base64 that decodes to 32 through 64 bytes; new for every run.
var key = builder.AddParameter(
    "azuifer-key",
    () => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
    secret: true);

var azuifer = builder.AddContainer("azuifer", "ghcr.io/monk-eee/azuifer", "0.1.0")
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

The `api` project reads `ConnectionStrings__blobs` like any storage connection string, for example `new BlobServiceClient(configuration.GetConnectionString("blobs"))`. Build the other services' endpoints the same way from `queue`, `table`, `dfs` and `files`; the DFS endpoint needs `AZUIFER_HNS_ACCOUNTS=devstoreaccount1` as an extra environment variable. This snippet was compiled against `Aspire.Hosting.AppHost` but is not run in CI.

## Docker Compose

[packaging/compose.yaml](../packaging/compose.yaml) builds the image from this repository and runs it with persistent state and a healthcheck:

```sh
export AZUIFER_ACCOUNT_KEY="$(openssl rand -base64 32)"
docker compose -f packaging/compose.yaml up --build --wait
```

To use Azuifer from your own Compose project, run the image and let your service wait for its healthcheck:

```yaml
services:
  azuifer:
    image: ghcr.io/monk-eee/azuifer:0.1.0
    environment:
      AZUIFER_BIND: 0.0.0.0
      AZUIFER_IN_MEMORY: "true"
      AZUIFER_SKIP_API_VERSION_CHECK: "true"
      AZUIFER_ACCOUNT_KEY: ${AZUIFER_ACCOUNT_KEY:?set AZUIFER_ACCOUNT_KEY to a Base64 key of 32 to 64 bytes}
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
    image: ghcr.io/monk-eee/azuifer:0.1.0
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
| Setup action | The script's download, checksum, extraction, start and readiness logic is unit-tested in `packaging/test_setup_action.py`, including a tampered archive and a forged checksum file. CI also installs and starts the freshly built binary through the same code on Linux, macOS and Windows. Running the action from a workflow needs a published release and has not been exercised end to end. |
| Container settings | The environment-variable configuration, key requirement and healthcheck were run against a locally built image. |
| Service container, Compose, dev container | Same container settings as above. The YAML has not run on GitHub-hosted runners or in a dev container. |
| Aspire | Compiled against `Aspire.Hosting.AppHost`; not started. |
| Testcontainers | See the [Testcontainers guide](testcontainers.md). |
