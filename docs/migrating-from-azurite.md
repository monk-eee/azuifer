# Migrate from Azurite

Start by changing the emulator, not your application. Azuifer's Azurite-compatible commands run Blob, Queue and Table with the familiar development account, and `--with-dfs` and `--with-files` add Data Lake and FileREST next to them. Move to native `serve` when you need a private key or Azuifer's test controls.

**Use a new data directory or volume.** Azuifer does not import Azurite's on-disk format. Repopulate test data through your SDK or fixtures; do not point `--location` at an Azurite directory. Keep the old directory if you need to switch back.

The examples use the [strict API-version policy](adr.d/0045-data-driven-api-version-policy.md) shipped since `v0.3.1` and pin `ghcr.io/monk-eee/azuifer:0.7.0` (or build from a checkout with `cargo build --locked` or `docker build -t azuifer:local .`); there is no `latest` image tag. Releases before `v0.3.1` still need `--skipApiVersionCheck` (`--skip-api-version-check` with native `serve`) for newer storage SDKs.

## What changes

The Azurite column describes its [upstream documented surface](https://github.com/Azure/Azurite/blob/main/README.md), not every third-party extension. Check both projects' support matrices for your operations; neither emulator replaces testing against Azure.

| Area | Azuifer | Azurite / migration consequence |
| --- | --- | --- |
| Services | Blob, Queue, Table, Data Lake Gen2 (DFS) and Azure Files FileREST in one process. | Blob, Queue and Table. Existing clients can keep those services' default ports. |
| Hierarchical namespace | An HNS account shares object identity between Blob and DFS; a Blob write is visible through DFS. | Moving to DFS requires an HNS account and a separate DFS endpoint, not just changing the Blob URL. |
| Runtime and container | A Rust executable without a Node.js installation; the Azure Linux image runs as UID `65532` and supports a read-only root filesystem. | Node.js/TypeScript-based, distributed through npm, VS Code and Docker; upstream also describes development standalone-executable packaging. No comparative RAM, size or startup benchmark is claimed here. |
| Test-state setup | Declarative resources and disk-backed payload fixtures; offline `seed export` writes selected state as a reusable fixture bundle. | Existing SDK setup scripts remain usable. Azuifer's fixture configuration and export command are not Azurite storage-format converters. |
| Rewind during tests | Opt-in live reset/reseed and named, coherent checkpoints across the running services. | These are Azuifer-specific admin APIs, not replacements for similarly named Azure operations. |
| Diagnostics and time | Opt-in redacted request inspector, test-clock advancement and deterministic fault rules. | Azurite's `--debug` / `--silent` flags map to logging; they do not enable Azuifer's inspector. Test-clock and fault injection require a loopback-bound native process. |
| Verification | Normalized live-Azure cassettes, Python/.NET/JavaScript/Java/Go SDK suites, a four-release Azure CLI matrix and AzCopy workflows. | Azurite has its own tests and compatibility matrix. These are scoped Azuifer checks, not a blanket claim of Azure parity or four different CLI products. |
| Scope limits | Local data-plane emulation; FileREST SMB/NFS share semantics are REST behavior, not kernel mounts. | Neither choice provides an ARM control plane or a real SMB/NFS server for operating-system mounts. |

Use the [conformance manifests](../specs/conformance/) and [live-Azure recording plan](compatibility/azure-recording-plan.md) to check what is implemented, locally tested, or compared with Azure. A matched recording is not an `exact` claim for an entire operation.

## First swap: keep Blob, Queue and Table

1. Stop Azurite so its ports are free.
2. Use the binary you built (`target/debug/azuifer`), install a suitable [release](releases.md), or use the container recipes below.
3. Start with a fresh directory:

   ```sh
   azuifer azurite --location ./azuifer-data
   ```

4. Keep `UseDevelopmentStorage=true` for a client using the default loopback endpoints and public `devstoreaccount1` key. Run your existing integration tests before adopting new controls.

To compare both emulators without moving Azurite, use different Azuifer ports:

```sh
azuifer azurite --blobPort 11000 --queuePort 11001 --tablePort 11002 --location ./azuifer-data
```

Give the client explicit endpoints rather than `UseDevelopmentStorage=true`. This example contains only the well-known **public development key**, never an Azure account key:

```text
DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;BlobEndpoint=http://127.0.0.1:11000/devstoreaccount1;QueueEndpoint=http://127.0.0.1:11001/devstoreaccount1;TableEndpoint=http://127.0.0.1:11002/devstoreaccount1;
```

Changing ports does not change the account. Custom accounts or keys also require an explicit connection string.

### Add Data Lake and Files

Azurite has no Data Lake or Files service. From `v0.4.0`, `azuifer azurite` can run them next to Blob, Queue and Table, still with the public development account:

```sh
AZUIFER_HNS_ACCOUNTS=devstoreaccount1 azuifer azurite --with-dfs --with-files --location ./azuifer-data
```

| Flag | Meaning |
| --- | --- |
| `--with-dfs` | Starts Data Lake Storage Gen2 on `10003`. |
| `--dfsHost`, `--dfsPort` | Move it. The host defaults to `--blobHost`, then `127.0.0.1`. Require `--with-dfs`. |
| `--with-files` | Starts Azure Files on `10004`. |
| `--filesHost`, `--filesPort` | Move it, with the same default host. Require `--with-files`. |

Bare `azuifer azurite` still starts only Blob, Queue and Table. The flags are refused by `azurite-blob`, `azurite-queue` and `azurite-table`, which run one service, and they never change the secure defaults of `azuifer serve`.

`UseDevelopmentStorage=true` names only the Blob, Queue and Table endpoints, so give Data Lake and Files clients explicit endpoints (`http://127.0.0.1:10003/devstoreaccount1` and `http://127.0.0.1:10004/devstoreaccount1`) with the same public key. Data Lake filesystem operations need an account with a hierarchical namespace, which is what `AZUIFER_HNS_ACCOUNTS` provides; `--with-dfs` does not enable one by itself, because that changes how Blob names behave for existing Azurite tests. With it, the same container is visible through both the Blob and Data Lake endpoints.

### CLI and environment mapping

Run `azuifer azurite --help` for the supported compatibility flags. The native column applies to `azuifer serve`; it is not a promise that every `AZUIFER_*` setting overrides a compatibility-mode flag.

| Azurite input accepted by Azuifer | Native `serve` equivalent | Boundary |
| --- | --- | --- |
| `azurite`, `azurite-blob`, `azurite-queue`, `azurite-table` | `serve --services blob,queue,table` or one service | Bare drop-in mode starts only these three; `--with-dfs` and `--with-files` opt in to Data Lake and Files. |
| `--blobHost`, `--queueHost`, `--tableHost` | `--bind` / `AZUIFER_BIND` | Drop-in accepts separate hosts; native `serve` uses one bind address. |
| `--blobPort` | `--port` / `AZUIFER_PORT` | Default `10000`. |
| `--queuePort` | `--queue-port` / `AZUIFER_QUEUE_PORT` | Default `10001`. |
| `--tablePort` | `--table-port` / `AZUIFER_TABLE_PORT` | Default `10002`. |
| `-l`, `--location` | `--location` / `AZUIFER_LOCATION` | Use an Azuifer-owned directory. |
| `--inMemoryPersistence` | `--in-memory` / `AZUIFER_IN_MEMORY` | Drop-in rejects combining this with `--location`. |
| `--extentMemoryLimit` | `--memory-limit` / `AZUIFER_MEMORY_LIMIT` | Drop-in takes MiB and requires in-memory mode; the native limit is bytes, with different accounting. Azurite defaults to half of the machine's memory, Azuifer to a quarter of the memory of the machine or its container, in drop-in mode too. |
| `-L`, `--loose` | `--compatibility-mode lenient` / `AZUIFER_COMPATIBILITY_MODE=lenient` | Ignores only allowlisted non-semantic names, not unsupported security or protocol semantics. |
| `--skipApiVersionCheck` | `--skip-api-version-check` / `AZUIFER_SKIP_API_VERSION_CHECK` | Optional fallback for a preview client's date above the service's strict maximum. Does not enable missing operations or accept malformed dates. |
| `--disableProductStyleUrl` | Use path-style service endpoints | Drop-in forces account identity from the path. |
| `-s`, `--silent` | Logging configuration | Suppresses INFO, not WARN/ERROR. |
| `-d`, `--debug [path]` | `--log-file` for file output | Drop-in enables DEBUG; the optional path receives logs. |
| `--cert`, `--key`, `--pwd` | `--tls-cert`, `--tls-key`, or `--tls-pfx` / `--tls-pfx-password` | PEM and PFX forms; `--oauth basic` additionally requires HTTPS and loopback. |
| `--disableTelemetry` | No action needed | Accepted no-op; Azuifer telemetry is opt-in. |
| `AZURITE_ACCOUNTS` | The same variable, TOML accounts, or `AZUIFER_ACCOUNT_NAME` / `AZUIFER_ACCOUNT_KEY` | Account rules below apply in either mode. |

Do not assume other Azurite environment variables or newer flags are translated. For example, replace `AZURITE_SKIP_API_VERSION_CHECK=true` with `--skipApiVersionCheck` in drop-in mode, or use `AZUIFER_SKIP_API_VERSION_CHECK=true` with native `serve`. Nonempty `AZURITE_DB` is rejected; Azuifer does not use Azurite's external database backend. Unknown CLI flags fail rather than being silently ignored.

`--loose` is deliberately bounded. An unimplemented encryption, copy or immutability header may still return `501 NotImplemented`; removing that validation would hide a difference your application needs to test.

### Accounts and security

- `AZURITE_ACCOUNTS="account1:key1[:key2];account2:key3"` accepts one or two Base64 keys per account, each decoding to 32 through 64 bytes. These are placeholders, not literal valid keys.
- A nonempty custom account list disables implicit `devstoreaccount1` unless you include it. An empty/whitespace variable is treated as absent.
- TOML accounts load first; `AZURITE_ACCOUNTS` updates/appends their keys while preserving features and seeds; `AZUIFER_ACCOUNT_NAME` / `AZUIFER_ACCOUNT_KEY` override last. Azuifer reads this once at startup, unlike Azurite's documented periodic account refresh. Restart to change account configuration.
- Bare `serve --bind 0.0.0.0` refuses the public development key. Drop-in `azurite` explicitly accepts it and logs a warning. Native `--allow-dev-key-on-bind` / `AZUIFER_ALLOW_DEV_KEY_ON_BIND=true` is the equivalent opt-in, for isolated tests only.
- Prefer a generated per-run key for containers. Publish ports on loopback and protect the admin listener: since v0.7.0 its controls need the [admin token](admin-checkpoints.md#admin-access), which is not an Azure Storage credential, but keep it private anyway. The public-key opt-in does **not** make `--test-clock`, `--fault-injection` or `--oauth basic` safe on a bridge bind; those remain refused.

## Swap a CI or local launcher

### GitHub Actions: native binary

1. Remove the Azurite install/start step.
2. Set `AZUIFER_RELEASE` in your repository variables to the published binary tag you want to test, then add the setup action before your tests:

   ```yaml
   - uses: monk-eee/azuifer@v0.7.0
     with:
       version: ${{ vars.AZUIFER_RELEASE }}
       start: true
       args: --in-memory
   - run: dotnet test
     env:
       AZURE_STORAGE_CONNECTION_STRING: UseDevelopmentStorage=true
   ```

3. Keep your language setup and test command. The action verifies the release checksum, starts `serve` on loopback and waits for readiness; the runner owns its lifetime.

The action ref and downloaded `version` are separate pins. See the [complete workflow and input contract](integrations.md#github-actions-native-binary), including bounded download retries in the published action (from v0.4.0).

### GitHub Actions: service container

1. Set the repository variable `AZUIFER_IMAGE` to a pinned, pullable image (for example `ghcr.io/monk-eee/azuifer:0.7.0`).
2. Configure through environment variables: GitHub's service block does not replace the image command. For an isolated, throwaway job using the public account:

   ```yaml
   services:
     storage:
       image: ${{ vars.AZUIFER_IMAGE }}
       env:
         AZUIFER_BIND: 0.0.0.0
         AZUIFER_IN_MEMORY: "true"
         AZUIFER_ALLOW_DEV_KEY_ON_BIND: "true"
       ports:
         - "127.0.0.1:10000:10000"
         - "127.0.0.1:10001:10001"
         - "127.0.0.1:10002:10002"
         - "127.0.0.1:10005:10005"
   ```

3. Wait before your existing test step:

   ```sh
   curl --noproxy '*' --fail --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:10005/readyz
   ```

4. Keep `UseDevelopmentStorage=true` for tests running directly on that runner. For a containerized test job, use the service DNS name and container ports in explicit connection strings instead of loopback.

For private-key settings and client wiring, use the [complete service-container recipe](integrations.md#github-actions-service-container). Do not expose this public-key service to other users or use it as shared infrastructure.

### Docker Compose

1. Keep the Azurite volume untouched and choose a new Compose project/volume.
2. Start the checked-in drop-in recipe. It pulls the published image, so it needs no clone and no build (copy `packaging/compose.azurite.yaml` if you have no checkout):

   ```sh
   export AZUIFER_IMAGE=ghcr.io/monk-eee/azuifer:0.7.0
   docker compose -p azuifer-migration -f packaging/compose.azurite.yaml config --quiet
   docker compose -p azuifer-migration -f packaging/compose.azurite.yaml up --wait
   ```

3. Connect with `UseDevelopmentStorage=true`. The recipe publishes only Blob, Queue and Table on loopback, uses a named `/data` volume, runs non-root with a read-only root filesystem, and checks readiness by executing `/azuifer status --ready` inside the container.
4. Stop with `docker compose -p azuifer-migration -f packaging/compose.azurite.yaml down`. This retains data; do not add `-v` unless you intend to delete that project's volume.

For every listener and a private key, use [the native Compose recipe](../packaging/compose.yaml) and supply `AZUIFER_ACCOUNT_KEY` as described there. Set `AZUIFER_HNS_ACCOUNTS=devstoreaccount1` in its service environment if you need DFS operations, not just the published DFS port.

Both checked-in recipes use `AZUIFER_IMAGE` to override their default image. The example above selects `0.7.0`; for a local build, run `docker build -t azuifer:local .` and set `AZUIFER_IMAGE=azuifer:local`. They use fixed host ports, so do not start them together. For parallel runs, make a project-owned copy with distinct host ports as well as a distinct project name.

To add Data Lake and Files to the Azurite recipe, add `--with-dfs` and `--with-files` to its `command`, publish `10003` and `10004` on `127.0.0.1`, and set `AZUIFER_HNS_ACCOUNTS: devstoreaccount1` in its `environment`. The checked-in file does not include them, so it stays a plain Azurite swap. The image has no shell; replace waits for Azurite log lines or shell commands with Azuifer readiness probes.

### Testcontainers: .NET, Java, JavaScript, Python and Go

If you use .NET's specialized `Testcontainers.Azurite`, an image-only swap fails: the builder replaces the entrypoint with `azurite` and waits for Azurite log messages. Preserve its port/connection-string helpers but override both:

```csharp
await using var storage = new AzuriteBuilder("ghcr.io/monk-eee/azuifer:0.7.0")
    .WithEntrypoint("/azuifer", "azurite")
    .WithInMemoryPersistence()
    .WithCommand("--loose")
    .WithWaitStrategy(Wait.ForUnixContainer()
        .UntilCommandIsCompleted("/azuifer", "status", "--ready"))
    .Build();
await storage.StartAsync();
var connectionString = storage.GetConnectionString();
```

Imports and the exact builder behavior are in [the .NET drop-in recipe](integrations.md#net-testcontainersazurite). Its admin listener stays on container loopback, so use the executable probe rather than an externally mapped admin port.

For generic containers in **all five languages**, follow the same steps:

1. Use `ghcr.io/monk-eee/azuifer:0.7.0` (or build `azuifer:local` from an unreleased checkout).
2. Generate a 32-byte random key, Base64-encode it, and set `AZUIFER_ACCOUNT_KEY`.
3. Use command `serve --bind 0.0.0.0 --in-memory` without overriding `/azuifer`.
4. Expose the service ports you need and admin `10005` on random host ports; wait for HTTP `200` from `/readyz`.
5. Build each client endpoint from the container host and mapped port, with `/devstoreaccount1`. Keep teardown in the language's cleanup scope.

| Language | Command configuration | Complete runnable client recipe |
| --- | --- | --- |
| .NET | `.WithCommand("serve", "--bind", "0.0.0.0", "--in-memory")` | [Generic ContainerBuilder and Blob SDK](testcontainers.md#net) |
| Java | `.withCommand("serve", "--bind", "0.0.0.0", "--in-memory")` | [GenericContainer and Blob SDK](testcontainers.md#java) |
| JavaScript / TypeScript | `.withCommand(["serve", "--bind", "0.0.0.0", "--in-memory"])` | [Node.js GenericContainer and Blob SDK](testcontainers.md#nodejs) |
| Python | `.with_command("serve --bind 0.0.0.0 --in-memory")` | [DockerContainer and Blob SDK](testcontainers.md#python) |
| Go | `Cmd: []string{"serve", "--bind", "0.0.0.0", "--in-memory"}` | [ContainerRequest and Blob SDK](testcontainers.md#go) |

The linked recipes include imports, dependencies, key generation, readiness and cleanup rather than just image substitutions. For DFS, also pass `--hns-accounts devstoreaccount1`; a mapped port alone does not enable HNS. Native Files uses port `10004`, not an SMB/NFS mount.

### .NET Aspire

For Blob, Queue and Table, keep `RunAsEmulator` and change **both** registry and image. Set `AZUIFER_IMAGE_TAG` to a published GHCR tag containing the new policy. Use a fresh resource name/volume instead of attaching the previous Azurite volume:

```csharp
var tag = Environment.GetEnvironmentVariable("AZUIFER_IMAGE_TAG")
    ?? throw new InvalidOperationException("Set AZUIFER_IMAGE_TAG to a published version.");
var storage = builder.AddAzureStorage("azuiferstorage")
    .RunAsEmulator(emulator => emulator
        .WithImageRegistry("ghcr.io")
        .WithImage("monk-eee/azuifer", tag)
        .WithDataVolume());
var blobs = storage.AddBlobs("blobs");
var queues = storage.AddQueues("queues");
var tables = storage.AddTables("tables");
```

Keep your application references to those child resources. Setting only `WithImage` leaves Aspire's default `mcr.microsoft.com` registry in place. Aspire's generated Azurite command works with `/azuifer` as entrypoint, unlike the Testcontainers builder override.

`RunAsEmulator` does not accept a data-lake-enabled resource. For DFS and Files use the [plain-container Aspire recipe](integrations.md#all-five-services-a-plain-container), enable the HNS account, and supply explicit endpoints. The emulator model/image and generated CLI arguments have been checked; the complete AppHost lifecycle is not an end-to-end verification claim.

## Replace setup scripts with repeatable state

The published **v0.7.0 binary** supports this fixture, checkpoint and export workflow along with the strict GA client defaults. These controls are local test infrastructure, not Azure APIs.

1. **Generate configuration in a fresh project directory.**

   ```sh
   azuifer init --hns --seed
   ```

   This writes `azuifer.toml`, a loopback bind, `./azuifer-data`, the public account and starter resources. Remove `skip_api_version_check = true` if present in the generated or an existing config to use strict admission. `init` refuses to overwrite an existing file without `--force`.

2. **Declare your baseline.** Keep the generated account name/key and HNS settings. Remove its `containers = ["uploads"]` line, then append this declaration **after the account's other resource lists**:

   ```toml
   [[accounts.containers]]
   name = "uploads"
   blobs = [
     { name = "hello.txt", content = "hello", content_type = "text/plain", metadata = { origin = "fixture" } },
   ]
   ```

   The [fixture guide](fixture-seeding.md) covers disk files, queue messages, typed Table entities and FileREST files. File sources are relative to the config; together they have to fit in `--memory-limit`, by default a quarter of the memory of the machine or its container. Missing objects are added on restart, but existing live content is not overwritten and existing queues are not refilled.

3. **Validate, then start with the controls your tests need.**

   ```sh
   azuifer config validate --config azuifer.toml
   azuifer serve --config azuifer.toml --admin-checkpoints --admin-reset --request-log-size 1000
   ```

   Keep that terminal running. Fixture loading finishes before readiness. All five listeners run by default; the generated HNS account makes the blob fixture visible through DFS too.

4. **Capture once, restore between tests without restarting.** In another terminal, wait for readiness and save the baseline. Admin calls other than `/readyz` and `/healthz` send the [admin token](admin-checkpoints.md#admin-access), which Azuifer generated in the data directory:

   ```sh
   admin_curl() {
     printf 'header = "Authorization: Bearer %s"\n' "$(cat ./azuifer-data/admin-token)" |
       curl -fsS --config - "$@"
   }
   curl -fsS http://127.0.0.1:10005/readyz
   admin_curl -X POST http://127.0.0.1:10005/_admin/checkpoints/baseline
   # Run your application's mutations, then restore before the next test.
   admin_curl -X POST http://127.0.0.1:10005/_admin/checkpoints/baseline/restore
   ```

   Capture returns `201`; restore returns `204`. The request gate makes capture/restore coherent across stores. This is not a constant-time snapshot: copies consume time and disk proportional to state. A persistent name survives restart; an in-memory name does not. Checkpoints include leases, pending work and the test-clock **offset**, not a frozen instant. They do not rewind credentials, configuration, inspector history or telemetry. See [checkpoint limits and failure recovery](admin-checkpoints.md).

   To discard API-built state and return to the startup fixtures instead, use `POST /_admin/reset?reseed=true`. Bare reset empties stores; reseeding creates new queue message IDs. Blob and DFS reset together.

5. **Diagnose differences before relaxing validation.**

   ```sh
   admin_curl 'http://127.0.0.1:10005/_admin/requests?service=blob&status=4xx&limit=20'
   ```

   The opt-in inspector omits bodies and credential headers and redacts known credential query fields. It still holds paths and client IDs; treat it as private. Native loopback `--test-clock` and `--fault-injection` can make expiry and failure scenarios repeatable; do not add these flags to the bridge-bound container recipes.

6. **Export a portable baseline.** Stop the process before running:

   ```sh
   azuifer seed export --config azuifer.toml --location ./azuifer-data --out ./fixtures-bundle
   azuifer config validate --config ./fixtures-bundle/azuifer.toml
   azuifer serve --config ./fixtures-bundle/azuifer.toml --location ./fresh-data
   ```

   Export opens its own private loopback instance, so the source directory must be free. Copy it first if recovery/expiry must not change its bytes. Keys are public placeholders unless you explicitly request `--include-keys`; review exported **data** before checking it in.

   The bundle carries data and account features, not server settings. The command above uses strict version admission. Re-enable admin controls explicitly if needed.

   A bundle is selected fixtures, not a full-fidelity backup: it omits versions/snapshots/tombstones, CPK/page/append blobs, leases/ETags/timestamps, HNS ACLs/empty directories, invisible queue messages and those beyond the first 32, and NFS file contents. Review the command's skipped-item output and [full export contract](fixture-seeding.md#export-a-data-directory-as-fixtures). Checkpoints stay in their original data directory, not in the bundle.

## Evidence and remaining checks

- Compatibility translation: [ADR-0061](adr.d/0061-azurite-drop-in-cli-and-env-compatibility.md) and [the flag/environment implementation](../src/azurite_compat.rs).
- Startup/reset: [ADR-0062](adr.d/0062-declarative-startup-resource-seeding.md), [ADR-0063](adr.d/0063-opt-in-admin-live-reset.md) and [the command implementation](../src/commands.rs).
- Current test controls: [inspector](adr.d/0070-admin-request-inspector.md), [payload fixtures](adr.d/0071-declarative-fixture-seeding.md), [checkpoints](adr.d/0072-admin-state-checkpoints.md) and [export](adr.d/0073-exportable-seed-bundles.md).
- Packaging behavior: [integration verification boundaries](integrations.md#what-is-verified), [Compose persistence smoke](../tests/compose_smoke.py), [drop-in container journeys](../tests/azurite_drop_in_smoke.py) and [the CI workflow](../.github/workflows/rust.yml). A tested image contract does not mean every service-container YAML or complete Aspire AppHost was executed.

Keep a small real-Azure test suite for your application's critical operations, API versions and authentication modes. Neither loose mode nor a successful local SDK call proves parity outside the recorded scenarios.
