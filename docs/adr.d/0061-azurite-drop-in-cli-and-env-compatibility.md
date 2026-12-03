# ADR-0061: Azurite drop-in CLI, environment, and container compatibility

- **Status:** Accepted

## Context

Container orchestrators and test harnesses — notably `.NET Aspire` (`AddAzureStorage(...).RunAsEmulator(...)`), `Testcontainers.Azurite`, and existing Docker Compose setups — launch Azure Storage emulators with Azurite's command line and environment contract:

- Because Azuifer's container image sets `ENTRYPOINT ["/azuifer"]`, overriding the container command with `azurite --blobHost 0.0.0.0 --blobPort 10000 --queueHost 0.0.0.0 --queuePort 10001 --tableHost 0.0.0.0 --tablePort 10002 ...` invokes `/azuifer azurite ...` directly without modifying `Dockerfile`.
- Existing Compose and CI definitions pass custom Shared Key accounts via `AZURITE_ACCOUNTS="account1:key1[:key2];account2:key3"`.
- Containerized `.NET Aspire` and `Testcontainers.Azurite` workflows bind `0.0.0.0` inside an isolated container bridge while clients connect with `UseDevelopmentStorage=true` (the well-known `devstoreaccount1` public development key). Today, Azuifer's [ADR-0006](0006-default-to-local-only.md) guard refuses the public development key on every non-loopback bind, with no explicit opt-in for isolated containers.

We want Azuifer to work as a drop-in Azurite container and CLI replacement without weakening `azuifer serve`'s bare-host security defaults or silently accepting unsupported security-sensitive options.

## Decision and scope

### 1. `AZURITE_ACCOUNTS` environment variable (all subcommands)

Support `AZURITE_ACCOUNTS` in `account1:key1[:key2];account2:key1[:key2]` format (with an optional trailing `;`) wherever Azuifer loads configuration (`serve`, `azurite`, `config validate`, `doctor`, `reset`):

- An unset, empty, or whitespace-only `AZURITE_ACCOUNTS` is treated as absent so Compose templates (`AZURITE_ACCOUNTS=${AZURITE_ACCOUNTS:-}`) do not break startup.
- Each semicolon-separated segment must contain 2 or 3 non-empty colon-separated fields (`name`, `key1`, optional `key2`). Duplicate account names, empty segments (such as `;;` or a leading `;`), invalid account names, invalid Base64, or keys outside Azuifer's 32–64 decoded byte range are rejected at startup without ever printing key material.
- **Precedence:** TOML `[[accounts]]` is loaded first; `AZURITE_ACCOUNTS` updates keys on matching TOML account names (preserving TOML `hns`/`versioning`/`services` settings) and appends new accounts; `AZUIFER_ACCOUNT_NAME` + `AZUIFER_ACCOUNT_KEY` overrides or adds that account with highest precedence. When any account is supplied via TOML or environment, the default `devstoreaccount1` account is not added automatically (matching Azurite).
- Azuifer reads `AZURITE_ACCOUNTS` once at startup rather than polling environment variables at runtime.

### 2. Explicit non-loopback dev-key opt-in (`--allow-dev-key-on-bind`)

- Keep bare `azuifer serve --bind 0.0.0.0` (and `config validate --bind 0.0.0.0`) strictly refusing the well-known public development Shared Key (`PUBLIC_DEV_KEY`) per [ADR-0006](0006-default-to-local-only.md).
- Add an explicit boolean opt-in `--allow-dev-key-on-bind` / `AZUIFER_ALLOW_DEV_KEY_ON_BIND` (and TOML `allow_dev_key_on_bind`, default `false`).
- Only when explicitly opted in — or when started through the explicit `azuifer azurite` drop-in subcommand — is `PUBLIC_DEV_KEY` permitted on a non-loopback bind. Whenever the server starts with `PUBLIC_DEV_KEY` on a non-loopback interface, it emits a `WARN`-level startup log (visible even under `--silent`) warning that the well-known key should only be used inside an isolated container or private development network.
- Unverified bearer mode (`--oauth basic`), `--test-clock`, and `--fault-injection` remain strictly loopback-only even under `azuifer azurite`.

### 3. `azuifer azurite` and single-service drop-in subcommands (`src/azurite_compat.rs`)

Add `azuifer azurite` (all three services `blob,queue,table`, extendable via `AZUIFER_SERVICES`) and the single-service aliases `azuifer azurite-blob`, `azuifer azurite-queue`, and `azuifer azurite-table` (each scoping the running service set to that single service and rejecting host/port flags belonging to other services), translating Azurite's documented CLI flags directly into Azuifer's typed `Config` with the admin listener pinned to loopback so the container `HEALTHCHECK` remains local:

- **Endpoints:** `--blobHost`, `--blobPort` (10000), `--queueHost`, `--queuePort` (10001), `--tableHost`, `--tablePort` (10002). Hosts accept IPv4/IPv6 literals or `localhost` (`127.0.0.1`). When `--blobPort 0` is given and `AZUIFER_ADMIN_PORT` is unset, the admin port also defaults to `0` to prevent parallel test collisions; otherwise it stays on `10005` for container health checks.
- **Persistence & limits:** `-l`/`--location <path>` (rejected when combined with `--inMemoryPersistence`), `--inMemoryPersistence`, and `--extentMemoryLimit <megabytes>` (converted to bytes for `memory_limit`, rejected without `--inMemoryPersistence`). Non-empty `AZURITE_DB` is rejected rather than silently ignored.
- **Protocol & addressing:** `-L`/`--loose` selects Azuifer's `lenient` compatibility mode ([ADR-0038](0038-named-compatibility-mode.md), [ADR-0040](0040-strict-unknown-headers-across-all-services.md), ignoring only the explicit non-semantic header list, never security/semantic headers); `--skipApiVersionCheck` disables API version rejection; `--disableProductStyleUrl` disables host-style `{account}.{service}.{domain}` extraction on Blob, Queue, and Table so account names are always parsed from the URI path; `--disableTelemetry` is accepted as a no-op ([ADR-0007](0007-opt-in-opentelemetry.md)).
- **Logging:** `-s`/`--silent` raises the log level to `WARN` (suppressing `INFO` request access logs while keeping warnings and errors); `-d`/`--debug [path]` enables `DEBUG` logging and, when a path is supplied, routes logs to that file.
- **TLS & OAuth:** `--cert <path>`, `--key <path>`, and `--pwd <password>` map to Azuifer's PEM (`--cert` + `--key`) or PKCS#12 PFX (`--cert` with `--pwd` or `.pfx`/`.p12` extension) TLS settings, rejecting conflicting or incomplete combinations without printing passwords. `--oauth basic` requires `--cert` (HTTPS) and loopback binding; unknown `--oauth` values are rejected.
- **Version:** `-v` / `--version` prints the Azuifer version. Unknown Azurite flags fail fast at argument parsing.
- **Extensions (opt-in, not Azurite flags):** `azuifer azurite` accepts `--with-dfs` (Data Lake, default port 10003) and `--with-files` (Azure Files, default port 10004), each adding its service to the running set (`AZUIFER_SERVICES` still extends the base set). `--dfsHost`/`--dfsPort` and `--filesHost`/`--filesPort` move them; the host defaults to `--blobHost` (then `127.0.0.1`), and `--blobPort 0` keeps their ports ephemeral like the others. The port and host flags require their `--with-*` flag. All six are refused by `azurite-blob`, `azurite-queue` and `azurite-table`, and bare `azuifer azurite` still starts only Blob, Queue and Table. `--with-dfs` does not enable a hierarchical namespace; Data Lake filesystem operations still need `AZUIFER_HNS_ACCOUNTS`. The public development key already opted in by the `azurite` command covers these listeners too, so bare `azuifer serve` defaults are unchanged.

## Alternatives and consequences

- **Relaxing `azuifer serve --bind 0.0.0.0` by default** was rejected because it breaks [ADR-0006](0006-default-to-local-only.md) and would expose a fresh bare-host installation running with the public development key.
- **Adding a shell wrapper script in `Dockerfile`** was rejected because `Dockerfile` is a distroless minimal image with no shell and native binary users benefit from `azuifer azurite` directly on macOS, Linux, and Windows.
- **Mapping `--loose` to ignore every unknown `x-ms-*` header** was rejected because Azuifer intentionally refuses unknown semantic/security headers (encryption, leases, immutability, checksums) even in `lenient` mode ([ADR-0038](0038-named-compatibility-mode.md)). Clients relying on Azurite silently ignoring unimplemented encryption or copy headers will still receive `501 NotImplemented`.

- **Making `--with-dfs` imply a hierarchical namespace** was rejected because an HNS account changes how Blob names and listings behave, which would silently alter existing Azurite tests. Users opt in with `AZUIFER_HNS_ACCOUNTS`.

## Verification criteria

- Unit tests in `src/azurite_compat.rs` verify `AZURITE_ACCOUNTS` parsing (single/multiple accounts, optional secondary key, trailing semicolon, empty env var, malformed segments, duplicates, invalid Base64, short keys, bad account names without key leakage) and Azurite flag translation and validation (`--blobHost`/`--queueHost`/`--tableHost`, `localhost`, `--loose`, `--skipApiVersionCheck`, `--inMemoryPersistence`, `--extentMemoryLimit`, `--location` conflict, `--cert`/`--key`/`--pwd`, `--oauth`, `--silent`, `--debug`, `--disableProductStyleUrl`, `--disableTelemetry`, `AZURITE_DB` rejection).
- Real-binary CLI integration tests in `tests/runtime/cli_commands/azurite_compat.rs` launch `azuifer azurite`, `azuifer azurite-blob`, `azuifer azurite-queue`, and `azuifer azurite-table` with Azurite flags and verify live Blob, Queue, and Table requests succeed for both `UseDevelopmentStorage=true` (`devstoreaccount1`) and custom `AZURITE_ACCOUNTS` (including secondary key rotation), verify single-service aliases start only their named service and reject mismatched service flags, verify `--disableProductStyleUrl` forces path-style routing on `{name}.blob.{domain}` hosts, verify `--debug <file>` writes logs to disk, verify `--allow-dev-key-on-bind` / `AZUIFER_ALLOW_DEV_KEY_ON_BIND=true` opt-in behavior and startup warning on non-loopback binds, and confirm bare `azuifer serve --bind 0.0.0.0` still refuses the public development key.
- Unit tests also cover `--with-dfs`/`--with-files` (services added, host inherited from `--blobHost`, default and ephemeral ports, refusal by single-service commands and without the matching `--with-*` flag), and a real-binary test starts `azuifer azurite --with-dfs --with-files` and creates a container, queue, table, filesystem and share against the development account while bare `azurite` still starts three services.
- `tests/compose_smoke.py` (also with `--azurite`) runs `packaging/compose.yaml` and `packaging/compose.azurite.yaml` through their `AZUIFER_IMAGE` override with no `build:` section.
- Containerized end-to-end smoke tests in `tests/azurite_drop_in_smoke.py` run against the built Azure Linux distroless image (`azuifer:ci`) in CI, exercising the Aspire/Testcontainers `azurite` command, `AZURITE_ACCOUNTS` + `--inMemoryPersistence`, single-service `azurite-blob`, and bare `serve --bind 0.0.0.0` refusal.
