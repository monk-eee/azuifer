# ADR-0063: Opt-in live state reset on the admin listener (`POST /_admin/reset`)

- **Status:** Accepted

## Context

Integration test suites running against Azuifer — including `.NET Aspire`, `Testcontainers`, `pytest`, `xUnit`, `JUnit`, and CI pipelines — frequently need clean state between tests. Today, clearing state requires stopping the emulator, running `azuifer reset` against the data directory (or launching a fresh container), and starting Azuifer again.

Azuifer already gates test-only mutating admin controls behind explicit opt-in flags on the admin listener (`--admin-port`, default `10005`), such as `--test-clock` ([ADR-0012](0012-inject-time-through-one-clock.md)) and `--fault-injection` ([ADR-0042](0042-opt-in-admin-fault-injection.md)). Unlike those loopback-only controls, container-based test harnesses such as `.NET Aspire` and `Testcontainers` commonly bind Azuifer to `0.0.0.0` inside an isolated container while publishing port `10005` on `127.0.0.1` on the host.

## Decision and scope

**Opt-in flag and safety boundary.**

- Add `--admin-reset` (`AZUIFER_ADMIN_RESET`, TOML `admin_reset`), defaulting to `false`, with standard precedence (CLI > environment > TOML > default).
- When disabled (`false`), `/_admin/reset` is not mounted and returns `404 Not Found`.
- `/_admin/reset` is mounted **only** on the admin listener (`--admin-port`, default `10005`), never on any storage service listener (`10000`–`10004`).
- Report `admin_reset: bool` on `GET /status` (`src/admin.rs`) so operators and harnesses can observe whether live reset is enabled.
- Allow `--admin-reset` on container bridge binds (`0.0.0.0`) so `.NET Aspire` / `Testcontainers` containers can expose `127.0.0.1:10005 -> container:10005`, emitting a startup `WARN` log whenever `admin_reset` is enabled on a non-loopback admin listener (mirroring `dev_key_on_non_loopback` in [ADR-0061](0061-azurite-drop-in-cli-and-env-compatibility.md)).

**Admin REST API (`POST /_admin/reset`).**

- `POST /_admin/reset`: wipes state in all running storage services and returns `200 OK` JSON (`Content-Type: application/json`):

  ```json
  {
    "status": "ok",
    "services": ["blob", "dfs", "queue", "table", "file"],
    "cleared": {
      "blob_dfs": { "containers": 1, "blobs": 2, "directories": 1 },
      "queue": { "queues": 1, "messages": 3 },
      "table": { "tables": 1, "entities": 4 },
      "file": { "shares": 1, "nodes": 2 }
    },
    "reseeded": false,
    "faults_cleared": false,
    "clock_reset": false
  }
  ```

- Optional query parameters (unknown query parameters return `400 Bad Request` JSON):
  - `service=<list>`: comma-separated subset of `blob`, `dfs`, `queue`, `table`, `file` (case-insensitive). Unknown names, empty lists, or services not running on this instance return `400 Bad Request`.
  - **Shared Blob/DFS object identity:** Per [ADR-0003](0003-share-the-blob-and-dfs-namespace.md), Blob and Data Lake (DFS) share one SQLite database and namespace. Selecting either `blob` or `dfs` resets that shared namespace, and `"services"` reports every running member of that shared namespace (`blob` and/or `dfs`) so callers observe the exact scope cleared.
  - `reseed=true|false` (default `false`): controls interaction with declarative startup-seeded resources in `azuifer.toml` ([ADR-0062](0062-declarative-startup-resource-seeding.md)). By default (`reseed=false`), `POST /_admin/reset` wipes the selected stores completely empty — including resources that were seeded at startup (which will be created again on a subsequent process restart). Passing `reseed=true` wipes all data in the selected stores and immediately re-applies the configured `azuifer.toml` seeds (`containers`, `queues`, `tables`, `shares`) for those reset services in the same request, reporting `"reseeded": true` (succeeding as a clean no-op when no seeds are configured).
  - `faults=true|false` (default `false`): when `true`, clears all active fault-injection rules ([ADR-0042](0042-opt-in-admin-fault-injection.md)) and reports `"faults_cleared": true`. Requesting `faults=true` when `--fault-injection` is disabled returns `400 Bad Request`.
  - `clock=true|false` (default `false`): when `true`, resets the `--test-clock` manual offset back to `0` ([ADR-0012](0012-inject-time-through-one-clock.md)) and reports `"clock_reset": true`. Requesting `clock=true` when `--test-clock` is disabled returns `400 Bad Request`.

**Per-store reset semantics (in-memory and persistent SQLite + extents).**

- Each store executes its reset inside its normal metadata lock and SQLite transaction off the async executor, leaving the open database connections, schema versions, WAL mode, lock files, and server-level startup configuration intact:
  - **Blob & DFS (`crates/azuifer-blob/src/store/reset.rs`):** Clears `containers` (cascading `blobs`, `directories`, `staged_blocks`, `committed_blocks`, `blob_ranges`, `blob_history`, `history_blocks`, `history_ranges`, `blob_tags`, `blob_lifecycle`, `dfs_staged`), `deleted_containers`, `account_settings` (service properties and CORS), `blob_extents`, and `dfs_staged_bytes`. Preserves `versioned_accounts` (startup configuration from `--versioning-accounts` / `azuifer.toml`). In disk mode, clears the history extent pin table after commit and passes all previously referenced extent IDs through `extent_readers::Readers::reclaim`, so any download stream still in flight finishes safely before its extent is unlinked; in-flight `incoming-*` staging files are left untouched.
  - **Queue (`crates/azuifer-queue/src/store.rs`):** Clears `messages`, `queues`, and `service_properties` in one immediate transaction.
  - **Table (`crates/azuifer-table/src/store.rs`):** Clears `entities`, `tables`, and `service_properties` in one transaction while keeping the monotonic ETag tick counter so post-reset ETags never repeat pre-reset values within the same run.
  - **FileREST (`crates/azuifer-files/src/store/mod.rs`):** Clears `ranges`, `links`, `nodes`, `shares`, `extents`, `permissions`, `deleted_shares`, and `service_properties` in one transaction while preserving `retention_days` (startup configuration from `--share-retention-days`). In disk mode, passes all previously referenced extent IDs through `extent_readers::Readers::reclaim` after commit.
- Both `--in-memory` and persistent (`--location`) instances immediately serve fresh requests after reset, and restarting a persistent instance after reset observes the clean empty state on disk.
- Logs each reset at `INFO` level with the cleared services and never logs account keys, SAS tokens, or data payloads.

## Unverified until live Azure recording

`POST /_admin/reset` is a local emulator test control rather than an Azure Storage data-plane operation, so no Azure recording-plan row is required.

## Alternatives and consequences

- **Stopping and recreating SQLite files on disk** was rejected because open connections, file locks, and concurrent in-flight readers cannot safely delete database files underneath a live server on Windows. Transactional SQL deletes plus `Readers::reclaim` work identically across Linux, macOS, and Windows and keep startup latency at zero.
- **Refusing `--admin-reset` on non-loopback binds** was rejected because `.NET Aspire` and `Testcontainers` bind Azuifer to `0.0.0.0` inside containers and forward `127.0.0.1:10005`. Requiring explicit opt-in (`--admin-reset`), restricting the route to the admin listener, and emitting a startup warning balances usability and safety.
- **Clearing `versioned_accounts` or `share_retention_days` during reset** was rejected because those represent immutable server configuration from CLI/TOML, not user data; resetting user data must not silently disable account versioning or share soft-delete retention for subsequent tests.
- **Clearing faults or test clock implicitly on bare `POST /_admin/reset`** was rejected because test suites using a fixed `--test-clock` offset or persistent fault rule across test cases should opt into `?clock=true` / `?faults=true` explicitly.
- **Re-seeding `azuifer.toml` resources implicitly on bare `POST /_admin/reset`** was rejected so bare `POST /_admin/reset` always guarantees an empty slate (matching offline `azuifer reset`), while `?reseed=true` gives seeded Compose/Testcontainers/Aspire harnesses a single-call reset back to their declared baseline without restarting.

## Verification criteria

- Without `--admin-reset`, `GET /status` reports `"admin_reset": false`, `POST /_admin/reset` returns `404`, and stored data is untouched.
- With `--admin-reset` (both `--in-memory` and persistent `--location` modes), `GET /status` reports `"admin_reset": true`; populating Blob (including snapshots/CORS/WORM policies), DFS (HNS directories/files/ACLs), Queue, Table, and FileREST and calling `POST /_admin/reset` wipes all five services cleanly and allows immediate fresh writes and reads.
- Selective `?service=queue` clears only Queue while preserving Blob/DFS, Table, and FileREST; `?service=blob` clears the shared Blob/DFS namespace and reports both running services; invalid `?service=bogus` or disabled `?faults=true` / `?clock=true` returns `400 Bad Request`.
- With ADR-0062 startup seeds in `azuifer.toml`, bare `POST /_admin/reset` wipes seeded resources empty (`"reseeded": false`), whereas `POST /_admin/reset?reseed=true` wipes runtime payloads and immediately recreates the declared `containers`, `queues`, `tables`, and `shares` (`"reseeded": true`).
- With `--fault-injection` and `--test-clock` enabled, `?faults=true&clock=true` clears active fault rules and resets the test clock offset to zero.
- Restarting a persistent instance after `POST /_admin/reset` observes empty state and zero leaked extent files on disk.
