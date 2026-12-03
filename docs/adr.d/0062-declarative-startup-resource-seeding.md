# ADR-0062: Declarative startup resource seeding in `azuifer.toml`

- **Status:** Accepted

## Context

In local development, Docker Compose, Testcontainers, .NET Aspire, and CI workflows, applications typically expect a fixed set of empty Azure Storage containers, queues, tables, and file shares to exist before startup. Without built-in seeding, every consumer has to run a separate init script or init container that waits for `/readyz` and issues authenticated HTTP `PUT` / `POST` requests.

[ADR-0043](0043-per-account-toml-configuration.md) already established `[[accounts]]` entries in `azuifer.toml` with strict `deny_unknown_fields` validation and per-account `hns`, `versioning`, and `services` controls. Extending `[[accounts]]` with optional declarative resource seed lists removes that bootstrap boilerplate while preserving 100% backwards compatibility with existing configuration files.

## Decision and scope

- **Four optional resource lists on `[[accounts]]`** (preserving `deny_unknown_fields` on `[[accounts]]` and every nested resource table, so typos fail validation and existing TOML files stay unchanged):
  - `containers` — accepts simple string names (`containers = ["uploads", "exports"]`), inline tables, or `[[accounts.containers]]` tables with `{ name, public_access = "off" | "blob" | "container", metadata = { ... } }`. Defaults: `public_access = "off"`, `metadata = {}`. Container names follow `ContainerName::parse` (including `$web`, `$root`, and `$logs`).
  - `queues` — accepts simple string names (`queues = ["jobs"]`) or tables `{ name, metadata = { ... } }`. Queue names follow `QueueName::parse`.
  - `tables` — accepts a list of table name strings (`tables = ["Users", "Orders"]`). Table names follow `TableName::parse` (original casing preserved; uniqueness enforced ASCII case-insensitively).
  - `shares` — accepts simple string names (`shares = ["docs"]`) or tables `{ name, quota_gib, protocol = "SMB" | "NFS", metadata = { ... } }`. Defaults: `protocol = "SMB"`, store default quota, `metadata = {}`. Share names follow `ShareName::parse`; `quota_gib`, when set, must be in `1..=102_400`; `protocol` matches `"SMB"` or `"NFS"` (ASCII case-insensitive).
- **Validation in `azuifer config validate` and at startup (`src/seed.rs`):**
  - Every resource name is parsed with the service's own validated domain type (`ContainerName`, `QueueName`, `TableName`, `ShareName`) — no parallel name parsers.
  - Metadata keys on containers, queues, and shares must be non-empty C# identifiers (`[A-Za-z_][A-Za-z0-9_]*`), case-insensitively unique, normalized to lowercase (matching HTTP header handling), with XML-safe, HTTP-header-valid values totaling at most 8 KiB per resource.
  - Duplicate resource names within an account are rejected (exact lowercase for containers, queues, and shares; ASCII case-insensitive for tables, e.g., `"Users"` and `"users"` conflict).
  - Cross-checking against per-account `services = [...]`: when an account explicitly limits its services, seeding `containers` requires `blob` or `dfs` (since Blob and DFS share one container/filesystem namespace), `queues` requires `queue`, `tables` requires `table`, and `shares` requires `file`. Error messages name the account and resource kind and never emit account keys.
  - Consistent with ADR-0043's reusable config model, `config validate` validates all configured seeds regardless of `--services`, while `serve` seeds only services enabled for the running process (skipping non-running services without failing, so one `azuifer.toml` works under both `--services blob` and `--services blob,queue,table,dfs,file`).
  - Environment credential overrides (`AZUIFER_ACCOUNT_KEY` / `AZURITE_ACCOUNTS`) replace only the matching account's keys and keep its declared seed resources intact.
- **Strictly idempotent startup execution before serving traffic:**
  - Startup seeding runs immediately after each enabled store opens and before listeners accept requests or `/readyz` reports ready.
  - Seeding uses each store's existing creation API (`Store::create_container`, `queue::store::Store::create_queue`, `table::store::Store::create_table`, `files::store::Store::create_share`) and treats an already-existing resource (`ContainerExists`, `Created::Existing` / `QueueAlreadyExists`, `TableAlreadyExists`, `ShareAlreadyExists`) as a no-op. Existing persisted data, blobs, messages, entities, files, and runtime metadata modifications are never overwritten or deleted across restarts.
  - On accounts with `hns = true`, seeded `containers` are stored in the shared Blob/DFS namespace and are immediately visible as DFS filesystems on port `10003`.
  - Any unexpected storage error during seeding fails startup cleanly so Azuifer never starts serving partially seeded state.

## Unverified

- Azure Storage has no built-in equivalent of a local emulator startup-seeding config file, so this is a local ergonomics feature rather than an Azure wire protocol behavior. No conformance manifests or recording-plan rows are changed.

## Alternatives and consequences

- **Overwriting existing resource metadata/public access on restart:** Rejected. A user or application may mutate metadata, ACLs, or public access at runtime on a persistent volume; silently resetting those on restart would cause data/configuration loss. Startup seeding ensures existence only.
- **Seeding blobs, queue messages, table entities, or file contents in TOML:** Out of scope for this record. Pre-populating data payloads raises binary encoding, size limits, ETag/timestamp determinism, and partial-update conflict questions better handled by client tooling or a future separate ADR if needed.
- **Separate top-level `[seed]` table instead of fields on `[[accounts]]`:** Rejected. Placing seed lists directly under `[[accounts]]` avoids repeating account names, keeps account-scoped invariants (`hns`, `services`, seeds) co-located, and aligns with ADR-0043.

## Verification criteria

- Unit tests in `src/config/tests.rs` (and `src/seed.rs`) verify string and struct/array-of-tables forms, defaults, `public_access` options, SMB/NFS share options and quota bounds, unknown-field rejection, invalid Azure names, invalid metadata keys/values/size, duplicate detection (including case-insensitive table duplicates), per-account `services` mismatch errors, and key-free error messages.
- `tests/runtime/ops_http/seeding.rs` starts Azuifer with seeded resources across all five services (including an HNS account, `public_access = "blob"` anonymous read, metadata on containers/queues/shares, SMB and NFS shares, and `--services` subset skipping), verifies every resource is immediately usable once ready, writes data (blobs, messages, entities, files) plus modified metadata into a persistent store, restarts Azuifer with the same config, and proves seeding is idempotent and preserves all data and runtime metadata.
- `tests/runtime/cli_commands/seeding.rs` drives `azuifer config validate` against valid and invalid seed configurations and verifies environment-key overrides preserve an account's seeds.
