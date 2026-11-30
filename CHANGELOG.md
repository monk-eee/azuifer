# Changelog

All notable changes to Azuifer are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases use [Semantic Versioning](https://semver.org/spec/v2.0.0.html). While the major version is `0`, releases are published as prereleases (`0.x`).

## [0.1.0] - Unreleased

Initial release of Azuifer, a single-binary, non-root Azure Linux local Azure Storage data-plane emulator written in Rust (`rust-toolchain.toml` pinned to `1.100.0`).

### Added

- **Five Azure Storage services in one executable** (153 of 155 recognized operations across [specs/conformance/](specs/conformance/), with Blob Rename Container and Table Atom payloads explicitly recognized and rejected):
  - **Blob** (port `10000`, [docs/compatibility/blob.md](docs/compatibility/blob.md)): containers, block/page/append blobs, staged blocks, page range diffs, incremental copy, snapshots, versioning, blob and container soft delete, permanent delete (`deletetype=permanent`), blob index tags, `Submit Batch`, leases, `Set Blob Expiry`, container-level and per-blob immutability policies and legal holds (including creation-time WORM headers), `Query Blob Contents` SQL subset (including `CASE`, `IS NULL`/`IS MISSING`, `TRIM`/`SUBSTRING`, `LIKE ... ESCAPE`, and timestamp functions over CSV/JSON/Arrow/Avro), allowlisted external copy sources, CORS, ACLs and public access, service properties, secondary `-secondary` read-only endpoints and `Get Blob Service Stats`, and static website hosting (`{account}.web.localhost`).
  - **Queue** (port `10001`, [docs/compatibility/queue.md](docs/compatibility/queue.md)): queues, metadata, ACLs, service properties, `-secondary` read-only stats/reads, and messages with visibility timeouts, pop receipts, and TTL.
  - **Table** (port `10002`, [docs/compatibility/table.md](docs/compatibility/table.md)): tables, ACLs, service properties, `-secondary` read-only stats/reads, entity CRUD/merge/upsert, OData `$filter` and `$select`, continuation paging, UTF-16 `RowKey` ordering, ETag concurrency, and atomic entity-group batch transactions.
  - **Data Lake Storage Gen2 / DFS** (port `10003`, [docs/compatibility/dfs.md](docs/compatibility/dfs.md)): HNS filesystems sharing content, metadata, and ETags with Blob; path create/append/flush (including single-RTT `append&flush=true`), ranged reads with MD5/CRC64, `Create Path` and `Set Path Expiry` (`PUT ?comp=expiry`) with `HEAD` and `List Paths` expiry visibility, atomic rename, recursive delete, leases, POSIX ACL inheritance and recursive ACL updates with traversal checks, and container-level and per-blob WORM enforcement.
  - **Azure Files FileREST** (port `10004`, [docs/compatibility/files.md](docs/compatibility/files.md)): shares, share snapshots and soft delete, directories, files, byte ranges, rename, copy, leases, handles, service properties, SMB permissions (including version-gated binary security descriptors), trailing-dot and `x-ms-file-request-intent` handling, and NFS FileREST POSIX properties, hard links, and symbolic links.
- **Authentication, TLS, and addressing**: Shared Key, Shared Key Lite, account and service SAS (including Blob snapshot `sr=bs`, version `sr=bv`, and DFS directory `sr=d` + `sdd` SAS), user-delegation SAS (including `srh`/`srq` response overrides), and bearer tokens (`--oauth off|basic|jwks`), over HTTP or HTTPS (`--tls-generate`, PEM, or PFX), with path-style and host-style endpoints and `--compatibility-mode strict|lenient`.
- **Persistence, durability, and operations** (admin port `10005`): in-memory or SQLite WAL + immutable extent-file storage with crash recovery and in-flight reader pinning; `serve`, `azurite` (drop-in Azurite flag translation, `AZURITE_ACCOUNTS`, and `--allow-dev-key-on-bind` — [ADR-0061](docs/adr.d/0061-azurite-drop-in-cli-and-env-compatibility.md)), `status`, `doctor`, `reset`, and `conformance export` commands; `/healthz`, `/readyz`, `/status`, opt-in Prometheus `/metrics`, opt-in OpenTelemetry OTLP export, structured logging, `--test-clock`, and `--fault-injection`.
- **Container and release packaging** ([docs/releases.md](docs/releases.md)): distroless non-root Azure Linux 3.0 multi-architecture container image (`linux/amd64`, `linux/arm64`), [packaging/compose.yaml](packaging/compose.yaml), [docs/testcontainers.md](docs/testcontainers.md), six standalone native release archives (Linux musl, macOS, and Windows on x64 and ARM64), `SHA256SUMS`, Cargo SPDX SBOM verification, and signed GitHub build provenance.

### Compatibility and Verification

- **Live Azure contract harness** ([docs/compatibility/azure-contracts.md](docs/compatibility/azure-contracts.md)): offline-replayed, sanitized live Azure Storage cassettes spanning all five services, paired with the pinned wire-discrepancy ledger ([docs/compatibility/wire-discrepancies.json](docs/compatibility/wire-discrepancies.json)) and generated conformance manifests ([specs/conformance/](specs/conformance/)). No operation is rated `exact`; see the manifests for per-operation evidence and remaining gaps.
- **Official Azure SDK and Azure CLI suites**: CI validates Azuifer on every pull request against the official Python, .NET, JavaScript, Java, and Go Azure Storage SDKs across all five services, plus the current Azure CLI release and its three predecessors against fresh Azure Linux containers (including a 256 MiB + 1 byte multipart transfer and Blob/DFS cross-protocol checks).
- **Model-based and durability testing**: seeded random oracle tests for Blob/DFS/snapshots/Queue/Table stores, crash-recovery tests, and concurrent HTTP contention suites on Linux, macOS, and Windows.

### Known Scope Limits

- **Recognized rejections**: Blob `Rename Container` and Table Atom XML payloads are explicitly rejected rather than implemented.
- **Not a control-plane or network-protocol server**: ARM management APIs, real SMB/NFS filesystem mounts, and multi-node replication are out of scope (NFS support covers the FileREST HTTP surface only).
- **Local emulation boundaries**: live Azure verification does not cover every planned operation/auth combination yet; check [docs/compatibility/azure-recording-plan.md](docs/compatibility/azure-recording-plan.md) and `azuifer conformance export` for current coverage and known differences before relying on edge-case wire behavior.
