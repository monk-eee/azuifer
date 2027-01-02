# Onboarding to Azuifer

## What to read first

1. Read the [project overview](README.md) to understand the project's scope and current status.
2. Read the [specification](docs/specs/azuifer.md), starting with the compatibility contract, functional scope, and delivery roadmap.
3. Use the [ADR index](docs/adr.d/README.md) to find the rationale and verification criteria for the part you want to change. An Accepted status means the decision was implemented, not that its behavior is proven; the verification criteria name the evidence.
4. Read the [contribution guide](CONTRIBUTING.md) before opening an issue or pull request. The [Rust engineering rules](AGENTS.md) apply to both people and agents and define the tests and merge checks.

## The mental model

Clients keep using their storage SDKs or REST tools; the intended change is endpoint configuration. A request enters a service-specific HTTP adapter. Protocol concerns such as version selection, authentication, conditions, and error mapping sit between the adapter and the service's domain logic. The domain logic uses a transaction interface for metadata and streams bytes through the content layer.

Follow a file written through Blob on an HNS-enabled account. DFS reads the same content and object identity; it does not fetch a copy from a second store. A directory move through DFS changes the namespace in one transaction, so Blob listings see the move without a partial tree. See the [namespace decision](docs/adr.d/0003-share-the-blob-and-dfs-namespace.md) and [DFS guide](docs/compatibility/dfs.md) for ranged MD5, file expiry, and recursive ACL traversal.

Azure Files serves a separate share namespace, with [NFS properties and links and SMB permissions](docs/compatibility/files.md) over FileREST, not an SMB or NFS server. Queue and Table have their own domain semantics. A response that looks correct once is not enough: a queue receipt still has to work after a restart, and a failed table partition batch must not leave a partial update.

## Read the evidence

Run `azuifer conformance export --format markdown` to see which of the 159 recognized operations are implemented (157) and which have recorded Azure scenarios. The [recording plan](docs/compatibility/azure-recording-plan.md) tracks pending account profiles and the [Azure cassette guide](docs/compatibility/azure-contracts.md) explains what a match proves. The five official SDK suites and four-version Azure CLI matrix in [CI](.github/workflows/rust.yml) test clients against Azuifer; they do not add live Azure matches.

## First contribution

Follow the [quick start](README.md#run-locally), then run the [merge checks](AGENTS.md#ci-and-completion). Azuifer ships as one Rust executable backed by a six-crate Cargo workspace (`crates/azuifer-core`, `crates/azuifer-blob`, `crates/azuifer-files`, `crates/azuifer-queue`, `crates/azuifer-table`, and the root `azuifer` binary/library; [ADR-0076](docs/adr.d/0076-lean-six-crate-workspace.md)). [Protocol parsing](crates/azuifer-blob/src/protocol) hands typed operations to the [server](src/server.rs); [storage](crates/azuifer-blob/src/store.rs) applies domain conditions and commits metadata and content without depending on HTTP types.

- If you're new to the project, review one ADR. Check that its scope is bounded, its trade-off is clear, and its verification criteria could actually fail if the invariant is broken.
- If you want to extend an implementation, start with the [service guides](README.md#what-works), then look for the matching protocol, store, and test code. Review the [Rust baseline](docs/adr.d/0002-build-an-independent-rust-binary.md) and [six-crate workspace](docs/adr.d/0076-lean-six-crate-workspace.md) decisions before splitting modules across crates. Keep the workflow usable on macOS, Linux, and Windows.
- For a protocol contribution, identify the service, operation, API version, and authentication mode. Describe the request, response, and follow-up state a test should observe. The [conformance decision](docs/adr.d/0005-publish-operation-level-conformance.md) explains how that evidence becomes a support claim.

## Where the code lives

| Area | Where to look |
| --- | --- |
| Startup, flags, `doctor`, `conformance export` | [main.rs](src/main.rs), [lib.rs](src/lib.rs), [config.rs](src/config.rs), [commands.rs](src/commands.rs), [conformance.rs](src/conformance.rs), [compat.rs](crates/azuifer-core/src/compat.rs) (the named compatibility mode) |
| HTTP edge, wire parsing, addressing | [server.rs](src/server.rs), [protocol/](crates/azuifer-blob/src/protocol), [respond/](crates/azuifer-blob/src/respond), [address.rs](crates/azuifer-core/src/address.rs), [wire.rs](crates/azuifer-core/src/wire.rs), [xml_tree.rs](crates/azuifer-core/src/xml_tree.rs) |
| Authentication | [auth.rs](crates/azuifer-core/src/auth.rs), [sas.rs](crates/azuifer-core/src/sas.rs), [delegation.rs](crates/azuifer-core/src/delegation.rs), [oauth.rs](crates/azuifer-core/src/oauth.rs), [jwt.rs](crates/azuifer-core/src/jwt.rs), [tls.rs](crates/azuifer-core/src/tls.rs) |
| Blob and DFS (one shared namespace) | [store/](crates/azuifer-blob/src/store), [dfs/](crates/azuifer-blob/src/dfs), the [blob/](crates/azuifer-blob/src/blob) modules such as [copy.rs](crates/azuifer-blob/src/blob/copy.rs), [lifecycle.rs](crates/azuifer-blob/src/blob/lifecycle.rs), and [query/](crates/azuifer-blob/src/blob/query) |
| Content and ranges | [ranges/](crates/azuifer-core/src/ranges), [extent_readers.rs](crates/azuifer-core/src/extent_readers.rs), [checksum.rs](crates/azuifer-core/src/checksum.rs) |
| Leases and time | [lease/](crates/azuifer-core/src/lease), [clock.rs](crates/azuifer-core/src/clock.rs), [stamp.rs](crates/azuifer-core/src/stamp.rs) |
| CORS (all five services) | [cors.rs](crates/azuifer-core/src/cors.rs) ([ADR-0048](docs/adr.d/0048-enforce-cors-across-all-five-services.md)); each service's own `cors.rs` or dispatch adds its error shapes |
| API version policy | [versions.rs](crates/azuifer-core/src/versions.rs) and [crates/azuifer-core/specs/versions.json](crates/azuifer-core/specs/versions.json) ([ADR-0045](docs/adr.d/0045-data-driven-api-version-policy.md)) |
| Per-account service limits | [account_guard.rs](src/account_guard.rs) (`services` on `[[accounts]]`, [ADR-0043](docs/adr.d/0043-per-account-toml-configuration.md)) |
| Opt-in admin fault injection | [faults.rs](crates/azuifer-core/src/faults.rs) (`--fault-injection`, `/_admin/faults`, [ADR-0042](docs/adr.d/0042-opt-in-admin-fault-injection.md)) |
| Queue, Table, Azure Files | [azuifer-queue/](crates/azuifer-queue/src), [azuifer-table/](crates/azuifer-table/src), [azuifer-files/](crates/azuifer-files/src), [posix/](crates/azuifer-core/src/posix) |
| Persistence safety | [store/schema.rs](crates/azuifer-blob/src/store/schema.rs) and [store_guard.rs](src/store_guard.rs) refuse newer schemas and linked storage ([ADR-0034](docs/adr.d/0034-refuse-newer-schemas-and-linked-storage.md)) |
| Telemetry and metrics | [telemetry.rs](src/telemetry.rs), [metrics.rs](crates/azuifer-core/src/metrics.rs), [runtime_metrics.rs](crates/azuifer-core/src/runtime_metrics.rs), [redact.rs](crates/azuifer-core/src/redact.rs) |
| Test helpers | [hostile.rs](src/hostile.rs) for hostile-input parser tests, [prng.rs](crates/azuifer-core/src/prng.rs) for the seeded model tests |

Integration tests under [tests/](tests) start the built binary. The [Python audit and benchmark scripts](scripts) are stdlib-only; [audit-docs.py](scripts/audit-docs.py) checks that these docs resolve and agree with the conformance manifests.

Local development and ordinary contributions must not need a cloud account or private package feed. Live differential tests are a separate, credential-gated activity; public examples and fixtures use synthetic data.
