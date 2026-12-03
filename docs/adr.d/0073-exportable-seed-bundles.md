# ADR-0073: Export a data directory as a seed bundle

- **Status:** Accepted

## Context

[ADR-0062](0062-declarative-startup-resource-seeding.md) and [ADR-0071](0071-declarative-fixture-seeding.md) let an `azuifer.toml` describe the resources and data a test starts from. Writing that file by hand is slow for anything that was built interactively, and a persistent data directory cannot be shared without its SQLite files, extents and lock files. A team needs a way to turn the state of a stopped instance into the checked-in fixtures the configuration already accepts.

## Decision and scope

Add `azuifer seed export --out <dir> [--force] [--account <name>]... [--include-keys]`. It reads the data directory chosen the way `serve` chooses it (`--location`, `location`, or `data`) and writes a bundle:

- `<dir>/azuifer.toml`: one `[[accounts]]` entry per exported account with its `containers`, `queues`, `tables` and `shares` in the ADR-0062 and ADR-0071 schema. The accounts, their `hns` and `versioning` switches and (with `--include-keys`) their keys come from the configuration the command is given, because the data directory stores none of them.
- `<dir>/fixtures/NNNN.bin`: one payload file for each blob or share file, read by the configuration with `file = "fixtures/NNNN.bin"`.

**Reads go through the services.** The command starts a private copy of this binary on the data directory, on loopback with ephemeral ports and `--oauth basic` bearer tokens, reads the four services through their wire handlers, and stops it. It does not read SQLite files or extents itself, so the bundle holds what a client would have been told: soft-deleted, expired and uncommitted data are absent for the same reason they are absent from a listing. The private copy opens the stores as `serve` does and so applies the same crash recovery and expiry sweeps to the directory. It refuses a directory another instance holds. Requests use `x-ms-version` `2024-11-04`, the first version at which bearer tokens may list shares ([ADR-0059](0059-filerest-bearer-srp-boundary.md)).

**What is exported.**

- Blob: every container (metadata, public access) and every committed **block** blob (bytes, `Content-Type`, metadata, tags).
- Queue: every queue (metadata) and its visible messages in delivery order, with `ttl_seconds` set to the time left when the command ran, or `-1` for a message that never expires.
- Table: every table and entity as a JSON object without `Timestamp` and the OData bookkeeping, with `@odata.type` annotations kept for typed properties so the Table parser restores `Edm.Int64`, `Edm.Binary` and `Edm.DateTime`.
- Files: every SMB share (quota, metadata) and its files at any depth (bytes, `Content-Type`, metadata). An NFS share is declared with `protocol = "NFS"` and no files.

**What is never exported**, and listed in the command's output: snapshots, versions, soft-deleted data, uncommitted blocks, page and append blobs, blobs encrypted with a customer-provided key, leases, ETags and timestamps, empty HNS directories and ACLs, queue messages that are invisible or beyond the first 32 (Peek Messages cannot page), share snapshots, file attributes, and the letter case of file metadata names (HTTP lower-cases them). A payload over 4 MiB, a bundle over 1,024 payload files or 16 MiB of payloads (the limits ADR-0071 applies on load) is skipped and named in the output rather than written, so the bundle always loads.

**Keys.** The configuration's keys are not copied by default; every account gets the public development key as a placeholder with a comment that Azuifer accepts it on loopback only. `--include-keys` copies the configured keys, and the operator then owns keeping the bundle private.

**Paths and overwriting.** Payload files get generated names, so no stored blob or file name reaches the file system. Every emitted path is checked to be relative, made of ASCII letters, digits and dots, and free of empty, `.` and `..` components. Files are created with `create_new`. A bundle directory that exists and is not empty is refused unless `--force` is given, which replaces only `azuifer.toml` and `fixtures/` and leaves other files alone. A bundle directory inside the data directory, or a data directory that is missing, empty or in memory, is refused.

## Alternatives and consequences

Reading the SQLite files and extents directly would be read-only but would copy the physical formats of four stores and their migrations into one tool, and would disagree with the wire the first time a store changes. Copying the data directory is already possible and is not portable, human-readable or reviewable. Exporting through a running server's admin listener was rejected because it would add an unauthenticated read path for all data. The private instance accepts one trade-off: an export is not a pure read of the directory.

## Verification criteria

[`tests/runtime/seed_export_http.rs`](../../tests/runtime/seed_export_http.rs) drives the built binary. It fills a persistent directory (fixtures from a configuration, then a blob, a message and an entity written only to the store), checks that a running instance is refused, exports, runs `config validate` on the bundle, boots a new instance from it, and checks every container, blob (bytes, content type, metadata, tags), message, typed entity and share file; exporting that instance again must give the same bundle. It also covers `--account`, `--include-keys`, overwrite refusal and `--force`, and a missing, empty or in-memory data directory. Unit tests cover path validation, the fixture budget, TTL conversion and the private configuration. This is local tooling, not an Azure compatibility claim.