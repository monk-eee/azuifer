# ADR-0068: Hold Copy Blob pending on the shared clock, and report the version-level immutability flag

- **Status:** Accepted

## Context

Two Blob gaps were named in [the Blob guide](../compatibility/blob.md): Copy Blob always finished inside its request, so SDK code that starts a copy, polls `x-ms-copy-status`, or calls Abort Copy Blob could never see a pending copy, and Abort Copy always answered `NoPendingCopyOperation`; and Azuifer said nothing about version-level immutability support on a container, which the SDKs read.

The first request for the second gap assumed `Create Container` accepts `x-ms-immutable-storage-with-versioning-enabled`. It does not.

## Verified

From Microsoft Learn and the Azure REST API specification (`BlobStorage/Common/routes.tsp`, `models.tsp`):

- [Create Container](https://learn.microsoft.com/en-us/rest/api/storageservices/create-container) lists `x-ms-meta-*`, `x-ms-blob-public-access`, `x-ms-default-encryption-scope` and `x-ms-deny-encryption-scope-override`. There is no version-level immutability header.
- `x-ms-immutable-storage-with-versioning-enabled` is a **response** header (Get Container Properties), and `ImmutableStorageWithVersioningEnabled` an optional element of a listed container's properties. The SDK properties (`isImmutableStorageWithVersioningEnabled`, `immutable_storage_with_versioning_enabled`) read them.
- [Configure immutability policies for blob versions](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-policy-configure-version-scope): support is enabled when the container is created through Azure Resource Manager (`--enable-vlw`, `-EnableImmutableStorageWithVersioning`), on the account at creation, or by migrating a container with a container-level policy. It cannot be removed. A container that holds blobs cannot be deleted even with no policy in force.
- [Copy Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/copy-blob): a copy can finish asynchronously and answers 202 with `x-ms-copy-status` `success` or `pending`. For a block or append blob Azure first commits a zero-length blob. Any attempt to modify or snapshot the destination during the copy fails with 409. A destination can have one outstanding copy. `x-ms-requires-sync: true` asks for a synchronous copy. A copy not finished after two weeks leaves an empty blob with status `failed`. [Blob error codes](https://learn.microsoft.com/en-us/rest/api/storageservices/blob-service-error-codes) list `PendingCopyOperation` (409), `NoPendingCopyOperation` (409) and `CopyIdMismatch`.
- [Abort Copy Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/abort-copy-blob) answers 204, sets `x-ms-copy-status` to `aborted` and leaves a zero-length destination with the new metadata. Aborting a completed or failed copy, or using a wrong copy ID, is a 409.

No recording shows Azure's answer to the unlisted cases (below), so this record claims no `exact` behavior. Row `B-60` of the [recording plan](../compatibility/azure-recording-plan.md) lists the exchanges that would settle them.

## Decision and scope

**Pending copies are an operator setting, not a default.** `--async-copy-delay-seconds N` (`AZUIFER_ASYNC_COPY_DELAY_SECONDS`, TOML `async_copy_delay_seconds`; 0 to 1,209,600 seconds, the two-week timeout; default 0, off) holds a Copy Blob pending for N seconds on the store's clock ([ADR-0012](0012-inject-time-through-one-clock.md)). With the setting off nothing changes: every existing test and recording still sees a synchronous copy. The setting was preferred over a fault-injection rule ([ADR-0042](0042-opt-in-admin-fault-injection.md)) because fault rules act in edge middleware, outside the store that has to hold the bytes, and the clock already drives expiry and leases the same way.

- **What is held.** A Copy Blob of a block blob (a source on this instance or an allowlisted host) that does not send `x-ms-requires-sync: true`. The header is parsed in any letter case, because the Python SDK sends `True`; another value is 400 `InvalidHeaderValue`. Page and append blob copies keep their synchronous path.
- **Start.** The request runs every existing check and write (conditions, leases, create-only SAS, versions, tags, encryption, immutability headers) by committing the destination as an empty block blob whose copy state is `pending`. The response is 202 with `x-ms-copy-status: pending` and the copy ID. The source bytes stay in the store's memory (`crates/azuifer-blob/src/store/pending_copy.rs`), one copy per destination.
- **Reads.** Get Blob Properties, HEAD, Get Blob and List Blobs `include=copy` report `pending`, `x-ms-copy-progress: 0/<source length>`, the source without its query, and no completion time.
- **Refusals.** While a copy is pending, Put Blob, Put Block, Put Block List, Set Blob Properties, Set Blob Metadata, Set Blob Tier, Snapshot Blob, Lease Blob, Delete Blob and a second Copy Blob are 409 `PendingCopyOperation`. Learn documents the 409 for modifications and snapshots and one outstanding copy, and lists the code, but does not say which code each operation returns, and does not mention Delete Blob. All are unverified.
- **Completion.** `store::run` completes every held copy that is due before it runs a metadata action, the way it already sweeps expired blobs. The destination row is updated in place (new ETag, length, MD5, content, completion time, state `success`); tags, protection, version ID and creation time stay as the start set them.
- **Abort.** Abort Copy Blob on a pending copy with the matching ID sets state `aborted` with a completion time, drops the held bytes and answers 204; the destination stays empty with its metadata. A different ID is `CopyIdMismatch`; otherwise `NoPendingCopyOperation`.
- **Restart.** Held bytes are not persisted. Opening a store fails any copy it finds pending (`x-ms-copy-status: failed` plus `x-ms-copy-status-description`), leaving the empty blob, which a later write replaces. This differs from Azure, which continues a copy.
- **State.** `blobs.copy_state` holds `status|due|total|description` and is empty for a completed copy (migration 11; the Blob `BLOB_COLUMNS` and the history query gain one column). A damaged value reads as a completed copy.

**The version-level immutability flag is reported, set by configuration, and nothing else.**

- `containers.immutable_storage_with_versioning` (migration 11) feeds `x-ms-immutable-storage-with-versioning-enabled: true` on Get Container Properties (GET and HEAD) and `<ImmutableStorageWithVersioningEnabled>true</…>` on List Containers, including `include=deleted`. Both are omitted when the flag is off, because no recording shows what Azure sends then.
- The only way to set it is the Azure Resource Manager equivalent, startup seeding ([ADR-0062](0062-declarative-startup-resource-seeding.md)): `immutable_storage_with_versioning = true` on a `[[accounts.containers]]` entry. It is applied when seeding creates the container, never to one that exists, so it cannot be turned on later (Azure's migration path is not modeled) or off. It is a separate store call after creation so `ContainerCreate` and the DFS create path stay unchanged.
- `Create Container` gains no header. `x-ms-immutable-storage-with-versioning-enabled` stays an unknown name, which strict mode refuses with 501 ([ADR-0038](0038-named-compatibility-mode.md)).
- **Compatibility rule.** The flag changes no enforcement. Per-blob policies and legal holds ([ADR-0039](0039-blob-version-immutability.md), [ADR-0041](0041-blob-creation-immutability-headers.md)) work in every container as before, because the live recordings behind them were taken on flagged containers and existing tests use plain ones.

Out of scope: refusing a blob-level policy in an unflagged container, refusing to delete a flagged container that holds blobs, account-level version-level immutability, migrating a container, the Blob copy of another account's source as a distinct case, page and append pending copies, and persisting a pending copy. Two further limits follow from the design: a Data Lake operation on a pending destination of an HNS account is not refused (only the Blob writers above are), and the held bytes count toward `--memory-limit` only when they are delivered, so a very large copy held for long in memory mode can exceed it.

## Alternatives and consequences

- **Honor the brief's `Create Container` header.** Rejected: it invents a request header Azure does not document and would let the data plane do what only ARM can.
- **Pending by default.** Rejected: every client that starts a copy and reads the destination straight away would break, as would the cassettes and the AzCopy, CLI and SDK suites.
- **A per-request trigger.** No request header exists to carry it, and an unknown `x-ms-*` name is refused in strict mode.
- **Keep the bytes durable.** Persisting them would need a second extent lifecycle that recovery understands. The cost of not doing it is one documented difference, and nothing else in the store changes.
- **An admin endpoint for the flag.** [ADR-0060](0060-container-immutability-policy-and-dfs-worm-codes.md) used one for a policy that changes over time. This flag is fixed when the container is created, and seeding is that moment.

## Verification criteria

- `tests/protocol/blob_versions_http/worm_versioning_and_async_copy.rs`: a held copy is pending with progress `0/<length>` and no completion time; every refusal above answers 409 `PendingCopyOperation`; the clock completes it (bytes, metadata, tags, a new ETag), in memory and on disk, and the bytes survive a restart; abort answers 204 and leaves an empty `aborted` blob that never delivers and can be copied again; a wrong ID is `CopyIdMismatch` and a finished copy `NoPendingCopyOperation`; `x-ms-requires-sync: True` is synchronous and an unknown value is 400; a pending copy fails on restart. A seeded container reports the flag on GET, HEAD and List Containers, a plain one does not, the flag survives a restart, a seed never sets it on an existing container, and `Create Container` with the header is refused.
- `tests/runtime/cli_commands/async_copy.rs`: the setting is bounded to 0 to 1,209,600 and read from the command line, environment and file in that order; the seed key is accepted and a misspelling is not.
- `tests/blob_async_copy_sdk.py` runs the official Python SDK (`start_copy_from_url`, `get_blob_properties().copy`, `abort_copy`, `requires_sync`, `get_container_properties`) in CI. It caught the case-sensitive `requires_sync` parse.
- `crates/azuifer-core/src/copy_state.rs` unit tests: encoding, damaged text, progress.
- `crates/azuifer-blob/src/store/schema.rs` tests: a data directory written by every migration below 11 and populated (a finished copy, a plain blob, a directory, and a deleted Data Lake path when that table exists) opens with this build and keeps its data, its copy reported as `success`, and `copy_state` and `immutable_storage_with_versioning` at their empty and zero defaults; reopening it changes nothing; a fresh directory gets the same columns and defaults. Migration numbers need not be consecutive, and this record takes 11 because the Data Lake soft-delete record takes 10 with different SQL.
- Recording-plan row `B-60` is pending; `Copy Blob`, `Abort Copy Blob`, `Create Container`, `Get Container Properties` and `List Containers` remain `known-difference` in `specs/conformance/blob.json`.
