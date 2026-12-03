# ADR-0053: `List Containers` `include=system` and `List Blobs` `include=deletedwithversions`

- **Status:** Accepted

The synchronous disappearance of a deleted root after its final version is
purged is superseded by [ADR-0074](0074-close-live-azure-version-and-nfs-share-gaps.md).
The other listing decisions below remain in force.

## Context

Two standard Azure Blob Storage listing `include=` options (introduced in REST API `2020-10-02`, used by Azure CLI, Storage Explorer, and all official Azure Blob SDKs) previously returned `501 NotImplemented`:

1. **`List Containers` `include=system` (`GET /{account}?comp=list&include=system`):**
   - Microsoft Learn's [List Containers](https://learn.microsoft.com/en-us/rest/api/storageservices/list-containers2) documents `include={metadata,deleted,system}`, noting that `system` includes system containers such as `$logs` and `$changefeed`.
   - Azuifer's `ContainerName::parse` currently recognizes three `$`-prefixed containers: `$root` (ADR-0028), `$web` (ADR-0025), and `$logs`. In Azure Storage, `$root` and `$web` are returned by plain `List Containers`, whereas `$logs` is a system container excluded unless `include=system` is requested.
   - Previously, `crates/azuifer-blob/src/protocol/service.rs` rejected `include=system` with `501 NotImplemented` and listed `$logs` unconditionally in plain `List Containers`.
2. **`List Blobs` `include=deletedwithversions` (`GET /{account}/{container}?restype=container&comp=list&include=deletedwithversions`):**
   - Microsoft Learn's [List Blobs](https://learn.microsoft.com/en-us/rest/api/storageservices/list-blobs) documents `include=deletedwithversions`, which includes deleted root blobs that still have at least one retained (active or unexpired soft-deleted) version, marking each such `<Blob>` entry with `<HasVersionsOnly>true</HasVersionsOnly>`.
   - Both the official `.NET` (`BlobItemInternal.Serialization.cs`) and `Python` (`azure-storage-blob` `BlobItemInternal`) SDKs deserialize `<HasVersionsOnly>` as a direct child of `<Blob>` alongside `<Name>`, `<Properties>`, `<Metadata>`, and `<Tags>`, and require `<Properties>` to contain `<Last-Modified>`, `<Etag>`, and `<BlobType>`.
   - Previously, `crates/azuifer-blob/src/protocol/headers.rs` rejected `include=deletedwithversions` with `501 NotImplemented`.

## Decision and scope

### 1. Support `include=system` on `List Containers` (`crates/azuifer-blob/src/domain.rs`, `crates/azuifer-blob/src/protocol/service.rs`, `crates/azuifer-blob/src/protocol.rs`, `crates/azuifer-blob/src/blob/exec.rs`, `crates/azuifer-blob/src/store/containers.rs`, `crates/azuifer-blob/src/store/deleted_containers.rs`)

- Add `ContainerListOptions { metadata: bool, deleted: bool, system: bool }` (used by `Operation::ListContainers(AccountName, PageRequest, ContainerListOptions)`), accepting `metadata`, `deleted`, and `system` case-insensitively in any comma-separated combination.
- Filter `$logs` out of both `Store::list_containers_filtered` (with `Store::list_containers` forwarding `include_system = false`, which also keeps `$logs` out of DFS `List Filesystems`) and `Store::list_containers_with_deleted` (both live and soft-deleted halves) unless `options.system` is true, so `prefix`, `marker`, and `maxresults` paging never count or emit system containers unless requested.
- Replace the control-character `char(1)` version separator in `Store::list_containers_with_deleted`'s continuation key with XML-safe `'!'` (ASCII `0x21`, strictly below `$`, `-`, `0-9`, `a-z`) so `NextMarker` tokens produced after a soft-deleted container pass `PageRequest::parse`'s `xml_safe` check when resuming a paged `include=deleted` or `include=deleted,system` listing.

### 2. Support `include=deletedwithversions` on `List Blobs` (`crates/azuifer-blob/src/domain.rs`, `crates/azuifer-blob/src/protocol/headers.rs`, `crates/azuifer-blob/src/blob/snapshot.rs`, `crates/azuifer-blob/src/store/snapshots/listing.rs`)

- Add `Include::DeletedWithVersions` to `crates/azuifer-blob/src/domain.rs`, parse `"deletedwithversions"` in `crates/azuifer-blob/src/protocol/headers.rs`, and route it through `blob_snapshot::is_extended` -> `Store::list_extended`.
- In `Store::list_extended`, when `Include::DeletedWithVersions` is present, add a `UNION ALL` branch (`kind = 4`, `sort = i64::MAX`) selecting the newest active (`h.kind = 2 AND h.deleted_at IS NULL`) `blob_history` row for every blob name that has no live row in `blobs`. Soft-deleting or permanently deleting all active versions removes the `<HasVersionsOnly>true</HasVersionsOnly>` root entry.
- Because `kind = 4` participates in the same ordered query as live blobs and history rows, `prefix`, `delimiter` (`<BlobPrefix>` collapsing), `maxresults` / `NextMarker` pagination, and combinations with `versions`, `deleted`, `snapshots`, and `metadata` all work uniformly with zero SQLite schema changes (`SCHEMA_VERSION` unchanged).
- Emit `<HasVersionsOnly>true</HasVersionsOnly>` as a direct child of `<Blob>` in `crates/azuifer-blob/src/blob/snapshot.rs` when `blob.has_versions_only` is true, omitting `<VersionId>`, `<IsCurrentVersion>`, and `<Deleted>` on the synthetic root entry while keeping valid `<Properties>` from the newest retained version.

## Unverified until live Azure recording

- **`List Containers` `include=system` (`B-54`):** Exact live Azure visibility of `$logs`, `$root`, and `$web` with and without `include=system`, and soft-deleted `$logs` under `include=deleted,system`, await live recording.
- **`List Blobs` `include=deletedwithversions` (`B-55`):** Exact `<Properties>` fields returned on a `<HasVersionsOnly>true</HasVersionsOnly>` root blob entry (whether Azure returns the latest version's properties or minimal zeroed/placeholder properties), behavior when combined with `include=versions` or `include=metadata`, and soft-deleted-only versions await live versioned Azure recording.

## Alternatives and consequences

- **Treating `$root` or `$web` as system containers hidden without `include=system`** was rejected because Azure lists `$root` and `$web` on normal `List Containers` calls and existing Azuifer tests (`tests/protocol/blob_http.rs`) expect `$root` in plain listings.
- **Placing `<HasVersionsOnly>` inside `<Properties>`** was rejected because both `.NET` (`BlobItemInternal.Serialization.cs`) and `Python` (`BlobItemInternal._attribute_map`) deserialize `<HasVersionsOnly>` as a direct child of `<Blob>`.
- Callers that previously expected `$logs` in plain `GET /{account}?comp=list` without `include=system` now pass `include=system`, matching Azure Blob Storage.

## Verification criteria

- Failing-first HTTP integration tests in `tests/protocol/blob_http.rs` and `tests/protocol/blob_versions_http/list_includes.rs` verify:
  - Plain `List Containers` lists `$root`, `$web`, and user containers while omitting `$logs`; `include=system`, `include=metadata,system`, and `include=deleted,system` include `$logs` (with metadata / soft-deleted state) and paginate cleanly across `prefix`, `maxresults`, and `marker` on both disk and in-memory stores.
  - `List Blobs` `include=deletedwithversions` omits live-deleted blobs on non-versioned accounts, returns deleted versioned blobs with `<HasVersionsOnly>true</HasVersionsOnly>` (and no `<VersionId>` / `<IsCurrentVersion>`), stops returning them once all versions are deleted or a new live blob replaces them, and works with `delimiter`, `prefix`, `include=versions`, `maxresults=1` paging, and restart persistence.
- Official Python SDK checks in `tests/blob_snapshots_sdk.py` verify `list_containers(include_system=True)` and `list_blobs(include=["deletedwithversions"])` (reading `blob.has_versions_only is True`).
