# ADR-0067: ADLS Gen2 / DFS encryption scopes, CPK, and path soft delete (`Undelete Path`)

- **Status:** Accepted

## Context

[ADR-0064](0064-blob-encryption-scopes-and-cpk.md) added container encryption scopes and customer-provided encryption keys (CPK) to Blob Storage, and [ADR-0018](0018-model-snapshots-versions-and-copy-as-immutable-references.md) added Blob soft delete and `Undelete Blob`. However, the Data Lake Storage Gen2 (DFS) surface on the shared Blob/DFS namespace ([ADR-0003](0003-share-the-blob-and-dfs-namespace.md), [ADR-0020](0020-represent-hns-directories-and-posix-acls.md)) still lacked both:

1. **DFS encryption scopes and CPK:** `Create File System` ignored `x-ms-default-encryption-scope` and `x-ms-deny-encryption-scope-override`, `Get File System Properties` and `List File Systems` did not surface stored scope policy, and DFS path operations (`Create Path`, `Append Data`, `Flush Data`, `Read File`, `Get Path Properties`, `Set Path Properties`, `Rename Path`, `List Paths`) rejected or ignored encryption scope and CPK headers even when operating on the shared Blob/DFS object identity.
2. **DFS path soft delete and `Undelete Path`:** `Delete Path` permanently deleted directories even when `DeleteRetentionPolicy` was enabled on the account, returned no `x-ms-deletion-id`, offered no deleted-path listing, and provided no `Undelete Path` operation.

## Decision and scope

### 1. DFS encryption scopes and CPK (reusing `src/blob_encryption.rs`)

- **Single shared implementation:** All header parsing, scope-name validation, container override policy checks, CPK key-length/SHA-256/algorithm validation, and response header formatting reuse `src/blob_encryption.rs` without duplicating validation logic.
- **Security invariant:** Raw AES-256 key material in `x-ms-encryption-key` is validated, hashed with SHA-256, checked against `x-ms-encryption-key-sha256`, and dropped immediately at the HTTP edge. Only the Base64-encoded SHA-256 digest (`cpk_sha256`) is stored in SQLite or passed beyond request parsing; raw keys are never logged, persisted, or echoed.
- **Filesystem operations:**
  - `Create File System` (`PUT /{account}/{fs}?resource=filesystem`) accepts `x-ms-default-encryption-scope` and `x-ms-deny-encryption-scope-override`, persists them in the shared `containers` table, and emits them on `201 Created`.
  - `Get File System Properties` (`HEAD /{account}/{fs}?resource=filesystem`) emits `x-ms-default-encryption-scope` (defaulting to `$account-encryption-key`) and `x-ms-deny-encryption-scope-override` (`true` or `false`).
  - `List File Systems` (`GET /{account}?resource=account`) includes `defaultEncryptionScope` and `denyEncryptionScopeOverride` on each JSON item alongside `name`, `etag`, and `lastModified`.
- **Path operations:**
  - Forward-only SQLite migration `V10` adds `encryption_scope` and `cpk_sha256` columns to `directories` so directories inherit the container's default scope and persist explicit scopes or CPK metadata alongside files in `blobs`. Implicit parent directories created during file creation inherit the container's default scope.
  - `Create Path` (file or directory) accepts `x-ms-encryption-scope` or CPK headers (mutually exclusive -> `400 InvalidHeaderValue`), enforces `DenyEncryptionScopeOverride` (`403 RequestForbiddenByContainerEncryptionPolicy`), persists effective encryption metadata, and emits `x-ms-request-server-encrypted: true` plus `x-ms-encryption-scope` or `x-ms-encryption-key-sha256`.
  - `Append Data` (`flush=false` and `flush=true`), `Flush Data`, and `Set Path Properties` enforce `check_existing_write` against the stored encryption state and container policy, and echo `x-ms-request-server-encrypted: true` plus scope/CPK digest.
  - `Read File` and `Get Path Properties` (`HEAD`, `action=getProperties`, `action=getStatus`) accept CPK headers, enforce `check_read`, and emit `x-ms-server-encrypted: true` plus `x-ms-encryption-scope` or `x-ms-encryption-key-sha256`. `action=getAccessControl` permits reading POSIX ACLs without CPK when omitted, and still validates CPK if explicitly supplied.
  - `Rename Path` accepts encryption headers (enforcing container policy and CPK match when supplied or when mutating `x-ms-properties` on a CPK path), preserves `encryption_scope` and `cpk_sha256` atomically across single files and directory subtrees, and echoes `x-ms-request-server-encrypted: true` plus scope/CPK digest.
  - `List Paths` emits `"EncryptionScope"` on JSON entries encrypted with a non-default scope.
  - **DFS JSON error codes:** `403 RequestForbiddenByContainerEncryptionPolicy`, `409 BlobUsesCustomerSpecifiedEncryption`, `409 BlobDoesNotUseCustomerSpecifiedEncryption`, and `400 InvalidHeaderValue` (Azure ADLS Gen2 shares the Blob Storage `BlobUsesCustomerSpecifiedEncryption` / `BlobDoesNotUseCustomerSpecifiedEncryption` error codes on the shared namespace).
  - **Cross-protocol Blob ↔ DFS invariant:** Files and containers created with an encryption scope or CPK through Blob are enforced and readable with the same key through DFS, and vice versa; renaming a file or directory through DFS preserves its encryption scope and CPK for both Blob and DFS reads.

### 2. DFS path soft delete, deleted-path listing, and `Undelete Path`

- **Storage (`V10` migration, `dfs_deleted_paths`):**
  - When `DeleteRetentionPolicy` is enabled on the account (using the shared service properties and `--test-clock` per [ADR-0012](0012-inject-time-through-one-clock.md)), `Delete Path` archives deleted files and directories into `dfs_deleted_paths` with a unique Windows FILETIME `deletion_id`, `deleted_at`, and `expires_at = deleted_at + retention_days * 86_400_000`.
  - Disk extents referenced by `dfs_deleted_paths.content_id` are pinned across restarts, protected from startup recovery, accounted in memory-mode quota, unpinned on restore/container delete, and lazily purged once `expires_at <= now` on the shared clock.
  - Recursive directory soft delete records a `deletion_id` for the target directory and links descendants via `parent_deletion_id` so restoring the directory restores the directory and its deleted subtree in one transaction without resurrecting earlier independently deleted siblings.
  - When `DeleteRetentionPolicy` is disabled, `Delete Path` retains its permanent-delete behavior and omits `x-ms-deletion-id`.
  - When soft delete is enabled and the target path is deleted (no continuation remaining), `Delete Path` returns `200 OK` with `x-ms-deletion-id: <deletion_id>`.
- **Listing soft-deleted paths:**
  - `GET /{account}/{fs}?resource=filesystem&showDeleted=true` (optional `directory`, `prefix`, `recursive` defaulting to `true`, `maxResults`, `continuation`, `upn`) lazily purges expired entries and lists top-level soft-deleted paths in DFS JSON (`paths[]` with `name`, `deletionId`, `deletedTime`, `remainingRetentionDays`, `etag`, `lastModified`, `contentLength`, `owner`, `group`, `permissions`, `creationTime`, `expiryTime`, optional `isDirectory`, and optional `EncryptionScope`).
  - `GET /{account}/{fs}?restype=container&comp=list&showonly=deleted` arriving on the DFS listener (the wire request issued by Azure Data Lake SDKs' `list_deleted_paths()`) lists the same soft-deleted paths as `<EnumerationResults>` XML carrying `<Deleted>true</Deleted>` and `<DeletionId>`.
- **`Undelete Path`:**
  - Supported on the DFS listener via both `PUT /{account}/{fs}/{path}?action=undelete` and the Azure SDK wire form `PUT /{account}/{fs}/{path}?comp=undelete` (with `x-ms-undelete-source`).
  - Requires HNS enabled on the account (`409 HierarchicalNamespaceNotEnabled` otherwise), a zero-length body (`400 ContentLengthMustBeZero`), and `x-ms-undelete-source`. A percent-encoded source path with or without a leading slash must match the request path. The SDK form `?deletionid={id}` omits the path and uses the request target. A missing header is `400 MissingRequiredHeader`; a malformed or mismatched header is `400 InvalidHeaderValue`.
  - Enforces that the filesystem exists (`404 FilesystemNotFound`), the soft-deleted entry exists and has not expired on `--test-clock` (`404 PathNotFound`), the destination's parent directory exists (`404 ParentNotFound`, or `409 PathConflict` if a file occupies the parent path), and no live path occupies the destination or a restored subtree path (`409 PathAlreadyExists`).
  - Restores the file or directory (and any subtree linked by `parent_deletion_id`), preserving content, ETag, properties/metadata, POSIX owner/group/permissions/ACL, and encryption scope/CPK, and returns `200 OK` with `ETag`, `Last-Modified`, and `x-ms-resource-type: file|directory`. Undelete takes no CPK and does not echo the stored key digest; a subsequent keyed read still enforces the key and reports its digest.

### Out of scope

- Filesystem soft-delete recreation delay (30-second `FilesystemBeingDeleted` window) remains out of scope and documented as unimplemented in [DFS wire compatibility](../compatibility/dfs.md).
- `x-ms-encryption-context` and SAS `ses` (signed encryption scope) bindings remain out of scope for this record.

## Unverified

- **Not yet recorded against live Azure Storage** (pending rows `D-20` and `D-21` in [the recording plan](../compatibility/azure-recording-plan.md)):
  - Exact DFS JSON fields emitted by live Azure on `List File Systems` for default encryption scope policy (`defaultEncryptionScope`, `denyEncryptionScopeOverride`).
  - Exact live Azure behavior for CPK headers on `Rename Path` (with and without `x-ms-properties`) and on HNS directories.
  - Live Azure wire behavior of `GET ?resource=filesystem&showDeleted=true` and `PUT ?action=undelete` alongside Azure SDK's `GET ?restype=container&comp=list&showonly=deleted` and `PUT ?comp=undelete`.
  - Exact Azure error codes for missing parent (`404 ParentNotFound`) vs expired/missing deletion ID (`404 PathNotFound`) vs destination collision (`409 PathAlreadyExists`) on `Undelete Path`.

## Alternatives and consequences

- **Overloading `blob_history` (`kind = 3`, `state_id = 0`) for DFS soft delete:** Rejected. Flat-namespace Blob soft delete keeps at most one soft-deleted row per blob name without a `deletion_id` and has no directory or subtree grouping. A dedicated `dfs_deleted_paths` table keeps multiple deletions of the same path distinct by `deletion_id`, supports directory subtree restore cleanly, and leaves existing flat-namespace Blob soft-delete invariants untouched.
- **Re-implementing CPK and scope header validation inside `src/dfs/`:** Rejected. Reusing `src/blob_encryption.rs` guarantees identical scope syntax, CPK digest verification, constant-time comparison, and zero raw-key persistence across Blob and DFS.

## Verification criteria

- Schema migration test in `src/store/schema.rs` verifies upgrading from `BASE` through `V10` creates `directories.encryption_scope`, `directories.cpk_sha256`, and `dfs_deleted_paths` with safe defaults.
- DFS HTTP protocol tests in `tests/dfs_http.rs` (and submodules under `tests/dfs_http/`) verify:
  - Filesystem encryption scope creation, `HEAD`, `List File Systems`, and `DenyEncryptionScopeOverride` enforcement (`403 RequestForbiddenByContainerEncryptionPolicy`).
  - Path encryption scope inheritance/override and CPK lifecycle across `Create Path`, `Append Data`, `Flush Data`, `Read File`, `Get Path Properties`, `Set Path Properties`, `Rename Path`, and `List Paths`, including validation errors (`400`), missing/wrong/unexpected CPK errors (`409`), restart durability, and confirming raw CPK keys never appear in `metadata.sqlite3`.
  - Path soft delete (`x-ms-deletion-id` on file and directory deletes), multiple deletions of the same path with distinct deletion IDs, deleted-path listing (`?resource=filesystem&showDeleted=true` and `?restype=container&comp=list&showonly=deleted`), `Undelete Path` (`?action=undelete` and `?comp=undelete`) restoring files, directories with subtrees, POSIX ACLs, and CPK/encryption scopes, plus all failure paths (missing/invalid `x-ms-undelete-source`, expired on `--test-clock`, destination exists, parent missing after parent rename/delete, non-HNS account).
- Cross-protocol tests in `tests/dfs_cross_http.rs` verify Blob ↔ DFS encryption scope and CPK interoperability (Blob write -> DFS read/append/rename; DFS write -> Blob read/HEAD/list) and restored soft-deleted paths visible on both protocols.
- Conformance manifest `specs/conformance/dfs.json` keeps all DFS operations `known-difference` (never `exact`), and `docs/compatibility/azure-recording-plan.md` tracks live verification in pending rows `D-20` and `D-21`.
