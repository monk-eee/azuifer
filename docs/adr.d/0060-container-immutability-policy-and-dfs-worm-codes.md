# ADR-0060: Container-level time-based immutability policies and live DFS WORM error codes

- **Status:** Accepted

## Context

[ADR-0054](0054-enforce-worm-immutability-across-dfs.md) extended per-blob immutability policies and legal holds across mutating DFS operations, noting that Azure does not support version-level WORM on hierarchical-namespace (HNS) accounts and offers only container-level WORM there. Live Azure contract recording `D-19` ([`tests/contracts/cassettes/dfs-worm-immutability.json`](../../tests/contracts/cassettes/dfs-worm-immutability.json), 15 exchanges recorded against `2023-11-03`, ledger entry `WD-051`) captured the exact wire behavior of an HNS container with an active unlocked time-based retention policy and exposed four gaps in Azuifer:

1. Azuifer had no container-level time-based retention policy state or local control-plane mechanism to configure one (Azure manages container immutability policies through ARM rather than Blob/DFS data-plane REST calls).
2. Live Azure DFS path mutations under a container policy return `409 PathImmutableDueToPolicy` (DFS JSON error), whereas Azuifer only mapped per-blob `BlobImmutableDueToPolicy`.
3. Live Azure `Delete File System` (`DELETE /{fs}?resource=filesystem`) returns `409 FilesystemImmutabilityPolicyLocked` whenever a container immutability policy is configured, even while the policy is unlocked.
4. Live Azure `Set Path Expiry` (`PUT ?comp=expiry`) returns `409 BlobImmutableDueToPolicy` (Blob XML error) on a file covered by a container policy, while `Set Access Control` (`PATCH ?action=setAccessControl`) returns `200 OK` and preserves the path's `ETag` and `Last-Modified` unchanged.

## Verified

From live Azure recording `D-19` (`tests/contracts/cassettes/dfs-worm-immutability.json`, API version `2023-11-03`, `WD-051`) and Microsoft Learn ([Container-level WORM policies](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-container-level-worm-policies)):

- Creating a new file (`PUT /{fs}/dir/held.txt?resource=file`) under an active container time-based retention policy succeeds with `201 Created`, and its retention window runs from creation time for the configured number of days (`1..=146000`).
- All ten mutating DFS path operations on an existing file (or a directory containing one) return `409 PathImmutableDueToPolicy` in DFS JSON error format (`x-ms-error-code: PathImmutableDueToPolicy`): `Append Data` (`flush=false` and `flush=true`), `Flush Data`, `Create Path` overwrite, `Set Path Properties`, `Rename Path` (of the file, of a parent directory, and of another file onto the protected path), and `Delete Path` (of the file and recursive delete of a parent directory).
- `Delete File System` returns `409 FilesystemImmutabilityPolicyLocked` in DFS JSON error format while the container policy is active, even when unlocked.
- `Set Access Control` (`PATCH ?action=setAccessControl`) succeeds with `200 OK` and returns the existing `ETag` and `Last-Modified` unchanged (matching `setAccessControlRecursive` and the Azure Java Data Lake SDK's `DirectoryApiTests`).
- `Set Path Expiry` (`PUT ?comp=expiry` on the Blob endpoint) returns `409 BlobImmutableDueToPolicy` in Blob XML error format.
- DFS `GET` and Blob `GET` both return `200 OK` with matching bytes and the preserved `ETag`.

## Decision and scope

- **Schema migration V8 (`crates/azuifer-blob/src/store/schema.rs`).** Add `immutability_retention_days INTEGER NOT NULL DEFAULT 0`, `immutability_locked INTEGER NOT NULL DEFAULT 0`, and `immutability_etag TEXT NOT NULL DEFAULT ''` to `containers`. Existing databases migrate cleanly with defaults (no active policy), and configured policies persist across restarts.
- **Store API (`crates/azuifer-blob/src/store/immutability.rs`).** Represent a container time-based retention policy with `ContainerImmutabilityPolicy { retention_days: u32, locked: bool, etag: String }`. Support `set_container_immutability_policy` (`retention_days` in `1..=146000`; an unlocked policy may change days or transition `locked: false -> true`; a locked policy may only extend `retention_days` and cannot be unlocked), `get_container_immutability_policy`, and `delete_container_immutability_policy` (honoring optional `If-Match` against `etag` with `412`, refusing deletion of a locked policy with `409`, and clearing an unlocked policy).
- **Loopback admin control plane (`src/admin.rs`, `src/server.rs`).** Because container-level immutability policies are ARM control-plane resources on Azure, expose loopback-only `PUT`, `GET`, and `DELETE /_admin/containers/{account}/{container}/immutability-policy` on the admin listener (the same trust boundary as `/_admin/clock` and `/_admin/faults`). Validate account/container names and retention bounds cleanly with structured JSON errors.
- **DFS and shared lifecycle enforcement (`crates/azuifer-blob/src/store/immutability.rs`, `crates/azuifer-blob/src/store/dfs_paths.rs`, `crates/azuifer-blob/src/store/dfs_paths/create.rs`, `crates/azuifer-blob/src/store/dfs_data.rs`, `crates/azuifer-blob/src/store/dfs_tree.rs`, `crates/azuifer-blob/src/store/containers.rs`, `crates/azuifer-blob/src/store/expiry.rs`, `crates/azuifer-blob/src/dfs/mod.rs`, `crates/azuifer-blob/src/dfs/error.rs`).**
  - A file created at `created` (Unix seconds) is protected by a container policy while `created * 1000 + retention_days * 86_400_000 > now_ms` on the shared clock (`--test-clock` advances expiry deterministically).
  - Add `PathError::ImmutableDueToPolicy` (`409 PathImmutableDueToPolicy`) and `PathError::FilesystemImmutabilityPolicyLocked` (`409 FilesystemImmutabilityPolicyLocked`) to `PathError` and `crates/azuifer-blob/src/dfs/error.rs`.
  - Refuse mutating DFS path operations (`create_file` overwrite, `append`, `flush`, `set_path_properties` on a file, `rename` of a file, parent directory, or onto a protected destination, and `delete_tree` of a file or recursive parent directory) with `PathError::ImmutableDueToPolicy` when a container policy protects the target or its subtree. Keep per-blob immutability (ADR-0054) unchanged so existing per-blob `BlobImmutableDueToPolicy` / `BlobImmutableDueToLegalHold` behavior is preserved.
  - Refuse DFS `Delete File System` with `PathError::FilesystemImmutabilityPolicyLocked` whenever `immutability_retention_days > 0` (unlocked or locked). Refuse Blob `Delete Container` with `Error::Ext(LifecycleError::ImmutableDueToPolicy)` while `immutability_retention_days > 0` so Blob cannot bypass the policy.
  - Refuse `Set Blob Expiry` / `Set Path Expiry` (`crates/azuifer-blob/src/store/expiry.rs::set_expiry`) with `Error::Ext(LifecycleError::ImmutableDueToPolicy)` (`409` Blob XML `BlobImmutableDueToPolicy`) when a container policy protects the file.
  - Preserve `found.entity` (`ETag` and `Last-Modified`) in `Store::set_access` (`PATCH ?action=setAccessControl`) instead of generating a new ETag, matching live Azure and `setAccessControlRecursive`.
- **Out of scope.** `allowProtectedAppendWrites` / `allowProtectedAppendWritesAll`, container-level legal-hold tags, and Azure Resource Manager endpoint emulation remain out of scope; Blob `Get Container Properties` / `List Containers` `HasImmutabilityPolicy` header/XML projection is deferred to avoid overlapping concurrent Blob-layer work.

## Alternatives and consequences

- **Emulate ARM REST endpoints directly on the data-plane listeners.** Rejected: ARM uses a separate management host, subscription/resource-group URL layout, and management-plane bearer audience; putting management paths on the loopback admin listener matches `/_admin/clock` and `/_admin/faults` and keeps data-plane routing exact.
- **Reuse `BlobImmutableDueToPolicy` for container-level DFS refusals.** Rejected: live Azure `D-19` proved DFS returns `PathImmutableDueToPolicy` for path mutations and `FilesystemImmutabilityPolicyLocked` for `Delete File System`, while `PUT ?comp=expiry` returns `BlobImmutableDueToPolicy`.
- **Keep `touch_path` on `setAccessControl` except under WORM.** Rejected: both live `D-19` and the Azure Java Data Lake SDK test suite confirm `setAccessControl` preserves `ETag` unconditionally.

## Verification criteria

- `tests/contracts/dfs_live.rs::replay_dfs_worm_immutability` replays all 15 live Azure exchanges in `tests/contracts/cassettes/dfs-worm-immutability.json` against Azuifer using the admin policy endpoint and passes with 0 differences (`D-19` promoted from `gap` to matched, bringing DFS to `132 / 132` matched recorded exchanges).
- `tests/protocol/dfs_cross_http/worm.rs` covers container-level policy admin lifecycle (create, get, lock, extend, refuse unlock/shorten/delete-locked, `If-Match` check, delete unlocked), all 11 DFS mutations + `Set Access Control` ETag preservation + `Set Path Expiry` `409 BlobImmutableDueToPolicy`, and `--test-clock` expiry past `retention_days`.
- `crates/azuifer-blob/src/store/schema.rs` unit test verifies forward-only V7→V8 migration defaults cleanly.
- All existing ADR-0054 per-blob WORM HTTP and state-machine model tests continue to pass unchanged.
