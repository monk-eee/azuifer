# ADR-0054: Enforce Blob immutability across every mutating DFS operation

- **Status:** Accepted

## Context

On a hierarchical-namespace account Blob and DFS name one file in the same `blobs` and `blob_lifecycle` rows, so the legal hold and immutability policy a client sets through Blob ([ADR-0022](0022-keep-blob-lifecycle-state-and-sweep-lazily.md), [ADR-0039](0039-blob-version-immutability.md), [ADR-0041](0041-blob-creation-immutability-headers.md)) are the protection of the same bytes DFS reads and writes. The DFS write paths were built later and did not all take the same checks. Driving each DFS operation against a protected file shows:

- **Already refused** (through the shared `guard_write` and `guard_delete`): `Create Path` over a protected file, `Set Path Properties`, `Delete Path` of a protected file, a `Rename Path` that replaces a protected destination file, and the filesystem delete (a container holding a protected blob).
- **Not refused:**
  - `Append Data` (with or without `flush=true`) and `Flush Data` changed a protected file's bytes, ETag and properties.
  - `Rename Path` moved a protected file, or any directory above one, to a new name.
  - A recursive `Delete Path` deletes in batches of 1000, each in its own transaction. A protected file in a later batch was refused only after the earlier batches had committed, so a refused delete still removed most of the tree.
- **Mapped to a 500.** Every immutability refusal that did reach DFS surfaced as `500 InternalError`, because the DFS error map had no arm for `Error::Ext`.

## Verified

From Microsoft Learn, [Immutable storage for blob data](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-storage-overview) and [Container-level WORM policies](https://learn.microsoft.com/en-us/azure/storage/blobs/immutable-container-level-worm-policies):

- "For a write to succeed, you must either have versioning enabled or have neither a legal hold nor a time-based retention policy on the data. For a delete to succeed, there must not be a legal hold or time-based retention policy on the data." Both a locked and an unlocked policy protect against deletes and overwrites; an unlocked policy only differs in that it can be shortened or removed.
- Container-level WORM is supported on hierarchical-namespace accounts: "you can't rename or move a blob when the blob is in the immutable state." "Recursive deletes for directories are blocked when there is a container immutability policy in place": a directory must be empty first.
- The prohibited operations under an active policy or hold include Delete Blob, Put Blob over an existing blob, Set Blob Metadata, Set Blob Properties, Put Page, Snapshot Blob and Append Block. Append Block is permitted only with `allowProtectedAppendWrites`, and the Data Lake `append` and `flush` methods write to a block blob only with `AllowProtectedAppendWritesAll`. Without it they are refused.
- **Version-level WORM (a policy or hold on one blob) is "not yet supported in accounts that have a hierarchical namespace enabled".** Azure offers only container-level policies there. Azuifer has no container-level policy; its per-blob protection on an HNS account is a local superset, so no live Azure recording can exercise it directly.
- `BlobImmutableDueToPolicy` and `BlobImmutableDueToLegalHold` are Blob error codes. Learn does not list them for the Data Lake JSON error body.

## Decision and scope

The DFS paths apply the checks Blob already applies, by the same code. Nothing about the rules themselves changes.

- **DFS error mapping** (`crates/azuifer-blob/src/dfs/error.rs`). `Error::Ext(error)` answers with `LifecycleError::describe`, the table Blob uses, so a refusal is `409 BlobImmutableDueToPolicy` or `409 BlobImmutableDueToLegalHold` with the JSON body DFS uses for every error. The same arm covers any other Blob lifecycle error DFS can reach.
- **`Append Data` and `Flush Data`** (`crates/azuifer-blob/src/store/dfs_data.rs`). After the lease check and before the conditions, `Lifecycle::check_write` runs, the check `guard_write` makes for a Blob write. An unflushed append is refused too, so a protected file gains no staged bytes. On an account that keeps versions the check passes, and the flush keeps the protected state as a version exactly as a Blob overwrite does, so the new current file is unprotected.
- **`Rename Path`** (`crates/azuifer-blob/src/store/dfs_tree.rs`). Before anything moves, `immutability::check_tree` refuses the rename when the source, or any current blob, version or snapshot below it, has a legal hold or an unexpired policy. A rename rewrites the names of every row below the path, protected versions included, so versions count here. The check is the same for a file and a directory. A same-name rename that does nothing is not refused.
- **Recursive `Delete Path`** (`crates/azuifer-blob/src/store/dfs_tree.rs`). Before the first batch of every request, `check_tree` refuses the delete when a protected current blob or snapshot is below the directory, so no batch commits before the refusal. Protected versions do not count, because a delete on a versioned account keeps them, as `Delete Blob` does. A non-recursive delete keeps answering `DirectoryNotEmpty` for a non-empty directory.
- **One query** (`crates/azuifer-blob/src/store/immutability.rs`). `check_container` and `check_tree` are two callers of one `check_scope`: current blobs and live history rows in the container, or at and below one path, with a legal hold reported before a policy.
- **Unchanged on purpose.** `Set Access Control` and its recursive form, `Set Path Expiry`, and lease operations stay allowed on a protected file. Blob's own `Set Blob Expiry` does not check protection either, and ACLs are POSIX attributes rather than blob content or metadata, but Learn says nothing about them.
- **The oracle.** The HNS Blob-and-DFS state-machine model (`crates/azuifer-blob/src/store/dfs_paths/model/`) gains a legal hold and an unlocked policy on files. It sets and clears both through Blob, advances the clock past policies, and expects every DFS and Blob operation above to refuse as the rules say. It also compares the protection Blob lists for every file. It protects only files without an expiry deadline, because a protected file's expiry sweep is not modelled.

## Unverified until live HNS Azure recording

Recording-plan row D-19 is pending, and none of `Create Path`, `Append Data`, `Flush Data`, `Set Path Properties`, `Rename Path` and `Delete Path` stops being `known-difference`.

- **Per-blob protection has no Azure counterpart on HNS**, so row D-19 records the container-level equivalent. A recorded refusal on a container with an active retention policy says which DFS operations Azure refuses and with what status and code. It cannot confirm that a per-blob hold behaves the same.
- **The status and JSON error code** a DFS client sees. `409` and the Blob codes are Blob's; Learn gives none for DFS.
- **An unflushed `Append Data`** on a protected file. Learn says appends need `AllowProtectedAppendWritesAll` but not whether the refusal comes at the append or at the flush. Azuifer refuses at the append.
- **Which operation reports first** when a file is both held and under a policy (Azuifer: the hold) and when a refusal and another error, such as a missing destination parent, both apply.
- **Set Access Control, Set Path Expiry and lease operations** on a protected file.
- **Rename and recursive delete over protected versions** on a versioned account. Azuifer refuses a rename and allows the delete; Learn covers neither for a hierarchical namespace.
- **`allowProtectedAppendWrites` and `AllowProtectedAppendWritesAll`** are not modelled, so an append is never allowed on a protected file.

## Alternatives and consequences

- **Check inside each DFS writer.** Rejected for a tree: a recursive delete checks one directory's subtree in one query before it changes anything; a per-file check inside the batch loop is what left a partly deleted tree.
- **Refuse only the files in the current batch and report a continuation.** Rejected: the first request would delete files and then fail, which is the bug.
- **Count protected versions in a recursive delete.** Rejected: a versioned delete keeps them, so refusing would block deletes Blob allows.
- **Map only the two immutability codes in the DFS error table.** Rejected: that would copy Blob's table and leave the next Blob lifecycle error a 500.
- **Consequence:** a recursive delete and a rename read the lifecycle and history rows of the whole subtree once more per request, a cost proportional to the subtree that the delete itself already pays.

## Verification criteria

- `tests/protocol/dfs_cross_http/worm.rs` (run from `tests/protocol/dfs_cross_http.rs`): with an unlocked policy, a locked policy and a legal hold set through Blob, every DFS mutation (create over the file, append with and without `flush`, flush, set properties, rename of the file, of its directory, and of another file onto it, delete of the file and of its directory recursively, delete of the filesystem) answers `409` with the right code and leaves the bytes, ETag and paths unchanged; the protection is lifted by clearing the hold and the policy or by the clock passing the policy, after which the same operations work; a recursive delete over more than one batch with a held file in the last batch removes nothing; a versioned account refuses deletes and renames, keeps the protected state as a version when a flush overwrites, and still refuses a rename of the name that holds a protected version.
- `crates/azuifer-blob/src/store/dfs_paths/model/` (memory and disk with restarts): the oracle with protection agrees with the store, and the unit test in `worm.rs` covers the batched recursive delete the random walk rarely reaches. Breaking the append, flush, rename, recursive-delete or subtree checks makes these tests fail.
