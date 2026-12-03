# ADR-0031: Check search rights on the directories of a recursive ACL change

- **Status:** Accepted

## Context

Set Access Control Recursive checked that a bearer caller owns each entry it changes and the POSIX rights on the directory the request names, but not the execute right on the directories between that one and a descendant. [Learn](https://learn.microsoft.com/azure/storage/blobs/data-lake-storage-access-control) says execute on a directory is "required to traverse the child items of a directory", and that a principal needs execute on every folder leading to a file. The [Path - Update](https://learn.microsoft.com/rest/api/storageservices/datalakestoragegen2/path/update) page says only that `forceFlag=false` stops "on encountering user errors (4XX)", `forceFlag=true` carries on, and detailed status of user errors is returned in `failedEntries`. It does not say how an unsearchable directory is reported.

## Decision and scope

For a bearer caller (Shared Key, SAS and data-role tokens have no ACL check, as elsewhere), an entry changes only if the caller owns it **and** can search the directory the request names and every directory between it and the entry. An entry that fails either is one failed entry, with the same `errorMessage` as the ownership failure. With `forceFlag=false` the call stops at the first one; with `forceFlag=true` it records each and continues. The directory the request names is judged like any other for ownership; only its search right gates what is below it.

Search rights are read from the ACLs as the call finds them, before it changes them, so a `set` that removes the caller's execute on a directory does not hide that directory's descendants in the same call. A later call sees the new ACL. Group membership is still not known (the token carries none), as for every other check.

## Alternatives and consequences

Reading rights after each change would let a request lock itself out part way through a batch, and make the result depend on batch size. Treating an unsearchable directory as a 4XX that aborts regardless of `forceFlag` would contradict Learn's description of `forceFlag`. The cost is the choices below, which Learn does not settle.

## Update: verified against Azure

Rows D-05 and D-15 recorded this against live Azure (`WD-131`, `WD-132`) and contradict part of the decision above:

- An entry below a directory the caller cannot search is **skipped silently**, not reported as a failed entry. It is in neither the counts nor `failedEntries`.
- A failed entry is one the caller does not own, and `forceFlag=false` stops there with no continuation.
- A requested directory the caller cannot search fails the whole call with `403 AuthorizationPermissionMismatch`, so a directory it names needs execute for its own children. Removing the caller's execute right in one call still changes its children in that call.

Azuifer follows these. How a resumed call treats ACLs that changed between batches is its own choice; Azure's is unrecorded.

## Not verified against Azure

- The root directory's owner and group on a filesystem a Bearer caller created.
- Continuation behavior across batches when ACLs change between them.

## Verification criteria

- A bearer owner of a tree with one directory at mode `0600`: the directory itself changes, everything below it is skipped, siblings succeed; a foreign-owned entry is a failed entry and, without `forceFlag`, stops the call.
- A `set` that removes the caller's execute right still changes the whole subtree in that call, and the next call cannot reach it.
- Shared Key passes sealed directories, including paths created through Blob (`tests/protocol/dfs_cross_http.rs`, `tests/dfs_sdk.py`).
- The `dfs-recursive-acl` cassette replays the Azure recording offline.
