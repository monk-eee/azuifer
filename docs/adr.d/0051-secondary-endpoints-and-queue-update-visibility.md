# ADR-0051: Read-only `-secondary` endpoints for Queue and Blob, and Queue `Update Message` visibility cap

- **Status:** Accepted

## Context

Three Queue and Blob wire behaviors differed from Azure Storage's documented contracts or were inconsistent across services:

1. **Queue `-secondary` read-only endpoint parity:** Microsoft Learn's [Get Queue Service Stats](https://learn.microsoft.com/en-us/rest/api/storageservices/get-queue-service-stats) states that replication statistics are available only on the `-secondary` endpoint (returning `403 InsufficientAccountPermissions` when called where secondary reads are not available) and that read operations such as `Peek Messages` are addressed via `{account}-secondary`. Previously, Table and Blob recognized `{account}-secondary` hosts, whereas Queue had no `-secondary` endpoint support at all and served `Get Queue Service Stats` on the primary endpoint.
2. **Blob `-secondary` read-only write rejection and path-style support:** Microsoft Learn's [Common REST API error codes](https://learn.microsoft.com/en-us/rest/api/storageservices/common-rest-api-error-codes) define `403 InsufficientAccountPermissions` (*"Write operations aren't allowed."*) when a mutating request targets a read-only secondary endpoint. Previously, Blob recognized `{account}-secondary.blob.{domain}` only to gate `Get Blob Service Stats`, did not accept path-style `/{account}-secondary/...` URIs, and still allowed mutating requests (`PUT`, `POST`, `DELETE`) on a `-secondary` host.
3. **Queue `Update Message` visibility timeout vs. message expiry:** Microsoft Learn's [Update Message](https://learn.microsoft.com/en-us/rest/api/storageservices/update-message) states that *"The visibility timeout of a message can't be set to a value later than the expiry time"*, while `Azure/azure-rest-api-specs` (`QueueStorage/routes.tsp`) carries the opposite `Get Messages` wording (*"can be set to a value later than the expiry time"*). Previously, `crates/azuifer-queue/src/store/messages.rs` computed `visible = now + visibility_millis` unconditionally and returned an `x-ms-time-next-visible` header later than the message's `ExpirationTime`.

## Decision and scope

### 1. One shared `-secondary` addressing and signing helper (`crates/azuifer-core/src/address.rs`, `crates/azuifer-core/src/auth.rs`)

- Add `address::Resolved { path, host, secondary }` and `address::resolve_endpoint(service, parts)` in `crates/azuifer-core/src/address.rs`:
  - Host-style `{account}-secondary.{service}.{domain}` strips `-secondary` from the first DNS label, sets `secondary = true`, keeps `host`, and builds `/{account}{uri_path}`.
  - Path-style `/{account}-secondary/...` strips `-secondary` from the first path segment only (never consuming a second segment that may legitimately name a container or queue with the same name as the account) and sets `secondary = true`.
- Add `address::account_of_or_secondary(service, parts)` and reuse it in `src/account_guard.rs`, `src/server.rs` (Blob CORS), and `crates/azuifer-queue/src/protocol.rs` (Queue CORS).
- Add `address::primary_signing_path(account, raw_path)` and `auth::verify_endpoint(..., secondary)` in `crates/azuifer-core/src/auth.rs`: when `secondary` is true and a path-style URI carries `/{account}-secondary/...`, Shared Key and Shared Key Lite accept signatures over either the raw URI path (as Track 2 SDKs sign path-style URLs) or the primary-account path (with `-secondary` stripped), while always verifying against the primary account's keys.

### 2. Enforce read-only `-secondary` semantics on Blob and Queue

- **Blob (`crates/azuifer-blob/src/protocol.rs`, `crates/azuifer-blob/src/blob/auth.rs`, `crates/azuifer-blob/src/blob/exec.rs`, `src/server.rs`):**
  - Parse both host-style `{account}-secondary.blob.{domain}` and path-style `/{account}-secondary/...` via `address::resolve_endpoint("blob", parts)`.
  - Classify read-only Blob operations in `Operation::is_read_only()` (`ListContainers`, `GetServiceProperties`, `ServiceStats`, `AccountInfo`, `ContainerProperties`, `GetContainerAcl`, `ListBlobs`, `GetBlockList`, `BlocksSelected`, `ReadBlob`, `ReadSelected`, `QueryBlob`, `GetBlobTags`, `FindBlobs`, `BlobMetadata`, and `PageOperation::PageRanges`).
  - Reject any non-read-only Blob operation on `-secondary`, and reject `ServiceStats` on primary, with `403 InsufficientAccountPermissions`.
- **Queue (`crates/azuifer-queue/src/error.rs`, `crates/azuifer-queue/src/protocol.rs`, `crates/azuifer-queue/src/auth.rs`, `crates/azuifer-queue/src/lib.rs`):**
  - Parse both host-style `{account}-secondary.queue.{domain}` and path-style `/{account}-secondary/...` via `address::resolve_endpoint("queue", parts)`.
  - Add `QueueError::InsufficientAccountPermissions` (`403 InsufficientAccountPermissions`).
  - Classify read-only Queue operations in `Operation::is_read_only()` (`Preflight`, `GetServiceProperties`, `GetServiceStats`, `ListQueues`, `GetQueueMetadata`, `GetQueueAcl`, `PeekMessages`). `GetMessages` (`GET /{queue}/messages` without `peekonly=true`) mutates `DequeueCount`, `PopReceipt`, and `TimeNextVisible`, so it is NOT read-only and is refused on `-secondary`.
  - Reject any non-read-only Queue operation on `-secondary`, and reject `GetServiceStats` on primary, with `403 InsufficientAccountPermissions`.

### 3. Cap Queue `Update Message` visibility time at finite message expiry (`crates/azuifer-queue/src/store/messages.rs`)

- Update `matching_message` to return `(seq, expires)`.
- In `Store::update_message`, compute `visible = expires.map_or(now + visibility_millis, |expiry| (now + visibility_millis).min(expiry))` so:
  - Messages with infinite TTL (`messagettl = -1`, `expires = None`) remain uncapped (up to the 7-day `visibilitytimeout` bound).
  - Messages with finite expiry never report `x-ms-time-next-visible` past their `ExpirationTime`; the message stays invisible until `expiry` (still updatable/deletable with its new pop receipt before `expiry`) and expires normally at `expiry`.

## Unverified until live Azure recording

- **Geo-secondary endpoints (`B-52`, `Q-07`, `Q-11`):** Live geo-redundant (`RA-GRS`) recording is still pending to verify the exact Azure status/error code for:
  - `Get Blob Service Stats` / `Get Queue Service Stats` called on primary (`403 InsufficientAccountPermissions` vs `400 InvalidQueryParameterValue`).
  - Mutating requests (including `Get Messages`) sent to Blob and Queue `-secondary` endpoints (`403 InsufficientAccountPermissions` vs `405 UnsupportedHttpVerb`).
  - Exact `ServiceEndpoint` XML URL returned by `List Containers` / `List Blobs` / `List Queues` on path-style `-secondary`.
- **Queue `Update Message` past expiry (`Q-11`):** Microsoft Learn states visibility timeout cannot be set later than expiry while `QueueStorage/routes.tsp` states it can. Whether live Azure caps `x-ms-time-next-visible` at `ExpirationTime`, extends `ExpirationTime`, or returns `400` awaits live recording (`Q-11`).

## Alternatives and consequences

- **Checking only HTTP method (`GET`/`HEAD`) for `-secondary` read-only enforcement** was rejected because Queue `Get Messages` uses `GET` while mutating message state (`DequeueCount`, `PopReceipt`, `TimeNextVisible`), and Blob `Query Blob Contents` uses `POST` while only reading. Explicit `Operation::is_read_only()` on each service handles both accurately.
- **Rejecting `Update Message` with `400` when `now + visibilitytimeout > expires`** was rejected in favor of capping `x-ms-time-next-visible` at `expires` until live recording settles the Learn-vs-TypeSpec contradiction, avoiding breaking worker loops that extend visibility timeouts on short-TTL messages while guaranteeing `x-ms-time-next-visible <= ExpirationTime`.
- Callers that previously requested `GET /{account}?restype=service&comp=stats` on the primary Queue endpoint now receive `403 InsufficientAccountPermissions` and must address `{account}-secondary.queue.{domain}` or `/{account}-secondary/`, matching Blob and Azure.

## Verification criteria

- Unit tests in `crates/azuifer-core/src/address.rs` cover host-style and path-style `-secondary` resolution, `account_of_or_secondary`, and `primary_signing_path`.
- Failing-first HTTP integration tests in `tests/protocol/queue_http.rs` and `tests/protocol/blob3_http.rs` verify:
  - Queue host-style and path-style `-secondary` reads (`Get Queue Service Stats`, `Get Queue Service Properties`, `List Queues`, `Get Queue Metadata`, `Get Queue ACL`, `Peek Messages`) with Shared Key, Shared Key Lite, and SAS; refusal of primary `Get Queue Service Stats` and refusal of mutating operations (including `Get Messages`, `Put Message`, `Create Queue`, `Delete Queue`, `Update Message`) on `-secondary` with `403 InsufficientAccountPermissions`.
  - Blob host-style and path-style `-secondary` reads (`Get Blob Service Stats`, `Get Blob`, `HEAD`, `List Blobs`, `List Containers`) with Shared Key and SAS; refusal of primary `Get Blob Service Stats` and refusal of mutating operations (`Put Blob`, `Delete Blob`, `Create Container`, `Set Blob Metadata`) on `-secondary` with `403 InsufficientAccountPermissions`.
  - Queue `Update Message` with `--test-clock`: finite-TTL message caps `x-ms-time-next-visible` at `ExpirationTime`, preserves delete/update with rotated receipt before expiry, expires cleanly at deadline, and leaves infinite-TTL (`messagettl=-1`) messages uncapped.
- All 5 official SDK suites and `tests/protocol/addressing_http.rs` / `tests/addressing_sdk.py` remain green.
