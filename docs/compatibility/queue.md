# Queue wire compatibility

Azuifer serves Azure Queue Storage on its own listener (default port `10001`, `--queue-port` to change it; `--port 0` makes it ephemeral). The [manifest](../../specs/conformance/queue.json) lists 18 implemented operations at `2023-11-03`. Sixteen reviewed cassettes match 111 of 114 planned [exchanges](azure-recording-plan.md#queue), covering Bearer queue, message, configured CORS, and RA-GRS secondary workflows, scoped anonymous preflight failures, and an authorization grid that runs each operation once with Shared Key, Shared Key Lite, an Account SAS and a service SAS where the manifest advertises them. The three `Get Queue Service Stats` pairs are not recorded because they need a geo-replicated secondary; no operation is rated `exact`.

Start it with `azuifer serve --services queue --in-memory`. Current Azure SDKs and `az` request API versions newer than the baseline, so add `--skip-api-version-check`. Connect with a connection string such as:

```text
DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=<key>;QueueEndpoint=http://127.0.0.1:10001/devstoreaccount1;
```

`devstoreaccount1` and its public key are the default account; `AZUIFER_ACCOUNT_NAME`/`AZUIFER_ACCOUNT_KEY` or a TOML `[[accounts]]` entry replace them.

## Addressing

Both styles work: `http://127.0.0.1:10001/{account}/{queue}/messages` and `http://{account}.queue.localhost:10001/{queue}/messages` (any `{account}.queue.{domain}` host). In the host-style form the path does not repeat the account, and Shared Key and Shared Key Lite sign the path exactly as sent, so the canonical resource is `/{account}/{queue}/messages` host-style and `/{account}/{account}/{queue}/messages` path-style. Service SAS strings use `/queue/{account}/{queue}` either way. List Queues reports `ServiceEndpoint` as the host the client used. `azure-storage-queue` cannot infer the account from a `.queue.localhost` host and raises `Unable to determine account name`, so pass `credential={"account_name": ..., "account_key": ...}`; the client then works against `http://{account}.queue.localhost:PORT` ([`tests/addressing_sdk.py`](../../tests/addressing_sdk.py)). The client machine must resolve `*.localhost` to loopback.

## Operations

| Operation | Request | Success |
| --- | --- | --- |
| Get / Set Queue Service Properties | `GET`/`PUT /{account}?restype=service&comp=properties` | 200 / 202 |
| Get Queue Service Stats | `GET /{account}-secondary?restype=service&comp=stats` (or `{account}-secondary.queue.{domain}`) | 200 |
| Get User Delegation Key | `POST /{account}?restype=service&comp=userdelegationkey` (Bearer only; [ADR-0066](../adr.d/0066-user-delegation-sas-queue-table-files.md)) | 200 |
| Preflight Queue Request | `OPTIONS` on any queue URL; rules are evaluated as on every service ([ADR-0048](../adr.d/0048-enforce-cors-across-all-five-services.md)) | 200 |
| List Queues | `GET /{account}?comp=list` (`prefix`, `marker`, `maxresults`, `include=metadata`) | 200 |
| Create Queue | `PUT /{account}/{queue}` | 201, or 204 for identical metadata |
| Delete Queue | `DELETE /{account}/{queue}` | 204 |
| Get / Set Queue Metadata | `GET`/`HEAD`/`PUT /{account}/{queue}?comp=metadata` | 200 / 204 |
| Get / Set Queue ACL | `GET`/`PUT /{account}/{queue}?comp=acl` | 200 / 204 |
| Put Message | `POST /{account}/{queue}/messages` (`visibilitytimeout`, `messagettl`) | 201 |
| Get / Peek Messages | `GET /{account}/{queue}/messages` (`numofmessages`, `visibilitytimeout`, `peekonly=true`) | 200 |
| Update Message | `PUT /{account}/{queue}/messages/{id}?popreceipt=&visibilitytimeout=` | 204 |
| Delete Message | `DELETE /{account}/{queue}/messages/{id}?popreceipt=` | 204 |
| Clear Messages | `DELETE /{account}/{queue}/messages` | 204 |

Every response carries `x-ms-request-id`, `x-ms-version` and `date`; `x-ms-client-request-id` is echoed. Errors use Azure's XML shape with `x-ms-error-code`, and the message includes `RequestId:` and `Time:` lines. Message and ACL times in XML bodies use RFC 1123 and ISO 8601 respectively; a message that never expires reports `Fri, 31 Dec 9999 23:59:59 GMT`.

List Queues repeats `MaxResults` only when the request sent `maxresults`, as Azure does. With `include=metadata`, List Queues includes a `Metadata` element even for queues without metadata. The [Azure Queue lifecycle cassette](../../tests/contracts/cassettes/queue-lifecycle.json) replays the populated and empty cases across an opaque continuation.

The [read-only settings cassette](../../tests/contracts/cassettes/queue-read-only-settings.json) checks service properties with analytics and CORS disabled and an empty ACL on a fresh queue. On that profile, anonymous preflight returns `403 CorsPreflightFailure` for a rule miss or `400 InvalidHeaderValue` when `Origin` or `Access-Control-Request-Method` is missing. Both errors include `MessageDetails`; configured CORS rules and SAS policy writes were not recorded.

## Authentication

| Mode | Notes |
| --- | --- |
| Shared Key | Queue canonicalization: the Blob string-to-sign with the resource `/{account}{path}` plus sorted `name:value` query lines. Because the URL path already holds the account, it appears twice, as the Azure emulator contract expects. Either of two account keys validates. |
| Shared Key Lite | `VERB, Content-MD5, Content-Type, Date, CanonicalizedHeaders` and a resource carrying only `comp`. |
| Account SAS | Never grants `Get Queue ACL` or `Set Queue ACL`: Azure answers `403 AuthorizationPermissionMismatch` whatever the SAS permits (`queue-grid-metadata-acl`). Otherwise checks signature (including the encryption scope line from `2020-12-06`), validity window, `spr`, service `q`, resource type `s`/`c`/`o` and permission per the [account SAS table](https://learn.microsoft.com/rest/api/storageservices/create-account-sas). |
| Service SAS | Resource `/queue/{account}/{queue}` with the field set of the signed version (legacy through `2023-11-03`); permissions `r a u p` only; `si` resolves a stored access policy for missing `sp`/`st`/`se`. |
| User Delegation SAS | Signed with an in-memory key from `Get User Delegation Key` (`sks=q`, 15-field `2025-07-05` layout over `/queue/{account}/{queue}`, permissions `r a u p`, optional user-bound `sduoid`/`skdutid` paired with Bearer for `sv >= 2025-07-05`; [ADR-0066](../adr.d/0066-user-delegation-sas-queue-table-files.md), live verification pending in Q-12). Rejects `si` and cross-service `sks` tokens. |
| Anonymous | Rejected with 403 `AuthenticationFailed`. |

Wrong service, resource type, permission or protocol return `AuthorizationServiceMismatch`, `AuthorizationResourceTypeMismatch`, `AuthorizationPermissionMismatch` and `AuthorizationProtocolMismatch`. Operations a service or user-delegation SAS cannot grant (create, delete, list, clear, set metadata or ACL, service operations) are rejected. Bearer tokens follow the [bearer-token modes](blob.md#bearer-tokens-oauth): rejected with 401 `InvalidAuthenticationInfo` by default, validated with `--oauth basic` or `--oauth jwks` (including `Storage Queue Delegator` for delegation keys).

## Limits and behavior

- Message text is limited to 64 KiB (UTF-8 bytes); more returns 413 `RequestBodyTooLarge`. `messagettl` is `1` or more seconds or `-1`; the default is 7 days. `visibilitytimeout` is `0`-`604800` on put and update and `1`-`604800` (default 30) on get. `numofmessages` is `1`-`32`. Put requires `visibilitytimeout` below `messagettl`.
- The [size-limit](../../tests/contracts/cassettes/queue-put-message-size-limit.json) and [visibility-limit](../../tests/contracts/cassettes/queue-put-visibility-limit.json) cassettes verify the Put Message rejection details at `2023-11-03`: `MaxLimit=65536` on the 413, and the query parameter, rejected value and valid bounds on the 400. Learn's Put Message page describes 400 for an oversized message; the recording returned 413. Neither case tests a successfully stored message.
- The [receipt](../../tests/contracts/cassettes/queue-message-receipts.json), [visibility](../../tests/contracts/cassettes/queue-message-visibility.json) and [expiration](../../tests/contracts/cassettes/queue-message-expiration.json) cassettes check successful Bearer message operations. A stale issued receipt returns `404 MessageNotFound`; malformed Base64 returns `400 InvalidQueryParameterValue`. Receipt values are local opaque tokens and are not interchangeable with Azure's.
- Queue names are 3-63 characters of lowercase letters, digits and single hyphens that neither start nor end the name. Length failures return `OutOfRangeInput`, other failures `InvalidResourceName`. Metadata is limited to 8 KiB, names must be identifiers, and names are returned lower-cased. Up to five stored access policies are allowed.
- Each operation is one SQLite transaction through `spawn_blocking`. Times are Unix milliseconds from the injectable `Clock`; expired messages are ignored on read and purged on the next write to that queue. Dequeue count, pop receipt and visibility survive restart and an abrupt kill.
- Persistent state lives in `<location>/queue/queue.sqlite3` (WAL) with its own `queue.lock`; a second process on the same directory is refused. `--in-memory` keeps it in memory.
- Messages are served in insertion order, which Azure does not guarantee.

## Known differences

- `sip` is enforced against the peer socket address (single IP or inclusive `start-end` range, canonicalizing IPv4-mapped IPv6 addresses; out-of-range callers fail with 403 `AuthorizationSourceIPMismatch` and malformed or reversed ranges with 403 `AuthenticationFailed`; [ADR-0047](../adr.d/0047-enforce-sas-ip-range-across-all-services.md)); `spr=https` is rejected while the listener is plain HTTP and accepted once [TLS](blob.md#tls) is enabled.
- Logging and metrics settings are stored and returned but no analytics data is produced. Read-only Queue operations (`Get Queue Service Stats`, `Get Queue Service Properties`, `List Queues`, `Get Queue Metadata`, `Get Queue ACL`, `Peek Messages`) work on host-style `{account}-secondary.queue.{domain}` and path-style `/{account}-secondary/...` endpoints with a constant `live` geo-replication status; mutating requests (including `Get Messages`) on `-secondary` return 403 `InsufficientAccountPermissions`, and `Get Queue Service Stats` on primary returns 400 `InvalidQueryParameterValue` ([ADR-0051](../adr.d/0051-secondary-endpoints-and-queue-update-visibility.md); both match the Azure `2023-11-03` Bearer recordings Q-07 and Q-11, [`WD-054`](wire-discrepancies.json)). Replication lag and the bootstrap and unavailable states are not modeled.
- Deleted queues can be recreated immediately (`QueueBeingDeleted` is not modeled). On Update Message, `x-ms-time-next-visible` is now plus `visibilitytimeout` even when that passes a finite `ExpirationTime`, as recorded on live Azure in Q-11 ([`WD-056`](wire-discrepancies.json); [ADR-0051](../adr.d/0051-secondary-endpoints-and-queue-update-visibility.md)).
- `AuthenticationErrorDetail` is omitted so no signing material is echoed. Pop receipts are opaque Base64 values, not Azure's format, and list markers are local tokens.
- `x-ms-version` reports the baseline; published older versions are served with baseline behavior, an unpublished date is refused, and newer ones need `--skip-api-version-check` ([ADR-0045](../adr.d/0045-data-driven-api-version-policy.md)).
- In default `strict` mode, unknown query parameters and unknown `x-ms-*`, conditional, range, checksum, or content headers return `501 NotImplemented`; `--compatibility-mode lenient` (with optional `--compatibility-allow`) relaxes listed benign names and logs them by name only ([ADR-0038](../adr.d/0038-named-compatibility-mode.md), [ADR-0040](../adr.d/0040-strict-unknown-headers-across-all-services.md)).
- With `--test-clock`, the admin listener serves `GET /_azuifer/clock` and `POST /_azuifer/clock/advance?seconds=N` (or `ms=N`) for the one clock every service shares ([ADR-0012](../adr.d/0012-inject-time-through-one-clock.md)), so visibility timeouts and TTLs expire without sleeping. Signed requests may carry the clock's time or the real one ([ADR-0088](../adr.d/0088-accept-the-real-date-with-a-test-clock.md)).

## Tests

- `cargo test` runs the unit tests (XML, string-to-sign, store with an advanced `Clock`, routing, CORS) and the [HTTP suite](../../tests/protocol/queue_http.rs), which starts the real binary and covers lifecycle, visibility, pop receipts, TTL, restart and crash persistence, all authentication modes and failures, ACLs, CORS and version policy. A [state-machine test](../../crates/azuifer-queue/src/store/model.rs) drives seeded random queue and message operations, clock advances and (on disk) restarts against a plain model of queues and messages, checking visibility, insertion order, `DequeueCount`, pop receipts, TTL expiry, the Update Message visibility cap (ADR-0051), counts, listings and the depth gauges after every step. The [addressing suite](../../tests/protocol/addressing_http.rs) covers host-style Shared Key and SAS, and the [shared clock suite](../../tests/runtime/shared_clock_http.rs) advances the admin `--test-clock` and observes visibility and TTL expiry over HTTP.
- The [service concurrency suite](../../tests/runtime/service_concurrency_auth_http.rs) races Queue consumers and receipt updates, checks that committed visibility and receipts survive a crash, and verifies that Clear Messages and concurrent updates do not leave surviving messages. This tests local delivery within a visibility window, not exactly-once processing.
- The [Python SDK suite](../../tests/queue_sdk.py) drives `azure-storage-queue` against the local server in [CI](../../.github/workflows/rust.yml). Run the [Queue Azure CLI script](../../tests/queue_azure_cli.py) separately to exercise your installed `az storage queue` and `az storage message` commands. Neither replaces the [Azure cassette checks](azure-contracts.md).
