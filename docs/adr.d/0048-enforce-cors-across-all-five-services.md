# ADR-0048: Evaluate CORS the same way on all five services

- **Status:** Accepted

## Context

Azure documents CORS for four services: Blob, Queue, Table and Files (the File service from version `2015-02-21`). Each has a Set Service Properties operation that stores up to five rules, and a Preflight Request operation, which Learn names for [Blob](https://learn.microsoft.com/en-us/rest/api/storageservices/preflight-blob-request) and [Files](https://learn.microsoft.com/en-us/rest/api/storageservices/preflight-file-request) (and Queue and Table). Before this record:

- **Files** stored and returned CORS rules but never answered `OPTIONS` or added `Access-Control-*` headers, and the manifest said so.
- **Data Lake** (the `dfs` endpoint) answered `OPTIONS` with an authentication failure.
- **Queue** carried its own copy of the matcher, which differed from Blob's and Table's in three ways: origins matched case-insensitively, `Access-Control-Expose-Headers` repeated the rule's pattern (`x-ms-*`, which a browser does not expand) instead of the headers present, and the preflight check ran the API version check first.
- **Blob** answered a preflight missing `Origin` or `Access-Control-Request-Method` with `403`, where Learn says `400`. Blob and Queue added the CORS headers before stamping `x-ms-request-id` and `x-ms-version`, so an exposed `x-ms-*` pattern could not list them; Table already stamped first.

## Verified from Microsoft Learn

[CORS support for Azure Storage](https://learn.microsoft.com/en-us/rest/api/storageservices/cross-origin-resource-sharing--cors--support-for-the-azure-storage-services), Preflight Blob Request and Preflight File Request:

- A preflight is `OPTIONS` evaluated at the **service** level, not against the resource; the resource need not exist.
- `Origin` and `Access-Control-Request-Method` are required; `Access-Control-Request-Headers` is optional. A match answers `200`, a miss or CORS off `403`, a malformed request `400`.
- A match answers `Access-Control-Allow-Origin`, `-Allow-Methods` (the requested method), `-Allow-Headers` (the requested headers), `-Max-Age` and `-Allow-Credentials`.
- The preflight **always executes anonymously**: it needs no authorization and ignores credentials. Learn's Files page lists SMB and NFS as available.
- Rules are evaluated in order. The first rule whose origin and method match is selected, **then** the request headers are checked against that rule, and a failure there does not fall through to later rules (Learn's three-rule example).
- Origins match exactly and case-sensitively; `*` allows all, and a `*` may stand in for a subdomain (`http://*.contoso.com`). `AllowedHeaders` and `ExposedHeaders` take literal names and trailing-`*` prefixes.
- An actual request carrying `Origin` is evaluated the same way and gets the `Access-Control-*` headers only on a match.

## Decision

- **One module, `crates/azuifer-core/src/cors.rs`** (renamed from `blob_cors.rs`), evaluates CORS for every service. It reads a rule through a small `Rule` trait, because Queue keeps its rules in its own persisted record and changing that layout would change its stored data. It provides `find` (rule selection as above), `answer` (parse and evaluate a preflight into its `200` headers, or a `Refusal` that is `Malformed` or `NoRule`), `decorate` (the headers for an actual request) and `account_of` (which account a request names).
- **Each service keeps only its own error shapes.** Queue and Table keep their recorded answers (`MessageDetails`, OData XML); the other services add `CorsPreflightFailure` (`403`) and a missing-header error (`400 InvalidHeaderValue`, "A required CORS header is not present."). Queue's `Rule` view lives beside its persisted record in `crates/azuifer-queue/src/model.rs`, with the typed-request/error adapter in `crates/azuifer-queue/src/lib.rs`; successful preflight responses are built in `crates/azuifer-core/src/cors.rs`. Table keeps its error negotiation in its own `cors.rs`.
- **Files** answers `OPTIONS` in `crates/azuifer-files/src/cors.rs` from the rules stored by Set File Service Properties, before authentication, the API version and the compatibility checks, and decorates other requests after the standard headers are set. The manifest gains `Preflight File Request` as `known-difference`.
- **Data Lake** does the same from the account's **Blob** rules (below). `crates/azuifer-blob/src/dfs/mod.rs` adds the answer and the decoration, and its error table maps the two CORS errors, which previously would have fallen through to `500`.
- **Order.** On Blob, Queue, Files and Data Lake the CORS headers are added after `x-ms-request-id`, `x-ms-version` and `date`, as Table already did, so an exposed `x-ms-*` pattern lists them.
- **Queue and Table skip the API version check for `OPTIONS`**, as Blob already did, so that every service answers a preflight regardless of version.
- **Behavior changes** from this alignment, each tested:
  - Blob: a preflight missing a required header is `400 InvalidHeaderValue`, not `403`.
  - Blob, Queue, Files and Data Lake: an exposed pattern also covers `x-ms-request-id` and `x-ms-version`.
  - Queue: origins match case-sensitively, and exposed headers are the matching response headers, not the rule's pattern.
  - All: rule selection follows Learn (no fall-through after the first rule matching origin and method), and `*` may stand for a subdomain in an origin.

## Unverified

- **Data Lake.** Neither Learn nor the Data Lake OpenAPI specification says that the `dfs` endpoint evaluates CORS, or that it reads the Blob rules. The Data Lake JavaScript SDK's README tells browser users to create CORS rules for the "blob/queue/file/table service(s)", which does not mention `dfs`. Reading the Blob rules is therefore **a local design choice**, made so that a browser Data Lake client can be developed against Azuifer. No Data Lake operation is added to `dfs.json`, no recording-plan row claims Azure behavior for it, and the documentation says so. Whether Azure refuses a `dfs` preflight, or reads other rules, is unknown.
- **Error codes for Files.** Learn gives statuses only. `CorsPreflightFailure` and `InvalidHeaderValue` with the texts above are taken from the recorded Queue and Table answers; the Files and Blob bodies are unverified. Recording-plan row F-32 is pending, and B-34 already covers Blob.
- **Exposed headers.** That Azure lists the matching response headers in `Access-Control-Expose-Headers` (rather than the rule's pattern) is the behavior Blob and Table already had and is not recorded. The `Vary: Origin` cases in Learn's table (a request without `Origin`, or with a non-matching `Origin`, when rules exist) are not implemented: `Vary` is set only when a specific origin is echoed.
- **Subdomain wildcard.** Learn does not say whether `http://*.contoso.com` matches `http://a.b.contoso.com`; any text between the prefix and suffix matches here. A `*` elsewhere in an origin is treated the same way.
- **Preflight and the API version.** Learn says a preflight ignores credentials; it does not say it ignores `x-ms-version`. A browser's preflight cannot send that header, so Azuifer ignores it on `OPTIONS` everywhere.

## Alternatives and consequences

- **Keep the three copies** (Blob/Table shared, Queue's own, nothing for Files and Data Lake). Rejected: the differences listed above were accidents of copying, not recorded Azure behavior, and Files and Data Lake needed a fourth and fifth.
- **Convert Queue's rule record to the shared `CorsRule`.** Rejected: Queue persists it, and a field rename would need a migration for no behavior.
- **Leave Data Lake without CORS** until Azure behavior is recorded. This would keep Azuifer from claiming what it cannot verify, but browser Data Lake clients (which use the `dfs` endpoint) could not be tried locally. The choice is made and labeled; it can be removed by deleting one function.
- **Consequence:** a rule set on Blob also opens the Data Lake endpoint, which is a behavior Azure may not share.

## Verification criteria

- `crates/azuifer-core/src/cors.rs` unit tests: Learn's three-rule example, exact and subdomain origins, missing headers and refusals, and an untouched response.
- `tests/runtime/ops_http/cors.rs` runs the binary and checks, on all five services: no rules gives `403` and a malformed preflight `400`; one rule gives an identical grant (origin, method, headers, max age, credentials, `Vary`) and identical refusals on all five; a bogus credential, version and undeclared header do not change a preflight; an actual request gets the headers, with `x-ms-request-id` and `x-ms-version` exposed; Data Lake follows the Blob rules, by host and by path; Files rules are its own and survive a restart.
- `tests/protocol/blob_http.rs` and `tests/protocol/queue_http.rs` pin the changed Blob and Queue answers, and the Queue and Table recorded cassettes still pass.
