# ADR-0040: Enforce strict unknown-name checks and compatibility mode across all five services

- **Status:** Accepted
- **Amended:** 2026-12-02 (see [Amendment: client telemetry](#amendment-client-telemetry))

## Context

[ADR-0038](0038-named-compatibility-mode.md) introduced `--compatibility-mode strict|lenient` and `--compatibility-allow`, leaving Queue, Table, and FileREST unchanged: only Blob and DFS rejected unknown query parameters and unknown `x-ms-*`, conditional, range, checksum, or content headers (via `protocol::headers::check`), while Queue, Table, and FileREST silently ignored them in both modes.

That split created two problems:

1. **Silent feature drop on Queue, Table, and FileREST.** An unsupported header or query parameter (such as `x-ms-encryption-scope`, `x-ms-source-content-md5`, a misspelled `x-ms-*` header, or an unimplemented query option) silently succeeded on Queue, Table, and FileREST instead of reporting that Azuifer does not implement it.
2. **Inconsistent compatibility mode.** `--compatibility-mode lenient` and `--compatibility-allow` had no observable effect on Queue, Table, or FileREST, and `crates/azuifer-core/src/compat.rs` only reserved Blob and DFS query parameters and semantic header families.

Auditing Microsoft Learn, `Azure/azure-rest-api-specs` (`QueueStorage/routes.tsp`, `FileStorage/routes.tsp`, `FileStorage/models.tsp`), Azuifer's handlers, the offline contract suites, and the official Azure SDKs (Python, .NET, JavaScript, Java, Go) established the full set of legitimate request headers and query parameters for each of the three remaining services:

- **Queue** (16 operations + CORS preflight): `timeout`, service/account SAS parameters when authenticated by SAS, the standard request headers (`x-ms-version`, `x-ms-date`, `x-ms-client-request-id`, `x-ms-return-client-request-id`), `x-ms-meta-*` (plus the bare `x-ms-meta` header emitted alongside `x-ms-meta-<key>` by TypeSpec-generated `azure-storage-queue 12.18.1`) on `Create Queue` and `Set Queue Metadata`, and each operation's query parameters (`restype`, `comp`, `prefix`, `marker`, `maxresults`, `include`, `visibilitytimeout`, `messagettl`, `numofmessages`, `peekonly`, `popreceipt`).
- **Table** (13 operations + `$batch` sub-requests + CORS preflight): `timeout`, account and Table service SAS parameters (`tn`, `spk`, `srk`, `epk`, `erk` plus common SAS parameters) when authenticated by SAS, the standard request headers above, OData headers (`Accept`, `Content-Type`, `Content-ID`, `DataServiceVersion`, `MaxDataServiceVersion`, `Prefer`, `X-HTTP-Method`, none of which are `x-ms-*`), `If-Match` / `If-None-Match` on entity writes/deletes, and each operation's query parameters (`restype`, `comp`, `$filter`, `$select`, `$top`, `$format`, `nexttablename`, `nextpartitionkey`, `nextrowkey`). Unsupported OData system options (`$orderby`, `$skip`, `$expand`, `$inlinecount`, `$skiptoken`, `$count`, `$search`) remain rejected with `501 NotImplemented`.
- **FileREST** (46 operations): `timeout`, account/service SAS parameters when authenticated by SAS, the standard request headers above plus FileREST's cross-operation headers `x-ms-file-request-intent` (required by OAuth Bearer SDK clients such as `token_intent="backup"`) and `x-ms-allow-trailing-dot` (evaluated on path parsing for every request), `x-ms-meta-*` (plus the bare `x-ms-meta` header emitted by TypeSpec-generated `azure-storage-file-share 12.27.1`) on metadata-bearing operations, `sharesnapshot` on share/directory/file operations (so read-only snapshot checks continue to return `400 ShareSnapshotOperationNotSupported` / `400 InvalidQueryParameterValue` where disallowed), and each operation's implemented query parameters (`restype`, `comp`, `prefix`, `marker`, `maxresults`, `include`, `prevsharesnapshot`, `copyid`) and headers (leases, SMB properties including `x-ms-file-permission-format`, POSIX/NFS properties, copy/rename/range/checksum/conditional/handle/share/link headers).

## Decision and scope

**One shared check across all five services.** Move the unknown-name check into `crates/azuifer-core/src/compat.rs` (`compat::check`) so Blob, DFS, Queue, Table, and FileREST share one implementation:

- **Query parameters:** Every query parameter other than `timeout`, the service's SAS parameters (only when the request carries a SAS), and the operation's explicit allowlist is rejected unless admitted by `compat::Relax` in `lenient` mode.
- **Headers:** Every header starting with `x-ms-` or `if-`, plus `range`, `content-md5`, `content-encoding`, `content-language`, `cache-control`, and `content-disposition`, is rejected unless in the common Azure request set (`x-ms-version`, `x-ms-date`, `x-ms-client-request-id`, `x-ms-return-client-request-id`), `x-ms-meta-*` on metadata-bearing operations, or the operation's allowlist — unless admitted by `compat::Relax` in `lenient` mode.
- **Error shape:** All five services return HTTP `501 NotImplemented` with `x-ms-error-code: NotImplemented` (XML on Blob, DFS, Queue, and FileREST; OData JSON on Table). Queue gains `QueueError::NotImplemented` to match the other four surfaces.
- **Auth runs first:** Authentication (Shared Key, Shared Key Lite, SAS, Bearer OAuth) and CORS preflight continue to run before `compat::check` on every service, so unauthenticated or invalidly signed requests still return `401`/`403` and never emit `lenient` warning logs.
- **Superseding one silent-ignore note in ADR-0037:** On FileREST `Put Range From URL`, `x-ms-source-content-md5` is not a documented FileREST header (and is a protected checksum header), so it is now rejected with `501 NotImplemented` in both modes rather than silently ignored.

**Expanded protected lists in `crates/azuifer-core/src/compat.rs`.**

- Add Queue, Table, and FileREST protocol query parameters to `RESERVED_QUERY` (`numofmessages`, `peekonly`, `popreceipt`, `visibilitytimeout`, `messagettl`, `nexttablename`, `nextpartitionkey`, `nextrowkey`, `sharesnapshot`, `prevsharesnapshot`) and refuse Table service SAS parameters (`tn`, `spk`, `srk`, `epk`, `erk`) alongside `blob_sas::is_sas_param`. OData `$*` options are already refused by `well_formed`.
- Add Queue, Table, and FileREST semantic header prefixes to `SEMANTIC_PREFIXES` (`x-ms-share-`, `x-ms-type`, `x-ms-write`, `x-ms-mode`, `x-ms-root-squash`, `x-ms-enabled-protocols`, `x-ms-allow-trailing-dot`, `x-ms-destination-lease`, `x-ms-handle-id`, `x-ms-link-text`, `x-ms-recursive`, `x-ms-structured-`, `x-ms-cache-control`, `x-ms-continuation-`, `x-ms-popreceipt`, `x-ms-time-next-visible`) so `--compatibility-allow` can never silently relax them.

**Observability and export.**

- `lenient` logs every ignored name on Queue, Table, and FileREST with the exact same `WARN` fields (`service`, `request_id`, `kind`, `name`, `compatibility_mode`) and never logs values; request-span query redaction already masks listed query parameter values across all services.
- `azuifer conformance export --format markdown` updates its Compatibility mode section to state that the mode applies across all five services. Operation conformance states are unchanged.

## Unverified until live Azure recording

Microsoft Learn's [Common REST API error codes](https://learn.microsoft.com/rest/api/storageservices/common-rest-api-error-codes) list `400 UnsupportedHeader` and `400 UnsupportedQueryParameter`, while live Azure's exact behavior for unknown `x-ms-*` headers and query parameters across Queue, Table, and FileREST (including whether Azure ignores some unknown names or rejects them with `400`) has not been recorded. Azuifer returns `501 NotImplemented` in `strict` mode consistently across all five surfaces so unimplemented options are clearly distinguished from malformed values (`400`). No recording-plan row is added because strict/lenient rejection of unimplemented names is a local emulator policy, as noted in [ADR-0038](0038-named-compatibility-mode.md).

## Alternatives and consequences

- **Keeping Queue, Table, and FileREST permissive** was rejected because it hid unsupported options (such as encryption scopes or copy-source MD5 on Files) behind silent `200`/`201` responses and made `--compatibility-mode` inconsistent across services.
- **Returning `400 UnsupportedHeader` / `400 UnsupportedQueryParameter` only on Queue, Table, and FileREST** would diverge from Blob and DFS (`501 NotImplemented`) without live Azure differential evidence establishing per-service behavior.
- **Consequence:** Any client previously sending an undocumented `x-ms-*` header or unknown query parameter to Queue, Table, or FileREST in default `strict` mode will now receive `501 NotImplemented` instead of silent success. Operator-listed non-protocol names can be opted in explicitly with `--compatibility-mode lenient` and `--compatibility-allow`. `x-ms-useragent` needs no opt-in; see the amendment below.

## Verification criteria

- In default `strict` mode, Blob, DFS, Queue, Table (including `$batch` sub-requests), and FileREST all reject an unlisted `x-ms-*` header (including one sent beside `x-ms-useragent`) and an unknown query parameter with `501 NotImplemented` (`x-ms-error-code: NotImplemented`), while valid requests succeed.
- In `lenient` mode with `--compatibility-allow`, listed benign headers/query parameters succeed on all five services, each ignored name is logged once at `WARN` with its `service`, `request_id`, `kind`, and `name`, and no value appears anywhere in the log.
- Protected headers and protocol query parameters (encryption scopes, checksums, leases, conditionals, Queue/Table/FileREST semantic headers and query parameters) remain rejected in both `strict` and `lenient` modes, and `config validate` refuses them in `--compatibility-allow`.
- Invalid Shared Key and invalid SAS requests with `x-ms-useragent` or unknown names still return `403` across all five services without emitting relaxation warnings.
- All Rust workspace tests, offline contract suites, official Python/Node/.NET/Java/Go SDK suites, and Azure CLI checks pass with zero regressions.

## Amendment: client telemetry

Outside review found that the default `strict` mode rejected `x-ms-useragent`, which the browser and React Native builds of `@azure/core-rest-pipeline` send on every request because a browser may not set `User-Agent`. A first-time user running the official JavaScript SDK in a browser got `501 NotImplemented` and had to find `--compatibility-mode lenient`. That is a poor default for a header that changes nothing about a request.

**Decision.** `x-ms-useragent` joins the common Azure request headers that `compat::check` accepts on every operation of all five services in both modes: `x-ms-version`, `x-ms-date`, `x-ms-client-request-id`, `x-ms-return-client-request-id` and now `x-ms-useragent`. All five services reach the same function, so the set cannot drift between them. An audit found no service that treated `x-ms-client-request-id` or `x-ms-return-client-request-id` differently.

- The built-in `lenient` list is therefore empty. `lenient` ignores only what the operator names with `--compatibility-allow`, and `/status`, `azuifer status` and `conformance export` no longer report `x-ms-useragent` as ignored, because it is accepted rather than ignored. Nothing is logged for it.
- Any other unknown `x-ms-*` header is still refused with `501 NotImplemented`, including one sent next to `x-ms-useragent`.
- Authentication runs first, so an invalid signature with `x-ms-useragent` still answers `403`.
- CORS preflight is unchanged: it carries `Access-Control-Request-Headers`, which the service's own CORS rules match, and is never passed through `compat::check`.
- The value is not validated or logged.

This supersedes the "built-in list" wording in [ADR-0038](0038-named-compatibility-mode.md) for `x-ms-useragent`; the rest of ADR-0038 stands.