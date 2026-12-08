# ADR-0070: Read-only request inspector at `GET /_admin/requests`

- **Status:** Accepted
<!-- Proposed until the implementing change merges, then Accepted. See the status rules in README.md. -->

## Context

When a client misbehaves against an emulator, the first question is what request it actually sent and how Azuifer answered. Today the answer is in the structured log or in an OTLP trace, which a test harness or a container user often cannot reach. Azurite offers no equivalent: its debug log is a file the process writes, with no query interface.

Every service listener already passes through one middleware, `telemetry::observe` ([ADR-0007](0007-opt-in-opentelemetry.md)). It sees the method, path and query, the service, the request ID the service put on the response, the status, the response headers and the elapsed time, and it already redacts credentials from the same text before it reaches a span. A request log needs no second hook and no per-service code.

The admin listener ([ADR-0063](0063-opt-in-admin-live-reset.md), [ADR-0042](0042-opt-in-admin-fault-injection.md)) is unauthenticated: it is protected by being opt-in for anything that reads or changes data, by binding to loopback by default, and by a startup warning when it does not. A request log exposes what a client did (container and blob names, account names, client request IDs), so it follows the same rule.

## Decision and scope

> **Amended by [ADR-0083](0083-adopt-azuniverse-foundation-crates.md) Wave 4 Track K.** The ring buffer, entry and report shape and the `service`, `status` and `limit` filter now come from `azuniverse-trace = "=0.2.1"`'s `RequestLog`, which stores Azuifer's already-redacted text with `record_redacted`. `src/request_log.rs` keeps the route and Azuifer's refusal wording. The response, filters and limits in this record are unchanged.

**Opt-in flag.**

- Add `--request-log-size N` (`AZUIFER_REQUEST_LOG_SIZE`, TOML `request_log_size`), with the standard precedence (CLI over environment over TOML over default). `N` is the number of most recent requests kept. The default is `0`, which disables the feature: no buffer, no route and no recording work.
- `N` above `10000` is a startup error. `1000` is a reasonable value to start from. The hard cap bounds memory: each entry's text fields are truncated (below), so the buffer holds at most about 35 MiB.
- `GET /status` reports `"request_log_size": N`, so a harness can see whether the inspector is available.
- When `N > 0` and the admin listener is not loopback, log a startup `WARN`, as ADR-0063 does for `--admin-reset`. Unlike `--fault-injection`, the inspector is allowed on a container bind, because Aspire and Testcontainers publish the admin port to the host only.

**Capture point.** `telemetry::observe` records one entry per request on a service listener after the response status is known. The admin listener is not a service and is not recorded. The ring buffer is a `VecDeque` behind a `std::sync::Mutex`. Entry text is built before the lock is taken, and the critical section is one `push_back` and, when full, one `pop_front`. A poisoned lock is recovered, so the inspector cannot fail a request.

**Fields.** Each entry holds only these fields:

| Field | Meaning |
| --- | --- |
| `sequence` | A counter that starts at 1 and rises by one per recorded request; it gives a total order and shows gaps after eviction. |
| `timestamp` | UTC wall-clock time the response was ready, `YYYY-MM-DDThh:mm:ss.mmmZ`. It does not follow `--test-clock`. |
| `request_id` | The `x-ms-request-id` the service returned. |
| `client_request_id` | The request's `x-ms-client-request-id`, omitted when the client sent none. |
| `service` | `blob`, `dfs`, `queue`, `table` or `file`. |
| `operation` | The telemetry operation identity: the method plus the selector query parameters `restype`, `comp`, `resource` and `action`, for example `PUT comp=block`. The typed operation name is chosen deep inside each service and is not known at the edge, so this is the same low-cardinality name that spans already carry. |
| `method` | The HTTP method. |
| `path` | The request path as received, percent-encoded. |
| `query` | The query string as received, with credentials masked (below); omitted when empty. |
| `status` | The HTTP status code. |
| `error_code` | The response's `x-ms-error-code`, or `null`. The Table service reports its error code in the body, so its failures have `null` here. |
| `duration_ms` | Time from the request's arrival until the response headers were ready; streaming a large body is not included. |

`path`, `query` and each ID are truncated to 1,024 characters. A truncated value ends with `...`.

**Never captured.** Request and response bodies and every header except the two request IDs and `x-ms-error-code`. In particular, `Authorization`, `x-ms-copy-source` and other headers that can carry a SAS are never read. The query string goes through the same `Redactor` as span attributes, so `sig`, `signature`, `sas`, `sastoken`, `token`, `access_token`, `accountkey` and `key` values, percent-encoded spellings of those names, the compatibility mode's ignored names, and any configured account key in either encoding become `REDACTED`. A test sends signed SAS requests and checks that no entry holds the signature.

**Admin REST API.** `GET /_admin/requests` returns `200` JSON, newest first:

```json
{
  "capacity": 1000,
  "recorded": 1234,
  "evicted": 234,
  "returned": 2,
  "requests": [
    {
      "sequence": 1234,
      "timestamp": "2026-12-01T01:02:03.456Z",
      "request_id": "6f1c...",
      "client_request_id": "my-trace-id",
      "service": "blob",
      "operation": "PUT comp=block",
      "method": "PUT",
      "path": "/devstoreaccount1/box/data.bin",
      "query": "comp=block&blockid=AAAA&sv=2023-11-03&sig=REDACTED",
      "status": 201,
      "error_code": null,
      "duration_ms": 1.8
    }
  ]
}
```

`recorded` is every request seen since start, `evicted` is how many left the buffer, and `returned` is the length of `requests` after filtering.

Query parameters, all optional and combined with AND:

- `service=<list>`: comma-separated service names, case-insensitive. An unknown name or an empty list is `400`.
- `status=<list>`: comma-separated exact codes (`404`) or classes (`4xx`, `5xx`). Anything else is `400`.
- `limit=<n>`: the most entries to return after filtering, `1` to the capacity; the default is `100`. Out of range or not a number is `400`.

An unknown query parameter or a repeated one is `400`, and so is a non-UTF-8 value. Errors are JSON `{"error": "..."}`, as for `/_admin/reset`. The route is `GET` only, so `POST`, `DELETE` and the other methods answer `405`. There is no way to clear the buffer through the API; a restart does that.

When the size is `0` the route is not mounted and answers `404`.

## Alternatives and consequences

- **A hook in each service** was rejected: five copies of the same code, and the edge already has everything the entry needs.
- **Capturing the typed operation name** (for example `Put Block`) was rejected for this change. It needs each service to publish the name it resolved, which is a change in five request parsers. The selector-based identity is enough to filter and recognise requests, and the field can gain a typed name later without breaking readers.
- **Enabled by default** was rejected. The log exposes names and client IDs, and the admin port is routinely published from containers; following the reset and fault precedents keeps every admin endpoint that reads or changes state an explicit choice.
- **Authenticating the admin listener** is out of scope. It has no credentials today, and giving it one would change every admin endpoint and every harness that polls `/readyz`.
- **Capturing bodies, headers or timing breakdowns** was rejected. Bodies are the largest risk and the least needed; a wire-level capture belongs in a proxy.
- **Per-request memory** is bounded by truncation and the entry cap, but each recorded request now costs one small allocation set and a lock. The cost applies only when the feature is on.
- The buffer is in memory, so it is lost on restart and is not shared between instances.

## Verification criteria

- Without `--request-log-size`, `GET /status` reports `"request_log_size": 0` and `GET /_admin/requests` answers `404`. A value above `10000` fails `config validate` and `serve`. The warning appears for a non-loopback admin bind.
- Protocol tests against the built binary cover: the response shape and every field; newest-first order and strictly increasing `sequence`; the cap (with a size of 5, after 12 requests `recorded` is 12, `evicted` is 7 and `requests` holds sequences 12 down to 8); `service`, `status` (exact and class) and `limit` filters and their combination; `400` for each invalid parameter; `405` for other methods; and that admin requests are not recorded.
- Redaction tests send Blob, Queue and Table requests with SAS tokens, a `sig` in other spellings, and an account key in the query, and assert that no entry's `path` or `query` contains the signature or key, that `REDACTED` is present, and that no header value (including `Authorization`) appears anywhere in the JSON.
- A real-client workflow test drives the Python Azure Storage SDK with a SAS-authenticated upload and read, then reads the inspector and finds the SDK's operations, its `client_request_id`, and no signature.
- Two Bolero targets in src/hostile/bolero.rs ([ADR-0069](0069-bolero-fuzzing-and-scoped-mutation-testing.md)) fuzz the filter parser (any input parses or is refused, and a successful parse keeps limit within the capacity) and check the redaction property: whatever precedes it, the value of sig, SIG, %73ig, Signature, 	oken or ccess_token never survives Redactor::query.
