# ADR-0042: Opt-in deterministic fault injection on the admin listener

- **Status:** Accepted

## Context

[Specification section 18](../specs/azuifer.md#18-delivery-roadmap) identifies fault-injection scenarios as a post-v1 capability so applications, CI suites, and official Azure SDKs can exercise retry policies, backoff handling, and failure recovery deterministically against a live emulator without mocking HTTP transports.

Azuifer already follows an explicit opt-in pattern for test-only admin controls: `--test-clock` ([ADR-0012](0012-inject-time-through-one-clock.md)) is disabled by default, requires loopback binding, and merges its endpoints onto the admin listener (`--admin-port`, default `10005`) only when enabled. Fault injection needs the same safety boundary so normal local runs pay zero request overhead and cannot accidentally fail requests.

## Decision and scope

**Opt-in flag and safety boundary.**

- Add `--fault-injection` (`AZUIFER_FAULT_INJECTION`, TOML `fault_injection`), defaulting to `false`, with the standard precedence (CLI > environment > TOML > default).
- Require loopback binding (`!fault_injection || binding.is_loopback()`), matching `--test-clock`. Startup fails if `--fault-injection` is combined with a non-loopback `--bind`.
- Report `fault_injection: bool` on `GET /status` (`src/admin.rs`) so operators and test harnesses can observe whether fault injection is active.
- When disabled (`false`), the `/_admin/faults` routes are not mounted (returning `404`), and the fault middleware is not attached to any storage router (zero hot-path overhead).

**Admin REST API (`/_admin/faults` on the admin listener).**

- `POST /_admin/faults`: appends a fault rule and returns `201 Created` with the stored rule JSON, including its assigned `id`.
  - Match predicates (all optional; omitted matches any):
    - `service`: `"blob" | "dfs" | "file" | "queue" | "table"` (case-insensitive)
    - `method`: HTTP method token (normalized uppercase, e.g. `"GET"`, `"PUT"`, `"POST"`, `"PATCH"`, `"DELETE"`, `"HEAD"`, `"MERGE"`)
    - `path_prefix`: URI path prefix (at most 1024 bytes)
  - Lifetime:
    - `remaining`: optional positive integer (`>= 1`). Each matching request decrements `remaining` atomically; when it reaches `0`, the rule is removed automatically so transient retry tests need no manual cleanup. Omitting `remaining` keeps the rule active until deleted.
  - Actions (at least one of `status` or positive `delay_ms` is required):
    - `delay_ms`: artificial latency before returning an injected error or forwarding to the storage handler, capped at `30_000` ms (30 s) and cancelled promptly if the server shuts down gracefully.
    - `status`: HTTP error status (`400..=599`).
    - `error_code`: optional ASCII alphanumeric Azure error code (at most 64 chars); defaults by status (`503` / `429` -> `ServerBusy`, `500` -> `InternalError`, `408` / `504` -> `OperationTimedOut`, others -> `InjectedFault`).
    - `message`: optional human-readable error text (at most 512 bytes).
    - `retry_after_secs`: optional `Retry-After` header in seconds (`0..=86_400`, valid only when `status` is set).
  - Bounded capacity: at most `64` active rules; adding a 65th active rule returns `409 Conflict`. Malformed or out-of-bounds payloads return `400 Bad Request` JSON.
- `GET /_admin/faults`: returns `200 OK` JSON `{ "rules": [...] }` listing currently active rules in FIFO evaluation order.
- `DELETE /_admin/faults/{id}`: deletes one rule (`204 No Content`, or `404 Not Found` if absent).
- `DELETE /_admin/faults`: clears all active rules (`204 No Content`).

**One shared middleware across all five surfaces.**

- Implement rule storage, validation, matching, delay, and Azure-shaped error rendering in `crates/azuifer-core/src/faults.rs`, and attach one Axum middleware layer in `src/server.rs` across all five storage routers (`blob`, `dfs`, `file`, `queue`, `table`) when `config.fault_injection` is enabled.
- Place the fault middleware **inside** `wire::drain_unread_body` and `telemetry::instrument` so:
  - injected early errors on requests carrying bodies (`PUT`, `PATCH`, `POST`) still drain bounded unread bodies cleanly without TCP resets, letting SDKs reuse HTTP/1.1 keep-alive connections across retries;
  - telemetry records injected status codes, latencies, and `x-ms-request-id` values normally.
- Rules evaluate in FIFO order; the first matching rule applies to a given request.
- Injected errors use each service's native Azure wire shape and headers (`x-ms-error-code`, `x-ms-request-id`, `x-ms-version`, `date`, optional `retry-after`, echoed `x-ms-client-request-id`, and empty body on `HEAD`):
  - Blob, Queue, and FileREST: Azure XML `<Error><Code>...</Code><Message>...</Message></Error>` (`application/xml; charset=utf-8`).
  - DFS: Data Lake JSON `{"error":{"code":"...","message":"..."}}` (`application/json;charset=utf-8`).
  - Table: OData JSON `{"odata.error":{"code":"...","message":{"lang":"en-US","value":"..."}}}` (`application/json;odata=minimalmetadata;streaming=true;charset=utf-8`).

## Unverified until live Azure recording

Fault injection is a local emulator test control rather than an Azure Storage data-plane operation, so no recording-plan row is added. Whether specific custom status/code combinations match every real Azure throttle/transient response across all five services is not differentially recorded; default `503 ServerBusy`, `429 ServerBusy` + `Retry-After`, and `500 InternalError` follow the documented Azure XML/JSON error shapes consumed by official Azure SDK retry policies.

## Alternatives and consequences

- **Per-service fault hooks** were rejected because they would duplicate rule matching and response shaping five times across service modules. One shared edge layer keeps every storage handler untouched.
- **Unbounded rules or unbounded delays** were rejected because a misconfigured test harness could leak memory or hang graceful shutdown. Capping at 64 active rules and 30 s delay (with shutdown cancellation) keeps the blast radius bounded.
- **Enabling `/_admin/faults` by default** was rejected to preserve the principle that test-only mutating controls (`--test-clock`, `--fault-injection`) require explicit opt-in and loopback binding.

## Verification criteria

- Without `--fault-injection`, `GET /status` reports `"fault_injection": false`, `GET`/`POST`/`DELETE /_admin/faults` return `404`, and storage requests behave identically.
- `config validate` (and `serve`) refuses `--fault-injection` with a non-loopback `--bind` address.
- With `--fault-injection`, `GET /status` reports `"fault_injection": true`; `POST`/`GET`/`DELETE /_admin/faults` manage rules and enforce bounds (`delay_ms <= 30_000`, `remaining >= 1`, `status` in `400..=599`, max 64 rules).
- Across all five services (`blob`, `dfs`, `file`, `queue`, `table`), a transient rule with `remaining: 2`, `status: 503`, and `retry_after_secs: 1` injects two Azure-shaped XML/JSON `503 ServerBusy` errors with `Retry-After: 1` and `x-ms-error-code: ServerBusy`, auto-expires after the second hit, and lets the third request succeed.
- `429`, `500`, `delay_ms`, `method`/`path_prefix` filtering, and `DELETE /_admin/faults` clearing work deterministically, and an official Azure SDK retry policy transparently recovers from injected `503 ServerBusy` faults.
