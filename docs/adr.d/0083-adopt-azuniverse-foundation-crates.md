# ADR-0083: Adopt `Azuniverse` foundation crates in phased waves

- **Status:** Accepted

## Context

Shared infrastructure first written for Azuifer has been extracted into the sibling `Azuniverse` repository (`monk-eee/azuniverse`) so that Azuifer and `Azcipher` (`monk-eee/azcipher`) can use one implementation. Version `0.1.0` of these crates is published on crates.io: `azuniverse-clock`, `azuniverse-faults`, `azuniverse-trace`, `azuniverse-seed`, `azuniverse-http`, `azuniverse-tls`, `azuniverse-runtime`, `azuniverse-store`, `azuniverse-identity`, `azuniverse-testkit`, `azuniverse-bench`, `azuniverse-events`, `azuniverse-discovery` and `azuniverse-ui`.

While Azuifer keeps its own copies, the same logic lives in two places and drifts. [ADR-0081](0081-crates-io-trusted-publishing-and-homebrew-tap.md) Track A also requires Azuifer to depend on any adopted `azuniverse-*` crate through an exact crates.io pin before Azuifer itself is published, because a registry crate cannot depend on a `path` or `git` dependency.

Not every extracted crate fits Azuifer today. `azuniverse-runtime 0.1.0` was extracted before [ADR-0082](0082-thread-per-core-arty-execution.md) and still depends on `anyspawn` with `features = ["tokio"]` as its execution backend. Other crates (storage, identity, conformance tooling) touch contracts whose evidence is the protocol, SDK and differential suites, so each needs its own verification.

## Decision and scope

Azuifer adopts `Azuniverse` crates in waves. Each adoption is a separate, verifiable change that replaces duplicated Azuifer code with the shared crate behind Azuifer's existing module seam and changes no wire, CLI, admin-API or persisted format.

1. **Registry pins only.** Every `azuniverse-*` dependency is declared once in the root `[workspace.dependencies]` with an exact crates.io pin (`=0.1.0`) and inherited with `.workspace = true`. No `path` or `git` dependency is allowed, so `cargo package --workspace --locked` keeps passing and `Cargo.lock` records `source = "registry+https://github.com/rust-lang/crates.io-index"`. Moving a pin is a dependency change reviewed like any other.
2. **Adapt at the seam.** Azuifer modules keep their public types, signatures and behavior. Where a shared crate's contract differs from Azuifer's wire or admin contract, the Azuifer module adapts it and this record lists the boundary. A shared crate never widens Azuifer's public surface implicitly.
3. **Dependency direction.** Foundation crates are used by `azuifer-core` (or the root binary) and reach the service crates only through `azuifer-core`, as [ADR-0076](0076-lean-six-crate-workspace.md) requires.

### Wave 1

#### Track A: `azuniverse-clock` and `azuniverse-faults`

- **`azuifer_core::clock` over `azuniverse_clock::TestClock`.** `Clock` wraps a `TestClock`. `Clock::new` is `TestClock::new_system`, and the test-only `Clock::fixed` is `TestClock::frozen`. `now`, `now_millis`, `advance`, `reset`, `offset` and `set_offset` delegate to the matching `TestClock` methods. `to_millis` and `from_millis` delegate to `to_unix_millis` and `from_unix_millis`, with `from_millis` still mapping an unrepresentable instant to `Error::Internal`. The `/_azuifer/clock` endpoints, checkpoint clock offsets and `POST /_admin/reset` clock reset are unchanged. Two edge cases now behave more safely: advancing past `i64::MAX` milliseconds saturates instead of wrapping, and an offset that would leave the representable range clamps to `1601-01-01T00:00:00Z..=9999-12-31T23:59:59.999Z` instead of panicking. Azuifer does not adopt `parse_instant`, `parse_duration`, `freeze` or `resume`; `--test-clock` keeps its existing flag and endpoints.
- **`azuifer_core::faults` over `azuniverse_faults::Faults`.** Rule storage, FIFO first-match selection, hit-count expiry, rule-ID allocation, the 64-rule cap, bounds validation and checkpoint ID validation run on the engine. `MAX_RULES` and `MAX_DELAY_MS` are the engine's constants. Azuifer keeps the HTTP middleware, delay and shutdown handling, Azure-shaped error rendering and the `/_admin/faults` handlers. The seam preserves these contracts where the engine differs:
  - **Admin payload.** `POST /_admin/faults` still rejects unknown fields, so the engine's `percent` and `reset` options are not accepted. Azuifer passes `percent: None` and `reset: false`, so no rule makes a random draw or requests a connection reset. Exposing either option is a new admin contract and needs its own record and tests.
  - **Service and method.** The engine accepts any service label; Azuifer still accepts only `blob`, `dfs`, `file`, `queue` and `table`, with the same error. Methods are still parsed as HTTP methods (`method must not be empty`, ``invalid HTTP method `…` ``) before the engine sees them. The engine additionally caps a method token at 128 bytes.
  - **Error wording.** Engine validation errors are mapped back to Azuifer's messages for status range, message length, response fields without a status, and rules with no action; the remaining engine messages are already identical.
  - **Resolved defaults.** An unnamed fault still lists and checkpoints its resolved `error_code` and `message` (for example `ServerBusy` for 503), because the seam resolves them before adding the rule.
  - **Checkpoint format.** The checkpoint image keeps Azuifer's `{ "next_id", "rules": [ { "id": "<string>", … } ] }` shape. The engine's `rng_state` is not persisted; it is always the fixed seed because no rule draws from it.
  - **Lock poisoning.** The engine reports a poisoned lock as an error instead of recovering. Because the engine has no panicking paths, this cannot occur in practice; Azuifer then reads the rule set as empty, and `POST /_admin/faults` returns `500` with the engine's message. Rule-ID exhaustion after `u64::MAX` additions is reported the same way instead of reusing an ID.

#### Track B: `azuniverse-trace` and `azuniverse-seed`

- **Adopt `azuniverse-seed = "=0.1.0"` in `src/seed/fixtures.rs`.** The root crate inherits the workspace pin. `FixtureInputs` wraps `azuniverse_seed::PayloadReader` with explicit `PayloadLimits` of 4 MiB per payload, 16 MiB in total and 1,024 fixtures, the limits [fixture seeding](../fixture-seeding.md) documents. It replaces Azuifer's `portable_component`, `read_relative` and budget bookkeeping. The order of checks is unchanged: content type, source, per-payload limit, then the fixture count and total budget. A `refusal` adapter keeps Azuifer's CLI wording where the crate's differs: `fixture file …` and `fixture content exceeds the remaining size limit (N bytes)`, `fixture payloads exceed 16 MiB`, and ``could not resolve fixture file `name` `` for I/O failures. Three refusals still refuse the same inputs, with different text:
  - A link in a fixture path reports `fixture file path contains a link`, not `storage path <component> is a link; Azuifer does not follow links in its data`.
  - A parent component that is not a directory reports `fixture source is not a regular file`, not `storage path <component> must be a directory`.
  - A missing parent directory now carries the ``could not resolve fixture file `name` `` context instead of a bare OS error.

  `load_seed_file` and `parse_seed_str` are not adopted because the seed document is parsed inside the configuration file in `src/config/file.rs`. `SeedApplier`, `apply_all` and `ApplyReport` are not adopted either: startup seeding records a created, preserved or skipped observability event for each entry rather than counts.
- **Hold `azuniverse-trace = "=0.1.0"`.** It is not a dependency, and Azuifer keeps `azuifer_core::redact` and `src/request_log.rs`:
  - **Redactor masking gap.** A differential run against `azuifer_core::redact::Redactor` over about 4 million generated inputs found 12,458 inputs where the crate leaves credential text that Azuifer masks. Its scheme credentials stop at `&`, `<` or `>`, so `SharedKey <SECRET` becomes `SharedKey REDACTED<SECRET`. A chained scheme word is masked in place of the credential, so `bearer\tSharedKey SECRET` becomes `bearer\tREDACTED SECRET`.
  - **`RequestLog` contract.** It truncates each field at 1,024 bytes including `...`, whereas `GET /_admin/requests` keeps 1,024 characters and appends `...`. Its `Filter` takes one service and one exact status, whereas the admin API accepts several services (`service=blob,queue`) and status classes (`status=4xx`) and refuses invalid or repeated parameters.
  - **Correlation.** Azuifer generates `x-ms-request-id` in the service crates and has no hand-written `traceparent` parser, because the OpenTelemetry propagator owns it. `RequestId`, `ClientRequestId` and `Traceparent` therefore replace no Azuifer code.

  Revisit the hold when a later `azuniverse-trace` release masks at least everything Azuifer's redactor masks and offers character-based truncation with multi-value filters.

#### Track C: `azuniverse-http` and `azuniverse-tls`

- **Outbound HTTP.** JWKS refreshes use `azuniverse_http::Refresh` to coalesce concurrent requests and `GetPolicy` for one bounded GET per attempt (3 seconds, 1 MiB). Azuifer keeps its two retries, backoff, 10-second total budget and error mapping. The SSRF-pinned connector and native TLS roots are unchanged.
- **Server TLS.** The `[tls]` configuration table uses `azuniverse_tls::TlsOptions` as `FileSettings`. Certificate generation and identity loading stay local pending upstream compatibility: `--tls-generate` reuses a self-signed leaf and key, whereas the shared crate issues a leaf from a persistent CA. Azuifer selects the first PEM key or PFX identity; the shared loaders reject bundles with more than one. The listener, peer address propagation and [ADR-0082](0082-thread-per-core-arty-execution.md) `arty` handshake dispatch are unchanged.

### Wave 2

#### Track D: `azuniverse-store`

`azuniverse-store = "=0.1.0"` is pinned in `[workspace.dependencies]` and inherited only by `azuifer-core`. Service crates and the root binary reach it through `azuifer_core::sqlite`, which re-exports `Migration` and `Schema` and adapts the crate's `StoreError`. It brings no new packages into `Cargo.lock` because its `anyspawn`, `rusqlite 0.43`, `tokio` and `uuid` dependencies already resolve to the workspace's versions. As a result, SQLite is still linked once.

Adopted behind the seam:

- **Data-path guards.** `require_directory`, `require_file_if_present` and `require_database` (which checks the database plus its `-wal` and `-shm` files) delegate to the crate. The seam keeps their `io::Result<()>` signatures. An I/O failure returns the crate's underlying `io::Error` unchanged, so callers can still match `NotFound`. A link or Windows reparse point is still refused with Azuifer's wording (`storage path … is a link; Azuifer does not follow links in its data`), which `azuifer doctor` and its CLI test assert. The crate's wording is `links are not followed in data directories`. Its `must be a directory` and `must be a regular file` refusals are already identical to Azuifer's.
- **Schema stamp and newer-schema refusal ([ADR-0034](0034-refuse-newer-schemas-and-linked-storage.md)).** `user_version` is the crate's function. `check_known_schema` and `require_known_schema` return the crate's `StoreError::NewerSchema` with product `Azuifer`. Its text (`the {store} storage was written by a newer Azuifer (schema {found}; this build reads up to {supported}); run that release, or use another --location`) is identical to Azuifer's. The store-name argument is now `&'static str`; every caller already passed a literal or `Layout::store`.
- **Version-keyed migration runner.** The Blob and DFS store's thirteen migrations are `Migration::sql` steps in a `Schema`, and `azuifer_core::sqlite::migrate` runs them. It refuses a newer database before changing anything, runs the idempotent `BASE` DDL that brings an unstamped v0.1.0 database to version 0, then calls `Schema::migrate`. That applies each migration above the stored version in its own transaction together with its `user_version` stamp, as Azuifer's loop did. A SQLite failure is surfaced as the `rusqlite::Error` itself, as before, not wrapped in the crate's `StoreError::Sqlite`. `schema_version()` is now `Schema::supported()`, the last migration's version; the crate rejects unordered or non-positive versions.

Retained in Azuifer, with the boundary:

- **Connection opening and WAL/foreign-key pragmas (`open_disk`, `open_memory`, `journal_mode`).** The crate keeps its writer and reader openers private, adds a busy timeout and uses a shared-cache in-memory URI. Azuifer's in-memory stores use a private `:memory:` connection, and every store passes its own open and WAL-refusal messages.
- **`is_link` and `sync_directory`.** These are private in the crate. `azuifer doctor` uses `is_link`, and the Files extent writer uses `sync_directory` after creating extent files.
- **Directory locking.** The crate's lock step is private, and its refusal wording differs from each store's existing `… storage directory is already in use` messages.
- **Queue, Table and Files schema setup.** These stores re-run idempotent `CREATE … IF NOT EXISTS` DDL on every open and stamp version 1. Files also reconciles columns that are missing from v0.1.0 databases. That is reconciliation, not a version-keyed migration list, so only the shared refusal moves to the crate.
- **`store_guard::inspect` (`azuifer doctor`).** The crate's `inspect` does not check a store's `content` directory. It also reports unreadable and corrupt databases without the database path, and it returns only the version. Azuifer's check names the path and reports `schema N of M`.
- **`Store` writer thread and WAL reader pool.** Not adopted. The crate runs every write and read inside its own transaction, through Tokio `mpsc` and `Semaphore` and the `anyspawn` Tokio spawner by default. It has no `blob_open` incremental I/O, no hook for unlinking extents off the writer after commit, and no restore of cached read connections after a checkpoint. Adopting it would break [ADR-0080](0080-concurrent-blob-dfs-storage-engine.md)'s writer and reader semantics, and it would put Tokio channels on the storage path instead of `azuifer_core::exec` on `arty` ([ADR-0082](0082-thread-per-core-arty-execution.md)). Azuifer's writer and reader pools stay until the crate offers a spawner-agnostic pool that preserves those invariants.

The crate enables `rusqlite`'s `unlock_notify` feature, which Cargo unifies across the workspace. That changes only how SQLite handles `SQLITE_LOCKED` on shared-cache connections, and Azuifer opens none. The four service crates still have no direct Tokio dependency.

#### Track E: `azuniverse-testkit` (held)

- **Hold `azuniverse-testkit = "=0.1.0"`.** It is not a dependency, and Azuifer keeps `tests/contracts/` and `src/conformance.rs`:
  - **Cassette schema.** The crate's `Cassette` stores the raw method, target, header values and body of each exchange, plus a `scope`, `sdk_name`, `sdk_version` and `timing`, rejects unknown fields, and labels its source `synthetic` or `live`. Azuifer's 187 reviewed cassettes are typed projections (`schema_version`, `source: azure | synthetic`, `scenario`, and per-family exchange enums such as `Header` and `ErrorCode`); none decodes as a crate `Cassette`, so adoption would mean rewriting or re-recording every fixture. `compare`, `FieldRule` and `Matcher` work only on that type and replace no replay code. The 16 KiB fixture bound and bounded read match `read_bounded`, but a shared constant does not justify the dependency.
  - **Scrubbing model.** Azuifer's projections never write a URL, account or share name, ETag, ID, timestamp, credential or raw body; only allow-listed enumerations survive. The crate's `Sanitizer` keeps any raw value the caller's allowlist approves, and its built-in check is a documented backstop. With a permissive allowlist it kept user delegation `skoid` and `sktid` object and tenant IDs, a double-percent-encoded `sig`, a bare base64 account key, a real account host name and an `x-ms-copy-source-authorization` value. Adopting it would replace "never record" with "record unless masked", a weaker contract.
  - **Conformance export.** `src/conformance.rs` backs the runtime `azuifer conformance export` command, which a dev-dependency cannot serve. `ConformanceTable` also differs: it keys rows by API version, has no authorization modes, recording-plan row annotations or service-level exchange counts, and grants `exact` from a crate `Cassette`, whereas Azuifer's manifests refuse `exact` and its JSON and Markdown exports are a published format.

  Revisit the hold when a later `azuniverse-testkit` release can carry typed projection exchanges (or a schema Azuifer's fixtures map onto unchanged) and its sanitizer retains no unlabelled identifiers by default.

### Held and deferred crates

- **Hold `azuniverse-runtime 0.1.0`.** It depends on `anyspawn` with `features = ["tokio"]` and predates [ADR-0082](0082-thread-per-core-arty-execution.md). Adopting it now would move execution back onto Tokio and regress thread-per-core `arty`. Hold until `azuniverse-runtime` ships thread-per-core `arty` execution and an `ArtyExecutor`.
- **Defer to later Wave 2 tracks:** `azuniverse-identity`, `azuniverse-bench`, `azuniverse-events`, `azuniverse-discovery` and `azuniverse-ui`. Each is evaluated separately so its adoption can be verified against Azuifer's storage, authentication and conformance contracts. Wave 2 Track D adopts `azuniverse-store` and Track E holds `azuniverse-testkit`.

### Tracks & Dependencies

| Track | Scope | PR | Explicit prerequisites | Implementation / merge status |
| --- | --- | --- | --- | --- |
| A | `azuniverse-clock = "=0.1.0"`, `azuniverse-faults = "=0.1.0"`, and this record | #259 | None (independent) | Implemented in #259 |
| B | `azuniverse-seed = "=0.1.0"` adopted; `azuniverse-trace = "=0.1.0"` held | #260 | None (independent) | Implemented in #260: `azuniverse-seed` adopted in `src/seed/fixtures.rs`; `azuniverse-trace` held (redactor masking gap, `RequestLog` truncation and filter mismatch) |
| C | `azuniverse-http = "=0.1.0"`, `azuniverse-tls = "=0.1.0"` | [#258](https://github.com/monk-eee/azuifer/pull/258) | None (independent) | JWKS coalescing and bounded GET adopted; TLS settings shared, generation and identity loading retained locally |
| D (Wave 2) | `azuniverse-store = "=0.1.0"` behind `azuifer_core::sqlite` | #262 | None (independent) | Implemented in #262 |
| E (Wave 2) | `azuniverse-testkit = "=0.1.0"` held | #261 | None (independent) | Held: cassette schema incompatible with the 187 typed fixtures, weaker scrubbing model, conformance export is runtime code |

The tracks touch disjoint modules and may merge in any order. Each adds its own lines to `[workspace.dependencies]` and `Cargo.lock`; a later track rebases over the earlier ones. If a track merges before an earlier-lettered one, its PR description and this table state **Independent track — no dependency on #NNN**.

Out of scope: the other Wave 2 crates, `azuniverse-runtime`, and any change to Azuifer's wire, CLI, admin-API, configuration, checkpoint or persisted-schema contracts.

## Alternatives and consequences

- **Keep Azuifer's copies.** Rejected. The same clock and fault logic would be maintained in two repositories and drift, and `Azcipher` would not share Azuifer's fixes.
- **Adopt every crate at once.** Rejected. A single change across runtime, storage, identity and conformance cannot be verified against each contract, and `azuniverse-runtime 0.1.0` would regress ADR-0082.
- **Path or git dependencies on `monk-eee/azuniverse`.** Rejected. They block `cargo package` and crates.io publication under ADR-0081.
- **Expose the engine's `percent` and `reset` fault options now.** Rejected for Wave 1. They are new admin behavior with no tests or documentation in Azuifer; adopting the engine without them keeps this change behavior-neutral.

Consequences: Azuifer takes a build-time dependency on two small crates (`azuniverse-faults` adds only `serde`; `azuniverse-clock` adds only `tick`, already a workspace dependency). Upgrading them is an explicit pin change. The fault engine's `Mutex` replaces Azuifer's, and the clock's state moves from an atomic offset to the `TestClock` mutex; both are uncontended single-field updates.

## Verification criteria

1. `Cargo.toml` declares `azuniverse-clock = "=0.1.0"` and `azuniverse-faults = "=0.1.0"` in `[workspace.dependencies]`, `crates/azuifer-core/Cargo.toml` inherits both, and both `Cargo.lock` entries come from `registry+https://github.com/rust-lang/crates.io-index`.
2. The existing `azuifer_core::clock` unit tests (frozen clocks, signed offsets across the epoch, sub-millisecond truncation, reset) and `azuifer_core::faults` tests (FIFO expiry, validation messages, capacity, admin API, HEAD faults, delay and shutdown, default codes) pass unchanged.
3. The root suites that drive the admin listener (`/_admin/faults`, `/_azuifer/clock`, checkpoints and `POST /_admin/reset`) pass unchanged under `cargo test --workspace --all-features`.
4. `cargo package --workspace --locked`, `cargo deny --all-features --locked check` and `python scripts/audit-workspace-dag.py` pass.
5. Tracks B and C each provide the same evidence for their crates before this record moves to `Accepted`.
6. Track D: `azuniverse-store = "=0.1.0"` is pinned and inherited only by `azuifer-core`, and its `Cargo.lock` entry comes from crates.io. The existing guard, symlink-refusal, newer-schema-refusal, Blob/DFS migration, v0.1.0 upgrade, durability and `azuifer doctor` tests pass unchanged. New `azuifer_core::sqlite` tests show the seam refuses a newer database before running base DDL, surfaces a failed migration as its `rusqlite::Error` without stamping it, and keeps `NotFound` and Azuifer's link wording.
7. While Track E holds `azuniverse-testkit`, neither `Cargo.toml` nor `Cargo.lock` names it, and the committed cassettes and conformance manifests are unchanged.
