# ADR-0078: Migrate Azuifer's runtime, observability, HTTP, and buffer platform to Microsoft Oxidizer

- **Status:** Accepted

> **Amended:** [ADR-0082](0082-thread-per-core-arty-execution.md) replaces only Phase 1's initial runtime wiring (one `arty` worker, Tokio-executed tasks, `axum::serve`) with thread-per-core `arty` execution. Every other decision here remains in force.

## Context

[ADR-0075](0075-adopt-microsoft-oxidizer-crates.md) selectively adopted Microsoft Oxidizer (`microsoft/oxidizer`) crates for classified credential formatting (`data_privacy`), injectable time (`tick`), manual future polling (`future_assert`), JWKS refresh coalescing (`uniflight`), and bounded retry/timeout middleware (`seatbelt`, `recoverable`, `layered`), while explicitly deferring broader runtime, allocator, HTTP, routing, error, DI, and buffer adoption until boundaries were clearer.

With [ADR-0076](0076-lean-six-crate-workspace.md) now implemented, Azuifer is a lean six-crate Cargo workspace (`azuifer-core`, `azuifer-blob`, `azuifer-files`, `azuifer-queue`, `azuifer-table`, and the root `azuifer` binary/library). Separating platform plumbing (task spawning, allocator telemetry, redacted structured logging, outbound HTTP resilience, route/query parsing, typed headers, internal error enrichment, dependency wiring, and pooled byte buffers) from Azure Storage protocol semantics is now practical without entangling service crates.

This ADR proposes to supersede the "do not adopt" boundary in [ADR-0075](0075-adopt-microsoft-oxidizer-crates.md) with a phased, empirically pre-flighted platform migration to Microsoft Oxidizer while preserving every Azure Storage wire contract, storage format, CLI contract, six-target portability requirement, and Azuifer's `unsafe_code = "forbid"` guarantee.

## Phase 0 empirical pre-flight findings

Before drafting the phases below, every candidate crate was verified against crates.io, `microsoft/oxidizer`, Azuifer's `deny.toml`, and `rustc 1.100.0` in an isolated throwaway project (2026-12-03, zero changes to Azuifer's `Cargo.toml`).

### 1. Published crate availability, versions, MSRV, and licenses

All 23 published candidate crates are MIT-licensed with `rust-version = "1.95"` (compatible with Azuifer's pinned `1.100`). One requested crate — **`process_health`** — is **not published on crates.io** yet:

| Crate | Latest crates.io version | MSRV | License | Pre-flight status |
| --- | --- | --- | --- | --- |
| `arty` | `0.7.0` | `1.95` | `MIT` | Ready (`macros`, `rt`, `test-util`) |
| `arty_tokio` | `0.3.0` | `1.95` | `MIT` | Ready |
| `anyspawn` | `0.12.0` | `1.95` | `MIT` | Ready (`arty`, `observed`, `tokio`) |
| `thread_aware` | `0.12.3` | `1.95` | `MIT` | Ready (`derive`, `std`, `test-utils`) |
| `performables` | `0.5.0` | `1.95` | `MIT` | Ready (`seismograph`, `serde`) |
| `rallocator` | `0.5.0` | `1.95` | `MIT` | Ready with `default = system` guard (see below) |
| `seismograph` | `0.6.0` | `1.95` | `MIT` | Ready (`monitor`, `test-util`) |
| `observed` | `0.31.0` | `1.95` | `MIT` | Ready (`test-util`) |
| `observed_destination_stdout` | `0.2.0` | `1.95` | `MIT` | Ready |
| `observed_destination_memory` | `0.1.1` | `1.95` | `MIT` | Ready |
| `process_health` | **Unpublished (HTTP 404)** | `1.95` | `MIT` | **Blocked** until published to crates.io (`deny.toml` denies git sources) |
| `fetch` | `0.22.0` | `1.95` | `MIT` | Ready with ring-only `fetch_hyper`/`fetch_tls` wiring (see below) |
| `seatbelt_http` | `0.14.0` | `1.95` | `MIT` | Ready (`breaker`, `hedging`, `retry`, `timeout`) |
| `templated_uri` | `0.7.2` | `1.95` | `MIT` | Ready (`serde`, `uuid`) |
| `routerama` | `0.3.2` | `1.95` | `MIT` | Ready (`query`) |
| `http_headers` | `0.1.3` | `1.95` | `MIT` | Ready (`headers-all`, `http`, `serde`) |
| `http_extensions` | `0.16.0` | `1.95` | `MIT` | Ready (`json`, `test-util`) |
| `http_telemetry` | `0.2.0` | `1.95` | `MIT` | Ready |
| `ohno` | `0.5.5` | `1.95` | `MIT` | Ready (`app-err`, `test-util`) |
| `fundle` | `0.4.2` | `1.95` | `MIT` | Ready |
| `bytesbuf` | `0.15.0` | `1.95` | `MIT` | Ready (`bytes-compat`, `seismograph`, `std`, `test-util`) |
| `bytesbuf_io` | `0.15.0` | `1.95` | `MIT` | Ready (`futures-stream`, `test-util`) |
| `internity` | `0.3.2` | `1.95` | `MIT` | Ready (Phase 5, benchmark-gated) |
| `cachet` | `0.19.0` | `1.95` | `MIT` | Ready (Phase 5, benchmark-gated) |

`process_health` exists in `microsoft/oxidizer` (`crates/process_health`, `0.1.0`, `[lib] name = "health"`), but `deny.toml` sets `unknown-git = "deny"`. Phase 2 must not add a git dependency for it; Azuifer keeps its existing `/healthz`/`/readyz`/`/status` health aggregator behind a small local trait/boundary until `process_health` lands on crates.io.

### 2. `cargo deny` and TLS crypto-provider findings (`fetch` / `aws-lc-rs` / `webpki-root-certs`)

Testing all 23 published crates against Azuifer's `deny.toml` exposed a concrete Phase 3 decision point:

- **Default `fetch` convenience features (`features = ["rustls", "tokio"]`):**
  - Unfiltered `cargo deny check` (the exact mode CI runs via `EmbarkStudios/cargo-deny-action`) **fails** on `webpki-root-certs 1.0.12` (`CDLA-Permissive-2.0`), pulled transitively by `fetch/rustls` -> `rustls-platform-verifier 0.7.1`. (Per-target `cargo deny --target <triple> check` passes on all six Azuifer release targets because `webpki-root-certs` is only compiled on other platforms, yet unfiltered CI evaluates the full lockfile.)
  - Enabling both `fetch/rustls` and `fetch/tokio` also activates `rustls?/aws-lc-rs`, pulling `aws-lc-rs 1.19.0` and `aws-lc-sys 0.47.0`. While `aws-lc-sys 0.47.0` ships pregenerated bindings for all six Azuifer targets and its license expression passes `deny.toml`, it adds a second C/assembly crypto library alongside Azuifer's existing `ring` (used by `rcgen` and the `rustls` TLS server) and increases Alpine `musl` and Windows ARM64 build complexity.
  - Lockfile impact: `337` unique crate names (`+150` new vs Azuifer's current `334`).
- **Ring-only `fetch` + `fetch_hyper` + `fetch_tls` wiring (recommended for Phase 3):**
  - Enabling `fetch` (`default-features = false`), `fetch_hyper` (`features = ["rustls"]`), and `fetch_tls` (`features = ["rustls"]`) with Azuifer's existing `rustls` (`ring` + `std` + `tls12`) and native roots eliminates `rustls-platform-verifier`, `webpki-root-certs`, `aws-lc-rs`, and `aws-lc-sys` completely.
  - Unfiltered `cargo deny check` **passes cleanly** (`advisories ok, bans ok, licenses ok, sources ok`) with zero edits to `deny.toml`.
  - Lockfile impact drops to `310` unique crate names (`+131` new; 28 fewer total locked packages).

### 3. Six-target portability and `rallocator` Linux `musl` / page-size constraints

- `rallocator 0.5.0` is pure Rust (uses `libc` on Linux/macOS and `windows-sys` on Windows MSVC; no C/C++ FFI compiler needed). Its compile-time target guard accepts `x86_64` and `aarch64` on Linux (both `gnu` and `musl`), macOS, and Windows MSVC — matching all six Azuifer release targets.
- **Linux ARM64 page-size caveat:** `rallocator`'s `snmalloc` Linux HAL (`rallocator` 0.5.0 `backend::snmalloc::hal::linux`) hardcodes `PAGE = 4096` and returns null from `reserve()` when `sysconf(_SC_PAGESIZE) != 4096` (such as 16-KiB or 64-KiB ARM64 Linux hosts). In addition, `rallocator` documents its `snmalloc` and `mimalloc` backends as non-hardened.
- **Required Phase 2 guardrail:** Invoke `rallocator::rallocator!(backend = dynamic, default = system)` so Seismograph allocation telemetry works safely on every kernel and target (including static `musl` and non-4-KiB ARM64 Linux) while allowing opt-in testing via `RALLOCATOR_DYNAMIC_PERSONALITY=snmalloc|mimalloc`. Do not switch the default backend away from `system` without multi-kernel ARM64 and static Alpine `musl` verification.

### 4. `#![forbid(unsafe_code)]` macro-expansion compatibility

- Static inspection of all seven Oxidizer proc-macro implementation crates (`arty_macros_impl`, `fundle_macros_impl`, `observed_macros_impl`, `ohno_macros_impl`, `routerama_macros`, `templated_uri_macros_impl`, `thread_aware_macros_impl`) found **0 `unsafe` tokens**.
- Empirical compilation on `rustc 1.100.0` in a crate declaring `#![forbid(unsafe_code)]` succeeded (`exit 0`) with all eight macros expanded together: `rallocator::rallocator!(backend = dynamic, default = system)`, `#[arty::main]`, `#[routerama::resolver]`, `#[derive(routerama::query::FromQuery)]`, `#[ohno::error]`, `#[observed::event("...")]`, `#[fundle::bundle]`, and `#[derive(thread_aware::ThreadAware)]`.
- No weakening of `[workspace.lints.rust] unsafe_code = "forbid"` is needed. (`data_privacy`'s classification proc-macro remains excluded per [ADR-0075](0075-adopt-microsoft-oxidizer-crates.md).)

### 5. Current workspace call-site blast-radius inventory

Measured across all six crates (`src/` and `crates/*/src/`, split into production code vs in-crate `#[cfg(test)]`/model modules):

| Pattern | Production sites | In-crate test sites | Total (files) | Production breakdown by crate |
| --- | ---: | ---: | ---: | --- |
| `tokio::spawn` | 7 | 9 | 16 (12) | `azuifer`=3, `azuifer-core`=4 |
| `spawn_blocking` | 16 | 6 | 22 (16) | `azuifer`=8, `azuifer-core`=3, `azuifer-blob`=2, `azuifer-files`=1, `azuifer-queue`=1, `azuifer-table`=1 |
| `block_in_place` / `block_on` / `LocalSet` | 0 | 0 | 0 (0) | none |
| `tokio::` (any reference) | 110 | 158 | 268 (64) | `azuifer`=27, `azuifer-core`=47, `azuifer-blob`=16, `azuifer-files`=9, `azuifer-queue`=1, `azuifer-table`=10 |
| `reqwest` | 29 | 11 | 40 (10) | `azuifer`=4, `azuifer-core`=21, `azuifer-blob`=4 |
| `tracing::` | 61 | 25 | 86 (30) | `azuifer`=22, `azuifer-core`=19, `azuifer-blob`=11, `azuifer-files`=1, `azuifer-queue`=2, `azuifer-table`=6 |
| `anyhow::` | 99 | 54 | 153 (47) | `azuifer`=35, `azuifer-core`=17, `azuifer-blob`=27, `azuifer-files`=1, `azuifer-queue`=10, `azuifer-table`=9 |
| `axum::Router` / `Router` | 46 | 10 | 56 (18) | `azuifer`=27, `azuifer-core`=12, `azuifer-blob`=3, `azuifer-queue`=1, `azuifer-table`=3 |

Every service crate has zero `block_in_place`, `block_on`, or `LocalSet` calls, and only 5 production `spawn_blocking` calls across all four service crates combined — making Phase 1 runtime decoupling small and clean.

## Decision and scope

Execute the migration in five scoped delivery tracks. The numbered phase headings
identify scope, not an implicit sequential merge order. Each track must merge
cleanly on `main`, pass every exit gate, and wait for its declared prerequisites
to merge.

### Tracks & Dependencies

| Track / phase | Declared prerequisites | Delivery status |
| --- | --- | --- |
| Runtime and spawning — Phase 1 | Independent | Merged in [#220](https://github.com/monk-eee/azuifer/pull/220), merge commit `f1e2573`. |
| Allocator, observability, and health — Phase 2 | Phase 1 ([#220](https://github.com/monk-eee/azuifer/pull/220)) | Merged in [#231](https://github.com/monk-eee/azuifer/pull/231), commit `5c57abd`. |
| Outbound HTTP client — Phase 3 | Independent; neither Phase 1 nor Phase 2 is a prerequisite | Merged in [#223](https://github.com/monk-eee/azuifer/pull/223), commit `aa1647f`. **Independent track — no dependency on #220**. |
| HTTP routing, headers, errors, and DI — Phase 4 | Phases 1, 2, and 3 (4a `ohno`/`fundle` and 4b Queue/Table `routerama` independent of Phase 2) | Completed across 4a ([#229](https://github.com/monk-eee/azuifer/pull/229), `8b6eb8a`), 4b Queue/Table ([#232](https://github.com/monk-eee/azuifer/pull/232), `0c589f2`), 4c FileREST ([#238](https://github.com/monk-eee/azuifer/pull/238), `2f0c3b0`), 4d Blob/DFS ([#235](https://github.com/monk-eee/azuifer/pull/235), `985817f`), and 4e evaluation ([#234](https://github.com/monk-eee/azuifer/pull/234), `cfcf92d`; `http_headers`/`http_telemetry` declined). |
| Pooled buffers and hot-path optimization — Phase 5 | Phase 4 (and its Phase 1–3 prerequisites) | Evaluated and closed under benchmark gate: 5a (`bytesbuf`/`bytesbuf_io`) evaluated and declined in [#234](https://github.com/monk-eee/azuifer/pull/234) (`cfcf92d`); 5b (`cachet 0.19.0`, `internity 0.3.2`) measured in `--release` and declined below. |

Phase 3's fetch migration (#223) was deliberately developed and merged in parallel
with Phase 1's arty runtime migration (#220), while the Phase 1 musl-to-glibc
portability decision and runtime validation were awaited. The shared outbound
HTTP-client facade did not require the arty entrypoint or spawning spine, so
#223 merged first; this was intentional independence, not a bypass of a
prerequisite. Phase 1's glibc decision is recorded in its implementation status
below. All five tracks are now complete or empirically closed out, graduating
this ADR to **Accepted** and superseding [ADR-0075](0075-adopt-microsoft-oxidizer-crates.md).

### Phase 1 — Runtime and spawning spine

- Adopt `arty`, `arty_tokio`, `anyspawn` (`arty`, `observed`), `thread_aware`, and `performables`.
- Isolate `arty_tokio` strictly to the root TCP/TLS/Hyper accept seam in `azuifer` (`src/server.rs`, `src/lib.rs`, `src/main.rs`) until native `arty` network drivers exist.
- Route task spawning and blocking SQLite/filesystem offload in `azuifer-core` and all four service crates through `anyspawn` / `performables` (and `thread_aware` where cross-thread handoff is modeled).
- **Phase 1 invariant:** zero direct `tokio` imports or dependencies inside `azuifer-blob`, `azuifer-files`, `azuifer-queue`, and `azuifer-table`.

**Phase 1 implementation status ([#220](https://github.com/monk-eee/azuifer/pull/220), implemented).**

> **Amended by [ADR-0082](0082-thread-per-core-arty-execution.md).** The one-worker `arty` shell, the Tokio-executed tasks (`Spawner::new_tokio`) and `axum::serve` described in the first and fifth bullets below were Phase 1's initial wiring and no longer describe `main`. ADR-0082 makes `arty` own execution: one async worker per core, connections served by an `arty` accept loop (`src/serve_arty.rs`), `azuifer_core::exec` spawning on `arty` workers and `arty`'s blocking pool, and a one-thread Tokio runtime kept only as the socket and timer reactor. The rest of Phase 1 (the `exec` seam, the service-crate `tokio` invariant and the glibc decision) still stands.

- The binary and `azuifer::TestServer` start an `arty` runtime (`src/boot.rs`) with one worker, `arty_tokio` entering a Tokio context on it, and the Seismograph monitor disabled so an emulator opens no diagnostics socket. A multi-thread Tokio runtime still does all I/O.
- **Correction to the Phase 0 portability finding:** `seismograph 0.6.0`, which `arty`'s runtime requires, calls `libc::backtrace` (`recorder.rs`, `capture_platform_stack`) and does not compile on Linux musl: the Alpine container build failed with `cannot find function backtrace in crate libc`. The decision is to move Linux to glibc rather than fork the runtime. From the release after v0.3.1 the container builds on `rust:1.100.0-bookworm` (glibc 2.36) and runs on `mcr.microsoft.com/azurelinux/distroless/base:3.0` (glibc 2.38, non-root `65532`), both pinned by digest, and the Linux archives are `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`. Releases up to v0.3.1 stay musl; `.github/actions/setup` prefers a `linux-gnu` archive and falls back to `linux-musl` when `SHA256SUMS` lists only that. The release smoke test now covers Debian 12, Ubuntu 24.04 and Azure Linux 3.0 base; Ubuntu 22.04, Alpine and UBI 9 are dropped because their glibc (or libc) cannot run a bookworm-built binary. Consequence: Alpine/musl is no longer a supported Linux target, and the container grows from the `minimal` to the `base` distroless image.
- `azuifer_core::exec` is the single seam. Task spawning and blocking offload go through `anyspawn::Spawner` in `azuifer-core`, the root crate and all four service crates. The timer, semaphore, `lookup_host` and file adapters in the same module are still Tokio types; they are centralized, not replaced.
- The four service crates have no normal dependency on `tokio` or `tokio-util`. `tokio` remains a dev-dependency for their `#[tokio::test]` tests, so the invariant is stated and enforced for normal dependencies (`scripts/audit-workspace-dag.py`). Tests that need `JoinHandle::abort` keep `tokio::spawn`.
- Tasks are spawned onto the Tokio workers, not pinned to the `arty` worker, so request handling stays multi-threaded. Moving request handling onto `arty` workers waits for native `arty` network drivers.
- Not adopted: `thread_aware` and `performables`. Nothing in Azuifer needs thread-aware relocation or their synchronization types yet, and an unused dependency would fail the dependency-hygiene check. `arty` already depends on both.
- The lockfile grows by 77 crates, almost all from `arty` and Seismograph.

### Phase 2 — Allocator, observability, and health (implemented)

- Adopted `rallocator` `0.5` in `src/main.rs` via `rallocator::rallocator!(backend = dynamic, default = system)` under `#![forbid(unsafe_code)]` (safe on all six release targets including non-4-KiB ARM64 Linux kernels, supporting opt-in `RALLOCATOR_DYNAMIC_PERSONALITY=snmalloc|mimalloc`), paired with `seismograph` `0.6` kept disabled by default (`MonitorPolicy::disabled()` in `src/boot.rs` and `disable_seismograph_recording()` in `src/telemetry.rs`; [ADR-0082](0082-thread-per-core-arty-execution.md) adds the opt-in `--seismograph-monitor` runtime monitor).
- Adopted `observed` `0.31`, `observed_destination_core` `0.29`, `observed_destination_stdout` `0.2`, and dev-only `observed_destination_memory` `0.1` in `crates/azuifer-core/src/observability.rs`, migrating production `tracing::` event sites across `azuifer-core` and root `azuifer` to default-redacting typed `#[observed::event(...)]` structs bridged through `TracingBridgeProcessor` and `OtelLogBridgeProcessor` while keeping `--log-format json|text`, `--log-file`, `--prometheus` `/metrics`, `--otlp-endpoint`, and every credential-redaction contract green.
- Introduced a `process_health`-shaped component health boundary in `src/health.rs` (`HealthRegistry`, `HealthProbe`, `HealthStatus`, `ComponentReport`, `HealthReport`) backing `/healthz` and `/readyz` in `src/admin.rs`, ready for a drop-in swap once Microsoft publishes `process_health` to crates.io (no git dependency in `Cargo.toml`).

### Phase 3 — Outbound HTTP client (implemented)

- Adopted `fetch`, `fetch_hyper`, `fetch_tls`, `seatbelt_http`, and `templated_uri` behind a shared `crates/azuifer-core/src/http_client.rs` facade and removed `reqwest` from production `[dependencies]` across all six workspace crates (replacing remote JWKS retrieval in `crates/azuifer-core/src/oauth/jwks.rs`, allowlisted copy-from-URL in `crates/azuifer-blob/src/blob/external.rs`, and the loopback `seed export` reader in `src/seed_export/wire.rs` and `src/seed_export/read.rs`).
- Wired `fetch` with `default-features = false` + `fetch_hyper/rustls` + `fetch_tls/rustls` on Azuifer's existing `rustls/ring` provider and `rustls-native-certs` so `cargo deny --all-features --locked check` stays green without weakening `deny.toml` and without introducing `aws-lc-rs` or `webpki-root-certs`.
- Preserved exact allowlist and pinned-`SocketAddr` SSRF enforcement (no second DNS lookup, no proxy, no redirects), 1 MiB JWKS streaming cap, bounded copy-from-URL error codes (`CannotVerifyCopySource`, `CopySource*` headers), and `seatbelt` retry/timeout policies from [ADR-0075](0075-adopt-microsoft-oxidizer-crates.md). Dev-dependencies keep `reqwest` for existing HTTP test suites until test-harness work completes.

### Phase 4 — HTTP routing, headers, errors, and dependency injection

- Adopt `routerama` (`#[resolver]` and `FromQuery`) behind a single HTTP transport fallback seam that preserves exact Azure Storage raw-path, double-slash, trailing-dot, host-style account extraction, and percent-encoding semantics (never normalizing away wire-significant path bytes before routing or Shared Key canonicalization).
- Adopt `http_headers`, `http_extensions`, and `http_telemetry` where header parsing and HTTP telemetry semantics agree with Azure Storage contracts; keep Azure-specific custom header and `x-ms-*` strict-mode rules in `azuifer-core` ([ADR-0040](0040-strict-unknown-headers-across-all-services.md)).
- Adopt `ohno` (`app-err`) for CLI, startup, storage, and internal error chains (replacing `anyhow::` across 99 production sites) while keeping every Azure wire error enum (`ErrorCode`, HTTP status, XML/JSON body, and required headers) untouched and strongly typed.
- Adopt `fundle` for compile-time dependency wiring in `src/lib.rs` and `src/server.rs`.

**Phase 4a implementation status (`ohno` and `fundle`; independent of Phase 2).**

- `src/error.rs` makes `ohno::AppError` the error type for startup, configuration, seed, seed export, checkpoint, storage-guard and CLI command code in the binary crate, with `ohno::bail!`, an `ensure!` macro and `IntoAppError` replacing `anyhow`'s `bail!`, `ensure!` and `.context()`. Azure wire errors are untouched.
- `anyhow` remains where this track did not reach: the public `run()` (its caller `src/main.rs`), `src/azurite_compat*`, `src/telemetry.rs`, and every workspace crate. Three small adapters in `src/error.rs` bridge those seams: `.app()` brings an `anyhow` result into `AppError` (keeping the whole `{:#}` chain in the message), `to_anyhow` goes the other way, and `within` serves store APIs that take `anyhow`-returning closures. They disappear as those crates convert.
- `ohno` renders the cause first and then each context line with its source file and line, rather than `anyhow`'s `context: cause`. CLI error text therefore changes shape (it now includes build-time source locations); the cause and the context text are both still present.
- `src/platform.rs` wires the configuration, shared clock, stop signal, fault controller and namespace store as a `fundle` bundle, so a missing or mis-ordered dependency is a compile error. `serve_until` builds it where it used to build those pieces inline. `fundle`'s fallible setters require a `std::error::Error`, so the bundle uses a small `#[ohno::error]` type internally.
- Not adopted: `ohno`'s `test-util` feature (nothing uses it yet). `routerama`, `http_headers`, `http_extensions` and `http_telemetry` remain for Phase 4b.

**Phase 4b implementation status ([#232](https://github.com/monk-eee/azuifer/pull/232); independent of Phases 2 and 4a).**

- `azuifer-queue` and `azuifer-table` each have a `transport` module where `routerama` splits the raw request path. Captures stay `&str`, so nothing is percent-decoded, case-folded or collapsed before validation or Shared Key canonicalization. The resolver accepts a path with no leading slash and rejects empty segments, so the seam refuses the first itself and strips one trailing `/` before resolving.
- Table's header reads use `http_extensions::HeaderMapExt::get_str_value`.
- Two malformed paths now answer differently (`/acct//`: Queue `InvalidUri`, Table `InvalidInput`); neither was ever a valid request.

**Phase 4c implementation status (`azuifer-files`, [#238](https://github.com/monk-eee/azuifer/pull/238), merge commit `2f0c3b0`).**

- `crates/azuifer-files/src/transport.rs` routes FileREST account, share, directory, and file path shapes through `routerama` behind a single transport seam while keeping raw percent-encoded segments, trailing dots, and empty-segment handling intact for validation and Shared Key canonicalization.
- Header reads in `crates/azuifer-files/src/request.rs` and `crates/azuifer-files/src/response.rs` use `http_extensions::HeaderMapExt`.

**Phase 4d implementation status (`azuifer-blob`/DFS, [#235](https://github.com/monk-eee/azuifer/pull/235), merge commit `985817f`).**

- `crates/azuifer-blob/src/transport.rs` splits Blob and DFS account, container/filesystem, and blob/path shapes through `routerama` while preserving raw percent-encoded path bytes, double slashes, trailing dots, and host-style account resolution before validation or Shared Key canonicalization.
- Protocol unit tests in `crates/azuifer-blob/src/protocol/tests.rs` verify raw-path, double-slash, trailing-dot, and malformed-path invariants across both Blob and DFS.

**Phase 4e finding: `http_headers` and `http_telemetry` are not adopted ([#234](https://github.com/monk-eee/azuifer/pull/234)).**

- `http_headers` has no call site where its parsing agrees with Azuifer's. `IfMatch` accepts ETag lists and weak tags where Azuifer validates one ETag against Azure error codes. The typed CORS headers expect strict tokens, while `cors.rs` matches stored rule strings with Azure wildcards such as `x-ms-meta-*`. `LastModified::new` formats dates with `httpdate::fmt_http_date`, which Azuifer already calls, so output is identical and the feature adds `compact_str`, `fluent-uri`, `idna`, `sha1`, `smallvec` and `zeroize`. Parsing the `Date` header with it would change `AuthenticationFailed` behavior.
- `http_telemetry` is a `layered::Service` middleware over `http_extensions` request types that emits `observed` events. Azuifer's edge is axum, so it needs the Phase 2 `observed` track and a transport that leaves axum. It stays excluded until then.

### Phase 5 — Zero-copy pooled buffers and hot-path optimization

- Adopt `bytesbuf` (`bytes-compat`, `seismograph`) and `bytesbuf_io` (`futures-stream`) for Blob and FileREST payload streaming and extent I/O.
**Phase 5a evaluation (`bytesbuf`, `bytesbuf_io`): measured, not adopted.**

- The only streaming boundary in `azuifer-core` is `ReadBody` in `extent_readers.rs`, which reads 64 KiB chunks from an extent file and yields `axum::body::Bytes`. Today each chunk is a zero-initialized `Vec` handed to `Bytes::from`, with no copy.
- A throwaway benchmark (not committed) read a 256 MiB file in 64 KiB chunks on a warm cache, comparing that path with `GlobalPool::reserve` + `put_slice` + `consume_all().to_bytes()` (`bytes-compat`). Over two warm rounds it took about 250-263 ms against 213-230 ms, roughly 14% faster even with the extra copy into pool memory. It measures disk-to-`Bytes` only: no HTTP, TLS or client, and one machine.
- That gain is real but small, and it is not an end-to-end result. The ADR's gate requires `scripts/benchmark.py` to show no regression in throughput, latency and peak RSS, and that has not been run. The change would also add the `bytesbuf` family to the lockfile and a process-wide pool to `ReadBody`, for a path the network dominates.
- `bytesbuf_io` and the `seismograph` feature have no use here: nothing implements `bytesbuf_io::Read` or `Write`, and the streams are `futures::Stream<Item = io::Result<Bytes>>`, which axum consumes as is.
- Decision: leave `ReadBody` unchanged for now. Revisit when `scripts/benchmark.py` can run the Blob and FileREST download paths end to end; adopt `bytesbuf` with `bytes-compat` only if it holds up there.

**Phase 5b evaluation (`cachet 0.19.0` and `internity 0.3.2`): measured, declined.**

Both candidates were evaluated in an isolated `--release` benchmark harness on `rustc 1.100.0` (2026-12-03, zero mutations to `Cargo.toml`):

- **`cachet 0.19.0` (JWKS caching in `crates/azuifer-core/src/oauth.rs` / `crates/azuifer-core/src/oauth/jwks.rs`) — declined:**

  | Metric (`--release`, 500,000 hot-path reads) | Current `RwLock<Arc<KeySet>>` | `cachet 0.19.0` (`memory`) | Delta |
  | --- | ---: | ---: | --- |
  | Hot-path read latency | 224.4 ns/op | 1,324.8 ns/op | 5.9x slower |
  | Hot-path throughput | 4.46M ops/s | 0.75M ops/s | -83% throughput |
  | New locked crates (`deny.toml`: pass) | 0 | +14 (`cachet`, `cachet_memory`, `cachet_tier`, `moka`, `dynosaur`, `dynosaur_derive`, `async-lock`, `crossbeam-channel`, `crossbeam-epoch`, `event-listener`, `event-listener-strategy`, `parking`, `parking_lot`, `tagptr`) | +14 crates |

  `OAuth` holds a single key set (`()` -> `Arc<KeySet>`) that must never expire or evict when upstream refreshes fail (`exhausted_retries_and_unknown_key_storms_keep_the_last_valid_keys`). `OAuth` already uses `uniflight::Merger` directly in ~25 lines with a synchronous zero-allocation read; wrapping it in `cachet`'s async boxed `DynamicCache` + `moka` TinyLFU layer slows hot reads by 5.9x and adds 14 crates for zero simplification.

- **`internity 0.3.2` (Account/Container/Header interning in `crates/azuifer-core/src/domain.rs`) — declined:**

  | Measurement (`--release`, 1,000,000 ops) | Result |
  | --- | --- |
  | `String::clone()` (16 repeated container names) | 49.7 ns/op |
  | `LocalReader::resolve(Sym)` (frozen build-time lexicon) | 0.8 ns/op |
  | `ThreadedLexicon::intern()` (`RandomState` DoS-resistant hasher) | 31.8 ns/op (cannot resolve while live) |
  | Ephemeral/404 container retention (100,000 transient names) | 100,000 / 100,000 retained forever (no eviction) |

  `ThreadedLexicon` in `internity 0.3.2` has no `resolve` method while live (`Reader::resolve` only exists after consuming the lexicon via `.freeze() -> ThreadedReader`, after which no new strings can be interned). That build-phase `intern -> freeze -> read` lifecycle is structurally incompatible with dynamic HTTP `AccountName`, `ContainerName`, `BlobPath`, `ETag`, and request-header parsing where new names arrive and must resolve via `.as_str()`, and `internity` never evicts individual strings (retaining 100,000/100,000 transient/404 names forever). Static strings in Azuifer are already `&'static str` or small fixed tables.

### Explicit exclusions (out of scope)

- `rest_over_grpc` — Azuifer emulates Azure Storage HTTP/REST XML, JSON, and OData wire formats, not gRPC services.
- `fetch_winhttp` — Windows-only transport; Azuifer requires uniform TLS and certificate behavior across Linux `musl`, macOS, and Windows.
- `anyspawn_azure` and `fetch_azure` — Azure cloud runtime integrations; Azuifer is a local emulator with zero runtime dependency on Azure cloud services.
- `data_privacy` classification proc-macros — emit `unsafe` code and remain excluded under `unsafe_code = "forbid"` ([ADR-0075](0075-adopt-microsoft-oxidizer-crates.md)).
- Any change to Azure Storage wire compatibility, SQLite schemas, extent layouts, checkpoint formats, CLI flags, or `deny.toml` source restrictions (`unknown-git = "deny"`).

## Alternatives and consequences

- **Stay on the selective [ADR-0075](0075-adopt-microsoft-oxidizer-crates.md) subset (`tokio`, `axum`, `reqwest`, `tracing`, `anyhow`, `bytes`):** lowest short-term churn and smaller lockfile (`334` unique crates), but keeps duplicated runtime/HTTP/logging plumbing across crates and forfeits default-redacting typed `observed` events, unified `anyspawn`/`performables` runtime boundaries, Seismograph allocator diagnostics, and pooled zero-copy `bytesbuf` I/O.
- **Enable `fetch/rustls,tokio` directly (`aws-lc-rs` + `rustls-platform-verifier`):** simpler wiring in Phase 3, but fails unfiltered `cargo deny` on `webpki-root-certs` (`CDLA-Permissive-2.0`) and introduces a dual-crypto binary (`ring` + `aws-lc-rs`) with extra C/assembly build surface on Alpine `musl` and Windows ARM64. Using `fetch_hyper` + `fetch_tls` with `ring` avoids both costs.
- **Big-bang single-PR migration:** rejected; too risky to isolate wire, leak, or cross-platform regressions. Five phased PRs keep every diff reviewable and reversible.
- **Consequences:** Adopting all five phases increases the locked dependency count by roughly `+131` unique crates (ring-only variant) and couples Azuifer's platform layer to pre-1.0 Oxidizer crates (`0.x`). Mitigations: keep Azure protocol logic isolated from Oxidizer crates in service domain modules, pin `Cargo.lock`, enable only required features, and gate every phase on full compatibility and benchmark checks.

## Verification criteria

Every phase (Phases 1–5) must pass all of the following exit gates before merge:

1. **Workspace quality & safety:** `cargo fmt --check`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo test --workspace --all-features`, and `[workspace.lints.rust] unsafe_code = "forbid"` preserved across all six workspace crates.
2. **Dependency & license hygiene:** `cargo deny --all-features --locked check` passes without weakening `deny.toml` (`unknown-git = "deny"`, allowlisted licenses only).
3. **Workspace DAG & runtime isolation:** `cargo metadata --no-deps --locked` confirms zero sibling service-crate dependencies and (from Phase 1 onward) zero direct `tokio` dependencies in `azuifer-blob`, `azuifer-files`, `azuifer-queue`, and `azuifer-table`.
4. **Full Azure compatibility matrix:** 100% of offline live-Azure cassettes match without regression across Blob, DFS, FileREST, Queue, and Table; all five official SDK suites (Python, .NET, JavaScript, Java, Go), the four-release Azure CLI matrix, AzCopy, and real-binary upgrade rehearsals (`v0.1.0`, `v0.2.0`, `v0.3.0`) pass in CI.
5. **Six-target & container portability:** release-target builds (`x86_64`/`aarch64` on Linux `musl`, macOS, and Windows MSVC) and the static Alpine `musl` `Dockerfile` build succeed; Phase 2 additionally verifies `rallocator` startup and Seismograph recording inside the Azure Linux container and rejects silent fallback crashes on non-4-KiB page sizes.
6. **Phase-specific behavioral proof:**
   - Phase 2: log, `/metrics`, OTLP, and `/_admin/requests` credential-redaction tests pass with zero secret leakage.
   - Phase 3: JWKS coalescing/retry/1 MiB cap tests and copy-from-URL allowlist/error-code tests pass without `reqwest` in production dependencies.
   - Phase 4: hostile raw-path, double-slash, trailing-dot, percent-encoding, and Azure wire-error tests pass identically through `routerama`, `http_headers`, and `ohno`.
   - Phase 5: `scripts/benchmark.py` demonstrates no throughput, latency, or peak-RSS regression for `bytesbuf`/`bytesbuf_io`, and measurable improvement before adopting `internity` or `cachet`.
7. **Documentation & audits:** `python scripts/audit-docs.py` passes, and once Phase 1+ is implemented, [ADR-0075](0075-adopt-microsoft-oxidizer-crates.md) and [docs/adr.d/README.md](README.md) are updated to record supersession/acceptance.
