# Parser contract corpus

`corpus/` contains fixed synthetic protocol cases. Stable Rust tests replay them directly through the parsers in the emulator. No server, credentials, Azure connection, nightly compiler, or external runner is needed.

```sh
cargo test --locked --workspace --all-features corpus
```

The normal workspace test suite also runs the corpus on Linux, macOS, and Windows CI. Each listed directory is replayed in file-name order on a 1 MiB test thread stack. A `.ok` fixture must be accepted and an `.err` one rejected. Keep cases small, self-contained, and free of keys, signatures, or captured traffic.

| Directory | Contract exercised |
| --- | --- |
| `uri_and_address` | Blob host/path style, IPv6 authority, query, range, and conditions |
| `xml_bodies` | Blob block lists, CORS and service properties, Blob Batch envelopes, Queue message text, and FileREST ACL syntax |
| `odata_query` | Table filter and projection, and typed entity values |
| `sas_token` | Timestamp syntax and validity-window boundaries, not credentials |
| `shared_key` | Shared canonicalization of paths, headers, and query parameters, without signing |
| `blob_query_sql` | SQL parsing, filtering, and projection over a fixed CSV row |
| `seed_toml` | Resource lists from one account, inline/relative-file fixtures, typed entities, duplicates, metadata, and HNS parent conflicts |
| `seed_entity_json` | The JSON entity form accepted by seed fixtures, including EDM types and required keys |
| `checkpoint_manifest` | The persisted `state.json` format/version, summary counters, and held-copy records; not database/extent restore |
| `checkpoint_name` | JSON-quoted checkpoint names, preserving whitespace, traversal attempts, and 64-byte boundaries |
| `table_batch_multipart` | MIME framing, embedded HTTP queries/writes, changesets, partition scope, and duplicate rows |
| `cors_preflight` | Service-property CORS XML plus preflight headers, wildcard rules, missing headers, and rejected methods |
| `lease_headers` | Lease action/duration/ID headers, duplicate headers, numeric limits, and malformed UUIDs |
| `delegation_key` | Delegation-key XML windows and tenant binding, including error responses and rejected DTDs |

Wave 2 fixtures use only synthetic data. `seed_toml` contains the seed lists from
one account, not a whole server configuration; its parser harness validates HNS
paths and resolves files inside a fresh temporary directory containing only
`payload.bin` (`fixture`). JSON is a seed **entity** format, not a second server
configuration format. Checkpoint manifests are parsed through the real image
opener using an isolated temporary `state.json`; these tests do not restore an
image. Delegation windows use the fixed instant `2023-11-14T22:13:20Z`.

For `table_batch_multipart`, the first line is the outer Content-Type and the
remaining bytes are its body. `cors_preflight` separates one-line XML from raw
header lines with a blank line. Lease fixtures contain header lines directly;
duplicate headers are retained. The quoted JSON form in `checkpoint_name`
keeps a fixture's trailing file newline separate from a newline in the name.

This directory holds fixed-case replay fixtures. Coverage-guided fuzzing and structured property targets live in-crate under [`src/hostile/bolero.rs`](../src/hostile/bolero.rs) using `bolero` ([ADR-0069](../docs/adr.d/0069-bolero-fuzzing-and-scoped-mutation-testing.md)):

```sh
# Fast bounded pass + corpus replay on stable Rust (also part of ordinary `cargo test`)
cargo test --locked --workspace --all-features hostile::bolero

# Coverage-guided libFuzzer run (Linux with the pinned nightly and `cargo-bolero` installed)
cargo "+$(uv run scripts/nightly_quality.py toolchain)" bolero test hostile::bolero::fuzz_files_security_descriptor_binary_and_sddl -T 60s
```

Any minimized crash or defect found by `bolero` or `cargo-mutants` should be promoted into `fuzz/corpus/` or a named deterministic unit test rather than committing raw `__fuzz__/` working directories under `src/hostile/`.

The crate is binary-only: use `--bin azuifer`, not `--lib`, when selecting a target:

```sh
cargo test --locked --bin azuifer hostile::bolero
uv run scripts/nightly_quality.py seed-fuzz-corpus
```

The second command copies the Wave 2 fixtures into content-addressed Bolero
corpora without replacing cached mutations. Explicit work-directory names in
the targets match the categories above. Both `.ok` and `.err` cases are useful
mutation seeds; the separate stable replay asserts acceptance or rejection.
The targets retain the 256-iteration / 4 KiB input budget for ordinary tests.

## Nightly campaigns

[`quality.yml`](../.github/workflows/quality.yml) runs only on its nightly schedule
(03:23 UTC) or manual dispatch, never on a PR or push. Bolero discovers every
`hostile::bolero::` target and gives each 60 seconds by default. Mutation testing
rotates through the ten ADR-0069 pure-logic modules, one per UTC day, using the
repository's pinned stable toolchain. Both jobs publish Markdown summaries and
JSON/log artifacts, including fuzz corpus and crashes.
The workflow seeds the eight new corpora and the existing `shared_key` corpus
after cache restore; target discovery
automatically includes `fuzz_seed_toml`, `fuzz_seed_entity_json`,
`fuzz_checkpoint_manifest`, `fuzz_checkpoint_name`, `fuzz_cors_rules_and_headers`,
`fuzz_lease_headers`, and the extended `fuzz_shared_key_canonicalization`,
`fuzz_table_batch_multipart`, and
`fuzz_delegation_key_and_bindings` targets. The seed registry lives in
`scripts/nightly_quality.py`; it must agree with the explicit Bolero work-directory
names. No separate workflow target allowlist is needed.
Mutation test timeouts scale from the passing unmutated baseline (three times
its duration, with a 120-second minimum), rather than cutting off the baseline
itself after a fixed short timeout. The job still has an overall time limit.

For a short manual smoke run:

```sh
gh workflow run quality.yml \
  -f fuzz_target=hostile::bolero::prop_byte_range_inclusive_resolution \
  -f fuzz_seconds=5 -f mutation_module=src/conditions.rs -f mutation_shard=1/100
```

If that shard contains no mutants, use a smaller denominator. Set
`fuzz_sanitizer=NONE` only after confirming an ASan compile/link conflict with
native dependencies such as bundled SQLite or `ring`. This explicit fallback
keeps LLVM coverage guidance; the runner never automatically retries a crash
without ASan and calls it a pass.

The stdlib-only [`nightly_quality.py`](../scripts/nightly_quality.py) runner also
works locally with an active virtualenv (or `uv run`), external `cargo-bolero`
0.13.5 / `cargo-mutants` 27.1.0, and, for fuzzing, the dated nightly that
`uv run scripts/nightly_quality.py toolchain` prints. The workflow installs the
same one. The nightly is pinned because a new one can stop a locked dependency
from compiling overnight; move `NIGHTLY_TOOLCHAIN` only after a dispatched
Nightly quality run passes with the new date.

```sh
rustup toolchain install "$(uv run scripts/nightly_quality.py toolchain)" --profile minimal
uv run scripts/nightly_quality.py bolero
uv run scripts/nightly_quality.py mutants
```

Inputs use the same `FUZZ_TARGET`, `FUZZ_SECONDS`, `FUZZ_SANITIZER`,
`MUTATION_MODULE` and `MUTATION_SHARD` environment variables as the workflow.
Output is under `dist/quality/`. Missed mutants, timeouts, tool failures and empty
campaigns fail the nightly run; they do not add a PR gate or establish Azure
compatibility. Inspect the native per-module outcomes and promote real findings
into deterministic regression tests rather than optimizing an aggregate score.

## Nightly crash triage & corpus cache

Each Bolero run restores the latest available `bolero-corpus-<OS>-` cache and adds new inputs to it. The job uploads the full Bolero working tree, logs and summary as the **`bolero-fuzz` artifact (14 days)** before preparing the cache. Only per-target `corpus/` directories are saved under the new run ID. `crashes/` directories and byte-identical copies in that target's corpus stay out of the cache. A cleaned-out corpus directory is still saved so the next run doesn't fall back to a known-bad seed. An exact cache hit on a rerun is not overwritten.

A scheduled failure opens one `fuzz-crash` issue for the set of failing targets. A later run with the same set comments on the open issue; retrying the same run does not post again. Manual dispatch does not file by default; set `file_issue_on_failure=true` to opt in. Failures before libFuzzer starts remain visible in Actions, not as crash issues. A target that started and failed is reported even if it could not finish writing a reproducer.

From a repository checkout, run `gh run download <run-id> -n bolero-fuzz`. Inspect the target log and crash input locally. Reduce it to a small, synthetic `.ok` or `.err` case in the matching `fuzz/corpus/` directory, or use a named unit test for a structured property. Verify the regression with `cargo test --locked --workspace --all-features`, then open a PR linking the issue. Don't paste raw inputs, credentials or logs into public issues; use the [private reporting process](../SECURITY.md) for suspected vulnerabilities.
