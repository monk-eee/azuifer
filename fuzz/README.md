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

This directory holds fixed-case replay fixtures. Coverage-guided fuzzing and structured property targets live in-crate under [`src/hostile/bolero.rs`](../src/hostile/bolero.rs) using `bolero` ([ADR-0069](../docs/adr.d/0069-bolero-fuzzing-and-scoped-mutation-testing.md)):

```sh
# Fast bounded pass + corpus replay on stable Rust (also part of ordinary `cargo test`)
cargo test --locked --workspace --all-features hostile::bolero

# Coverage-guided libFuzzer run against a single target (Linux with `cargo-bolero` installed)
cargo bolero test hostile::bolero::fuzz_files_security_descriptor_binary_and_sddl --time 60s
```

Any minimized crash or defect found by `bolero` or `cargo-mutants` should be promoted into `fuzz/corpus/` or a named deterministic unit test rather than committing raw `__fuzz__/` working directories under `src/hostile/`.
