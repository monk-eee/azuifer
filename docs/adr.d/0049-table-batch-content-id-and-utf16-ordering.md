# ADR-0049: Table `$batch` 4 MiB payload limit, `Content-ID` handling, and UTF-16 key and string ordering

- **Status:** Accepted

## Context

Three Table Storage wire behaviors needed alignment with Microsoft Learn and the reviewed live recordings:

1. **Entity Group Transaction (`POST /$batch`) payload limit:** Microsoft Learn's [Performing entity group transactions](https://learn.microsoft.com/en-us/rest/api/storageservices/performing-entity-group-transactions) specifies that a transaction can include at most 100 entities and its total payload may be no more than **4 MiB** in size. Previously, `crates/azuifer-table/src/lib.rs` applied a generic 5 MiB request-body cap and `crates/azuifer-table/src/batch.rs` imposed no 4 MiB check, allowing `$batch` bodies between 4 MiB + 1 byte and 5 MiB to succeed.
2. **Entity Group Transaction `Content-ID` behavior:**
   - Live Azure Table Storage (`2023-11-03`, Bearer) was already recorded in `tests/contracts/cassettes/table-entity-transactions.json` (`tests/contracts/table_transactions.rs`) and logged as [`WD-032`](../compatibility/wire-discrepancies.json): when a changeset supplies `Content-ID` **only on the MIME part wrapper**, Azure does **not** echo `Content-ID` in either the MIME wrapper or the embedded HTTP response (on committed `204` parts or rolled-back `412`/`400` parts). Azuifer must **preserve** that live-verified behavior rather than echoing MIME-only `Content-ID` on changesets.
   - However, when a changeset operation supplies `Content-ID` in the **embedded HTTP request** (as shown in Microsoft Learn's examples) and fails during **parse-time** validation in `crates/azuifer-table/src/batch.rs` (for example malformed JSON or missing `PartitionKey`), `sub_request` returned a bare `TableError` and dropped the embedded `Content-ID` (and negotiated response format), whereas execution-time failures echoed it.
3. **UTF-16 code-unit key and string ordering:** Azure Table Storage sorts `PartitionKey` and `RowKey` and evaluates `Edm.String` comparisons in **UTF-16 code-unit order**, which differs from UTF-8 byte / Unicode scalar order whenever a supplementary-plane character (`U+10000..=U+10FFFF`, surrogate pair `0xD800..=0xDFFF`, UTF-8 lead `0xF0..=0xF4`) is compared with a BMP character in `U+E000..=U+FFFF` (UTF-8 lead `0xEE..=0xEF`). For example, `U+1F600` (`😀`, UTF-16 `0xD83D 0xDE00`) sorts **before** `U+E000` (UTF-16 `0xE000`), whereas UTF-8 orders `U+E000 < U+1F600`. Previously, `crates/azuifer-table/src/model.rs`, `crates/azuifer-table/src/filter.rs`, and `crates/azuifer-table/src/store.rs` ordered keys, continuation tokens, `$filter` strings, and Service SAS `spk`/`srk`/`epk`/`erk` key ranges by UTF-8 bytes.

## Decision and scope

### 1. Enforce the 4 MiB `$batch` payload limit in `crates/azuifer-table/src/batch.rs`

- Define `pub(super) const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;` in `crates/azuifer-table/src/batch.rs`.
- At the entry of `batch::parse`, reject any `$batch` body with `body.len() > MAX_BATCH_BYTES` with `TableError::new(Kind::RequestBodyTooLarge)` (`413 RequestBodyTooLarge`, top-level `BatchError { index: None, .. }`) before parsing multipart boundaries.

### 2. Preserve live-verified `WD-032` MIME `Content-ID` behavior and echo embedded HTTP `Content-ID` on parse failures

- Changesets continue to ignore MIME-wrapper-only `Content-ID` headers, matching live Azure (`WD-032`, `tests/contracts/cassettes/table-entity-transactions.json`).
- In `crates/azuifer-table/src/batch.rs`, `sub_request` extracts the embedded HTTP `Content-ID` header (and negotiated `Format`, when valid) immediately after `parse_http` succeeds and attaches them to `BatchError` if subsequent sub-request parsing or validation fails (e.g. malformed JSON, missing key properties, invalid target).

### 3. Share one UTF-16 code-unit comparator across Table keys, queries, filters, and SAS ranges

- Add `cmp_utf16(a: &str, b: &str) -> Ordering` (`a.encode_utf16().cmp(b.encode_utf16())`) and `cmp_key_pair((ap, ar), (bp, br))` in `crates/azuifer-table/src/model.rs` (one implementation shared across the Table module).
- Implement `Ord` and `PartialOrd` on `KeyValue` via `cmp_utf16`, and update `KeyRange::contains` (plus a string-pair helper `KeyRange::contains_str`) to evaluate `spk`/`srk`/`epk`/`erk` bounds in UTF-16 order.
- Update `crates/azuifer-table/src/filter.rs` (`compare` for `Value::String`, plus `KeyBounds` / `collect_bounds`) so `$filter` comparisons (`eq`/`ne`/`gt`/`ge`/`lt`/`le`) on `PartitionKey`, `RowKey`, and user `Edm.String` properties and derived scan bounds use `cmp_utf16`.
- Update `crates/azuifer-table/src/store.rs` (`scan_entities`) to keep `SCHEMA_VERSION = 1` and existing `table.sqlite3` files untouched (zero schema migration and zero new `rusqlite` features):
  - Point lookups (`WHERE account=? AND tbl=? AND pk=? AND rk=?`) and single-partition equality (`WHERE account=? AND tbl=? AND pk=?`) continue to hit SQLite's `WITHOUT ROWID` primary key B-tree directly because valid UTF-8 strings have a 1-to-1 bijection with UTF-16 code-unit sequences (so equality is identical).
  - Range/table scans read only `(pk, rk)` keys from the covering primary key, apply UTF-16 lower/upper/SAS-range bounds in Rust, sort surviving keys with `cmp_key_pair` (linear time when SQLite's `BINARY` output is already UTF-16-sorted), and then fetch `(timestamp, props)` with one reused prepared statement only until `$top` matching entities and the next continuation key are found.

## Unverified until live Azure recording

- **4 MiB `$batch` boundary (`T-15`):** Whether live Azure enforces `<= 4 MiB` vs `< 4 MiB`, counts outer multipart framing vs inner operation payloads, and returns `413 RequestBodyTooLarge` vs `400` on an oversized Table `$batch` is unverified until recorded.
- **Embedded HTTP `Content-ID` on parse-time changeset failure (`T-15`):** Whether live Azure echoes an embedded HTTP `Content-ID` on every parse-time sub-request failure (e.g. malformed JSON) is inferred from Learn's `OutOfRangeInput` error example and awaits live recording.
- **UTF-16 ordering across live Table queries, continuation, `$filter`, and Service SAS key ranges (`T-16`):** Ordering of supplementary-plane (`U+1F600`) vs `U+E000` keys in `Query Entities`, `NextPartitionKey`/`NextRowKey`, `$filter`, and `spk`/`epk` Service SAS bounds awaits live recording.

## Alternatives and consequences

- **Echoing MIME-wrapper-only `Content-ID` on changesets** was rejected because live Azure recording `table-entity-transactions.json` (`WD-032`) proves Azure does not echo it.
- **Enabling `rusqlite`'s `collation` feature or adding a UTF-16BE sort-key column** was rejected because changing `Cargo.toml` or bumping `SCHEMA_VERSION` is unnecessary when covering `(pk, rk)` key scans plus Rust `cmp_key_pair` preserve full backward compatibility with existing on-disk `table.sqlite3` databases.
- **Trade-off:** Multi-partition scans over very large tables read all `(pk, rk)` pairs in the table before slicing `$top`, rather than seeking into a UTF-16 B-tree index; single-partition queries still seek directly to `pk = ?`, and `props` blobs are never loaded for skipped keys.

## Verification criteria

- Unit tests in `crates/azuifer-table/src/batch.rs`, `crates/azuifer-table/src/model.rs`, and `crates/azuifer-table/src/filter.rs` verify the 4 MiB limit, parse-time embedded `Content-ID` preservation vs ignored MIME-only `Content-ID`, `cmp_utf16` (`U+1F600 < U+E000`), `KeyValue` ordering, `KeyRange` bounds, and `$filter` / `KeyBounds` evaluation.
- Failing-first HTTP integration tests in `tests/protocol/table_http.rs` verify:
  - `$batch` `> 4 MiB` returns `413 RequestBodyTooLarge` while a batch within 4 MiB succeeds; embedded HTTP `Content-ID` is echoed on both committed operations and parse-time failures while MIME-only `Content-ID` is not echoed on changesets.
  - Entities with `U+1F600` (`😀`) and `U+E000` in `PartitionKey`, `RowKey`, and user `Edm.String` properties sort `U+1F600 < U+E000` in `Query Entities`, `$top=1` continuation paging across server restart, `$filter` `lt`/`le`/`gt`/`ge` range queries, and Table Service SAS `spk`/`epk` bounds.
- Existing live cassette replay `tests/contracts/cassettes/table-entity-transactions.json` remains green.
