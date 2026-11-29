# ADR-0056: Extend Query Blob Contents SQL with verified Query Acceleration expressions

- **Status:** Proposed

## Context

[ADR-0027](0027-query-blob-contents-with-a-small-sql-subset.md) added `Query Blob Contents` (`POST {blob}?comp=query`) with a minimal SQL subset over CSV and JSON lines. Real workloads and SDK examples built against Microsoft Learn's [Query acceleration SQL language reference](https://learn.microsoft.com/en-us/azure/storage/blobs/query-acceleration-sql-reference) routinely rely on several additional constructs documented there that Azuifer rejected with `400 ErrorProcessingQueryExpression`:

1. `CASE` expressions (both searched `CASE WHEN ... THEN ... [ELSE ...] END` and simple `CASE expr WHEN ... THEN ... [ELSE ...] END`).
2. `IS [NOT] MISSING` to distinguish absent JSON fields from explicit JSON `null` values.
3. SQL-standard `TRIM([LEADING | TRAILING | BOTH] [chars] FROM str)`, `SUBSTRING(str FROM start [FOR len])`, and `LIKE pattern ESCAPE '<char>'`.
4. The `TIMESTAMP` data type (`CAST(... AS TIMESTAMP)`, ISO-8601 literals, timestamp ordering, and `+` / `-` day offsets) and the six Learn-documented date functions: `UTCNOW()`, `TO_TIMESTAMP`, `EXTRACT`, `DATE_ADD`, `DATE_DIFF`, and `TO_STRING`.

Only constructs documented in the Learn reference are added; unverified extensions outside that reference (such as `BIT_LENGTH`, `OCTET_LENGTH`, `GROUP BY`, `JOIN`, subqueries, `BlobStorage[*].path` table descriptors, and `sys.split`) remain out of scope.

## Decision and scope

Extend `src/blob_query/` with zero new Cargo dependencies while preserving `MAX_DEPTH` recursion bounds against hostile queries:

- **Absent vs. explicit `null` (`Value::Missing`).** Looking up an absent JSON object key, out-of-bounds JSON array index, or absent CSV column yields `Value::Missing`, whereas an explicit JSON `null` yields `Value::Null`. `IS MISSING` returns `true` only for `Value::Missing` (and `false` for `Value::Null` and concrete values); `IS NOT MISSING` negates it. `IS [NOT] NULL`, comparisons, operators, `COALESCE`, aggregates, and CSV/JSON projection continue to treat `Missing` as null-like so existing sparse-row queries stay compatible.
- **`CASE` expressions.** Support both searched and simple `CASE` expressions with SQL short-circuit evaluation (unselected `THEN`/`ELSE` branches are not evaluated) and standard SQL `NULL` matching (a `NULL` simple-case operand never equals `WHEN NULL` and falls through to `ELSE` or `NULL`). Every `CASE` expression and every `WHEN` branch charges the parser's existing `MAX_DEPTH` budget (`NESTED` per `CASE`, `CHAIN` per `WHEN`) so deep nesting or long branch chains fail with `ParseError` well before exhausting a 1 MiB stack.
- **SQL-standard string predicates and forms.**
  - `TRIM([[LEADING | TRAILING | BOTH] [chars] FROM] str)` strips the specified character set (or whitespace when omitted) from the chosen end(s), while preserving one-argument `TRIM(str)`.
  - `SUBSTRING(str FROM start [FOR len])` lowers to the existing 1-based `SUBSTRING(str, start[, len])` evaluator.
  - `LIKE pattern [ESCAPE expr]` validates a single-character escape string (rejecting empty, multi-character, or trailing-escape inputs with a row-level `InvalidInput` error) and honors escaped `%`, `_`, and escape characters in the iterative matcher.
- **`TIMESTAMP` type and Learn date/time functions (`src/blob_query/sql/datetime.rs`).**
  - Parse ISO-8601 timestamps (`YYYYT`, `YYYY-MM`, `YYYY-MM-DD[T]`, `YYYY-MM-DDTHH:MM[:SS[.fff]][Z|±HH[:MM]]`) using pure-Rust civil calendar arithmetic, retaining both UTC milliseconds and any explicit offset minutes.
  - `UTCNOW()` reads `app.clock.now_millis()` snapshotted once per query execution through `sql::Scope`, making `--test-clock` queries deterministic.
  - `TO_TIMESTAMP(str)` and `CAST(expr AS TIMESTAMP)` parse ISO-8601 strings into `Value::Timestamp` (emitting row-level `InvalidTypeConversion` on bad strings).
  - `EXTRACT(datepart FROM ts)` extracts `YEAR`, `MONTH`, `DAY`, `HOUR`, `MINUTE`, `SECOND`, `TIMEZONE_HOUR`, and `TIMEZONE_MINUTE` using the timestamp's recorded offset (returning `NULL` for timezone parts when no offset was present).
  - `DATE_ADD(datepart, quantity, ts)` and `DATE_DIFF(datepart, ts1, ts2)` support `'year'`, `'month'`, `'day'`, `'hour'`, `'minute'`, and `'second'` (case-insensitive), clamping month/year additions to valid end-of-month dates and reporting overflow as `ArithmeticOverflow`.
  - `TO_STRING(ts, format)` formats timestamps using Learn's documented tokens (`yyyy`/`yy`/`y`, `MMMM`/`MMM`/`MM`/`M`, `dd`/`d`, `a`, `HH`/`H`/`hh`/`h`, `mm`/`m`, `ss`/`s`, `SSS`/`SS`/`S`, `X`..`XXXXX`, `x`..`xxxxx`, and single-quoted literals) with an output length bound.
  - Adding or subtracting a number to/from a `TIMESTAMP` shifts it by that many days (`86_400_000` ms/day), and timestamp comparisons/aggregates (`MIN`/`MAX`) order by UTC instant.

Unreserved contextual keywords (`missing`, `leading`, `trailing`, `both`, `for`, `escape`, date parts) are parsed only in their grammatical positions so CSV headers and JSON fields with those names keep working unquoted.

## Alternatives and consequences

- **External chrono/time crate vs. pure Rust civil arithmetic.** Adding a date crate would expand the dependency tree for a single query module; Howard Hinnant's civil-date equations fit in a small self-contained submodule (`src/blob_query/sql/datetime.rs`) with full leap-year and overflow handling.
- **Unverified wire details.** `Query Blob Contents` remains `known-difference` in `specs/conformance/blob.json` until live Azure recording row `B-57` in `docs/compatibility/azure-recording-plan.md` verifies:
  - Whether Azure evaluates `missing_field IS NULL` as `true` or `false` on JSON objects, and whether projecting a missing JSON field omits the key or emits `null`.
  - Exact `SUBSTRING` 0-based vs. 1-based indexing (the Learn example shows `SUBSTRING('123456789', 1, 5) -> 23456`, while Azuifer preserves SQL 1-based indexing from ADR-0027).
  - Exact `DATE_DIFF` boundary vs. complete-elapsed-period semantics for `'year'` and `'month'`, exact `TO_STRING` `MMM` casing (`Jan` vs. `JAN`), exact canonical `TIMESTAMP` text serialization, and exact Avro error codes for malformed `LIKE ESCAPE` strings, invalid date parts, and bad `TO_TIMESTAMP` inputs.

## Verification criteria

- Unit tests in `src/blob_query/sql/` cover `CASE` (searched, simple, short-circuit, `NULL`), `IS [NOT] MISSING` vs. `IS [NOT] NULL` on JSON and CSV, `TRIM(... FROM ...)`, `SUBSTRING(... FROM ... FOR ...)`, `LIKE ... ESCAPE`, `TIMESTAMP` parsing/casts/arithmetic, all six date functions, error cases, and 1 MiB stack recursion limits on deep `CASE` / `TRIM` / `DATE_ADD` inputs.
- Fuzz corpus seeds in `fuzz/corpus/blob_query_sql/` exercise the new valid and malformed forms on every CI run.
- HTTP tests in `tests/blob_versions_http/query_sql.rs` verify end-to-end Avro output over CSV and JSON, including `--test-clock` advancement for deterministic `UTCNOW()`.
- The Python SDK check in `tests/blob3_sdk.py` runs `query_blob` with `CASE`, `TRIM`, `IS MISSING`, and `TO_TIMESTAMP` / `EXTRACT` against the built binary.
- Live Azure verification is tracked in pending row `B-57` of `docs/compatibility/azure-recording-plan.md`.
