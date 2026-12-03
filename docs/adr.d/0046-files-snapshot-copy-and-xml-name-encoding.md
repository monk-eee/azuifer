# ADR-0046: Enforce FileREST share-snapshot copy guards and XML 1.0 name encoding

- **Status:** Accepted

> **Amended:** The two snapshot copy guards below were removed after live recordings (F-29, F-30): Azure accepts a share snapshot as a copy source across shares and accounts, and with a SAS on one side only; it answers `401 CannotVerifyCopySource` for a Put Range From URL or a SAS destination whose snapshot source has no SAS. The XML name encoding is unchanged.

## Context

Two Azure Files wire-compatibility gaps remained open in [`specs/conformance/file.json`](../../specs/conformance/file.json) and [ADR-0037](0037-files-copy-checksums-and-cross-account-sources.md):

1. **Share-snapshot copy rules (`Copy File` and `Put Range From URL`).** Microsoft Learn's [Azure Files error codes](https://learn.microsoft.com/en-us/rest/api/storageservices/file-service-error-codes) define:
   - `SnapshotAcrossSharesNotSupported` (`400 Bad Request`): *"The file snapshot source account and share must be the same as that of the destination."* ADR-0037 enforced this only across different accounts, still allowing a share snapshot to be copied across different shares of the same account.
   - `FileSnapshotSourceSignedAccessNotSupported` (`400 Bad Request`): *"File snapshot source with signed access not supported without destination having signed access and vice-versa."* Azuifer previously accepted mixed SAS/non-SAS authorization on share-snapshot copies.
2. **XML 1.0 illegal-character percent-encoding in `List Directories and Files`.** [`specs/conformance/file.json`](../../specs/conformance/file.json) noted *"Names containing U+FFFE or U+FFFF are not percent-encoded."* Microsoft Learn's [List Directories and Files](https://learn.microsoft.com/en-us/rest/api/storageservices/list-directories-and-files#response) specifies that from `2021-12-02` onward, any `File` `Name`, `Directory` `Name`, `Prefix`, or `DirectoryPath` containing characters invalid in XML 1.0 (specifically `U+FFFE` or `U+FFFF`) is percent-encoded per RFC 2396 and marked with `Encoded="true"` on that element (`<Name Encoded="true">`, `<Prefix Encoded="true">`, or `<EnumerationResults ... Encoded="true">`), leaving unaffected sibling elements unencoded.

## Decision and scope

### 1. Share-snapshot copy guards (`crates/azuifer-files/src/ops/content.rs`, `crates/azuifer-files/src/error.rs`, `crates/azuifer-files/src/lib.rs`, `crates/azuifer-files/src/ops.rs`)

- Carry `is_sas: bool` on `files::ops::Context` (already determined during request authentication in `crates/azuifer-files/src/lib.rs`).
- Add `Error::FileSnapshotSourceSignedAccessNotSupported` (`400 Bad Request`) in `crates/azuifer-files/src/error.rs`.
- In `authorized_source` (shared by `Copy File` and `Put Range From URL`):
  - Keep existing cross-account SAS authorization (`403 CannotVerifyCopySource` when a foreign source lacks a valid read SAS or its account disables `file`).
  - When the source URL carries `sharesnapshot`:
    - Require `source.account == ctx.target.account && source.share == ctx.target.share`, otherwise return `400 SnapshotAcrossSharesNotSupported`.
    - Require `(query.get("sig").is_some()) == ctx.is_sas`, otherwise return `400 FileSnapshotSourceSignedAccessNotSupported`.
  - Both same-share non-SAS (`SharedKey` / `Bearer` destination + non-SAS snapshot source) and same-share SAS (`SAS` destination + valid read-SAS snapshot source) continue to succeed.

### 2. XML 1.0 illegal-character encoding (`crates/azuifer-core/src/wire.rs`, `crates/azuifer-files/src/xml.rs`, `crates/azuifer-files/src/response.rs`)

- Add `Xml::element_with(&mut self, tag, attributes, value)` to `crates/azuifer-core/src/wire.rs` so attribute-bearing XML elements reuse the shared XML escaper.
- Add `encode_xml_value(value: &str, keep_slash: bool) -> Option<String>` in `crates/azuifer-files/src/xml.rs`:
  - Returns `None` when `value` contains no XML 1.0 illegal character (`U+0000..=U+0008`, `U+000B`, `U+000C`, `U+000E..=U+001F`, `U+FFFE`, `U+FFFF`).
  - Otherwise returns `Some(encoded)` by percent-encoding UTF-8 bytes outside unreserved ASCII (`A-Za-z0-9-_.~`, plus `/` when `keep_slash` is true), so `U+FFFE` becomes `%EF%BF%BE`, `U+FFFF` becomes `%EF%BF%BF`, `%` becomes `%25`, and `+` becomes `%2B` — guaranteeing valid XML 1.0 and lossless decoding across all official Azure Files SDKs (`StringEncoded`).
- Apply `encode_xml_value` in `files::response::list_entries`:
  - `<EnumerationResults ... DirectoryPath="..." [Encoded="true"]>` when `DirectoryPath` needs encoding (`keep_slash = true`).
  - `<Prefix [Encoded="true"]>` when `Prefix` needs encoding.
  - `<Name [Encoded="true"]>` per `<File>` / `<Directory>` entry only when that entry's name needs encoding.

### 3. Store & probe edge-case hardening (`crates/azuifer-files/src/store/tests.rs`)

- Add focused behavioral tests covering `crates/azuifer-files/src/store/mod.rs` and `crates/azuifer-files/src/store/probe.rs` error and metrics paths: lock contention on a second `Store::open`, corrupt stored share/node rows (`protocol`, `root_squash`, negative `quota`/`length`, invalid `file_type`, malformed JSON), `to_sql`/`from_sql` bounds, `resolve()` through a non-directory ancestor and hard link, and `Probe::sample` lease gauges across `Leased`, `Breaking`, `Expired`, `Broken`, corrupt lease JSON, and share-snapshot exclusion.

## Unverified until live Azure recording

- **Row `F-30` in the recording plan:** Whether Azure enforces `SnapshotAcrossSharesNotSupported` and `FileSnapshotSourceSignedAccessNotSupported` identically on `Put Range From URL` as well as `Copy File`, and the exact precedence between those `400` errors and source SAS validation errors, remain unverified until recorded against live Azure Files.
- **Row `F-31` in the recording plan:** Whether Azure encodes only XML-illegal characters or additional characters (such as spaces or non-ASCII UTF-8 bytes) once `Encoded="true"` is triggered on `<Name>`, `<Prefix>`, and `<EnumerationResults>`, and what Azure returns for `U+FFFE`/`U+FFFF` names on API versions below `2021-12-02` (Azuifer always encodes XML-illegal characters to keep every response valid XML 1.0), remain unverified until recorded.

## Alternatives and consequences

- **Leaving `SnapshotAcrossSharesNotSupported` limited to cross-account sources** contradicts Microsoft Learn's explicit definition (*"source account and share must be the same as that of the destination"*). Enforcing both account and share equality closes that gap cleanly.
- **Skipping `Encoded="true"` on older API versions** would allow invalid XML 1.0 characters (`U+FFFE`/`U+FFFF`) into responses, breaking XML parsers. Always encoding XML-illegal characters guarantees well-formed XML while documenting the version caveat honestly.

## Verification criteria

- Regression tests fail before the fix and pass after it:
  - Copying a share snapshot across two different shares of the same account (`Copy File` and `Put Range From URL`) returns `400 SnapshotAcrossSharesNotSupported`.
  - Copying a same-share snapshot with mismatched signed access (`SharedKey` destination + SAS snapshot source, or SAS destination + non-SAS snapshot source) returns `400 FileSnapshotSourceSignedAccessNotSupported`, while both matched pairs (`SharedKey` + non-SAS, and SAS + read SAS) succeed.
  - Cross-account `Copy File` / `Put Range From URL` targeting a configured account with `file` disabled (`services = ["blob"]`) is refused cleanly.
  - `List Directories and Files` with `U+FFFE`/`U+FFFF` in file names, directory names, `DirectoryPath`, and `Prefix` emits valid XML 1.0 with `Encoded="true"` only on affected elements and round-trips losslessly, including through the official Python `azure-storage-file-share` SDK.
  - `files::store::tests` verifies `mod.rs` and `probe.rs` error/metrics edge cases cleanly.
