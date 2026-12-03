# ADR-0064: Blob container encryption scopes and customer-provided encryption keys (CPK)

- **Status:** Accepted

## Context

Enterprise Azure Storage clients (.NET, Python, Java, JavaScript, and Go SDKs) commonly exercise two server-side encryption controls against Blob Storage:

1. **Container and blob encryption scopes** (`x-ms-default-encryption-scope`, `x-ms-deny-encryption-scope-override`, `x-ms-encryption-scope`), which assign a named encryption scope to a container, optionally prohibit per-blob overrides, and report the effective scope on blob writes, reads, properties, and listings.
2. **Customer-provided encryption keys (CPK)** (`x-ms-encryption-key`, `x-ms-encryption-key-sha256`, `x-ms-encryption-algorithm: AES256`), where the client supplies a 256-bit AES key per request and Azure validates the SHA-256 hash on every subsequent read, property/metadata check, or mutation of that blob without ever persisting the raw key.

Previously, Azuifer hardcoded `$account-encryption-key` and `false` in `Get Container Properties` and `List Containers`, and rejected all `x-ms-encryption-*` headers in strict mode (`NotImplemented`).

## Decision and scope

- **Dedicated domain & enforcement module (`crates/azuifer-blob/src/blob/encryption.rs`):**
  - `ContainerEncryption` (`default_scope: Option<String>`, `deny_override: bool`), where `None` represents `$account-encryption-key`.
  - `CustomerKey` (`sha256: String`) — stores **only** the Base64-encoded SHA-256 digest. The raw 32-byte key from `x-ms-encryption-key` is decoded, length-verified, hashed, compared against `x-ms-encryption-key-sha256`, and immediately dropped at the HTTP edge. Raw key material is never persisted to SQLite, logged, traced, or echoed.
  - `EncryptionRequest` (`None`, `Scope(String)`, `CustomerKey(CustomerKey)`) and `BlobEncryption` (`scope: Option<String>`, `cpk_sha256: Option<String>`).
- **Container encryption scope (`Create Container`, `Get Container Properties`, `List Containers`):**
  - `Create Container` accepts optional `x-ms-default-encryption-scope` (non-empty scope name: `$account-encryption-key` or 1–63 ASCII alphanumerics and non-edge single hyphens) and `x-ms-deny-encryption-scope-override` (`true` | `false`, default `false`). Passing `x-ms-deny-encryption-scope-override` without `x-ms-default-encryption-scope`, or an invalid scope/boolean, fails with `400 InvalidHeaderValue`.
  - Persisted on `containers` via forward-only SQLite migration `V9` (`default_encryption_scope`, `deny_encryption_scope_override`).
  - Surfaced as `x-ms-default-encryption-scope` and `x-ms-deny-encryption-scope-override` on `Get Container Properties` and `<DefaultEncryptionScope>` / `<DenyEncryptionScopeOverride>` on `List Containers` (active and soft-deleted), defaulting to `$account-encryption-key` and `false`.
- **Blob encryption scope (`x-ms-encryption-scope`):**
  - Accepted on `Put Blob`, `Put Blob From URL`, `Put Block`, `Put Block From URL`, `Put Block List`, `Put Page`, `Put Page From URL`, `Append Block`, `Append Block From URL`, `Copy Blob`, `Set Blob Metadata`, and `Snapshot Blob`.
  - Specifying both `x-ms-encryption-scope` and any CPK header fails with `400 InvalidHeaderValue`.
  - When a container sets `x-ms-deny-encryption-scope-override: true`, any write specifying a different `x-ms-encryption-scope` than the container's default scope—or supplying CPK headers—fails with `403 RequestForbiddenByContainerEncryptionPolicy`.
  - New or replaced blobs inherit the container's non-default `DefaultEncryptionScope` when no override is supplied; `x-ms-encryption-scope` is echoed on writes, `Get Blob`, `Get Blob Properties`, and `<EncryptionScope>` in `List Blobs` whenever a non-default scope applies (omitted for `$account-encryption-key` to match existing live cassettes).
- **Customer-provided encryption keys (CPK):**
  - Protocol validation requires all three headers together (`x-ms-encryption-algorithm: AES256`, `x-ms-encryption-key` valid Base64 decoding to exactly 32 bytes, `x-ms-encryption-key-sha256` equal to Base64(SHA-256(decoded key))); any violation fails with `400 InvalidHeaderValue`.
  - **Local HTTP vs. HTTPS:** Official Azure SDKs enforce HTTPS client-side when `CustomerProvidedKey` is configured (tested against Azuifer with `--tls-generate`). Consistent with Azuifer's handling of `spr=https` on loopback HTTP listeners, Azuifer accepts CPK headers over both HTTPS and local HTTP so HTTP protocol tests and local tooling work without TLS boilerplate; real Azure Storage requires HTTPS.
  - Persisted as `cpk_sha256` on `blobs`, `blob_history` (preserving per-snapshot, per-version, and soft-deleted CPK state), and `staged_blocks` via migration `V9`.
  - Access enforcement across `Get Blob`, `Get Blob Properties`, `Get Blob Metadata`, `Set Blob Metadata`, `Snapshot Blob`, `Put Page`, `Put Page From URL`, `Append Block`, `Append Block From URL`, and same-instance copy sources (`Get Block List`, `Get Page Ranges`, `Set Blob Properties`, and `Delete Blob` do not require CPK headers, matching Azure):
    - Accessing a CPK blob without CPK headers or with a non-matching key fails with `409 BlobUsesCustomerSpecifiedEncryption`.
    - Sending CPK headers against a non-CPK blob fails with `409 BlobDoesNotUseCustomerSpecifiedEncryption`.
    - Overwriting a blob (`Put Blob`, `Put Block List`, `Copy Blob`, `Put Blob From URL`) may replace it with a new CPK key or encryption scope (subject to container `DenyEncryptionScopeOverride`), matching Azure's documented CPK key-rotation flow.
    - Staged uncommitted blocks (`Put Block` / `Put Block From URL`) record their CPK digest and `Put Block List` enforces CPK consistency across committed and uncommitted referenced blocks.
  - Echoes `x-ms-request-server-encrypted: true` + `x-ms-encryption-key-sha256` on CPK writes and `x-ms-server-encrypted: true` + `x-ms-encryption-key-sha256` on reads/HEAD/metadata, plus `<CustomerProvidedKeySha256>` in `List Blobs` XML. When `List Blobs` includes `metadata` for a CPK blob that has metadata, `<Metadata Encrypted="true" />` is emitted without exposing the plaintext values.
- **Strict compatibility & honesty:**
  - `crates/azuifer-core/src/compat.rs` continues to treat `x-ms-encryption*`, `x-ms-default-encryption*`, and `x-ms-deny-encryption*` as non-relaxable protocol headers so lenient mode never silently ignores them on unsupported services or operations.
  - Affected operations in `specs/conformance/blob.json` remain `known-difference` (never `exact`), and a pending live-recording row (`B-59`) is added to `docs/compatibility/azure-recording-plan.md`.

## Unverified

- **Not yet recorded against live Azure Storage** (pending row `B-59`): exact Azure status/error codes for every CPK mismatch variant (wrong key vs. missing key vs. CPK on non-CPK blob vs. mixed-CPK `Put Block List`), exact scope-name validation rules (ARM-provisioned scope existence is not modeled locally), whether Azure returns `x-ms-encryption-scope: $account-encryption-key` on non-scoped blobs (existing cassettes show it is omitted), and HTTP-vs-HTTPS enforcement (`AccountRequiresHttps` on Azure).
- **At-rest ciphertext:** Azuifer enforces CPK key-hash verification and container/blob encryption scope semantics without re-encrypting extent files on disk with the customer's AES-256 key.

## Alternatives and consequences

- **Encrypting extent bytes on disk with AES-256-CBC/GCM using the supplied key:** Rejected for this milestone. Adding ciphertext framing across disk extents, ranged reads, page/append range maps, and copy-by-extent-reference would add substantial complexity without changing observable wire semantics, while storing only `cpk_sha256` already prevents raw key persistence and enforces full access control.
- **Rejecting CPK over plain HTTP:** Rejected for local ergonomics. Official Azure SDKs already enforce HTTPS client-side; keeping local loopback HTTP open matches Azuifer's `spr=https` convention and simplifies HTTP protocol tests.

## Verification criteria

- Unit tests in `crates/azuifer-blob/src/blob/encryption.rs` verify container encryption header parsing, scope name validation, CPK 32-byte key + SHA-256 + algorithm validation, mutual exclusion of scope and CPK, and policy resolution/access checks.
- Schema migration tests in `crates/azuifer-blob/src/store/schema.rs` verify upgrading from `V0..V8` to `V9` populates safe defaults.
- HTTP protocol tests in `tests/protocol/blob_encryption_http.rs` and `tests/protocol/blob_encryption_http/cpk.rs` cover container scope creation/listing/properties, `DenyEncryptionScopeOverride` enforcement (scope mismatch + CPK rejection -> `403 RequestForbiddenByContainerEncryptionPolicy`), blob scope inheritance and override, CPK validation errors (`400`), CPK lifecycle across block/staged-block/page/append/snapshot/metadata/copy operations, missing/mismatched/unexpected CPK errors (`409`), SQLite persistence across restarts, and verifying raw CPK key material never appears in `metadata.sqlite3`.
