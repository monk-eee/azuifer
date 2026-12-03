# ADR-0058: Blob snapshot/version SAS scopes (`sr=bs`/`sr=bv`) and User Delegation SAS bindings (`sduoid`/`skdutid`/`srh`/`srq`)

- **Status:** Accepted

## Context

Two gaps remained in Blob SAS and User Delegation SAS enforcement (`crates/azuifer-blob/src/blob/sas.rs`, `crates/azuifer-core/src/delegation.rs`, `crates/azuifer-blob/src/blob/auth.rs`, `crates/azuifer-blob/src/protocol.rs`):

1. **Snapshot (`sr=bs`) and version (`sr=bv`) SAS scope enforcement and version-delete permission (`sp=x`):**
   - `Token::verify` parsed `"bs"` and `"bv"` into the same `Scope::Blob` variant, so once verified a snapshot or version SAS was not prevented from reaching incompatible operations if the caller sent a snapshot/version query parameter on an unsupported target, and `Get`/`Set Blob Immutability Policy` / `Set Legal Hold` / `Set Blob Tier` / `Get`/`Set Blob Tags` / `Copy Blob` source had no dedicated end-to-end tests for `sr=bs` and `sr=bv`.
   - `Delete Blob` targeting a blob version (`DELETE ?versionid=...`) required `sp=d` instead of the documented `sp=x` (Delete version) permission from Microsoft Learn's *Create a service SAS*, *Create an account SAS*, and *Blob versioning* references.
   - `Token::verify` accepted `sr=bs` / `sr=bv` on User Delegation SAS for `sv >= 2018-11-09` even though `signedSnapshotTime` only enters the User Delegation SAS string-to-sign at `sv >= 2020-02-10`, and did not reject simultaneous `snapshot` + `versionid` parameters at the SAS boundary.
2. **User Delegation SAS bindings (`sduoid`, `skdutid`, `srh`, `srq`):**
   - `crates/azuifer-blob/src/blob/sas.rs` returned `501 NotImplemented` whenever `sduoid`, `skdutid`, `srh`, or `srq` appeared on a User Delegation SAS, and `Get User Delegation Key` ignored `<DelegatedUserTid>`.
   - `crates/azuifer-blob/src/blob/auth.rs` rejected every request carrying both `Authorization: Bearer` and a SAS `sig=`, which prevented user-bound User Delegation SAS (`sduoid`, `sv >= 2025-07-05`), where Microsoft Learn requires the end user to present a matching Microsoft Entra bearer token alongside the SAS.

## Decision and scope

Verify the contracts against Microsoft Learn (*Create a service SAS*, *Create a user delegation SAS*, *Blob Get User Delegation Key*, *Blob versioning*) and the four official Azure Storage SDKs (`azure-sdk-for-python`, `azure-sdk-for-go`, `azure-sdk-for-net`, `azure-sdk-for-rust`), then implement both gaps cleanly with zero new Cargo dependencies:

### 1. Explicit `Scope::BlobSnapshot` (`sr=bs`) and `Scope::BlobVersion` (`sr=bv`)

- Split `blob_sas::Scope` into `Blob`, `BlobSnapshot`, `BlobVersion`, `Container`, and `Directory`, carried on `Kind::Service`.
- Version gating: `sr=bs` / `sr=bv` require `sv >= 2018-11-09` for Service SAS and `sv >= 2020-02-10` for User Delegation SAS.
- Exact selector binding in `Token::verify`: `sr=bs` requires `snapshot=` and forbids `versionid=`; `sr=bv` requires `versionid=` and forbids `snapshot=`.
- Operation scope policy (`ScopePolicy` on `blob_sas::Need`):
  - `ScopePolicy::Standard` (default for container and base-blob operations such as `Put Blob`, `Snapshot Blob`, `Put Block`, `Put Block List`, `Lease Blob`, `Set Blob Properties`, `Set Blob Metadata`, `Set Blob Expiry`, `Undelete Blob`, `List Blobs`, `Find Blobs`, `Copy Blob` destination) refuses `BlobSnapshot` and `BlobVersion` with `403 AuthorizationResourceTypeMismatch`.
  - `ScopePolicy::BlobSnapshot` permits `BlobSnapshot` (plus `Blob`, `Container`, `Directory`) on snapshot-addressed operations: `Get Blob`, `Get Blob Properties`, `Get Blob Metadata`, `Get Block List`, `Get Page Ranges`, `Query Blob Contents`, `Delete Blob` (`sp=d`), permanent `Delete Blob` (`sp=y`), `Set Blob Tier` (`sp=w`), `Set/Delete Blob Immutability Policy` (`sp=i`), `Set Blob Legal Hold` (`sp=i`/`l`), and `Copy Blob` / `Put Blob From URL` source (`sp=r`).
  - `ScopePolicy::BlobVersion` permits `BlobVersion` (plus `Blob`, `Container`, `Directory`) on version-addressed operations: the read/query/copy-source/tier/immutability/legal-hold/permanent-delete operations above, `Get/Set Blob Tags` (`sp=t`), and standard `Delete Blob` on a version (`sp=x`, Delete version).
- `Delete Blob` with `versionid=` and standard delete now requires `sp=x` (for Service, User Delegation, and Account SAS) per Microsoft Learn, while base-blob and snapshot deletes continue to require `sp=d` and permanent deletes require `sp=y`.

### 2. User Delegation SAS `sduoid`, `skdutid`, `srh`, and `srq`

- **`Get User Delegation Key` `<DelegatedUserTid>` (`crates/azuifer-core/src/delegation.rs`):**
  - Parse optional `<DelegatedUserTid>` from `<KeyInfo>` (rejecting empty or non-XML-safe values with `400 InvalidXmlNodeValue`).
  - Persist `delegated_user_tid: Option<String>` on each in-memory key and echo `<SignedDelegatedUserTid>` in `<UserDelegationKey>` when present.
  - Require `Keys::find` to match `key.delegated_user_tid` against `skdutid`.
- **User-bound User Delegation SAS (`sduoid` / `skdutid`, `sv >= 2025-07-05`):**
  - Allowed only on User Delegation SAS with `sv >= 2025-07-05`; `skdutid` without `sduoid` is refused (`403 AuthenticationFailed`).
  - `blob_auth::credentials_for_endpoint` permits `Authorization: Bearer <jwt>` alongside a SAS query **only** when `sduoid` is present. A user-bound SAS without a valid Bearer token is refused (`403 AuthenticationFailed`).
  - The Bearer token is validated via `OAuth::authenticate` (signature/claims/window, without requiring storage RBAC roles on the bearer because authorization comes from SAS `sp`). The authenticated `principal.oid` must match `sduoid` (case-insensitively), and `principal.tid` must match `skdutid` when present or `sktid` otherwise.
  - `Token::delegated_oid()` reports `sduoid` when present so HNS POSIX ACL checks evaluate against the bound end user.
- **Signed Request Headers (`srh`) and Signed Request Query Parameters (`srq`, `sv >= 2026-04-06`):**
  - Allowed only on User Delegation SAS with `sv >= 2026-04-06`.
  - Parse raw `srh=` and `srq=` values from the un-decoded query string by splitting on literal `,` and percent-decoding each key individually (preserving commas encoded as `%2C`, e.g., `srq=day%2Cid` -> key `day,id`). Reject empty keys, duplicate keys, or keys/values containing `\r`/`\n` with `403 AuthenticationFailed`.
  - Require every header listed in `srh` to exist on the request (joining repeated header values with `,` in received order) and canonicalize in `srh` order as `{name}:{value}\n`.
  - Require every query parameter listed in `srq` to exist on the request URI and canonicalize in `srq` order as `\n{name}:{value}`.
  - Add `sduoid`, `skdutid`, `srh`, and `srq` to `SAS_PARAMS`. After SAS verification, strip custom `srq` parameters that are not reserved Azure protocol query parameters so strict unknown-parameter checks (`crates/azuifer-core/src/compat.rs`) accept signed custom query parameters while still rejecting unsigned unknown parameters.

## Alternatives and consequences

- **`srq` canonicalization separator (`:` vs. `=`):** Microsoft Learn's prose for `canonicalizedSignedRequestQueryParameters` writes `parameterName=parameterValue`, whereas all four official Microsoft Azure Storage SDKs checked (`azure-storage-blob` Python, `azblob` Go, `Azure.Storage.Common` .NET, and `azure_storage_sas` Rust) unanimously emit `\n{key}:{value}` with a colon. Azuifer follows the unanimous SDK wire format so real SDK-generated tokens verify cleanly, and flags this `sdk_vs_docs` divergence for live verification in `B-58`.
- **Cross-tenant policy flag (`allowCrossTenantDelegationSas`):** Azuifer has no ARM control plane for account properties, so cross-tenant `<DelegatedUserTid>` / `skdutid` is accepted whenever the delegation key and bearer token agree.
- **Unverified until live Azure recording (`B-58`):** Exact Azure status/error codes for `sr=bs`/`sr=bv` on disallowed operations (403 `AuthorizationResourceTypeMismatch` vs. `AuthenticationFailed`), whether `Delete Blob` on a version accepts `sp=d` alongside `sp=x` in any API version, exact Azure handling of `srq` `:` vs. `=` and repeated `srq` query parameters, and exact error responses for missing/mismatched `Authorization: Bearer` on `sduoid` tokens. `Set Blob Immutability Policy`, `Delete Blob`, and `Get User Delegation Key` remain `known-difference`.

## Verification criteria

- Unit tests in `crates/azuifer-blob/src/blob/sas.rs` and `crates/azuifer-core/src/delegation.rs` verify `sr=bs`/`sr=bv` scope gating and version checks, `<DelegatedUserTid>` XML round-trip and key matching, `sduoid`/`skdutid` bearer-principal matching, and `srh`/`srq` canonicalization (including `%2C`-encoded keys, repeated headers, ordering, and tampering rejections).
- Failing-first HTTP integration tests in `tests/protocol/blob_versions_http/sas_scopes.rs` exercise Service SAS and User Delegation SAS `sr=bs` and `sr=bv` across `GET`, `HEAD`, `Get Metadata`, `Get Block List`, `Get Page Ranges`, `Query Blob Contents`, `Delete Blob` (`sp=d` vs. `sp=x`), permanent delete (`sp=y`), `Set Blob Tier`, `Set/Delete Immutability Policy`, `Set Legal Hold`, `Get/Set Blob Tags`, `Copy Blob` source, base-blob/cross-selector/wrong-operation refusals, user-bound `sduoid`/`skdutid` + Bearer flows, and `srh`/`srq` header/query binding and tampering refusals.
- Official Python SDK check in `tests/blob_snapshots_sdk.py` exercises `generate_blob_sas(..., snapshot=...)` and `generate_blob_sas(..., version_id=...)` against the built binary.
- Live Azure verification is tracked in pending row `B-58` of `docs/compatibility/azure-recording-plan.md`.
