# ADR-0066: User Delegation SAS for Queue, Table, and FileREST

- **Status:** Accepted

## Context

Modern Entra-first Azure Storage workloads disallow Shared Key authorization entirely (`allowSharedKeyAccess=false`) and mint short-lived **User Delegation SAS** tokens using Microsoft Entra Bearer tokens via `Get User Delegation Key` (`POST /?restype=service&comp=userdelegationkey`).

Microsoft Learn officially specifies `Get User Delegation Key` and User Delegation SAS for **all four** Azure Storage data-plane families as of API version `2025-07-05` ([Create a user delegation SAS](https://learn.microsoft.com/en-us/rest/api/storageservices/create-user-delegation-sas), [Queue Get User Delegation Key](https://learn.microsoft.com/en-us/rest/api/storageservices/get-user-delegation-key-queue), [Table Get User Delegation Key](https://learn.microsoft.com/en-us/rest/api/storageservices/get-user-delegation-key-table), [File Get User Delegation Key](https://learn.microsoft.com/en-us/rest/api/storageservices/get-user-delegation-key-file)). Previously, Azuifer implemented `Get User Delegation Key` and User Delegation SAS only for Blob and Data Lake Storage ([ADR-0011](0011-compose-authentication-from-shared-primitives.md), [ADR-0058](0058-blob-snapshot-version-and-delegation-sas.md)), leaving Queue, Table, and FileREST without Entra-backed SAS support.

## Decision and scope

**One shared delegation primitive (`crates/azuifer-core/src/delegation.rs`, `crates/azuifer-core/src/oauth.rs`).**

- Tag every issued user delegation key with its `SignedService` (`Blob` -> `"b"`, `Queue` -> `"q"`, `Table` -> `"t"`, `File` -> `"f"`) in `delegation::Keys` (`config.delegation`, already shared across all five listeners).
- Emit `<SignedService>{b|q|t|f}</SignedService>` in `<UserDelegationKey>` via `delegation::respond_for_service` (preserving `<KeyInfo><Start/><Expiry/><DelegatedUserTid?/></KeyInfo>` parsing, 7-day maximum lifetime, `Expiry > now`, `Expiry > Start`, and `400 InvalidXmlNodeValue` / `InvalidInput` / `InvalidXml` diagnostics).
- Add `Principal::permits_delegation(&self, service: Service)` in `crates/azuifer-core/src/oauth.rs` so `--oauth jwks` tokens with service-specific delegator roles (`Storage Blob|Queue|Table|File Delegator`), account-level `Contributor` / `Storage Account Contributor`, or data roles for that service may request a user delegation key, while unrelated roles fail with `403 AuthorizationPermissionMismatch` / `AuthorizationFailure`. Tokens without a `roles` claim (and `--oauth basic` tokens) remain permitted.
- Share `delegation::verify_delegated_user` (`sduoid` + `skdutid` user-bound Bearer + SAS validation for `sv >= 2025-07-05`) and `delegation::verify_delegated_sas` across Queue, Table, and FileREST so signature verification, key lookup, key-window expiry enforcement, `sks` service matching, `sip` IP range checks, and `spr` protocol checks live in one place.
- Enforce strict service isolation on both axes:
  - A mismatched `sks` value (for example a Blob `sks=b` token replayed against Queue, Table, or FileREST) fails with `403 AuthorizationServiceMismatch`.
  - `Keys::find_for` requires `key.service == expected_service`, so a key minted on one service can never verify a forged SAS claiming another service's `sks` (`403 AuthenticationFailed`).
- Reject stored access policies (`si`) on every User Delegation SAS (`403 AuthenticationFailed`), per Microsoft Learn.
- Reject Shared Key, Shared Key Lite, and SAS credentials on `POST /?restype=service&comp=userdelegationkey` (`403 AuthenticationFailed`); reject Bearer tokens when `--oauth off` (`401 InvalidAuthenticationInfo` with `WWW-Authenticate`).

**Exact service StringToSign layouts (verified against Microsoft Learn `2025-07-05` and official Azure Python SDKs).**

- **Queue (`sks=q`, canonicalized resource `/queue/{account}/{queue}`, permissions `r`, `a`, `u`, `p`):**
  15 newline-separated fields: `sp, st, se, canonicalizedResource, skoid, sktid, skt, ske, sks, skv, skdutid, sduoid, sip, spr, sv`.
  Operations allowed match Queue Service SAS (`Get Queue Metadata` `r`, `Peek Messages` `r`, `Put Message` `a`, `Update Message` `u`, `Get Messages` `p`, `Delete Message` `p`). Queue CRUD, list, clear, set metadata, ACL, and service operations remain refused (`403 AuthorizationPermissionMismatch`).
- **Table (`sks=t`, canonicalized resource `/table/{account}/{lowercase_table}`, required `tn`, optional `spk`/`srk`/`epk`/`erk`, permissions `r`, `a`, `u`, `d`):**
  19 newline-separated fields: `sp, st, se, canonicalizedResource, skoid, sktid, skt, ske, sks, skv, skdutid, sduoid, sip, spr, sv, spk, srk, epk, erk`.
  Enforces table name match, `r`/`a`/`u`/`d` entity permissions (including `au` for upserts and `$batch` sub-requests), and UTF-16 `KeyRange` bounds identically to Table Service SAS. Table catalog, ACL, and service operations remain refused. `Get User Delegation Key` returns XML without `DataServiceVersion`.
- **FileREST (`sks=f`, required `sr=s|f`, canonicalized resource `/file/{account}/{share}` or `/file/{account}/{share}/{path}`, optional `rscc`/`rscd`/`rsce`/`rscl`/`rsct`, permissions `r`, `c`, `w`, `d`, `l`):**
  20 newline-separated fields: `sp, st, se, canonicalizedResource, skoid, sktid, skt, ske, sks, skv, skdutid, sduoid, sip, spr, sv, rscc, rscd, rsce, rscl, rsct` (`sr` is required in the query string and absent from the string-to-sign, matching both Learn and `azure-storage-file-share`).
  Works on direct FileREST operations (`sr=s` on directories/files, `sr=f` on the named file) and as a `Copy File` / `Put Range From URL` source URL SAS. `Get User Delegation Key` on FileREST is an OAuth-only service call: it does not require `x-ms-file-request-intent: backup` and is not blocked by `FileOAuthManagementApiRestrictedToSrp`.

**API version availability.**

- Azure introduced Queue, Table, and File `Get User Delegation Key` and User Delegation SAS in API version `2025-07-05`. Azuifer accepts `POST /?restype=service&comp=userdelegationkey` and User Delegation SAS both at the baseline (`2023-11-03`) and at newer versions (such as `2025-07-05`+ with `--skip-api-version-check`) so local workflows work without forcing `--skip-api-version-check`, while user-bound `sduoid`/`skdutid` still requires `sv >= 2025-07-05`.

## Unverified until live Azure recording

No live Azure cassettes have been recorded yet for Queue, Table, or FileREST `Get User Delegation Key` or User Delegation SAS (tracked as pending rows `Q-12`, `T-18`, and `F-40` in [the recording plan](../compatibility/azure-recording-plan.md)). All new entries in `specs/conformance/{queue,table,file}.json` are classified `known-difference`, never `exact`. In particular, the following details remain unverified against live Azure:

- Exact Azure error codes when replaying a mismatched `sks` across Queue/Table/FileREST (implemented as `403 AuthorizationServiceMismatch`), or when `x-ms-version < 2025-07-05` calls `Get User Delegation Key` on Queue/Table/FileREST (accepted locally at `2023-11-03` baseline).
- Whether live Azure Files enforces `x-ms-file-request-intent` on `Get User Delegation Key` (Learn lists no intent header; omitted locally).
- Exact error formatting for `InvalidXmlNodeValue` on Table `Get User Delegation Key` (uses shared Azure XML error format).

## Alternatives and consequences

- **Gating `Get User Delegation Key` strictly on `x-ms-version >= 2025-07-05`** was rejected because Azuifer's default baseline is `2023-11-03` and rejects newer versions unless `--skip-api-version-check` is passed; allowing baseline requests keeps local testing ergonomic while remaining compatible with `2025-07-05`+ SDKs.
- **Per-service key stores** were rejected because one shared `delegation::Keys` table tagged by `SignedService` avoids duplicating key issuance, expiry pruning, and `KeyInfo` XML validation four times while guaranteeing cross-service key isolation.
- **Omitting `sduoid`/`skdutid` user-bound support** on Queue/Table/FileREST was rejected because Learn defines both fields in the `2025-07-05` StringToSign for all three services and `verify_delegated_user` is already implemented once.

## Verification criteria

- Unit tests in `crates/azuifer-core/src/delegation.rs`, `crates/azuifer-core/src/oauth.rs`, `crates/azuifer-queue/src/auth.rs`, `crates/azuifer-table/src/auth.rs`, and `crates/azuifer-files/src/auth.rs` verify all three StringToSign layouts, `SignedService` isolation, `sduoid`/`skdutid` binding, delegator RBAC roles, 7-day key expiry, `si` refusal, and `sks` mismatch rejection.
- End-to-end HTTP tests in `tests/tls_auth_http/delegation_sas.rs` run the built binary with `--oauth basic` and `--oauth jwks` across Queue, Table, and FileREST (including TLS + `spr=https`, `--test-clock` key expiration, Shared Key refusal on `comp=userdelegationkey`, cross-service `sks` replay returning `403 AuthorizationServiceMismatch`, forged `sks` returning `403 AuthenticationFailed`, permission/range/resource refusals, user-bound `sduoid` + Bearer, and FileREST `rsct` response overrides + copy-source SAS).
- Conformance manifests, compatibility docs, and `docs/compatibility/azure-recording-plan.md` pass `scripts/audit-docs.py`, `scripts/audit-azure-recording-plan.py`, and `scripts/audit-wire-discrepancies.py`.
