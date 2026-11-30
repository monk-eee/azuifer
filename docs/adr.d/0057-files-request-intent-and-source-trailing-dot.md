# ADR-0057: Validate `x-ms-file-request-intent` and keep the source trailing-dot header apart from the destination's

- **Status:** Proposed

## Context

Two FileREST request headers were accepted without the rule Azure documents for them.

- **`x-ms-file-request-intent`** sat in the cross-operation header allow-list ([ADR-0040](0040-strict-unknown-headers-across-all-services.md)) and was never read. A bearer-token request without it succeeded, and a request with `bogus` succeeded.
- **`x-ms-source-allow-trailing-dot`** was read together with the destination's `x-ms-allow-trailing-dot`: `local_source` took the source path with `source || destination`. Setting only `x-ms-allow-trailing-dot: true`, which names the destination, made Copy File, Put Range From URL, Rename File and Rename Directory also keep the dots of the source path. The source then resolved to the dotted file instead of the file the dots name when trimmed. The hard-link target path had the same coupling through the same helper.

## Verified

From Microsoft Learn, the request-header tables of every FileREST operation page (Create File, Put Range, Put Range From URL, Copy File, Rename File, List Directories and Files, Create Hard Link and the rest), [Naming and referencing shares, directories, files, and metadata](https://learn.microsoft.com/rest/api/storageservices/naming-and-referencing-shares--directories--files--and-metadata) and [Access Azure file shares by using Microsoft Entra ID with Azure Files OAuth over REST](https://learn.microsoft.com/azure/storage/files/authorize-oauth-rest), and from `FileStorage/stable/2025-01-05/file.json` in `Azure/azure-rest-api-specs`:

- **`x-ms-file-request-intent`**: "Required if `Authorization` header specifies an OAuth token. Acceptable value is `backup`." It is "available for version 2022-11-02 and later" and selects the `readFileBackupSemantics` and `writeFileBackupSemantics` data actions. The OpenAPI parameter is an enum with the single value `backup` (`ShareTokenIntent`) and is not marked required; the requirement comes from the Learn text. OAuth over REST for data operations is "supported only for REST API versions 2022-11-02 and later", and for the service and share operations from 2024-11-04. Azure PowerShell and CLI send it through `-EnableFileBackupRequestIntent` and `--backup-intent`, and the client libraries through a token-intent option (`token_intent="backup"` in Python, `ShareTokenIntent.Backup` in .NET).
- **`x-ms-allow-trailing-dot`** is "if a trailing dot present in request url should be trimmed or not", so it describes the request URL: the destination of a copy, rename or range write. **`x-ms-source-allow-trailing-dot`** is the same for "the source url". It exists on exactly four operations in the OpenAPI document: Copy File (`File_StartCopy`), Put Range From URL, Rename File and Rename Directory. Learn says it "should be specified only if copy source is located on an Azure File Share". Both headers are "ignored if the target [or source] is located on a File Share with NFS protocol enabled, which supports trailing dot by default".
- Create Hard Link documents only `x-ms-allow-trailing-dot`. Its `x-ms-file-target-file` is a path or URL of a file of the same share.

## Live recording (2026-11-29, `2023-11-03` unless stated, Bearer, Entra-only account)

Recording-plan rows F-33 and F-36, with fixtures `files-request-intent.json` and `files-management-apis-need-srp.json`. Each was captured from Azure, then replayed against Azuifer.

- A Bearer request without the header: `400 MissingRequiredHeader`, with `<HeaderName>x-ms-file-request-intent</HeaderName>`. An **empty** value is treated the same way.
- `bogus`, `restore` and `backup,backup`: `400 InvalidHeaderValue` with `HeaderName` and the echoed `HeaderValue`. `Backup` is accepted, so the comparison is case-insensitive.
- At `x-ms-version` 2021-10-04 a Bearer request is `403 AuthenticationFailed` whatever the intent. At 2022-11-02 it works, and without the header it is `400 MissingRequiredHeader`.
- Bearer **service and share management** (List Shares, Get Share Properties, Get File Service Properties) is `409 FileOAuthManagementApiRestrictedToSrp` ("This API does not support bearer tokens. For OAuth, use the Storage Resource Provider APIs instead") at every version before 2024-11-04, and `200` from 2024-11-04. That agrees with Learn, which gives 2024-11-04 as the start of OAuth for the `FileService` and `FileShare` resources. The restriction is checked before the intent. At 2024-11-04 a Get Share Properties without the intent is `200`.
- A rename source given as a bare path is `400 InvalidHeaderValue` naming `x-ms-copy-source`, so Azure parses it as a URL. Azure's Files errors end their message with `RequestId:` and `Time:` lines.

### Trailing dots, leases, permissions and copies (rows F-07, F-08, F-10, F-38)

- **Trailing dots work as this ADR decided.** On a Bearer Copy File, a destination named `d1.` with only `x-ms-allow-trailing-dot: true` does not find the source `dotted.` (`404 ResourceNotFound`), and a destination `d2.` with only `x-ms-source-allow-trailing-dot: true` finds it and creates `d2` without the dot. A name with a trailing dot is found only with the header. Row F-34 (Shared Key, Rename and Put Range From URL, NFS) stays pending; F-38 is the Bearer subset.
- **A copy whose source is missing is `404 ResourceNotFound`**, not `CannotVerifyCopySource`. Azuifer now answers the same for a source on the same instance.
- **A Bearer Put Range From URL needs `x-ms-copy-source-authorization: Bearer <token>`**: without it Azure answers `401 CannotVerifyCopySource`. Azuifer accepts the header (it answered `501 NotImplemented` before) but does not require it; that step is a recorded gap.
- **File lease errors** are `412 LeaseIdMissing` (a write or delete without the lease ID) and `409 LeaseIdMismatchWithLeaseOperation` (a release with the wrong ID). Azuifer used `LeaseIdMissingWithFileOperation` and `LeaseIdMismatchWithFileLeaseOperation`, names that no live response used. The share-lease and mismatch-on-write codes were not recorded and are unchanged.
- **Both `x-ms-file-permission` and `x-ms-file-permission-key`** is `400 BothPermissionAndPermissionKeyHeaderPresent`, not `InvalidHeaderValue`.
- **Lease Share and Get Share Stats** with Bearer are `409 FileOAuthManagementApiRestrictedToSrp` at the baseline, like the other management calls. Azuifer serves them (recorded gaps).

## Decision and scope

- **Intent value.** At 2022-11-02 and later any non-empty value other than `backup` (ASCII case-insensitive) is `400 InvalidHeaderValue`, whatever the credential. Learn does not say whether Azure checks the value for Shared Key and SAS, so that stays unverified (row F-35).
- **Intent requirement.** At 2022-11-02 and later a Bearer request without the header, or with an empty one, is `400 MissingRequiredHeader`, for every FileREST operation. Authentication runs first, so an invalid token is still 401.
- **Both intent errors** name `x-ms-file-request-intent` in `HeaderName`, and the invalid one echoes `HeaderValue`, as Azure does.
- **Before 2022-11-02** a Bearer request is `403 AuthenticationFailed`.
- **Where.** `Headers::check_request_intent` runs once in the Files front door, after authentication and before the per-operation header check. The threshold is the feature `request_intent` in `specs/versions.json` ([ADR-0045](0045-data-driven-api-version-policy.md)), 2022-11-02, and it also starts OAuth.
- **Every Files error** now ends its message with the request ID and time, like Blob, Queue and Table.
- **Rename source.** A bare path is refused as Azure refuses it. Copy File and Put Range From URL still accept a path; only Rename File was recorded.
- **Trailing dots.** `local_source` takes the flag as an argument. Copy File, Put Range From URL, Rename File and Rename Directory pass `x-ms-source-allow-trailing-dot`; the Create Hard Link target passes `x-ms-allow-trailing-dot`, as its path form already did. The destination's flag never reaches a source, and the source's flag never reaches a destination.
- **Tests.** `tests/files_http/header_contracts.rs` runs each of the four operations through six combinations of the two headers and checks which of two files that differ only by a trailing dot is read and which name is written. `tests/tls_auth_http/file_intent.rs` covers the Bearer rules over HTTPS. The live fixtures above replay against Azuifer in `tests/contracts/wire.rs`.

## Known difference: Bearer management at the baseline

Azuifer serves only the `2023-11-03` baseline, where Azure itself refuses Bearer service and share management. If Azuifer refused too, a developer could not create a share with a token at all, and the versions where Azure allows it (2024-11-04 and later) are answered with the baseline unless `--skip-api-version-check` is set. So Azuifer still allows it. Row F-36 records the difference as a gap, and the replay test fails if the gap closes without the plan being updated. Row F-37, pending, holds the 2024-08-04 and 2024-11-04 observations that cannot replay yet.

## Unverified until live Azure Files recording

- **Shared Key and SAS** with the intent header: whether Azure validates the value, and whether an empty value is ignored (row F-35; the target disallows Shared Key).
- **Trailing dots on Rename File, Rename Directory and Put Range From URL, and on NFS** (row F-34, pending; the Copy File subset is recorded as F-38).
- **NFS shares.** Learn says trailing dots are kept on an NFS share without either header. Azuifer parses the path before it knows the share's protocol, so on an NFS share it still trims them unless `x-ms-allow-trailing-dot: true`. That is not changed here.
- **The hard-link target in URL form** takes the destination's flag, the only trailing-dot header Learn documents for the operation.
- **Which header governs a `x-ms-file-rename-source` or `x-ms-copy-source` that names another account's file.** Azuifer applies the source header to every source.
- **Copy File and Put Range From URL with a bare path as the source.** Rename File's refusal of a bare path was recorded; the others share a parser in Azure's error text, but nothing was recorded.

## Alternatives and consequences

- **Require the header for a bearer token only when the operation is a data operation.** Rejected: Learn lists the header with the same sentence on every operation, and the OpenAPI document carries it on 47, so a per-operation rule would be a guess.
- **Check the value only for a bearer token.** Rejected: the enum is `backup` for the parameter, and every client sends only that.
- **Keep the OR and add a source-only check.** Rejected: that is the leak. The two headers describe two different URLs.
- **Consequence:** a client that sends a bearer token to Files without the intent, or an empty one, now fails where it passed, and a Bearer rename whose source is a bare path now fails. The Python client sends it when given `token_intent="backup"`, which `tests/tls_auth_sdk.py` does, and Learn's .NET example sets the matching option; a hand-built client needs the header, as Azure documents. The .NET, Java, JavaScript and Go suites do not use a bearer token with Files, so none exercises it.

## Verification criteria

- With a bearer token and `--oauth basic`, a list, share create, file create and file read without the header, or with an empty one, are `400 MissingRequiredHeader`, with `bogus` or `restore` are `400 InvalidHeaderValue`, and with `backup` succeed and change state; refused requests change nothing; an invalid token is 401; and a request at `2021-10-04` is `403 AuthenticationFailed`.
- With Shared Key, `backup`, `Backup` and an empty value are accepted, other values are `400 InvalidHeaderValue`, and a version before 2022-11-02 ignores the value.
- For Copy File, Put Range From URL, Rename File and Rename Directory, each of the six header combinations reads the source and writes the destination its own header names.
- A Create Hard Link whose `x-ms-file-target-file` is a URL names `tgt.` only with `x-ms-allow-trailing-dot: true` (`tests/files_nfs_http/trailing_dots.rs`).
- `tests/tls_auth_sdk.py` (the Python client with `token_intent="backup"`), `tests/files_sdk.py` and `tests/files_nfs_sdk.py` still pass.
