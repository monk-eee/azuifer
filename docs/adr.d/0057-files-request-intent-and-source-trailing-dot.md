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

## Decision and scope

- **Intent value.** At 2022-11-02 and later any request whose `x-ms-file-request-intent` is not `backup` (ASCII case-insensitive, like `x-ms-type: file`) is `400 InvalidHeaderValue`, whatever the credential. Learn gives `backup` as the only acceptable value but does not say whether Azure checks it for Shared Key and SAS requests, and the case rule is a guess.
- **Intent requirement.** At 2022-11-02 and later a bearer-token request without the header is `400 MissingRequiredHeader`, for every FileREST operation. Authentication runs first, so an invalid token is still 401. Shared Key and SAS requests need no header.
- **Where.** `Headers::check_request_intent` runs once in the Files front door, after authentication and before the per-operation header check. The version threshold is the feature `request_intent` in `specs/versions.json` ([ADR-0045](0045-data-driven-api-version-policy.md)), 2022-11-02. Before it the header does not exist, so it is neither validated nor required.
- **Trailing dots.** `local_source` takes the flag as an argument. Copy File, Put Range From URL, Rename File and Rename Directory pass `x-ms-source-allow-trailing-dot`; the Create Hard Link target passes `x-ms-allow-trailing-dot`, as its path form already did. The destination's flag never reaches a source, and the source's flag never reaches a destination.
- **Tests.** `tests/files_http/header_contracts.rs` runs each of the four operations through six combinations of the two headers (absent, `false`, `true`, each alone and together) and checks which of two files that differ only by a trailing dot is read and which name is written. `tests/tls_auth_http/file_intent.rs` covers the bearer requirement over HTTPS. The existing bearer FileREST tests send the header.

## Unverified until live Azure Files recording

Recording-plan rows F-33 and F-34 are pending, and none of the affected operations stops being `known-difference`.

- **The status and code** for a missing or invalid intent. Learn gives neither. `400` with `MissingRequiredHeader` and `InvalidHeaderValue` are Azuifer's choice, from the codes it already uses for a missing or malformed header.
- **Whether Azure validates the value for Shared Key and SAS**, and whether it compares the value case-insensitively.
- **Whether a version before 2022-11-02 ignores the header**, and whether OAuth is refused there. Azuifer ignores the header and accepts the token. Service and share operations at versions before 2024-11-04 are accepted with a token, though Learn says OAuth does not cover them there.
- **NFS shares.** Learn says trailing dots are kept on an NFS share without either header. Azuifer parses the path before it knows the share's protocol, so on an NFS share it still trims them unless `x-ms-allow-trailing-dot: true`. That is not changed here.
- **The hard-link target in URL form** takes the destination's flag, the only trailing-dot header Learn documents for the operation.
- **Which header governs a `x-ms-file-rename-source` or `x-ms-copy-source` that names another account's file.** Azuifer applies the source header to every source.

## Alternatives and consequences

- **Require the header for a bearer token only when the operation is a data operation.** Rejected: Learn lists the header with the same sentence on every operation, and the OpenAPI document carries it on 47, so a per-operation rule would be a guess.
- **Check the value only for a bearer token.** Rejected: the enum is `backup` for the parameter, and every client sends only that.
- **Keep the OR and add a source-only check.** Rejected: that is the leak. The two headers describe two different URLs.
- **Consequence:** a client that sends a bearer token to Files without the intent now fails where it passed. The Python client sends it when given `token_intent="backup"`, which `tests/tls_auth_sdk.py` does, and Learn's .NET example sets the matching option; a hand-built client needs the header, as Azure documents. The .NET, Java, JavaScript and Go suites do not use a bearer token with Files, so none exercises it.

## Verification criteria

- With a bearer token and `--oauth basic`, a list, share create, file create and file read without the header are `400 MissingRequiredHeader`, with `bogus`, an empty value or `restore` are `400 InvalidHeaderValue`, and with `backup` succeed and change state; refused requests change nothing; an invalid token is 401; and a request at `2021-10-04` needs no header.
- With Shared Key, `backup` and `Backup` are accepted, other values are `400 InvalidHeaderValue`, and a version before 2022-11-02 ignores the value.
- For Copy File, Put Range From URL, Rename File and Rename Directory, each of the six header combinations reads the source and writes the destination its own header names.
- A Create Hard Link whose `x-ms-file-target-file` is a URL names `tgt.` only with `x-ms-allow-trailing-dot: true` (`tests/files_nfs_http/trailing_dots.rs`).
- `tests/tls_auth_sdk.py` (the Python client with `token_intent="backup"`), `tests/files_sdk.py` and `tests/files_nfs_sdk.py` still pass.
