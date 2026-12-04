# ADR-0045: Keep the API version policy in a data file

- **Status:** Accepted

## Context

[Spec §4](../specs/azuifer.md) says to pin a per-service API baseline in a versioned support manifest, to let known `x-ms-version` values select their behavior, to reject newer unknown versions in strict mode, and to keep version policy in data rather than in handler constants. Before this record the policy was spread over the code:

- `ApiVersion::is_served` accepted any calendar-valid date from `2009-09-19` up to the baseline, so a date Azure never published (`2021-01-01`) was served as if it were real. Blob, Data Lake, Queue and Files used it; Table had its own copy of the rule and did not check the lower bound at all.
- Each service held its baseline separately: Blob and Data Lake from `blob.json`, Queue from `queue.json`, Files from a constant, Table from Blob's.
- Files gated four behaviors on version literals (`2024-11-04`, `2025-01-05`, `2025-05-05`, `2025-07-05`) in three source files.
- Four services stamp their baseline in `x-ms-version`; Table stamps the requested version when it is at or below the baseline. Nothing recorded that this was deliberate.
- A client that skipped the check was logged on each request at `info`, in three places, and not at all for Files and Table.

## Decision and scope

- **One data file, `crates/azuifer-core/specs/versions.json`**, embedded at compile time with `include_str!`, outside `specs/conformance/` because the audits treat every file there as a service operation manifest. It holds:
  - `published`: the versions Microsoft lists in [Previous Azure Storage versions](https://learn.microsoft.com/en-us/rest/api/storageservices/previous-azure-storage-service-versions), from `2009-09-19` to `2027-03-07` (49 entries). Learn also lists `2009-04-14` and `2009-07-17`; Azuifer has served from `2009-09-19` since ADR-0005, and they are left out rather than changed here.
  - `services`: for each of `blob`, `dfs`, `queue`, `table` and `file`, its behavior and conformance `baseline` (all `2023-11-03`), its highest admitted strict request version (`strict_max`, schema 2), and what `x-ms-version` it `reports`. Files also lists the first request version for each gated feature.
- **One module, `crates/azuifer-core/src/versions.rs`,** validates the file once. The published dates must be valid, sorted and unique. Each baseline, strict maximum and feature threshold must be published; the maximum cannot precede the baseline. All five services and the known feature names are required and unknown fields are refused. Config load fails with the reason if it is invalid. A conformance manifest's `api_version` must still equal the service's **baseline**, not its strict maximum.
- **The rule, applied by every service through `Versions::admit`:**
  - At or below the service's `strict_max`, the date must occur in `published`. Thus `2021-01-01` and dates between known releases in the newly admitted range are refused even with `--skip-api-version-check`. Admitted requests use existing operations and their request-version feature gates.
  - Above `strict_max`, strict mode refuses the request, **even if the date already appears on Microsoft's list**. An operator can explicitly allow a well-formed newer date with `--skip-api-version-check` to try a preview client. This is not a switch to enable unsupported operations.
  - A date before `2009-09-19` or that is not a calendar date is refused in both modes.
  - Refusals keep each service's existing answer: `400 InvalidHeaderValue`, and `UnsupportedRestVersion` on Data Lake.
- **Reported version.** `reports` is `baseline` for Blob, Data Lake, Queue and Files, which stamp their baseline, and `requested` for Table, which stamps the requested version when it is at or below the baseline and the baseline otherwise. This records today's behavior; it does not change it. Only Table reads the field to decide the stamp, so loading refuses `requested` for any other service rather than let the data say something the code does not do.
- **One warning.** Only using the explicit fallback above `strict_max` logs a warning, once per service and version, with `service`, `requested_api_version` and `effective_api_version`, never a credential. At most 64 pairs are remembered. A supported GA client does not produce fallback warnings.
- **Feature gates read the manifest.** `versions::feature_enabled` answers "is this request's version at or above the start of this feature". Every Files gate uses it: the permission format on Create and Get Permission, the permission-format header, and the hard-link and symbolic-link operations. No Files request-version gate holds a literal; the signing-string thresholds in `files/auth.rs` belong to SAS versions, which stay out of scope.
- **`azuifer conformance export`** carries the policy: JSON `api_versions` (source, published list, rules, and per service its `baseline`, `strict_max`, `reports` and feature starts) and a Markdown `API versions` section.

### Why the strict maxima differ

The [Azure Storage versioning guide](https://learn.microsoft.com/en-us/rest/api/storageservices/versioning-for-the-azure-storage-services) identifies `2026-10-06` as the GA storage SDK default and `2027-03-07` as a beta version. The actual request header matters more than a package's release date. These are client-default request versions observed in the repository's five-language workflows and in representative calls from the pinned tools, not SAS `sv` values:

| Client | Blob | DFS | Files | Queue | Table |
| --- | --- | --- | --- | --- | --- |
| Python | 2026-10-06 | 2026-10-06 | 2026-10-06 | 2026-10-06 | 2019-02-02 |
| .NET and Java | 2026-10-06 | 2026-10-06 | 2026-10-06 | 2026-10-06 | 2020-12-06 |
| JavaScript | 2026-06-06 and 2026-10-06 | 2026-06-06 and 2026-10-06 | 2026-10-06 | 2026-04-06 | 2019-02-02 |
| Go | 2026-06-06 and **2026-12-06** | 2026-06-06 and **2026-12-06** | 2026-06-06 | 2024-08-04 | 2019-02-02 |
| Azure CLI 2.90.0–2.93.0 (container and filesystem listings) | 2026-04-06 | 2026-04-06 | — | — | — |
| AzCopy 10.34.2 (Blob listing) | 2025-07-05 | — | — | — | — |

Strict mode admits published dates through **2026-12-06 for Blob and DFS**. The stable Go `azblob` v1.8.3 client sends that date. `azdatalake` v1.7.1 also delegates file downloads and property reads to `azblob`: with a path-style endpoint its `GET` and `HEAD` reach the DFS listener with the December version, even though its native DFS requests use June. The strict ceilings are **2026-10-06 for Files and Queue** and **2023-11-03 for Table**, whose clients already fit its baseline. Raising a ceiling requires a published version and client evidence; the running machine's clock or a newly announced preview does not raise it automatically. Weekly automated drift detection and the repeatable ceiling-bump process are defined in [ADR-0079](0079-api-version-drift-watch-and-ceiling-bumps.md) and [Raising API-version ceilings](../compatibility/raising-api-version-ceilings.md).

## Unverified

- **Not recorded against Azure.** What Azure answers for a calendar-valid date it never published is assumed to be the refusal Azuifer already gave for a malformed one. No recording-plan row is added and the conformance states are unchanged.
- **One list for all five services.** Learn publishes a single list and does not say which services accept which version; the Files service, for example, did not exist before the 2014 versions. Each service uses that list up to its own strict maximum. The shared lower bound is unchanged, so Azuifer may accept an early version a particular service never supported.
- **Admission is not wire equivalence.** A passing GA SDK workflow does not establish that every operation introduced by its request version is implemented. Nothing here changes the API version of the live-Azure recordings or promotes a conformance claim.
- **SAS versions are separate.** The `sv` and `api-version` parameters and the signing-string thresholds in `sas.rs`, `blob_sas.rs` and `delegation.rs` describe SAS formats, not request versions, and are not read from this file.

## Alternatives and consequences

- **Put the manifest in `specs/conformance/`.** Rejected: `audit-docs.py` and the recording-plan audit read every file there as a service manifest.
- **A per-service `published` list.** Rejected until there is evidence that the lists differ; one list is what Learn publishes.
- **Use the newest listed version as an automatic ceiling.** Rejected: preview dates can be published before any supported GA client uses them. Conversely, using the recording baseline as the ceiling rejected current clients before their operations or authentication could be checked. The explicit `strict_max` separates those decisions.
- **Make Table stamp the baseline like the others.** Rejected here: it changes a response header with no evidence for the change. The field makes the difference visible so it can be decided separately.
- **Consequence:** an unlisted date in a service's admitted range gets `400`; listing a later preview does not automatically admit it. Storage Explorer was not part of this verification.

## Verification criteria

- Unit tests in `crates/azuifer-core/src/versions/tests.rs` cover the embedded file (valid, sorted, every baseline equal to its conformance manifest), strict and skipping admission for every service, unpublished older dates refused in both modes, the reported version, the bounded warning set, the feature thresholds, and each load-time rejection.
- `tests/runtime/ops_http/versions.rs` drives signed requests on all five services and verifies the response stamp, distinct strict ceilings, refused unknown/preview/malformed dates, opt-in fallback and the Files symlink gate immediately before and at its threshold. The five SDK jobs, Azure CLI matrix and AzCopy job use the default admission policy. Old-release upgrade writers and dedicated preview-fallback tests remain explicit exceptions.
- `tests/runtime/cli_commands/versions.rs` checks the JSON and Markdown export, and `tests/protocol/blob_http.rs` pins an unpublished date as refused.
