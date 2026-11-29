# ADR-0045: Keep the API version policy in a data file

- **Status:** Proposed

## Context

[Spec §4](../specs/azuifer.md) says to pin a per-service API baseline in a versioned support manifest, to let known `x-ms-version` values select their behavior, to reject newer unknown versions in strict mode, and to keep version policy in data rather than in handler constants. Before this record the policy was spread over the code:

- `ApiVersion::is_served` accepted any calendar-valid date from `2009-09-19` up to the baseline, so a date Azure never published (`2021-01-01`) was served as if it were real. Blob, Data Lake, Queue and Files used it; Table had its own copy of the rule and did not check the lower bound at all.
- Each service held its baseline separately: Blob and Data Lake from `blob.json`, Queue from `queue.json`, Files from a constant, Table from Blob's.
- Files gated four behaviors on version literals (`2024-11-04`, `2025-01-05`, `2025-05-05`, `2025-07-05`) in three source files.
- Four services stamp their baseline in `x-ms-version`; Table stamps the requested version when it is at or below the baseline. Nothing recorded that this was deliberate.
- A client that skipped the check was logged on each request at `info`, in three places, and not at all for Files and Table.

## Decision and scope

- **One data file, `specs/versions.json`**, embedded at compile time with `include_str!`, outside `specs/conformance/` because the audits treat every file there as a service operation manifest. It holds:
  - `published`: the versions Microsoft lists in [Previous Azure Storage versions](https://learn.microsoft.com/en-us/rest/api/storageservices/previous-azure-storage-service-versions), from `2009-09-19` to `2027-03-07` (49 entries). Learn also lists `2009-04-14` and `2009-07-17`; Azuifer has served from `2009-09-19` since ADR-0005, and they are left out rather than changed here.
  - `services`: for each of `blob`, `dfs`, `queue`, `table` and `file`, its `baseline` (all `2023-11-03` today), what `x-ms-version` it `reports`, and for `file` the version each named feature starts at (`binary_permission_create`, `binary_permission_headers`, `nfs_hard_links`, `nfs_symlinks`).
- **One module, `src/versions.rs`,** loads and validates the file once (every date is a calendar date, `published` is sorted and unique, every baseline and feature start is published, all five services are present, a feature name is one the code knows, unknown fields are refused). Config load fails with the reason if it is invalid. A conformance manifest's `api_version` must equal that service's baseline, so the two files cannot drift.
- **The rule, applied by every service through `Versions::admit`:**
  - A version at or below the baseline is served, with the baseline's behavior, only if it is published. `2021-01-01` is refused in strict mode and with `--skip-api-version-check`.
  - A version above the baseline is refused in strict mode, published or not. With `--skip-api-version-check` any well-formed date above the baseline is served with the baseline's behavior, so the nearest supported behavior is the baseline's. Azuifer does not implement newer operations either way.
  - A date before `2009-09-19` or that is not a calendar date is refused in both modes.
  - Refusals keep each service's existing answer: `400 InvalidHeaderValue`, and `UnsupportedRestVersion` on Data Lake.
- **Reported version.** `reports` is `baseline` for Blob, Data Lake, Queue and Files, which stamp their baseline, and `requested` for Table, which stamps the requested version when it is at or below the baseline and the baseline otherwise. This records today's behavior; it does not change it. Only Table reads the field to decide the stamp, so loading refuses `requested` for any other service rather than let the data say something the code does not do.
- **One warning.** Serving a newer version logs one structured warning per service and version, with `service`, `requested_api_version` and `effective_api_version`, never a credential. At most 64 pairs are remembered, so a client that invents versions cannot grow the set or the log. The three per-request `info` lines are removed.
- **Feature gates read the manifest.** `versions::feature_enabled` answers "is this request's version at or above the start of this feature". The Files permission-format header now uses it.
- **`azuifer conformance export`** carries the policy: JSON `api_versions` (source, published list, the three rules, and per service its baseline, `reports` and feature starts) and a Markdown `API versions` section.

## Unverified

- **Not recorded against Azure.** What Azure answers for a calendar-valid date it never published is assumed to be the refusal Azuifer already gave for a malformed one. No recording-plan row is added and the conformance states are unchanged.
- **One list for all five services.** Learn publishes a single list and does not say which services accept which version; the Files service, for example, did not exist before the 2014 versions. Every service therefore accepts the same set. That is unchanged from before for the lower bound, and a version a service never took may still be served.
- **Newer published versions run the baseline.** `2024-02-04` and later are known to be real but behave as `2023-11-03` (except the four Files features), so a client that depends on newer behavior is served wrongly with `--skip-api-version-check`, as before.
- **SAS versions are separate.** The `sv` and `api-version` parameters and the signing-string thresholds in `sas.rs`, `blob_sas.rs` and `delegation.rs` describe SAS formats, not request versions, and are not read from this file.

## Alternatives and consequences

- **Put the manifest in `specs/conformance/`.** Rejected: `audit-docs.py` and the recording-plan audit read every file there as a service manifest.
- **A per-service `published` list.** Rejected until there is evidence that the lists differ; one list is what Learn publishes.
- **Accept every published version above the baseline in strict mode.** Rejected: it would claim support Azuifer does not have, and it would turn the Files version gates on for strict clients. Strict mode stays the mode for testing a client pinned to the baseline.
- **Make Table stamp the baseline like the others.** Rejected here: it changes a response header with no evidence for the change. The field makes the difference visible so it can be decided separately.
- **Three Files version gates still use a literal.** `src/files/ops/shares.rs` (`binary_permission_create`) and `src/files/ops/links.rs` (`nfs_hard_links`, `nfs_symlinks`) still hold their start version as a literal, because ADR-0046's work is changing those files at the same time. A unit test requires each literal to equal the manifest until a follow-up replaces them with `feature_enabled` and deletes the test.
- **Consequence:** a client that sent an unpublished older date, which every service used to serve, now gets `400`. The five SDK suites and the Azure CLI matrix in CI send only published versions. AzCopy and Storage Explorer were not rerun against this change, so a client of theirs that sends an unpublished date is now refused, with or without `--skip-api-version-check`.

## Verification criteria

- Unit tests in `src/versions/tests.rs` cover the embedded file (valid, sorted, every baseline equal to its conformance manifest), strict and skipping admission for every service, unpublished older dates refused in both modes, the reported version, the bounded warning set, the feature thresholds, and each load-time rejection.
- `tests/ops_http/versions.rs` runs the binary and probes all five services: published versions up to the baseline served, unpublished older, newer, pre-2009 and malformed versions refused in strict mode, newer dates served with the baseline reported under `--skip-api-version-check` while unpublished older ones stay refused, and only Table reporting an older requested version.
- `tests/cli_commands/versions.rs` checks the JSON and Markdown export, and `tests/blob_http.rs` pins an unpublished date as refused.
