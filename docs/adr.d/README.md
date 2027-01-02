# Architecture decision records

The [product specification](../specs/azuifer.md) describes the target. An ADR records why a bounded choice was proposed, what alternatives it rules out, and what would prove the implementation follows it.

## Status

A record is **Proposed** until the change that implements it merges, then **Accepted**. A later record that replaces it marks it **Superseded by ADR-NNNN**; a decision that is turned down is **Rejected** or later **Deprecated**. The status says only that the decision was reviewed and its implementation merged. It is not evidence that the behavior holds: each record's verification criteria name the tests and recordings that are, and a record can be Accepted while its criteria still note a live Azure recording as pending. Records are numbered consecutively without gaps. `scripts/audit-docs.py` checks that every record's status matches its row below.

| Record | Status |
| --- | --- |
| [ADR-0001: Record architecture decisions with verification criteria](0001-record-architecture-decisions.md) | Accepted |
| [ADR-0002: Build an independent Rust binary](0002-build-an-independent-rust-binary.md) | Accepted |
| [ADR-0003: Share the Blob and DFS namespace](0003-share-the-blob-and-dfs-namespace.md) | Accepted |
| [ADR-0004: Commit only durable content references](0004-commit-durable-content-references.md) | Accepted |
| [ADR-0005: Publish operation-level conformance](0005-publish-operation-level-conformance.md) | Accepted |
| [ADR-0006: Keep the emulator local by default](0006-default-to-local-only.md) | Accepted |
| [ADR-0007: Make OpenTelemetry export opt-in](0007-opt-in-opentelemetry.md) | Accepted |
| [ADR-0008: Package native and Azure Linux releases](0008-package-native-and-azure-linux-releases.md) | Accepted |
| [ADR-0009: Serve each service on its own listener](0009-serve-each-service-on-its-own-listener.md) | Accepted |
| [ADR-0010: Isolate service state and share only Blob with DFS](0010-isolate-service-state.md) | Accepted |
| [ADR-0011: Compose authentication from shared primitives](0011-compose-authentication-from-shared-primitives.md) | Accepted |
| [ADR-0012: Inject time through one clock](0012-inject-time-through-one-clock.md) | Accepted |
| [ADR-0013: Model queue messages as transactional SQLite state](0013-model-queue-messages-in-sqlite.md) | Accepted |
| [ADR-0014: Evaluate Table queries in Rust over typed entities](0014-evaluate-table-queries-in-rust-over-typed-entities.md) | Accepted |
| [ADR-0015: Map mutable ranges over immutable extents](0015-map-mutable-ranges-over-immutable-extents.md) | Accepted |
| [ADR-0016: Give FileREST its own namespace, leases, and handles](0016-give-filerest-its-own-namespace.md) | Accepted |
| [ADR-0017: Model leases as a clocked state machine](0017-model-leases-as-a-clocked-state-machine.md) | Accepted |
| [ADR-0018: Model snapshots, versions, and copy as immutable references](0018-model-snapshots-versions-and-copy-as-immutable-references.md) | Accepted |
| [ADR-0019: Store account-level Blob features separately from blob content](0019-store-account-level-blob-features-separately.md) | Accepted |
| [ADR-0020: Represent HNS directories and POSIX ACLs on the shared namespace](0020-represent-hns-directories-and-posix-acls.md) | Accepted |
| [ADR-0021: Publish one conformance manifest per service](0021-publish-one-conformance-manifest-per-service.md) | Accepted |
| [ADR-0022: Keep blob lifecycle state beside the content and sweep it lazily on the clock](0022-keep-blob-lifecycle-state-and-sweep-lazily.md) | Accepted |
| [ADR-0023: Serve Blob calls addressed to the `blob` host on the DFS listener](0023-serve-blob-calls-addressed-to-the-blob-host-on-the-dfs-listener.md) | Accepted |
| [ADR-0024: Fetch external copy sources only from allowlisted hosts](0024-fetch-external-copy-sources-only-from-allowlisted-hosts.md) | Accepted |
| [ADR-0025: Serve the static website from the `{account}.web.{domain}` host of the Blob listener](0025-serve-the-static-website-from-the-web-host.md) | Accepted |
| [ADR-0026: Keep deleted shares under a hidden name and restore them by renaming](0026-keep-deleted-shares-under-a-hidden-name.md) | Accepted |
| [ADR-0027: Query Blob Contents with a small SQL subset and an Avro response](0027-query-blob-contents-with-a-small-sql-subset.md) | Accepted |
| [ADR-0028: Address the root container by a single path segment](0028-address-the-root-container-by-a-single-path-segment.md) | Accepted |
| [ADR-0029: Serve NFS file shares: POSIX properties, hard links, and symbolic links](0029-serve-nfs-file-shares-with-posix-properties-and-links.md) | Accepted |
| [ADR-0030: Read Path range checksums and Create Path expiry on the shared object identity](0030-read-path-range-checksums-and-create-path-expiry.md) | Accepted |
| [ADR-0031: Check search rights on the directories of a recursive ACL change](0031-check-search-rights-in-recursive-acl-changes.md) | Accepted |
| [ADR-0032: Check a copy source's SAS and convert binary security descriptors](0032-check-copy-source-sas-and-convert-binary-security-descriptors.md) | Accepted |
| [ADR-0033: Report store state as runtime metrics](0033-report-store-state-as-runtime-metrics.md) | Accepted |
| [ADR-0034: Refuse newer schemas and linked storage in every persistent store](0034-refuse-newer-schemas-and-linked-storage.md) | Accepted |
| [ADR-0035: ADLS Gen2 Set Path Expiry over `PUT ?comp=expiry` and DFS expiry visibility](0035-dfs-set-path-expiry.md) | Accepted |
| [ADR-0036: Verify From-URL source checksums and seal on Copy Blob](0036-blob-source-checksums-and-copy-seal.md) | Accepted |
| [ADR-0037: Check Put Range From URL source checksums and read other accounts' files with their SAS](0037-files-copy-checksums-and-cross-account-sources.md) | Accepted |
| [ADR-0038: Name a compatibility mode that ignores only listed unknown request names](0038-named-compatibility-mode.md) | Accepted |
| [ADR-0039: Per-version and per-snapshot Blob immutability policies and legal holds](0039-blob-version-immutability.md) | Accepted |
| [ADR-0040: Enforce strict unknown-name checks and compatibility mode across all five services](0040-strict-unknown-headers-across-all-services.md) | Accepted |
| [ADR-0041: Apply immutability policies and legal holds when a blob is created](0041-blob-creation-immutability-headers.md) | Accepted |
| [ADR-0042: Opt-in deterministic fault injection on the admin listener](0042-opt-in-admin-fault-injection.md) | Accepted |
| [ADR-0043: Configure hierarchical namespace, versioning and services per account](0043-per-account-toml-configuration.md) | Accepted |
| [ADR-0044: Enforce Blob create-only SAS non-overwrite and DFS Append Data path existence](0044-blob-create-only-sas-and-dfs-append-existence.md) | Accepted |
| [ADR-0045: Keep the API version policy in a data file](0045-data-driven-api-version-policy.md) | Accepted |
| [ADR-0046: Enforce FileREST share-snapshot copy guards and XML 1.0 name encoding](0046-files-snapshot-copy-and-xml-name-encoding.md) | Accepted |
| [ADR-0047: Enforce SAS signed IP ranges (`sip`) across all five storage services](0047-enforce-sas-ip-range-across-all-services.md) | Accepted |
| [ADR-0048: Evaluate CORS the same way on all five services](0048-enforce-cors-across-all-five-services.md) | Accepted |
| [ADR-0049: Table `$batch` 4 MiB payload limit, `Content-ID` handling, and UTF-16 key and string ordering](0049-table-batch-content-id-and-utf16-ordering.md) | Accepted |
| [ADR-0050: Append Data with `flush=true`](0050-dfs-append-flush.md) | Accepted |
| [ADR-0051: Read-only `-secondary` endpoints for Queue and Blob, and Queue `Update Message` visibility cap](0051-secondary-endpoints-and-queue-update-visibility.md) | Accepted |
| [ADR-0052: Blob `Set Blob Tier` on snapshots and versions, and Table secondary-only `Get Table Service Stats`](0052-blob-history-tiers-and-table-secondary-stats.md) | Accepted |
| [ADR-0053: `List Containers` `include=system` and `List Blobs` `include=deletedwithversions`](0053-blob-list-include-system-and-deletedwithversions.md) | Accepted |
| [ADR-0054: Enforce Blob immutability across every mutating DFS operation](0054-enforce-worm-immutability-across-dfs.md) | Accepted |
| [ADR-0055: Blob Permanent Delete (`DELETE ?deletetype=permanent`)](0055-blob-permanent-delete.md) | Accepted |
| [ADR-0056: Extend Query Blob Contents SQL with verified Query Acceleration expressions](0056-query-blob-contents-sql-extensions.md) | Accepted |
| [ADR-0057: Validate `x-ms-file-request-intent` and keep the source trailing-dot header apart from the destination's](0057-files-request-intent-and-source-trailing-dot.md) | Accepted |
| [ADR-0058: Blob snapshot/version SAS scopes (`sr=bs`/`sr=bv`) and User Delegation SAS bindings (`sduoid`/`skdutid`/`srh`/`srq`)](0058-blob-snapshot-version-and-delegation-sas.md) | Accepted |
| [ADR-0059: Refuse Bearer share and service management below 2024-11-04, require a source token for Bearer Put Range From URL, and allocate List Ranges in sectors](0059-filerest-bearer-srp-boundary.md) | Accepted |
| [ADR-0060: Container-level time-based immutability policies and live DFS WORM error codes](0060-container-immutability-policy-and-dfs-worm-codes.md) | Accepted |
| [ADR-0061: Azurite drop-in CLI, environment, and container compatibility](0061-azurite-drop-in-cli-and-env-compatibility.md) | Accepted |
| [ADR-0062: Declarative startup resource seeding in `azuifer.toml`](0062-declarative-startup-resource-seeding.md) | Accepted |
| [ADR-0063: Opt-in live state reset on the admin listener (`POST /_admin/reset`)](0063-opt-in-admin-live-reset.md) | Accepted |
| [ADR-0064: Blob container encryption scopes and customer-provided encryption keys (CPK)](0064-blob-encryption-scopes-and-cpk.md) | Accepted |
| [ADR-0065: `azuifer init` configuration scaffolder](0065-azuifer-init-config-scaffolder.md) | Accepted |
| [ADR-0066: User Delegation SAS for Queue, Table, and FileREST](0066-user-delegation-sas-queue-table-files.md) | Accepted |
| [ADR-0067: ADLS Gen2 / DFS encryption scopes, CPK, and path soft delete (`Undelete Path`)](0067-dfs-soft-delete-and-encryption.md) | Accepted |
| [ADR-0068: Hold Copy Blob pending on the shared clock, and report the version-level immutability flag](0068-blob-pending-copy-and-version-level-immutability-flag.md) | Accepted |
| [ADR-0069: Bolero fuzzing, scoped mutation testing, and deterministic boundary hardening](0069-bolero-fuzzing-and-scoped-mutation-testing.md) | Accepted |
| [ADR-0070: Read-only request inspector at `GET /_admin/requests`](0070-admin-request-inspector.md) | Accepted |
| [ADR-0071: Seed local fixture data without overwriting runtime state](0071-declarative-fixture-seeding.md) | Accepted |
| [ADR-0072: Named local state checkpoints on the admin listener](0072-admin-state-checkpoints.md) | Accepted |
| [ADR-0073: Export a data directory as a seed bundle](0073-exportable-seed-bundles.md) | Accepted |
| [ADR-0074: Retain deleted version roots and report NFS Premium share properties](0074-close-live-azure-version-and-nfs-share-gaps.md) | Accepted |
| [ADR-0075: Selectively adopt Microsoft Oxidizer privacy, clock, and future-test crates](0075-adopt-microsoft-oxidizer-crates.md) | Superseded by ADR-0078 |
| [ADR-0076: Split the binary into a lean six-crate workspace](0076-lean-six-crate-workspace.md) | Accepted |
| [ADR-0077: Build a modular in-process test harness](0077-modular-in-process-test-harness.md) | Accepted |
| [ADR-0078: Migrate Azuifer's runtime, observability, HTTP, and buffer platform to Microsoft Oxidizer](0078-full-oxidizer-platform-migration.md) | Accepted |
| [ADR-0079: Automated SDK/CLI API-version drift watch and ceiling-bump playbook](0079-api-version-drift-watch-and-ceiling-bumps.md) | Accepted |
| [ADR-0080: Concurrent Blob/DFS storage engine and parallel-load benchmarking](0080-concurrent-blob-dfs-storage-engine.md) | Accepted |
| [ADR-0081: crates.io Trusted Publishing and shared `az*` family Homebrew tap (`monk-eee/homebrew-tap`)](0081-crates-io-trusted-publishing-and-homebrew-tap.md) | Accepted |
| [ADR-0082: Run Azuifer thread-per-core on `arty` with opt-in Seismograph runtime telemetry](0082-thread-per-core-arty-execution.md) | Accepted |
| [ADR-0083: Adopt `Azuniverse` foundation crates in phased waves](0083-adopt-azuniverse-foundation-crates.md) | Accepted |
| [ADR-0084: Use Azure's size limits and stream every transfer](0084-use-azure-limits-and-stream-every-transfer.md) | Accepted |
| [ADR-0085: Refuse block uploads over files Data Lake created](0085-refuse-block-uploads-over-data-lake-files.md) | Accepted |
| [ADR-0086: Discard uncommitted blocks after a week](0086-expire-uncommitted-blocks.md) | Accepted |
| [ADR-0087: Check the Host and Origin headers](0087-check-host-and-origin-headers.md) | Accepted |
| [ADR-0088: Accept the real date on signed requests while the test clock is on](0088-accept-the-real-date-with-a-test-clock.md) | Accepted |
| [ADR-0089: Authenticate the admin listener](0089-authenticate-the-admin-listener.md) | Accepted |
| [ADR-0090: Publish Blob created and deleted events to local webhooks](0090-publish-blob-events-to-local-webhooks.md) | Proposed |

## Multi-PR delivery: Tracks & Dependencies

An ADR delivered across multiple PRs must include a **Tracks & Dependencies**
section with a status table naming each track, its PR, explicit prerequisites,
and merge status. For example: Track A — independent; Track B — independent;
Track C — depends on A. Numbered phases describe scope, not an implicit sequential
Phase 1/2/3 order when work can proceed in parallel.

Never merge a track ahead of any declared prerequisite. Verify that every
prerequisite PR has merged before merging its dependent track. If an independent
track merges before an earlier-numbered track, include the exact phrase
**Independent track — no dependency on #NNN** in both its PR description and the
ADR status table, replacing `#NNN` with the earlier track's PR number. Document
deliberate parallelism rather than inferring independence from merge order.

Search the index before drafting a record. If a change needs a new decision, use the [template](template.md), pick the next four-digit number, and add the proposed record to the index. Keep separate decisions in separate records.

Maintainers record acceptance after review; publishing a proposal does not accept it. Acceptance records intent, not proof: link actual tests, fixtures, or results from the implementing change. Keep an accepted rationale in history and link a superseding ADR if the decision changes. This collection does not install a blocking check.
