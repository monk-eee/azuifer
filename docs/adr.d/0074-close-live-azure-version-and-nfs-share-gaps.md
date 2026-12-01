# ADR-0074: Retain deleted version roots and report NFS Premium share properties

- **Status:** Accepted

## Context

B-55 records a deleted Blob root still visible immediately after its last
version is permanently removed. ADR-0053 instead derives roots from active
versions, so the final deletion removes the listing entry synchronously.
The recording establishes presence, not Azure's cleanup interval or the
post-purge property's exact values.

F-22 records an NFS share on a Premium FileStorage account at API 2025-07-05.
Its headers and ordered List Shares properties differ from Azuifer's standard
SMB projection. The recording normalizes provisioning numbers and the quota
downgrade time to presence, so it does not establish their exact values.

## Decision and scope

Supersede ADR-0053's synchronous final-version disappearance. Migration V12
adds a metadata-only `deleted_version_roots` table. Permanently removing the
last retained version of an absent current blob copies its listing properties
there in the same transaction. The record is not a readable or restorable
version and does not retain content, blocks, ranges, tags, or memory quota.
Use the existing extended-list projection and XML writer rather than another
Blob response implementation.

Keep the root for 60 seconds on the shared clock, across restarts. Recreating
the current blob clears it; container retention and deletion follow the
existing namespace lifecycle. Expired records are removed by the ordinary
metadata sweep. This bounded local grace period is a deterministic emulator
choice, not a measured Azure cleanup duration. Retention expiry alone and
soft-deleting a version do not create a new listing root.

Within the existing NFS-only FileREST slice, report Premium as a derived share
property, including for previously created data directories. Do not introduce
an account-wide SKU flag or change standard SMB shares. Reject standard-tier
selection on NFS rather than accept a tier the Premium projection cannot
represent.

Project provisioned-v1 metadata from quota: baseline IOPS is
`min(3000 + GiB, 102400)` and bandwidth is
`100 + ceil(0.04 * GiB) + ceil(0.06 * GiB)`, using integer arithmetic.
The legacy ingress/egress values use the corresponding 40/60 MiB/s baseline
components. Paid bursting remains disabled and encryption uses the account
key without denying overrides. Quota downgrades remain immediate locally;
their reported earliest time is the share's last modification, not a modeled
Azure 24-hour restriction. No throughput reservation, billing, premium SMB
account, or performance enforcement is introduced.

These are local provisioning projections, not exact numeric claims from F-22.
The published [provisioned-v1 formulas][provisioning] and
[List Shares contract][list-shares] supplement the recorded response shape.

## Alternatives and consequences

Keeping a history row would retain deleted payloads or introduce a fictitious
content reference. A separate metadata table lets normal content reclamation
continue unchanged. Permanent roots would leak metadata indefinitely; deleting
them synchronously contradicts B-55. The local grace interval remains an
explicit difference whose Azure timing requires another recording.

An account-SKU configuration would broaden every share's contract without
recorded coverage for premium SMB or other SKUs. Deriving this bounded NFS
projection preserves the standard-share implementation and upgrades old NFS
metadata without rewriting stored content. It does not claim support for all
Azure NFS billing models.

## Verification criteria

- Replay all six B-55 exchanges without a mismatch exemption.
- Drive the binary in memory and on disk: purge a final version, verify the
  root's listing-only visibility, restart, recreate, and advance the shared
  clock through cleanup. Permanently removed data must not be readable or
  restorable. Existing history-model tests still verify extent reclamation.
- Replay both F-22 exchanges, including ordered XML leaves, without exemptions.
  Exercise quota-dependent metadata, restart, standard-tier rejection, and
  unchanged SMB behavior with protocol tests.
- Cite WD-009's existing live `x-ms-file-id` presence evidence without claiming
  that an unobserved alternative header was absent.

[provisioning]: https://learn.microsoft.com/azure/storage/files/understanding-billing#provisioned-v1-provisioning-detail
[list-shares]: https://learn.microsoft.com/rest/api/storageservices/list-shares
