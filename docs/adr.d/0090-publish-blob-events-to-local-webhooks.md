# ADR-0090: Publish Blob created and deleted events to local webhooks

- **Status:** Proposed
<!-- Proposed until the implementing change merges, then Accepted. See the status rules in README.md. -->

## Context

Azure Blob Storage reports writes to Event Grid as `Microsoft.Storage.BlobCreated` and `Microsoft.Storage.BlobDeleted` events ([Azure Blob Storage as an Event Grid source](https://learn.microsoft.com/azure/event-grid/event-schema-blob-storage)). Applications subscribe a webhook, an Azure Function or a queue, and react to uploads. A local test of that code needs the same events from the emulator, without an Azure subscription.

[ADR-0083](0083-adopt-azuniverse-foundation-crates.md) Track G placed `azuniverse-events` out of scope until a feature record covered the event schema, subscription configuration, destination and egress policy, dead letters and the spawner. This record is that feature record. There is no local Event Grid broker in the family; Azuifer delivers to the webhook itself.

## Decision and scope

Azuifer publishes Blob events to webhooks that the user configures, through the published `azuniverse-events = "=0.4.0"` crate. It is off by default.

- **Configuration.** `--event-webhook <url>` (repeatable or comma-separated, `AZUIFER_EVENT_WEBHOOK`) adds a subscription to every event, in the envelope `--event-schema` names (`EventGridSchema`, the default, or `CloudEventSchemaV1_0`; `AZUIFER_EVENT_SCHEMA`). The `[events]` table of the TOML file adds `[[events.subscriptions]]` entries with Azure's per-subscription filters: `schema`, `included_event_types`, `subject_begins_with`, `subject_ends_with`, `is_subject_case_sensitive`, and `account` to limit one to a single account. `dead_letter_directory` and `max_delivery_attempts` (1 to 11, default 1) apply to all subscriptions. With no subscription nothing starts.
- **Destinations.** `azuniverse-events` accepts only an `https` URL or an `http` URL on a numeric loopback address, and Azuifer adds no other rule. A webhook is reached only because the user named it.
- **Operations.** BlobCreated: Put Blob of a block, page or append blob, Put Block List, Copy Blob when the copy completes (at once, or when a held copy from [ADR-0068](0068-blob-pending-copy-and-version-level-immutability-flag.md) finishes), and a Data Lake flush with `close=true` on a hierarchical-namespace account (`FlushWithClose`). BlobDeleted: Delete Blob of the current blob, directly or in Submit Batch; a batch item's event carries that item's sub-response `x-ms-request-id`. Put Page, Append Block and Seal publish nothing, because Azure doesn't list them as triggers. A failed request or batch item, a snapshot or version deletion, `x-ms-delete-snapshots: only`, and writes to `$logs` and `$blobchangefeed` publish nothing.
- **Schema.** The `data` carries Azure's fields: `api`, `clientRequestId` (when the client sent one), `requestId`, `eTag` (unquoted, not on deletions), `contentType`, `contentLength` (not on deletions), `contentOffset` (FlushWithClose only, with `dataVersion` `2`), `blobType`, `url`, `sequencer` and `storageDiagnostics.batchId`. The subject is `/blobServices/default/containers/{container}/blobs/{name}`. The CloudEvents `source` is the account's resource ID under the all-zero subscription and resource group `azuifer`. The `url` is built from the listener address and the blob path, so it never carries a SAS or a key.
- **Delivery.** Each subscription has one ordered queue of up to 1024 events; a background task on `azuifer_core::exec` drains it through the crate's `HttpPublisher`. The storage response never waits for or depends on delivery. Retries, back-off and metadata-only dead letters are the crate's. Dead letters go to `dead_letter_directory`, or to a temporary directory removed at exit.
- **Spawner.** The crate writes dead letters through `anyspawn::Spawner::new_tokio`. This record accepts that one use as an exception to [ADR-0082](0082-thread-per-core-arty-execution.md), as `azuifer-core`'s HTTP client already is: the task is short, runs on the same runtime, and only after a delivery failed.

Out of scope: Put Blob From URL, Incremental Copy, Data Lake create, delete and rename (Azure reports them with DFS URLs and other event types), directory events, `BlobTierChanged` and the other Blob event types, held copies restored from a checkpoint, and events not yet delivered when the process stops. The Event Grid envelope from `azuniverse-events 0.4.0` has no `topic` field, so the account's resource ID appears only as the CloudEvents `source`; the [follow-up](#follow-up-the-event-grid-topic) tracks closing that difference. Append blob events are [unverified against Azure](#follow-up-append-blob-events).

## Alternatives and consequences

- **A local Event Grid broker.** Routing and subscriptions would live in another product, but none exists, and a broker would not change what Azuifer must report.
- **Publishing inline.** Simpler, but a slow or failing receiver would slow or fail storage requests.
- **An envelope and publisher of Azuifer's own.** That would repeat `azuniverse-events` and its delivery rules.

Azuifer gains an outbound network path that is off until configured. An event can be lost when its queue is full or the process stops, which Azure's at-least-once delivery does not allow; the log records each drop.

### Follow-up: the Event Grid topic

Azure sets `topic` on every Event Grid schema event to the storage account's resource ID. `azuniverse-events` is gaining an optional `topic` field on `EventGridEvent` in a separate change. When a release with that field is published, a follow-up pull request raises the pin, sets `topic` to the same resource ID as the CloudEvents `source`, asserts it in `tests/protocol/blob_events_http.rs`, and removes this known difference here and in the [Blob compatibility notes](../compatibility/blob.md#blob-events).

### Follow-up: append blob events

Unverified against live Azure. Microsoft Learn names the BlobCreated triggers by operation (`PutBlob`, `PutBlockList`, `CopyBlob` and `FlushWithClose`) and the BlobDeleted trigger as `DeleteBlob`, not by blob type. Its list of `blobType` values names `BlockBlob` and `PageBlob` but doesn't mention append blobs, so it doesn't show that they are excluded. Azuifer therefore follows the operation triggers: Put Blob that creates an append blob and Copy Blob to an append blob publish BlobCreated with `blobType` `AppendBlob`, Delete Blob of an append blob publishes BlobDeleted, and Append Block, which isn't a listed trigger, publishes nothing. Dropping append blob events entirely was the riskier guess, because a consumer watching deletes would miss real ones. A recording against a live account settles this. If Azure differs, a follow-up pull request changes the behavior and the test, and removes this note and the matching known difference in the [Blob compatibility notes](../compatibility/blob.md#blob-events).

## Verification criteria

- `crates/azuifer-blob/src/events/tests.rs`: subject and type filters, case folding and URL encoding.
- `src/config/tests.rs`: no webhook means no subscription, and bad schemas, event types, accounts and attempt counts are refused at start.
- `tests/protocol/blob_events_http.rs`: a loopback receiver checks the exact envelope for create, overwrite, Put Block List, Copy Blob and delete; a SAS request's `url` has no query; filters and CloudEvents; Submit Batch deletes report one event per deleted item with that item's request ID and none for a failed item; Copy Blob of a page blob reports `PageBlob`, and creating, copying and deleting an append blob report `AppendBlob` while Append Block reports nothing; a failing receiver gets every attempt and leaves a dead letter while the write still succeeds; nothing is sent without a webhook; a held copy reports when it completes; and a Data Lake flush reports only with `close=true`.
- `tests/blob_events_sdk.py`: the Azure Storage Blob Python SDK's upload and delete arrive as events, in the `python-sdk` CI job.
