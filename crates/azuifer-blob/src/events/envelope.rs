//! The Azure Blob Storage event schema: subject, source and `data` of `BlobCreated` and
//! `BlobDeleted`, wrapped in `azuniverse-events` envelopes.

use super::{EventSchema, EventType};
use azuifer_core::domain::BlobKey;
use azuniverse_events::{CloudEvent, CloudEventsVersion, Event, EventGridEvent};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::{Map, Value, json};

/// Characters a blob name keeps encoded in a URL path; `/` separates virtual directories.
const PATH: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}');

/// The subscription that stands in for a local account's Azure Resource Manager scope.
const SUBSCRIPTION: &str = "00000000-0000-0000-0000-000000000000";
const RESOURCE_GROUP: &str = "azuifer";

/// A committed write that Azure reports, with the facts its event carries.
pub(crate) struct Change {
    pub(crate) event_type: EventType,
    /// The REST operation: `PutBlob`, `PutBlockList`, `CopyBlob`, `FlushWithClose` or `DeleteBlob`.
    pub(crate) api: &'static str,
    pub(crate) key: BlobKey,
    /// The blob's URL, built from the listener and the path only, so it never holds a SAS.
    pub(crate) url: String,
    pub(crate) request_id: String,
    pub(crate) client_request_id: Option<String>,
    /// Unquoted, as Azure's events carry it; a deletion has none.
    pub(crate) etag: Option<String>,
    pub(crate) content_type: String,
    /// A deletion has none.
    pub(crate) content_length: Option<u64>,
    pub(crate) blob_type: &'static str,
    /// Where a Data Lake flush ended; only `FlushWithClose` carries it.
    pub(crate) content_offset: Option<u64>,
}

/// The per-event values every envelope of one change shares.
pub(super) struct Stamp {
    pub(super) id: String,
    pub(super) time: String,
    pub(super) sequencer: String,
    pub(super) batch: String,
}

/// The URL Azure reports for a blob: `{endpoint}{container}/{name}`, where `endpoint` ends in `/`.
pub(crate) fn event_url(endpoint: &str, key: &BlobKey) -> String {
    format!(
        "{endpoint}{}/{}",
        key.container.name.as_str(),
        utf8_percent_encode(key.path.as_str(), PATH)
    )
}

impl Change {
    pub(super) fn subject(&self) -> String {
        format!(
            "/blobServices/default/containers/{}/blobs/{}",
            self.key.container.name.as_str(),
            self.key.path.as_str()
        )
    }

    /// The storage account's resource ID, which Azure sends as the topic and CloudEvents source.
    pub(super) fn source(&self) -> String {
        format!(
            "/subscriptions/{SUBSCRIPTION}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.Storage/storageAccounts/{}",
            self.key.container.account.as_str()
        )
    }

    fn data(&self, stamp: &Stamp) -> Value {
        let mut data = Map::new();
        data.insert("api".into(), self.api.into());
        if let Some(id) = &self.client_request_id {
            data.insert("clientRequestId".into(), id.as_str().into());
        }
        data.insert("requestId".into(), self.request_id.as_str().into());
        if let Some(etag) = &self.etag {
            data.insert("eTag".into(), etag.as_str().into());
        }
        data.insert("contentType".into(), self.content_type.as_str().into());
        if let Some(length) = self.content_length {
            data.insert("contentLength".into(), length.into());
        }
        if let Some(offset) = self.content_offset {
            data.insert("contentOffset".into(), offset.into());
        }
        data.insert("blobType".into(), self.blob_type.into());
        data.insert("url".into(), self.url.as_str().into());
        data.insert("sequencer".into(), stamp.sequencer.as_str().into());
        data.insert(
            "storageDiagnostics".into(),
            json!({ "batchId": stamp.batch }),
        );
        Value::Object(data)
    }

    pub(super) fn envelope(&self, schema: EventSchema, stamp: &Stamp) -> Event {
        let data = self.data(stamp);
        match schema {
            EventSchema::EventGrid => Event::EventGrid(EventGridEvent {
                id: stamp.id.clone(),
                event_type: self.event_type.name().into(),
                subject: self.subject(),
                event_time: stamp.time.clone(),
                // Azure versions the data of a hierarchical-namespace write.
                data_version: if self.content_offset.is_some() {
                    "2".into()
                } else {
                    String::new()
                },
                metadata_version: "1".into(),
                data,
            }),
            EventSchema::CloudEvents => Event::CloudEvents(CloudEvent {
                spec_version: CloudEventsVersion::V1,
                id: stamp.id.clone(),
                source: self.source(),
                event_type: self.event_type.name().into(),
                subject: Some(self.subject()),
                time: Some(stamp.time.clone()),
                data_content_type: None,
                data: Some(data),
            }),
        }
    }
}
