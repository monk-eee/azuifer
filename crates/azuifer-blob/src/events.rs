//! Opt-in `Microsoft.Storage.BlobCreated` and `Microsoft.Storage.BlobDeleted` notifications
//! (ADR-0090).
//!
//! A write that Azure reports to Event Grid builds a [`Change`] after it commits. [`Events`]
//! turns the change into one Event Grid or CloudEvents 1.0 envelope per schema, filters it per
//! subscription, and queues it for that subscription's webhook. Delivery, retries and dead
//! letters belong to `azuniverse-events`; a background task drains each queue, so a slow or
//! failing receiver never delays or fails the storage request.

use azuifer_core::{clock::Clock, domain::AccountName};
use azuniverse_events::{
    DeadLetterStore, Event, EventPublisher as _, HttpPublisher, PublishOptions,
};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::SystemTime,
};

mod envelope;
#[cfg(test)]
mod tests;

pub(crate) use envelope::{Change, event_url};

/// Most deliveries, the first included, one event may take (`azuniverse-events` allows ten
/// retries).
pub const MAX_DELIVERY_ATTEMPTS: u32 = 11;
/// Events one subscription may have waiting; a newer event is dropped, with a warning, beyond it.
const QUEUE_CAPACITY: usize = 1024;
const DEAD_LETTER_CAPACITY: usize = 1000;

/// The envelope a subscription receives, named as Azure's `eventDeliverySchema` names it.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EventSchema {
    #[default]
    EventGrid,
    CloudEvents,
}

impl EventSchema {
    pub const NAMES: [&'static str; 2] = ["EventGridSchema", "CloudEventSchemaV1_0"];

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "EventGridSchema" => Some(Self::EventGrid),
            "CloudEventSchemaV1_0" => Some(Self::CloudEvents),
            _ => None,
        }
    }
}

/// The Blob Storage event types Azuifer publishes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventType {
    BlobCreated,
    BlobDeleted,
}

impl EventType {
    pub const NAMES: [&'static str; 2] = [
        "Microsoft.Storage.BlobCreated",
        "Microsoft.Storage.BlobDeleted",
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::BlobCreated => Self::NAMES[0],
            Self::BlobDeleted => Self::NAMES[1],
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Self::BlobCreated, Self::BlobDeleted]
            .into_iter()
            .find(|kind| kind.name() == name)
    }
}

/// One webhook and the events it asks for, with Azure's subscription filter semantics.
#[derive(Clone)]
pub struct Subscription {
    /// An `https` URL, or an `http` URL on a numeric loopback address.
    pub endpoint: String,
    pub schema: EventSchema,
    /// Empty means every event type.
    pub included_event_types: Vec<EventType>,
    pub subject_begins_with: Option<String>,
    pub subject_ends_with: Option<String>,
    pub subject_case_sensitive: bool,
    /// The one account whose events the subscription receives; `None` means every account.
    pub account: Option<AccountName>,
}

impl Subscription {
    pub fn new(endpoint: String, schema: EventSchema) -> Self {
        Self {
            endpoint,
            schema,
            included_event_types: Vec::new(),
            subject_begins_with: None,
            subject_ends_with: None,
            subject_case_sensitive: false,
            account: None,
        }
    }

    fn matches(&self, account: &AccountName, event_type: EventType, subject: &str) -> bool {
        let fold = |text: &str| {
            if self.subject_case_sensitive {
                text.to_owned()
            } else {
                text.to_lowercase()
            }
        };
        let subject = fold(subject);
        self.account.as_ref().is_none_or(|only| only == account)
            && (self.included_event_types.is_empty()
                || self.included_event_types.contains(&event_type))
            && self
                .subject_begins_with
                .as_deref()
                .is_none_or(|prefix| subject.starts_with(&fold(prefix)))
            && self
                .subject_ends_with
                .as_deref()
                .is_none_or(|suffix| subject.ends_with(&fold(suffix)))
    }
}

/// Event publishing settings. No subscriptions, the default, publishes nothing.
#[derive(Clone)]
pub struct EventSettings {
    pub subscriptions: Vec<Subscription>,
    /// Where failed deliveries leave their metadata-only records; a fresh temporary
    /// directory when `None`.
    pub dead_letter_directory: Option<PathBuf>,
    /// Deliveries per event, the first included (1 through [`MAX_DELIVERY_ATTEMPTS`]).
    pub max_delivery_attempts: u32,
}

impl Default for EventSettings {
    fn default() -> Self {
        Self {
            subscriptions: Vec::new(),
            dead_letter_directory: None,
            max_delivery_attempts: 1,
        }
    }
}

/// The running publisher that the Blob and Data Lake listeners share.
#[derive(Clone)]
pub struct Events(Arc<Inner>);

struct Inner {
    lanes: Vec<Arc<Lane>>,
    clock: Clock,
    /// The Unix milliseconds the process started at, which keeps sequencers rising across restarts.
    epoch: u64,
    sequence: AtomicU64,
    dead_letters: PathBuf,
    _temporary: Option<tempfile::TempDir>,
}

impl Events {
    /// Opens the dead-letter store and one publisher per subscription. `None` when there are
    /// no subscriptions. Call it on the runtime, which the publishers' timers use.
    pub fn start(settings: EventSettings, clock: Clock) -> anyhow::Result<Option<Self>> {
        use anyhow::Context as _;
        if settings.subscriptions.is_empty() {
            return Ok(None);
        }
        anyhow::ensure!(
            (1..=MAX_DELIVERY_ATTEMPTS).contains(&settings.max_delivery_attempts),
            "event max_delivery_attempts must be between 1 and {MAX_DELIVERY_ATTEMPTS}"
        );
        let (directory, temporary) = match settings.dead_letter_directory {
            Some(directory) => {
                std::fs::create_dir_all(&directory).with_context(|| {
                    format!(
                        "could not create the event dead-letter directory {}",
                        directory.display()
                    )
                })?;
                (std::path::absolute(directory)?, None)
            }
            None => {
                let temporary = tempfile::Builder::new()
                    .prefix("azuifer-event-dead-letters-")
                    .tempdir()
                    .context("could not create a temporary event dead-letter directory")?;
                // The store refuses links, and some systems reach the temporary folder through one.
                (std::fs::canonicalize(temporary.path())?, Some(temporary))
            }
        };
        let store = DeadLetterStore::open(&directory, DEAD_LETTER_CAPACITY).with_context(|| {
            format!(
                "could not open the event dead-letter directory {}",
                directory.display()
            )
        })?;
        let options = PublishOptions {
            retries: settings.max_delivery_attempts - 1,
            ..PublishOptions::default()
        };
        let mut lanes = Vec::new();
        for subscription in settings.subscriptions {
            let publisher = HttpPublisher::new(
                &subscription.endpoint,
                azuniverse_clock::tick::Clock::new_tokio(),
                Arc::new(Wall(clock.clone())),
                options,
                store.clone(),
            )
            .with_context(|| format!("invalid event endpoint {}", subscription.endpoint))?;
            lanes.push(Arc::new(Lane {
                subscription,
                publisher,
                queue: Mutex::default(),
            }));
        }
        let epoch = u64::try_from(clock.now_millis()).unwrap_or_default();
        tracing::info!(
            subscriptions = lanes.len(),
            dead_letters = %directory.display(),
            "blob event publishing is on"
        );
        Ok(Some(Self(Arc::new(Inner {
            lanes,
            clock,
            epoch,
            sequence: AtomicU64::new(0),
            dead_letters: directory,
            _temporary: temporary,
        }))))
    }

    /// The directory holding dead-letter records.
    pub fn dead_letter_directory(&self) -> &std::path::Path {
        &self.0.dead_letters
    }

    /// Queues `change` for every subscription that wants it. Never blocks on delivery.
    pub(crate) fn emit(&self, change: Change) {
        // Azure never reports writes to its log and change feed containers.
        if matches!(
            change.key.container.name.as_str(),
            "$logs" | "$blobchangefeed"
        ) {
            return;
        }
        let subject = change.subject();
        let wanted: Vec<_> = self
            .0
            .lanes
            .iter()
            .filter(|lane| {
                lane.subscription.matches(
                    &change.key.container.account,
                    change.event_type,
                    &subject,
                )
            })
            .collect();
        if wanted.is_empty() {
            return;
        }
        let sequence = self.0.sequence.fetch_add(1, Ordering::Relaxed);
        let stamp = envelope::Stamp {
            id: uuid::Uuid::new_v4().to_string(),
            time: azuniverse_clock::rfc3339_millis(self.0.clock.now_millis()),
            sequencer: format!("{:016x}{sequence:016x}", self.0.epoch),
            batch: uuid::Uuid::new_v4().to_string(),
        };
        let mut built: [Option<Event>; 2] = [None, None];
        for lane in wanted {
            let slot = match lane.subscription.schema {
                EventSchema::EventGrid => 0,
                EventSchema::CloudEvents => 1,
            };
            let event = built[slot]
                .get_or_insert_with(|| change.envelope(lane.subscription.schema, &stamp))
                .clone();
            lane.push(event);
        }
    }
}

/// One subscription's publisher and the events waiting for it, delivered in order.
struct Lane {
    subscription: Subscription,
    publisher: HttpPublisher,
    queue: Mutex<Queue>,
}

#[derive(Default)]
struct Queue {
    events: VecDeque<Event>,
    draining: bool,
}

impl Lane {
    fn push(self: &Arc<Self>, event: Event) {
        let start = {
            let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if queue.events.len() >= QUEUE_CAPACITY {
                tracing::warn!(
                    endpoint = %self.subscription.endpoint,
                    "dropped a blob event: too many are waiting for this endpoint"
                );
                return;
            }
            queue.events.push_back(event);
            !std::mem::replace(&mut queue.draining, true)
        };
        if start {
            let lane = Arc::clone(self);
            drop(azuifer_core::exec::spawn(async move { lane.drain().await }));
        }
    }

    async fn drain(&self) {
        loop {
            let next = {
                let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
                let next = queue.events.pop_front();
                queue.draining = next.is_some();
                next
            };
            let Some(event) = next else { return };
            if let Err(error) = self.publisher.publish(&event).await {
                tracing::warn!(
                    endpoint = %self.subscription.endpoint,
                    %error,
                    "blob event delivery failed"
                );
            }
        }
    }
}

/// Reads the server's clock, `--test-clock` offsets included, for dead-letter timestamps.
struct Wall(Clock);

impl azuniverse_clock::Clock for Wall {
    fn now(&self) -> SystemTime {
        self.0.now()
    }
}
