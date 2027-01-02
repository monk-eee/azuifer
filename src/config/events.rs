//! Blob event publishing settings (ADR-0090): `--event-webhook`, `--event-schema` and the
//! `[events]` table of `azuifer.toml`. Without a webhook nothing is published.

use crate::error::{Result, ensure};
use azuifer_blob::events::{
    EventSchema, EventSettings, EventType, MAX_DELIVERY_ATTEMPTS, Subscription,
};
use azuifer_core::domain::AccountName;
use serde::Deserialize;
use std::{collections::HashMap, path::PathBuf};

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct FileSettings {
    dead_letter_directory: Option<PathBuf>,
    max_delivery_attempts: Option<u32>,
    subscriptions: Vec<FileSubscription>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileSubscription {
    endpoint: String,
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    included_event_types: Vec<String>,
    #[serde(default)]
    subject_begins_with: Option<String>,
    #[serde(default)]
    subject_ends_with: Option<String>,
    #[serde(default)]
    is_subject_case_sensitive: bool,
    #[serde(default)]
    account: Option<String>,
}

fn schema(name: Option<&str>) -> Result<EventSchema> {
    let Some(name) = name else {
        return Ok(EventSchema::default());
    };
    let schema = EventSchema::parse(name);
    ensure!(
        schema.is_some(),
        "event schema must be one of {}",
        EventSchema::NAMES.join(", ")
    );
    Ok(schema.unwrap_or_default())
}

/// Each `--event-webhook` adds an unfiltered subscription in the `--event-schema` envelope to
/// the file's subscriptions.
pub(super) fn resolve<K>(
    webhooks: Vec<String>,
    cli_schema: Option<&str>,
    file: FileSettings,
    accounts: &HashMap<AccountName, K>,
) -> Result<EventSettings> {
    let cli_schema = schema(cli_schema)?;
    let mut subscriptions: Vec<_> = webhooks
        .into_iter()
        .filter(|endpoint| !endpoint.is_empty())
        .map(|endpoint| Subscription::new(endpoint, cli_schema))
        .collect();
    for entry in file.subscriptions {
        let mut subscription = Subscription::new(entry.endpoint, schema(entry.schema.as_deref())?);
        for name in &entry.included_event_types {
            let kind = EventType::parse(name);
            ensure!(
                kind.is_some(),
                "included_event_types accepts {}",
                EventType::NAMES.join(", ")
            );
            subscription.included_event_types.extend(kind);
        }
        subscription.subject_begins_with = entry.subject_begins_with;
        subscription.subject_ends_with = entry.subject_ends_with;
        subscription.subject_case_sensitive = entry.is_subject_case_sensitive;
        if let Some(name) = entry.account {
            let account = AccountName::parse(&name)
                .map_err(|_| ohno::app_err!("invalid account in an event subscription"))?;
            ensure!(
                accounts.contains_key(&account),
                "event subscription account `{name}` is not configured"
            );
            subscription.account = Some(account);
        }
        subscriptions.push(subscription);
    }
    let max_delivery_attempts = file.max_delivery_attempts.unwrap_or(1);
    ensure!(
        (1..=MAX_DELIVERY_ATTEMPTS).contains(&max_delivery_attempts),
        "events.max_delivery_attempts must be between 1 and {MAX_DELIVERY_ATTEMPTS}"
    );
    Ok(EventSettings {
        subscriptions,
        dead_letter_directory: file.dead_letter_directory,
        max_delivery_attempts,
    })
}
