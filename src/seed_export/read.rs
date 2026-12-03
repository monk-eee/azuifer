//! What the exporter reads from a running instance, in the order a bundle lists it.

use super::wire::{Client, Service, path};
use crate::error::{Result, bail};
use azuifer_core::xml_tree::Node;
use ohno::IntoAppError as _;
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

/// The limits `azuifer.toml` fixtures have on load (ADR-0071).
const MAX_FILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_FILES: usize = 1024;
const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
/// Peek Messages returns at most this many messages and cannot page.
const PEEK_LIMIT: usize = 32;
const NO_EXPIRY: i64 = -1;

pub(super) type Pairs = BTreeMap<String, String>;

pub(super) struct Blob {
    pub(super) name: String,
    pub(super) content_type: String,
    pub(super) metadata: Pairs,
    pub(super) tags: Pairs,
    pub(super) bytes: Vec<u8>,
}

pub(super) struct Container {
    pub(super) name: String,
    pub(super) public_access: Option<String>,
    pub(super) metadata: Pairs,
    pub(super) blobs: Vec<Blob>,
}

pub(super) struct Message {
    pub(super) content: String,
    pub(super) ttl_seconds: i64,
}

pub(super) struct Queue {
    pub(super) name: String,
    pub(super) metadata: Pairs,
    pub(super) messages: Vec<Message>,
}

pub(super) struct Table {
    pub(super) name: String,
    /// One JSON object per entity, without the generated `Timestamp` and OData bookkeeping.
    pub(super) entities: Vec<String>,
}

pub(super) struct File {
    pub(super) path: String,
    pub(super) content_type: String,
    pub(super) metadata: Pairs,
    pub(super) bytes: Vec<u8>,
}

pub(super) struct Share {
    pub(super) name: String,
    pub(super) quota_gib: Option<u64>,
    pub(super) nfs: bool,
    pub(super) metadata: Pairs,
    pub(super) files: Vec<File>,
}

#[derive(Default)]
pub(super) struct Account {
    pub(super) containers: Vec<Container>,
    pub(super) queues: Vec<Queue>,
    pub(super) tables: Vec<Table>,
    pub(super) shares: Vec<Share>,
}

/// The fixture budget shared by every account, and what was left out and why.
pub(super) struct Budget {
    files: usize,
    bytes: usize,
    pub(super) skipped: Vec<String>,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            files: MAX_FILES,
            bytes: MAX_TOTAL_BYTES,
            skipped: Vec::new(),
        }
    }
}

impl Budget {
    /// Takes one payload of `length` bytes out of the budget, or records why it is skipped.
    fn admit(&mut self, what: &str, length: usize) -> bool {
        let refusal = if length > MAX_FILE_BYTES {
            Some("larger than 4 MiB")
        } else if self.files == 0 {
            Some("more than 1,024 payload files")
        } else if length > self.bytes {
            Some("beyond the 16 MiB payload total")
        } else {
            None
        };
        match refusal {
            Some(reason) => {
                self.skipped.push(format!("{what}: {reason}"));
                false
            }
            None => {
                self.files -= 1;
                self.bytes -= length;
                true
            }
        }
    }
}

fn pairs(node: &Node, name: &str) -> Pairs {
    node.child(name)
        .map(|group| {
            group
                .children
                .iter()
                .map(|pair| (pair.name.clone(), pair.text.clone()))
                .collect()
        })
        .unwrap_or_default()
}

fn text(node: &Node, name: &str) -> String {
    node.text_of(name).unwrap_or_default().to_owned()
}

fn items<'a>(pages: &'a [Node], group: &'a str, item: &'a str) -> impl Iterator<Item = &'a Node> {
    pages
        .iter()
        .filter_map(move |page| page.child(group))
        .flat_map(move |group| group.named(item))
}

pub(super) async fn containers(
    client: &Client,
    account: &str,
    budget: &mut Budget,
) -> Result<Vec<Container>> {
    let listing = [("comp", "list"), ("include", "metadata")];
    let pages = client
        .xml_pages(Service::Blob, account, "", &listing)
        .await?;
    let mut out = Vec::new();
    for entry in items(&pages, "Containers", "Container") {
        let name = text(entry, "Name");
        let public_access = entry
            .child("Properties")
            .and_then(|props| props.text_of("PublicAccess"))
            .map(str::to_owned);
        let blobs = blobs(client, account, &name, budget).await?;
        out.push(Container {
            metadata: pairs(entry, "Metadata"),
            name,
            public_access,
            blobs,
        });
    }
    Ok(out)
}

async fn blobs(
    client: &Client,
    account: &str,
    container: &str,
    budget: &mut Budget,
) -> Result<Vec<Blob>> {
    let query = [
        ("restype", "container"),
        ("comp", "list"),
        ("include", "metadata,tags"),
    ];
    let pages = client
        .xml_pages(Service::Blob, account, &path(&[container]), &query)
        .await?;
    let mut out = Vec::new();
    for entry in items(&pages, "Blobs", "Blob") {
        let name = text(entry, "Name");
        let what = format!("blob {account}/{container}/{name}");
        let empty = Node::default();
        let props = entry.child("Properties").unwrap_or(&empty);
        let metadata = pairs(entry, "Metadata");
        if metadata.get("hdi_isfolder").is_some_and(|v| v == "true") {
            continue;
        }
        if text(props, "BlobType") != "BlockBlob" {
            budget.skipped.push(format!("{what}: not a block blob"));
            continue;
        }
        if props.text_of("CustomerProvidedKeySha256").is_some() {
            budget
                .skipped
                .push(format!("{what}: encrypted with a customer-provided key"));
            continue;
        }
        let length: usize = text(props, "Content-Length").parse().unwrap_or(usize::MAX);
        if !budget.admit(&what, length) {
            continue;
        }
        let (bytes, _) = client
            .bytes(Service::Blob, account, &path(&[container, &name]), &[])
            .await?;
        let tags = entry
            .child("Tags")
            .and_then(|tags| tags.child("TagSet"))
            .map(|set| {
                set.named("Tag")
                    .map(|tag| (text(tag, "Key"), text(tag, "Value")))
                    .collect()
            })
            .unwrap_or_default();
        out.push(Blob {
            content_type: text(props, "Content-Type"),
            name,
            metadata,
            tags,
            bytes,
        });
    }
    Ok(out)
}

/// Remaining time to live as a fixture's `ttl_seconds`: positive and within 32 bits, or `-1`.
fn ttl_seconds(expires: &str, now: SystemTime) -> Result<i64> {
    let expires = httpdate::parse_http_date(expires).into_app_err("an invalid ExpirationTime")?;
    let left = expires.duration_since(now).unwrap_or(Duration::ZERO);
    Ok(match i64::try_from(left.as_secs()) {
        Ok(secs) if secs <= i64::from(i32::MAX) => secs.max(1),
        _ => NO_EXPIRY,
    })
}

pub(super) async fn queues(
    client: &Client,
    account: &str,
    budget: &mut Budget,
) -> Result<Vec<Queue>> {
    let listing = [("comp", "list"), ("include", "metadata")];
    let pages = client
        .xml_pages(Service::Queue, account, "", &listing)
        .await?;
    let mut out = Vec::new();
    for entry in items(&pages, "Queues", "Queue") {
        let name = text(entry, "Name");
        let query = [("peekonly", "true"), ("numofmessages", "32")];
        let page = client
            .xml(Service::Queue, account, &path(&[&name, "messages"]), &query)
            .await?;
        let now = SystemTime::now();
        let mut messages = Vec::new();
        for message in page.named("QueueMessage") {
            messages.push(Message {
                content: text(message, "MessageText"),
                ttl_seconds: ttl_seconds(&text(message, "ExpirationTime"), now)?,
            });
        }
        if messages.len() >= PEEK_LIMIT {
            budget.skipped.push(format!(
                "queue {account}/{name}: only the first {PEEK_LIMIT} visible messages were read"
            ));
        }
        out.push(Queue {
            metadata: pairs(entry, "Metadata"),
            name,
            messages,
        });
    }
    Ok(out)
}

async fn json(response: azuifer_core::http_client::HttpResponse) -> Result<serde_json::Value> {
    let body = response
        .into_body()
        .into_bytes()
        .await
        .into_app_err("could not read a body")?;
    serde_json::from_slice(&body.to_vec()).into_app_err("a body is not JSON")
}

fn is_bookkeeping(key: &str) -> bool {
    key.starts_with("odata.") || key == "Timestamp" || key == "Timestamp@odata.type"
}

pub(super) async fn tables(client: &Client, account: &str) -> Result<Vec<Table>> {
    const NO_METADATA: &str = "application/json;odata=nometadata";
    const FULL_METADATA: &str = "application/json;odata=fullmetadata";
    let mut names = Vec::new();
    let mut next = String::new();
    loop {
        let mut query = Vec::new();
        if !next.is_empty() {
            query.push(("NextTableName", next.as_str()));
        }
        let response = client
            .get(Service::Table, account, "Tables", &query, Some(NO_METADATA))
            .await?;
        let token = response
            .headers()
            .get("x-ms-continuation-NextTableName")
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = json(response).await.into_app_err("invalid table list")?;
        for table in body["value"].as_array().into_iter().flatten() {
            if let Some(name) = table["TableName"].as_str() {
                names.push(name.to_owned());
            }
        }
        match token {
            Some(token) => next = token,
            None => break,
        }
    }
    let mut out = Vec::new();
    for name in names {
        let resource = format!("{}()", path(&[&name]));
        let mut entities = Vec::new();
        let (mut partition, mut row) = (String::new(), String::new());
        loop {
            let mut query = Vec::new();
            if !partition.is_empty() || !row.is_empty() {
                query.push(("NextPartitionKey", partition.as_str()));
                query.push(("NextRowKey", row.as_str()));
            }
            let response = client
                .get(
                    Service::Table,
                    account,
                    &resource,
                    &query,
                    Some(FULL_METADATA),
                )
                .await?;
            let header = |name: &str| {
                response
                    .headers()
                    .get(name)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned)
            };
            let token = header("x-ms-continuation-NextPartitionKey").zip(Some(
                header("x-ms-continuation-NextRowKey").unwrap_or_default(),
            ));
            let body = json(response).await.into_app_err("invalid entity page")?;
            for entity in body["value"].as_array().into_iter().flatten() {
                let Some(map) = entity.as_object() else {
                    bail!("table {account}/{name} returned a non-object entity");
                };
                let kept: serde_json::Map<_, _> = map
                    .iter()
                    .filter(|(key, _)| !is_bookkeeping(key))
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect();
                entities.push(serde_json::Value::Object(kept).to_string());
            }
            match token {
                Some((next_partition, next_row)) => (partition, row) = (next_partition, next_row),
                None => break,
            }
        }
        out.push(Table { name, entities });
    }
    Ok(out)
}

pub(super) async fn shares(
    client: &Client,
    account: &str,
    budget: &mut Budget,
) -> Result<Vec<Share>> {
    let listing = [("comp", "list"), ("include", "metadata")];
    let pages = client
        .xml_pages(Service::File, account, "", &listing)
        .await?;
    let mut out = Vec::new();
    for entry in items(&pages, "Shares", "Share") {
        let name = text(entry, "Name");
        let empty = Node::default();
        let props = entry.child("Properties").unwrap_or(&empty);
        let nfs = text(props, "EnabledProtocols") == "NFS";
        let mut files = Vec::new();
        if nfs {
            budget.skipped.push(format!(
                "share {account}/{name}: NFS files are not exported"
            ));
        } else {
            files = share_files(client, account, &name, budget).await?;
        }
        out.push(Share {
            quota_gib: text(props, "Quota").parse().ok().filter(|quota| *quota > 0),
            metadata: pairs(entry, "Metadata"),
            name,
            nfs,
            files,
        });
    }
    Ok(out)
}

async fn share_files(
    client: &Client,
    account: &str,
    share: &str,
    budget: &mut Budget,
) -> Result<Vec<File>> {
    let mut found: Vec<(String, usize)> = Vec::new();
    let mut directories = vec![String::new()];
    while let Some(directory) = directories.pop() {
        let mut segments = vec![share];
        segments.extend(directory.split('/').filter(|part| !part.is_empty()));
        let query = [("restype", "directory"), ("comp", "list")];
        let pages = client
            .xml_pages(Service::File, account, &path(&segments), &query)
            .await?;
        for page in &pages {
            let Some(entries) = page.child("Entries") else {
                continue;
            };
            let join = |name: String| {
                if directory.is_empty() {
                    name
                } else {
                    format!("{directory}/{name}")
                }
            };
            for entry in entries.named("Directory") {
                directories.push(join(text(entry, "Name")));
            }
            for entry in entries.named("File") {
                let length = entry
                    .child("Properties")
                    .map_or_else(String::new, |props| text(props, "Content-Length"));
                found.push((
                    join(text(entry, "Name")),
                    length.parse().unwrap_or(usize::MAX),
                ));
            }
        }
    }
    found.sort();
    let mut out = Vec::new();
    for (file, length) in found {
        if !budget.admit(&format!("file {account}/{share}/{file}"), length) {
            continue;
        }
        let mut segments = vec![share];
        segments.extend(file.split('/'));
        let (bytes, headers) = client
            .bytes(Service::File, account, &path(&segments), &[])
            .await?;
        let metadata = headers
            .iter()
            .filter_map(|(name, value)| {
                let key = name.as_str().strip_prefix("x-ms-meta-")?;
                Some((key.to_owned(), value.to_str().ok()?.to_owned()))
            })
            .collect();
        out.push(File {
            content_type: headers
                .get("content-type")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_owned(),
            path: file,
            metadata,
            bytes,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod scripted;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_expiry_becomes_the_remaining_whole_seconds_or_no_expiry() {
        let now = httpdate::parse_http_date("Tue, 01 Dec 2026 00:00:00 GMT").unwrap();
        let at = |expires| ttl_seconds(expires, now).unwrap();
        assert_eq!(at("Tue, 01 Dec 2026 01:00:00 GMT"), 3600);
        assert_eq!(at("Mon, 30 Nov 2026 00:00:00 GMT"), 1);
        assert_eq!(at("Fri, 31 Dec 9999 23:59:59 GMT"), -1);
        assert!(ttl_seconds("tomorrow", now).is_err());
    }

    #[test]
    fn the_budget_refuses_the_fixture_limits_and_says_why() {
        let mut budget = Budget::default();
        assert!(!budget.admit("big", MAX_FILE_BYTES + 1));
        for _ in 0..MAX_TOTAL_BYTES / MAX_FILE_BYTES {
            assert!(budget.admit("chunk", MAX_FILE_BYTES));
        }
        assert!(!budget.admit("over", 1));
        let mut full = Budget {
            files: 0,
            ..Budget::default()
        };
        assert!(!full.admit("late", 1));
        assert!(budget.skipped[0].contains("larger than 4 MiB"));
        assert!(budget.skipped[1].contains("16 MiB"));
        assert!(full.skipped[0].contains("1,024"));
    }

    #[test]
    fn every_admitted_fixture_uses_up_one_payload_file() {
        let mut budget = Budget {
            files: 2,
            ..Budget::default()
        };
        assert!(budget.admit("one", 1));
        assert!(budget.admit("two", 1));
        assert!(!budget.admit("three", 1));
        assert!(budget.skipped[0].contains("1,024"));
    }

    #[test]
    fn admitted_fixtures_spend_the_file_and_byte_budget_exactly() {
        let mut budget = Budget::default();
        assert!(budget.admit("one", 100));
        for _ in 0..3 {
            assert!(budget.admit("chunk", MAX_FILE_BYTES));
        }
        assert!(budget.admit("rest", MAX_TOTAL_BYTES - 3 * MAX_FILE_BYTES - 100));
        assert!(!budget.admit("three", 1));
    }

    #[test]
    fn only_the_generated_entity_properties_are_dropped() {
        for key in [
            "odata.type",
            "odata.etag",
            "Timestamp",
            "Timestamp@odata.type",
        ] {
            assert!(is_bookkeeping(key), "{key}");
        }
        for key in ["PartitionKey", "Units@odata.type", "Data"] {
            assert!(!is_bookkeeping(key), "{key}");
        }
    }
}
