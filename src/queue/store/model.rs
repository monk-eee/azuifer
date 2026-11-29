//! Randomized comparison of the Queue store with a plain model (specification section 14).
//!
//! Each seed drives random queue and message operations, clock advances and (on disk)
//! restarts, and after every step compares what the store reports with a model that is
//! only a map of queues to message lists. The model lives in whole "units" of virtual time
//! much longer than the real time a test takes to run, so the real clock drifting a few
//! milliseconds never changes an outcome; it only has to match the units.

use super::*;
use crate::{
    prng::Rng,
    queue::model::{Message, PopReceipt},
    runtime_metrics::{Gauges, Probe},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{collections::BTreeMap, time::Duration};

const UNIT: i64 = 100_000;
const ACCOUNTS: [&str; 2] = ["devstoreaccount1", "otheraccount"];
const QUEUES: [&str; 2] = ["qa", "qb"];

type Key = (usize, usize);

#[derive(Clone)]
struct Msg {
    id: String,
    text: String,
    expires_ms: Option<i64>,
    expires: Option<i64>,
    visible_ms: i64,
    visible: i64,
    dequeues: i64,
    inserted: i64,
    receipt: String,
    old_receipts: Vec<String>,
}

#[derive(Clone, Default)]
struct Queue {
    metadata: Metadata,
    messages: Vec<Msg>,
}

struct Target {
    id: String,
    receipt: String,
    hit: Option<usize>,
}

struct Run {
    seed: u64,
    step: usize,
    rng: Rng,
    clock: Clock,
    base: i64,
    now: i64,
    dir: Option<tempfile::TempDir>,
    store: Option<Store>,
    queues: BTreeMap<Key, Queue>,
    removed: Vec<(Key, String, String)>,
    texts: u64,
}

fn account(key: Key) -> AccountName {
    AccountName::parse(ACCOUNTS[key.0]).unwrap()
}

fn name(key: Key) -> String {
    QUEUES[key.1].to_owned()
}

impl Run {
    fn new(seed: u64, disk: bool) -> Self {
        let clock = Clock::new();
        let dir = disk.then(|| tempfile::tempdir().unwrap());
        let store = Store::open(dir.as_ref().map(|d| d.path()), clock.clone()).unwrap();
        Self {
            seed,
            step: 0,
            rng: Rng::seeded(seed),
            base: clock.now_millis(),
            clock,
            now: 0,
            dir,
            store: Some(store),
            queues: BTreeMap::new(),
            removed: Vec::new(),
            texts: 0,
        }
    }

    fn store(&self) -> Store {
        self.store.clone().unwrap()
    }

    fn here(&self) -> String {
        format!("seed {} step {}", self.seed, self.step)
    }

    /// Whether `millis` is the virtual time `units`, give or take the real time that passed.
    fn at(&self, millis: i64, units: i64) -> bool {
        let start = self.base + units * UNIT;
        (start..start + UNIT / 2).contains(&millis)
    }

    fn live(&self, message: &Msg) -> bool {
        message.expires.is_none_or(|expires| expires > self.now)
    }

    fn visible(&self, message: &Msg) -> bool {
        self.live(message) && message.visible <= self.now
    }

    fn key(&mut self) -> Key {
        (self.rng.below(2) as usize, self.rng.below(2) as usize)
    }

    fn text(&mut self) -> String {
        self.texts += 1;
        format!("message {}", self.texts)
    }

    fn forget(&mut self, key: Key, message: &Msg) {
        self.removed
            .push((key, message.id.clone(), message.receipt.clone()));
    }

    async fn run(&mut self) {
        for step in 0..self.steps() {
            self.step = step;
            let key = self.key();
            match self.rng.below(100) {
                0..=5 => self.create(key).await,
                6..=8 => self.delete_queue(key).await,
                9..=11 => self.set_metadata(key).await,
                12..=39 => self.put(key).await,
                40..=57 => self.get(key).await,
                58..=63 => self.peek(key).await,
                64..=75 => self.update(key).await,
                76..=85 => self.delete(key).await,
                86..=88 => self.clear(key).await,
                89..=96 => {
                    let units = self.rng.below(4) as i64 + 1;
                    self.clock
                        .advance(Duration::from_millis((units * UNIT) as u64));
                    self.now += units;
                }
                _ => self.restart(),
            }
            self.verify().await;
        }
    }

    fn steps(&self) -> usize {
        if self.dir.is_some() { 150 } else { 500 }
    }

    fn restart(&mut self) {
        if let Some(dir) = &self.dir {
            self.store = None;
            self.store = Some(Store::open(Some(dir.path()), self.clock.clone()).unwrap());
        }
    }

    async fn create(&mut self, key: Key) {
        let metadata = match self.rng.below(3) {
            0 => Metadata::new(),
            1 => Metadata::from([("a".into(), "b".into())]),
            _ => Metadata::from([("a".into(), "c".into())]),
        };
        let got = self
            .store()
            .create_queue(account(key), name(key), metadata.clone())
            .await;
        let want = match self.queues.get(&key) {
            Some(queue) if queue.metadata == metadata => Ok(Created::Existing),
            Some(_) => Err(QueueError::QueueAlreadyExists),
            None => {
                self.queues.insert(
                    key,
                    Queue {
                        metadata,
                        messages: Vec::new(),
                    },
                );
                Ok(Created::New)
            }
        };
        assert_eq!(got, want, "create, {}", self.here());
    }

    async fn delete_queue(&mut self, key: Key) {
        let got = self.store().delete_queue(account(key), name(key)).await;
        let want = match self.queues.remove(&key) {
            Some(queue) => {
                for message in &queue.messages {
                    self.forget(key, message);
                }
                Ok(())
            }
            None => Err(QueueError::QueueNotFound),
        };
        assert_eq!(got, want, "delete queue, {}", self.here());
    }

    async fn set_metadata(&mut self, key: Key) {
        let metadata = Metadata::from([("set".into(), self.text())]);
        let got = self
            .store()
            .set_metadata(account(key), name(key), metadata.clone())
            .await;
        let want = match self.queues.get_mut(&key) {
            Some(queue) => {
                queue.metadata = metadata;
                Ok(())
            }
            None => Err(QueueError::QueueNotFound),
        };
        assert_eq!(got, want, "set metadata, {}", self.here());
    }

    async fn put(&mut self, key: Key) {
        let ttl = *self
            .rng
            .pick(&[None, Some(1i64), Some(2), Some(5), Some(10)]);
        let longest = ttl.map_or(3, |ttl| ttl.min(3));
        let visibility = self.rng.below(longest as u64) as i64;
        let text = self.text();
        let got = self
            .store()
            .put_message(
                account(key),
                name(key),
                NewMessage {
                    text: text.clone(),
                    visibility_millis: visibility * UNIT,
                    ttl_millis: ttl.map(|ttl| ttl * UNIT),
                },
            )
            .await;
        let here = self.here();
        if !self.queues.contains_key(&key) {
            assert_eq!(got, Err(QueueError::QueueNotFound), "put, {here}");
            return;
        }
        let message = got.unwrap_or_else(|error| panic!("put, {here}: {error:?}"));
        assert!(self.at(message.inserted, self.now), "inserted, {here}");
        assert_eq!(
            message.next_visible,
            message.inserted + visibility * UNIT,
            "{here}"
        );
        assert_eq!(
            message.expires,
            ttl.map(|ttl| message.inserted + ttl * UNIT),
            "{here}"
        );
        assert_eq!((message.dequeue_count, &message.text), (0, &text), "{here}");
        let entry = Msg {
            id: message.id,
            text,
            expires_ms: message.expires,
            expires: ttl.map(|ttl| self.now + ttl),
            visible_ms: message.next_visible,
            visible: self.now + visibility,
            dequeues: 0,
            inserted: message.inserted,
            receipt: message.pop_receipt,
            old_receipts: Vec::new(),
        };
        if let Some(queue) = self.queues.get_mut(&key) {
            queue.messages.push(entry);
        }
    }

    async fn get(&mut self, key: Key) {
        let count = *self.rng.pick(&[1u32, 1, 2, 3, 5, 32]);
        let visibility = self.rng.below(3) as i64 + 1;
        let got = self
            .store()
            .get_messages(account(key), name(key), count, visibility * UNIT)
            .await;
        let here = self.here();
        let Some(queue) = self.queues.get(&key) else {
            assert_eq!(got, Err(QueueError::QueueNotFound), "get, {here}");
            return;
        };
        let due: Vec<usize> = (0..queue.messages.len())
            .filter(|i| self.visible(&queue.messages[*i]))
            .take(count as usize)
            .collect();
        let got = got.unwrap_or_else(|error| panic!("get, {here}: {error:?}"));
        let ids: Vec<_> = due.iter().map(|i| queue.messages[*i].id.clone()).collect();
        assert_eq!(
            got.iter().map(|m| m.id.clone()).collect::<Vec<_>>(),
            ids,
            "get order, {here}"
        );
        let now = self.now;
        for (message, index) in got.into_iter().zip(due) {
            assert!(
                self.at(message.next_visible, now + visibility),
                "get visibility, {here}"
            );
            let stored = &mut self.queues.get_mut(&key).unwrap().messages[index];
            assert_eq!(
                message.dequeue_count,
                stored.dequeues + 1,
                "dequeue count, {here}"
            );
            assert!(
                message.pop_receipt != stored.receipt
                    && !stored.old_receipts.contains(&message.pop_receipt),
                "a fresh receipt, {here}"
            );
            stored
                .old_receipts
                .push(std::mem::replace(&mut stored.receipt, message.pop_receipt));
            stored.dequeues += 1;
            stored.visible_ms = message.next_visible;
            stored.visible = now + visibility;
            assert_eq!(
                (&message.text, message.inserted),
                (&stored.text, stored.inserted),
                "{here}"
            );
        }
    }

    async fn peek(&mut self, key: Key) {
        let count = *self.rng.pick(&[1u32, 2, 5, 32]);
        let got = self
            .store()
            .peek_messages(account(key), name(key), count)
            .await;
        let here = self.here();
        let Some(queue) = self.queues.get(&key) else {
            assert_eq!(got, Err(QueueError::QueueNotFound), "peek, {here}");
            return;
        };
        let want: Vec<Message> = queue
            .messages
            .iter()
            .filter(|m| self.visible(m))
            .take(count as usize)
            .map(|m| self.shown(m))
            .collect();
        assert_eq!(got, Ok(want), "peek, {here}");
    }

    fn shown(&self, message: &Msg) -> Message {
        Message {
            id: message.id.clone(),
            inserted: message.inserted,
            expires: message.expires_ms,
            next_visible: message.visible_ms,
            dequeue_count: message.dequeues,
            pop_receipt: message.receipt.clone(),
            text: message.text.clone(),
        }
    }

    /// A message to update or delete: usually a real one with its current, an old or a made-up
    /// receipt, sometimes one that is gone, sometimes an id the queue never had.
    fn target(&mut self, key: Key) -> Target {
        let bogus = STANDARD.encode(self.rng.next_u64().to_le_bytes());
        if let Some(queue) = self.queues.get(&key)
            && !queue.messages.is_empty()
            && self.rng.below(100) < 70
        {
            let index = self.rng.below(queue.messages.len() as u64) as usize;
            let message = &queue.messages[index];
            let receipt = match self.rng.below(10) {
                0..=5 => message.receipt.clone(),
                6..=8 if !message.old_receipts.is_empty() => message.old_receipts[0].clone(),
                _ => bogus,
            };
            let hit = (self.live(message) && receipt == message.receipt).then_some(index);
            return Target {
                id: message.id.clone(),
                receipt,
                hit,
            };
        }
        let gone: Vec<_> = self.removed.iter().filter(|(k, _, _)| *k == key).collect();
        if !gone.is_empty() && self.rng.below(2) == 0 {
            let (_, id, receipt) = gone[self.rng.below(gone.len() as u64) as usize];
            return Target {
                id: id.clone(),
                receipt: receipt.clone(),
                hit: None,
            };
        }
        Target {
            id: "never-stored".into(),
            receipt: bogus,
            hit: None,
        }
    }

    async fn update(&mut self, key: Key) {
        let target = self.target(key);
        let visibility = *self.rng.pick(&[0i64, 0, 1, 2, 10]);
        let text = (self.rng.below(2) == 0).then(|| self.text());
        let got = self
            .store()
            .update_message(
                account(key),
                name(key),
                target.id.clone(),
                PopReceipt::parse(&target.receipt).unwrap(),
                visibility * UNIT,
                text.clone(),
            )
            .await;
        let here = self.here();
        let Some(index) = target.hit else {
            let want = if self.queues.contains_key(&key) {
                QueueError::MessageNotFound
            } else {
                QueueError::QueueNotFound
            };
            assert_eq!(got, Err(want), "update, {here}");
            return;
        };
        let (receipt, visible_ms) = got.unwrap_or_else(|error| panic!("update, {here}: {error:?}"));
        let now = self.now;
        let stored = &mut self.queues.get_mut(&key).unwrap().messages[index];
        let requested = now + visibility;
        match stored.expires {
            // ADR-0051: a message never becomes visible after the moment it expires.
            Some(expires) if requested >= expires => {
                assert_eq!(
                    Some(visible_ms),
                    stored.expires_ms,
                    "visibility capped at expiry, {here}"
                );
                stored.visible = expires;
            }
            _ => {
                assert!(
                    (self.base + requested * UNIT..self.base + requested * UNIT + UNIT / 2)
                        .contains(&visible_ms),
                    "update visibility, {here}"
                );
                stored.visible = requested;
            }
        }
        assert!(
            receipt != stored.receipt && !stored.old_receipts.contains(&receipt),
            "{here}"
        );
        stored
            .old_receipts
            .push(std::mem::replace(&mut stored.receipt, receipt));
        stored.visible_ms = visible_ms;
        if let Some(text) = text {
            stored.text = text;
        }
    }

    async fn delete(&mut self, key: Key) {
        let target = self.target(key);
        let got = self
            .store()
            .delete_message(
                account(key),
                name(key),
                target.id.clone(),
                PopReceipt::parse(&target.receipt).unwrap(),
            )
            .await;
        let want = match target.hit {
            Some(index) => {
                let message = self.queues.get_mut(&key).unwrap().messages.remove(index);
                self.forget(key, &message);
                Ok(())
            }
            None if self.queues.contains_key(&key) => Err(QueueError::MessageNotFound),
            None => Err(QueueError::QueueNotFound),
        };
        assert_eq!(got, want, "delete message, {}", self.here());
    }

    async fn clear(&mut self, key: Key) {
        let got = self.store().clear_messages(account(key), name(key)).await;
        let want = match self.queues.get_mut(&key) {
            Some(queue) => {
                let messages = std::mem::take(&mut queue.messages);
                for message in &messages {
                    self.forget(key, message);
                }
                Ok(())
            }
            None => Err(QueueError::QueueNotFound),
        };
        assert_eq!(got, want, "clear, {}", self.here());
    }

    /// Everything the store reports about every queue, against the model.
    async fn verify(&self) {
        let here = self.here();
        let store = self.store();
        let mut gauges = Gauges::default();
        store.0.sample(&mut gauges);
        for key in (0..2).flat_map(|a| (0..2).map(move |q| (a, q))) {
            let listed = store.queue_metadata(account(key), name(key)).await;
            let depth = gauges.queue_depth(ACCOUNTS[key.0], QUEUES[key.1]);
            let Some(queue) = self.queues.get(&key) else {
                assert_eq!(listed, Err(QueueError::QueueNotFound), "{here}");
                assert_eq!(depth, None, "no gauge for a missing queue, {here}");
                continue;
            };
            let live = queue.messages.iter().filter(|m| self.live(m)).count();
            assert_eq!(
                listed,
                Ok((queue.metadata.clone(), live as i64)),
                "count, {here}"
            );
            let visible = queue.messages.iter().filter(|m| self.visible(m)).count() as u64;
            assert_eq!(
                depth,
                Some((visible, live as u64 - visible)),
                "gauge, {here}"
            );
        }
        for (index, account_name) in ACCOUNTS.iter().enumerate() {
            let want: Vec<_> = self
                .queues
                .iter()
                .filter(|((a, _), _)| *a == index)
                .map(|((_, q), queue)| (QUEUES[*q].to_owned(), queue.metadata.clone()))
                .collect();
            let listing = QueueListing {
                prefix: String::new(),
                after: String::new(),
                limit: 100,
            };
            let got = store
                .list_queues(AccountName::parse(account_name).unwrap(), listing)
                .await;
            assert_eq!(got, Ok(want), "listing, {here}");
        }
    }
}

#[tokio::test]
async fn random_queue_operations_agree_with_the_model_in_memory() {
    for seed in 0..5 {
        Run::new(seed, false).run().await;
    }
}

#[tokio::test]
async fn random_queue_operations_agree_with_the_model_across_restarts_on_disk() {
    for seed in 100..103 {
        Run::new(seed, true).run().await;
    }
}
