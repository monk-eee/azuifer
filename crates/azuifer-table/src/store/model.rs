//! Randomized comparison of the Table store with a plain model (specification section 14).
//!
//! Each seed drives random table creation and deletion, single and multi-entity writes
//! (the entity group transaction that `$batch` becomes), point reads, filtered, ranged and
//! paged queries, and (on disk) restarts. After every step the store must agree with a
//! model that is only a sorted map of entities per table. The model sorts keys by their
//! UTF-16 code units itself (as `Vec<u16>`), so the store's ordering is checked against
//! the definition rather than against its own comparison function.

use super::*;
use crate::{
    filter,
    model::{PropertyName, etag},
};
use azuifer_core::prng::Rng;
use std::{
    cmp::Ordering,
    collections::{BTreeMap, btree_map::Entry},
};

const ACCOUNTS: [&str; 2] = ["devstoreaccount1", "otheraccount"];
const TABLES: [&str; 4] = ["Alpha", "alpha", "Beta", "Gamma"];
const PARTITIONS: [&str; 6] = ["p", "q", "\u{1F600}", "\u{E000}", "\u{D7FF}", "x'y"];
const ROWS: [&str; 13] = [
    "",
    "a",
    "b",
    "ab",
    "\u{D7FF}",
    "\u{1F600}",
    "\u{E000}",
    "\u{FFFD}",
    "\u{10000}",
    "A",
    "o'k",
    "a b",
    "50%",
];

type Wire = (Vec<u16>, Vec<u16>);

fn units(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}

fn wire(key: &EntityKey) -> Wire {
    (units(key.partition.as_str()), units(key.row.as_str()))
}

#[derive(Default)]
struct Tbl {
    name: String,
    rows: BTreeMap<Wire, Entity>,
    /// Every timestamp ever issued for a key, so stale ETags can be built from real ones.
    issued: BTreeMap<Wire, Vec<Ticks>>,
}

#[derive(Clone, Copy)]
enum Cond {
    None,
    Any,
    Tag(Ticks),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Action {
    Insert,
    Replace,
    Merge,
    Delete,
}

#[derive(Clone)]
struct Spec {
    action: Action,
    key: EntityKey,
    props: Properties,
    cond: Cond,
}

/// What a filter compares: a key, or one of two properties.
#[derive(Clone, Copy)]
enum Field {
    Partition,
    Row,
    N,
    S,
}

#[derive(Clone)]
enum Lit {
    Text(String),
    Int(i32),
    Long(i64),
}

#[derive(Clone)]
enum Filter {
    Cmp(Field, &'static str, Lit),
    And(Box<Filter>, Box<Filter>),
    Or(Box<Filter>, Box<Filter>),
    Not(Box<Filter>),
}

struct Run {
    seed: u64,
    step: usize,
    rng: Rng,
    dir: Option<tempfile::TempDir>,
    store: Option<Store>,
    tables: BTreeMap<(usize, String), Tbl>,
    now: i64,
}

type Name = (usize, String);

fn account(index: usize) -> AccountName {
    AccountName::parse(ACCOUNTS[index]).unwrap()
}

fn table_name(name: &Name) -> TableName {
    TableName::parse(&name.1).unwrap()
}

fn property(name: &str) -> PropertyName {
    PropertyName::parse(name).unwrap()
}

fn key(partition: &str, row: &str) -> EntityKey {
    EntityKey {
        partition: KeyValue::parse(partition).unwrap(),
        row: KeyValue::parse(row).unwrap(),
    }
}

impl Filter {
    fn render(&self) -> String {
        match self {
            Self::Cmp(field, op, lit) => {
                let name = match field {
                    Field::Partition => "PartitionKey",
                    Field::Row => "RowKey",
                    Field::N => "n",
                    Field::S => "s",
                };
                let lit = match lit {
                    Lit::Text(text) => format!("'{}'", text.replace('\'', "''")),
                    Lit::Int(value) => value.to_string(),
                    Lit::Long(value) => format!("{value}L"),
                };
                format!("{name} {op} {lit}")
            }
            Self::And(a, b) => format!("({}) and ({})", a.render(), b.render()),
            Self::Or(a, b) => format!("({}) or ({})", a.render(), b.render()),
            Self::Not(inner) => format!("not ({})", inner.render()),
        }
    }

    /// Operands must be of the same Edm type. A missing property makes every comparison false,
    /// `ne` included (T-23); a value of another type makes every comparison false except `ne`.
    fn matches(&self, entity: &Entity) -> bool {
        let (field, op, lit) = match self {
            Self::And(a, b) => return a.matches(entity) && b.matches(entity),
            Self::Or(a, b) => return a.matches(entity) || b.matches(entity),
            Self::Not(inner) => return !inner.matches(entity),
            Self::Cmp(field, op, lit) => (field, *op, lit),
        };
        let property = |name: &str| entity.properties.get(name);
        let absent = match field {
            Field::N => property("n").is_none(),
            Field::S => property("s").is_none(),
            _ => false,
        };
        if absent {
            return false;
        }
        let ordering = match (field, lit) {
            (Field::Partition, Lit::Text(text)) => {
                Some(units(entity.key.partition.as_str()).cmp(&units(text)))
            }
            (Field::Row, Lit::Text(text)) => Some(units(entity.key.row.as_str()).cmp(&units(text))),
            (Field::N, Lit::Int(want)) => match property("n") {
                Some(Value::Int32(have)) => Some(have.cmp(want)),
                _ => None,
            },
            (Field::N, Lit::Long(want)) => match property("n") {
                Some(Value::Int64(have)) => Some(have.cmp(want)),
                _ => None,
            },
            (Field::S, Lit::Text(text)) => match property("s") {
                Some(Value::String(have)) => Some(units(have).cmp(&units(text))),
                _ => None,
            },
            _ => None,
        };
        match (ordering, op) {
            (None, "ne") => true,
            (None, _) => false,
            (Some(o), "eq") => o == Ordering::Equal,
            (Some(o), "ne") => o != Ordering::Equal,
            (Some(o), "gt") => o == Ordering::Greater,
            (Some(o), "ge") => o != Ordering::Less,
            (Some(o), "lt") => o == Ordering::Less,
            (Some(o), _) => o != Ordering::Greater,
        }
    }
}

/// A service SAS range: keys from the lower bound through the upper bound, both inclusive.
/// A bound without a row key constrains the partition only.
fn in_range(range: &KeyRange, at: &Wire) -> bool {
    let above = range
        .lower
        .as_ref()
        .is_none_or(|(partition, row)| match row {
            Some(row) => *at >= (units(partition), units(row)),
            None => at.0 >= units(partition),
        });
    let below = range
        .upper
        .as_ref()
        .is_none_or(|(partition, row)| match row {
            Some(row) => *at <= (units(partition), units(row)),
            None => at.0 <= units(partition),
        });
    above && below
}

impl Run {
    fn new(seed: u64, disk: bool) -> Self {
        let dir = disk.then(|| tempfile::tempdir().unwrap());
        let store = Store::open(dir.as_ref().map(|d| d.path())).unwrap();
        Self {
            seed,
            step: 0,
            rng: Rng::seeded(seed),
            dir,
            store: Some(store),
            tables: BTreeMap::new(),
            now: 1_000_000_000_000_000,
        }
    }

    fn store(&self) -> Store {
        self.store.clone().unwrap()
    }

    fn here(&self) -> String {
        format!("seed {} step {}", self.seed, self.step)
    }

    fn steps(&self) -> usize {
        if self.dir.is_some() { 120 } else { 300 }
    }

    fn random_table(&mut self) -> Name {
        (
            self.rng.below(2) as usize,
            self.rng.pick(&TABLES).to_string(),
        )
    }

    fn lookup(&mut self, name: &Name) -> Option<&mut Tbl> {
        self.tables.get_mut(&(name.0, name.1.to_ascii_lowercase()))
    }

    fn random_key(&mut self) -> EntityKey {
        key(self.rng.pick(&PARTITIONS), self.rng.pick(&ROWS))
    }

    async fn run(&mut self) {
        for step in 0..self.steps() {
            self.step = step;
            let table = self.random_table();
            match self.rng.below(100) {
                0..=7 => self.create(table).await,
                8..=10 => self.delete_table(table).await,
                11..=60 => self.write(table).await,
                61..=78 => self.query(table).await,
                79..=84 => self.list_tables().await,
                85..=94 => self.point_read(table).await,
                _ => self.restart(),
            }
            self.verify().await;
        }
    }

    fn restart(&mut self) {
        if let Some(dir) = &self.dir {
            self.store = None;
            self.store = Some(Store::open(Some(dir.path())).unwrap());
            // The store forgets which timestamps it issued, and a restart can come within
            // the same tick as the last write.
            self.now += *self.rng.pick(&[0i64, 0, 1_000_000]);
        }
    }

    async fn create(&mut self, table: Name) {
        let got = self
            .store()
            .create_table(account(table.0), table_name(&table))
            .await;
        let folded = (table.0, table.1.to_ascii_lowercase());
        let name = table.1;
        let want = match self.tables.entry(folded) {
            Entry::Occupied(_) => Err(Kind::TableAlreadyExists),
            Entry::Vacant(slot) => {
                slot.insert(Tbl {
                    name,
                    ..Tbl::default()
                });
                Ok(())
            }
        };
        assert_eq!(got.map_err(|e| e.kind()), want, "create, {}", self.here());
    }

    async fn delete_table(&mut self, table: Name) {
        let got = self
            .store()
            .delete_table(account(table.0), table_name(&table))
            .await;
        let removed = self.tables.remove(&(table.0, table.1.to_ascii_lowercase()));
        let want = removed.map(drop).ok_or(Kind::TableNotFound);
        assert_eq!(
            got.map_err(|e| e.kind()),
            want,
            "delete table, {}",
            self.here()
        );
    }

    fn property_set(&mut self) -> Properties {
        let mut properties = Properties::new();
        if self.rng.below(2) == 0 {
            let value = self.rng.below(4) as i64;
            let number = if self.rng.below(4) == 0 {
                Value::Int64(value)
            } else {
                Value::Int32(value as i32)
            };
            properties.insert(property("n"), number);
        }
        if self.rng.below(2) == 0 {
            let text = self.rng.pick(&ROWS).to_string();
            properties.insert(property("s"), Value::String(text));
        }
        if self.rng.below(3) == 0 {
            let value = match self.rng.below(3) {
                0 => Value::Boolean(self.rng.below(2) == 0),
                1 => Value::Binary(vec![self.rng.below(256) as u8]),
                _ => Value::Double(self.rng.below(5) as f64 / 2.0),
            };
            properties.insert(property("x"), value);
        }
        properties
    }

    /// A random write; its condition is built from the table as it is before the batch.
    fn spec(&mut self, table: &Name, earlier: &[Spec]) -> Spec {
        let key = match earlier.first() {
            Some(first) if self.rng.below(100) < 30 => first.key.clone(),
            _ => self.random_key(),
        };
        let action = *self.rng.pick(&[
            Action::Insert,
            Action::Replace,
            Action::Replace,
            Action::Merge,
            Action::Merge,
            Action::Delete,
            Action::Delete,
        ]);
        let at = wire(&key);
        let (current, old) = match self.lookup(table) {
            Some(tbl) => (
                tbl.rows.get(&at).map(|e| e.timestamp),
                tbl.issued.get(&at).and_then(|all| all.first()).copied(),
            ),
            None => (None, None),
        };
        let made_up = Ticks::new(1).unwrap();
        let cond = match self.rng.below(100) {
            _ if action == Action::Insert => Cond::None,
            0..=29 => Cond::None,
            30..=44 => Cond::Any,
            45..=79 => Cond::Tag(current.or(old).unwrap_or(made_up)),
            _ => Cond::Tag(old.unwrap_or(made_up)),
        };
        Spec {
            action,
            key,
            props: self.property_set(),
            cond,
        }
    }

    fn precondition(&mut self, cond: Cond) -> Precondition {
        match cond {
            Cond::None => Precondition::None,
            Cond::Any => Precondition::Any,
            Cond::Tag(ticks) => {
                let weak = etag(ticks);
                let text = match self.rng.below(3) {
                    0 => weak,
                    1 => weak.trim_start_matches("W/").to_owned(),
                    _ => weak.replace("%3A", ":"),
                };
                Precondition::parse(Some(&text), None).unwrap()
            }
        }
    }

    /// Plays the writes against the committed rows. `Err` is the first failure; `Ok` holds, for
    /// each write, the properties it leaves (`None` for a delete).
    fn simulate(
        rows: &BTreeMap<Wire, Entity>,
        specs: &[Spec],
    ) -> std::result::Result<Vec<Option<Properties>>, (usize, Kind)> {
        // A `None` timestamp marks a row written earlier in this same batch.
        let mut work: BTreeMap<Wire, (Properties, Option<Ticks>)> = rows
            .iter()
            .map(|(at, e)| (at.clone(), (e.properties.clone(), Some(e.timestamp))))
            .collect();
        let mut left = Vec::new();
        for (index, spec) in specs.iter().enumerate() {
            let at = wire(&spec.key);
            let outcome = match (spec.action, work.get(&at).cloned()) {
                (Action::Insert, Some(_)) => return Err((index, Kind::EntityAlreadyExists)),
                (Action::Insert, None) => Some(spec.props.clone()),
                (Action::Replace | Action::Merge, None) if matches!(spec.cond, Cond::None) => {
                    Some(spec.props.clone())
                }
                (_, None) => return Err((index, Kind::ResourceNotFound)),
                (action, Some((current, stamp))) => {
                    let holds = match spec.cond {
                        Cond::None | Cond::Any => true,
                        Cond::Tag(tag) => stamp == Some(tag),
                    };
                    if !holds {
                        return Err((index, Kind::UpdateConditionNotSatisfied));
                    }
                    match action {
                        Action::Delete => None,
                        Action::Merge => {
                            let mut merged = current;
                            merged.extend(spec.props.clone());
                            Some(merged)
                        }
                        _ => Some(spec.props.clone()),
                    }
                }
            };
            match &outcome {
                Some(properties) => work.insert(at, (properties.clone(), None)),
                None => work.remove(&at),
            };
            left.push(outcome);
        }
        Ok(left)
    }

    async fn write(&mut self, table: Name) {
        let count = if self.rng.below(100) < 60 {
            1
        } else {
            self.rng.below(4) as usize + 2
        };
        let mut specs: Vec<Spec> = Vec::new();
        for _ in 0..count {
            let next = self.spec(&table, &specs);
            specs.push(next);
        }
        let mut ops = Vec::new();
        for spec in specs.clone() {
            ops.push(WriteOp {
                condition: self.precondition(spec.cond),
                kind: match spec.action {
                    Action::Insert => WriteKind::Insert,
                    Action::Replace => WriteKind::Replace,
                    Action::Merge => WriteKind::Merge,
                    Action::Delete => WriteKind::Delete,
                },
                key: spec.key,
                properties: spec.props,
            });
        }
        self.now += *self.rng.pick(&[0i64, 0, 1, 7, 5000]);
        let now = Ticks::new(self.now).unwrap();
        let got = self
            .store()
            .apply(account(table.0), table_name(&table), ops, now)
            .await;
        let here = self.here();
        let Some(tbl) = self.lookup(&table) else {
            let failure = got
                .err()
                .unwrap_or_else(|| panic!("a write to a missing table worked, {here}"));
            let seen = (failure.index, failure.error.kind());
            assert_eq!(seen, (0, Kind::TableNotFound), "{here}");
            return;
        };
        match (Self::simulate(&tbl.rows, &specs), got) {
            (Err(want), Err(failure)) => {
                let seen = (failure.index, failure.error.kind());
                assert_eq!(seen, want, "failed batch, {here}");
            }
            (Ok(expected), Ok(written)) => {
                assert_eq!(written.len(), expected.len(), "{here}");
                for ((spec, want), done) in specs.iter().zip(expected).zip(written) {
                    let at = wire(&spec.key);
                    // A changed entity never keeps its ETag; a recreated one has no such duty.
                    let current = tbl.rows.get(&at).map(|e| e.timestamp);
                    assert!(
                        current.is_none_or(|current| done.timestamp > current),
                        "a write gets a newer timestamp than the entity's, {here}"
                    );
                    tbl.issued
                        .entry(at.clone())
                        .or_default()
                        .push(done.timestamp);
                    match (want, done.entity) {
                        (Some(properties), Some(entity)) => {
                            let seen = (&entity.key, &entity.properties);
                            assert_eq!(seen, (&spec.key, &properties), "{here}");
                            assert_eq!(entity.timestamp, done.timestamp, "{here}");
                            tbl.rows.insert(at, entity);
                        }
                        (None, None) => {
                            tbl.rows.remove(&at);
                        }
                        _ => panic!("an entity for a delete, or none for a write, {here}"),
                    }
                }
            }
            (Err(want), Ok(_)) => panic!("expected {want:?}, got success, {here}"),
            (Ok(_), Err(failure)) => {
                let seen = (failure.index, failure.error.kind());
                panic!("unexpected failure {seen:?}, {here}");
            }
        }
    }

    async fn point_read(&mut self, table: Name) {
        let at = self.random_key();
        let got = self
            .store()
            .entity(account(table.0), table_name(&table), at.clone())
            .await;
        let want = match self.lookup(&table) {
            Some(tbl) => tbl
                .rows
                .get(&wire(&at))
                .cloned()
                .ok_or(Kind::ResourceNotFound),
            None => Err(Kind::TableNotFound),
        };
        assert_eq!(
            got.map_err(|e| e.kind()),
            want,
            "point read, {}",
            self.here()
        );
    }

    fn random_filter(&mut self, depth: usize) -> Filter {
        let pick = if depth == 0 { 0 } else { self.rng.below(5) };
        match pick {
            1 => Filter::And(
                Box::new(self.random_filter(depth - 1)),
                Box::new(self.random_filter(depth - 1)),
            ),
            2 => Filter::Or(
                Box::new(self.random_filter(depth - 1)),
                Box::new(self.random_filter(depth - 1)),
            ),
            3 => Filter::Not(Box::new(self.random_filter(depth - 1))),
            _ => {
                let op = *self.rng.pick(&["eq", "ne", "gt", "ge", "lt", "le"]);
                let text = |rng: &mut Rng, from: &[&str]| Lit::Text(rng.pick(from).to_string());
                match self.rng.below(4) {
                    0 => Filter::Cmp(Field::Partition, op, text(&mut self.rng, &PARTITIONS)),
                    1 => Filter::Cmp(Field::Row, op, text(&mut self.rng, &ROWS)),
                    2 if self.rng.below(4) == 0 => {
                        Filter::Cmp(Field::N, op, Lit::Long(self.rng.below(4) as i64))
                    }
                    2 => Filter::Cmp(Field::N, op, Lit::Int(self.rng.below(4) as i32)),
                    _ => Filter::Cmp(Field::S, op, text(&mut self.rng, &ROWS)),
                }
            }
        }
    }

    fn random_range(&mut self) -> Option<KeyRange> {
        if self.rng.below(100) >= 40 {
            return None;
        }
        let bound = |rng: &mut Rng| {
            (rng.below(3) > 0).then(|| {
                let row = (rng.below(2) == 0).then(|| rng.pick(&ROWS).to_string());
                (rng.pick(&PARTITIONS).to_string(), row)
            })
        };
        Some(KeyRange {
            lower: bound(&mut self.rng),
            upper: bound(&mut self.rng),
        })
    }

    async fn query(&mut self, table: Name) {
        let depth = self.rng.below(3) as usize;
        let filter = (self.rng.below(100) < 70).then(|| self.random_filter(depth));
        let range = self.random_range();
        let top = *self.rng.pick(&[1usize, 2, 3, 7, 1000]);
        let store = self.store();
        let here = self.here();
        let mut start: Option<(String, String)> = None;
        let mut pages = Vec::new();
        for _ in 0..1000 {
            let scan = EntityScan {
                filter: filter.as_ref().map(|f| filter::parse(&f.render()).unwrap()),
                top,
                start: start.clone(),
                range: range.clone(),
            };
            let page = store
                .query_entities(account(table.0), table_name(&table), scan)
                .await;
            let page = match page {
                Ok(page) => page,
                Err(error) => {
                    let missing = self.lookup(&table).is_none();
                    assert!(
                        missing && error.kind() == Kind::TableNotFound,
                        "query, {here}"
                    );
                    return;
                }
            };
            start = page.next.clone();
            pages.push(page);
            if start.is_none() {
                break;
            }
        }
        assert!(start.is_none(), "paging never ends, {here}");
        let text = filter.as_ref().map(Filter::render);
        let tbl = self
            .lookup(&table)
            .unwrap_or_else(|| panic!("a query of a missing table worked, {here}"));
        let want: Vec<&Entity> = tbl
            .rows
            .iter()
            .filter(|(at, e)| {
                filter.as_ref().is_none_or(|f| f.matches(e))
                    && range.as_ref().is_none_or(|r| in_range(r, at))
            })
            .map(|(_, e)| e)
            .collect();
        let got: Vec<&Entity> = pages.iter().flat_map(|p| p.entities.iter()).collect();
        assert_eq!(got, want, "query {text:?} {range:?} top {top}, {here}");
        for (index, page) in pages.iter().enumerate() {
            let last = index + 1 == pages.len();
            assert!(
                last || page.entities.len() == top,
                "only the last page is short, {here}"
            );
            if let Some(next) = &page.next {
                let first = pages[index + 1].entities.first();
                let first = first.map(|e| (e.key.partition.as_str(), e.key.row.as_str()));
                assert_eq!(
                    Some((next.0.as_str(), next.1.as_str())),
                    first,
                    "continuation, {here}"
                );
            }
        }
    }

    async fn list_tables(&mut self) {
        let index = self.rng.below(2) as usize;
        let top = *self.rng.pick(&[1usize, 2, 100]);
        let floor = (self.rng.below(2) == 0).then_some("beta");
        let store = self.store();
        let mut names = Vec::new();
        let mut after: Option<String> = None;
        for _ in 0..100 {
            let expr = floor.map(|f| filter::parse(&format!("TableName ge '{f}'")).unwrap());
            let page = store
                .query_tables(account(index), expr, top, after.clone())
                .await
                .unwrap();
            names.extend(page.names.iter().map(|n| n.as_str().to_owned()));
            after = page.next.map(|n| n.as_str().to_owned());
            if after.is_none() {
                break;
            }
        }
        let want: Vec<String> = self
            .tables
            .iter()
            .filter(|((a, _), _)| *a == index)
            .map(|(_, t)| t.name.clone())
            .filter(|name| floor.is_none_or(|f| units(name) >= units(f)))
            .collect();
        assert_eq!(names, want, "list tables, {}", self.here());
    }

    /// Every table and every entity the model holds, as the store reports them.
    async fn verify(&self) {
        let here = self.here();
        let store = self.store();
        for index in 0..2 {
            for name in TABLES {
                let table = TableName::parse(name).unwrap();
                let model = self.tables.get(&(index, name.to_ascii_lowercase()));
                let stored = store.table(account(index), table.clone()).await;
                assert_eq!(
                    stored.map(|n| n.as_str().to_owned()).map_err(|e| e.kind()),
                    model.map(|t| t.name.clone()).ok_or(Kind::TableNotFound),
                    "table {name}, {here}"
                );
                let scan = EntityScan {
                    filter: None,
                    top: 10_000,
                    start: None,
                    range: None,
                };
                let page = store.query_entities(account(index), table, scan).await;
                let Some(model) = model else {
                    let seen = page.map(drop).map_err(|e| e.kind());
                    assert_eq!(seen, Err(Kind::TableNotFound), "{here}");
                    continue;
                };
                let page =
                    page.unwrap_or_else(|e| panic!("scan of {name}, {here}: {:?}", e.kind()));
                let want: Vec<&Entity> = model.rows.values().collect();
                assert_eq!(
                    page.entities.iter().collect::<Vec<_>>(),
                    want,
                    "{name}, {here}"
                );
                assert!(page.next.is_none(), "{here}");
            }
        }
    }
}

#[tokio::test]
async fn random_table_operations_agree_with_the_model_in_memory() {
    for seed in 0..4 {
        Run::new(seed, false).run().await;
    }
}

/// The store forgets the timestamps it issued when it restarts, so an update in the same tick
/// as the last write before the restart must still change the ETag.
#[tokio::test]
async fn an_update_right_after_a_restart_still_changes_the_etag() {
    let dir = tempfile::tempdir().unwrap();
    let name: Name = (0, "Alpha".to_owned());
    let now = Ticks::new(1_000_000_000_000_000).unwrap();
    let write = |kind| WriteOp {
        kind,
        key: key("p", "r"),
        properties: Properties::new(),
        condition: Precondition::Any,
    };
    let store = Store::open(Some(dir.path())).unwrap();
    store
        .create_table(account(0), table_name(&name))
        .await
        .unwrap();
    let first = store
        .apply(
            account(0),
            table_name(&name),
            vec![write(WriteKind::Insert)],
            now,
        )
        .await;
    let first = first.ok().unwrap().remove(0).timestamp;
    drop(store);
    let store = Store::open(Some(dir.path())).unwrap();
    let second = store
        .apply(
            account(0),
            table_name(&name),
            vec![write(WriteKind::Replace)],
            now,
        )
        .await;
    assert!(second.ok().unwrap().remove(0).timestamp > first);
}

#[tokio::test]
async fn random_table_operations_agree_with_the_model_across_restarts_on_disk() {
    for seed in 100..102 {
        Run::new(seed, true).run().await;
    }
}
