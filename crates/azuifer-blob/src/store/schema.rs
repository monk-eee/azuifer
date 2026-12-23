//! Metadata schema and its forward-only migrations.
//!
//! The first release created `BASE`. Each later release raises `PRAGMA user_version`
//! after adding columns with defaults, so an existing data directory keeps opening.

use azuifer_core::sqlite::{self, Migration, Schema};
use rusqlite::Connection;

const BASE: &str = "
CREATE TABLE IF NOT EXISTS containers (
    account TEXT NOT NULL, name TEXT NOT NULL, id BLOB NOT NULL, modified INTEGER NOT NULL,
    PRIMARY KEY (account, name)
) STRICT;
CREATE TABLE IF NOT EXISTS blobs (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    id BLOB NOT NULL UNIQUE, modified INTEGER NOT NULL, length INTEGER NOT NULL,
    content_type TEXT NOT NULL, md5 TEXT NOT NULL, metadata TEXT NOT NULL, bytes BLOB,
    PRIMARY KEY (account, container, name),
    FOREIGN KEY (account, container) REFERENCES containers (account, name) ON DELETE CASCADE
) STRICT;
CREATE TABLE IF NOT EXISTS staged_blocks (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    block_id TEXT NOT NULL, width INTEGER NOT NULL,
    id BLOB NOT NULL UNIQUE, length INTEGER NOT NULL, bytes BLOB,
    PRIMARY KEY (account, container, name, block_id),
    FOREIGN KEY (account, container) REFERENCES containers (account, name) ON DELETE CASCADE
) STRICT;
CREATE TABLE IF NOT EXISTS committed_blocks (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    position INTEGER NOT NULL, block_id TEXT NOT NULL, offset INTEGER NOT NULL, length INTEGER NOT NULL,
    PRIMARY KEY (account, container, name, position),
    FOREIGN KEY (account, container, name) REFERENCES blobs (account, container, name) ON DELETE CASCADE
) STRICT;";

/// Version 1: Blob properties, leases, container metadata and ACLs, copy state,
/// access tiers, and the per-account service settings row (ADR-0017, ADR-0019).
/// Lease columns hold the id, kind (0 none, 1 leased, 2 breaking), duration in
/// seconds (-1 infinite), and the expiry or break deadline in Unix milliseconds.
const V1: &str = "
ALTER TABLE containers ADD COLUMN etag BLOB;
ALTER TABLE containers ADD COLUMN metadata TEXT NOT NULL DEFAULT '{}';
ALTER TABLE containers ADD COLUMN public_access TEXT NOT NULL DEFAULT '';
ALTER TABLE containers ADD COLUMN acl TEXT NOT NULL DEFAULT '[]';
ALTER TABLE containers ADD COLUMN lease_id TEXT;
ALTER TABLE containers ADD COLUMN lease_state INTEGER NOT NULL DEFAULT 0;
ALTER TABLE containers ADD COLUMN lease_duration INTEGER NOT NULL DEFAULT 0;
ALTER TABLE containers ADD COLUMN lease_expiry INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN etag BLOB;
ALTER TABLE blobs ADD COLUMN created INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN content_encoding TEXT NOT NULL DEFAULT '';
ALTER TABLE blobs ADD COLUMN content_language TEXT NOT NULL DEFAULT '';
ALTER TABLE blobs ADD COLUMN content_disposition TEXT NOT NULL DEFAULT '';
ALTER TABLE blobs ADD COLUMN cache_control TEXT NOT NULL DEFAULT '';
ALTER TABLE blobs ADD COLUMN access_tier TEXT NOT NULL DEFAULT '';
ALTER TABLE blobs ADD COLUMN access_tier_changed INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN lease_id TEXT;
ALTER TABLE blobs ADD COLUMN lease_state INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN lease_duration INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN lease_expiry INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN copy_id TEXT NOT NULL DEFAULT '';
ALTER TABLE blobs ADD COLUMN copy_source TEXT NOT NULL DEFAULT '';
ALTER TABLE blobs ADD COLUMN copy_completed INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS account_settings (
    account TEXT NOT NULL PRIMARY KEY, service_properties TEXT NOT NULL
) STRICT;";

/// Version 4: page and append blobs (ADR-0015). `blob_type` is 0 block, 1 page, 2
/// append. `blob_ranges` maps blob offsets to immutable extents; `blob_extents`
/// holds the extent bytes of an in-memory instance.
const V4: &str = "
ALTER TABLE blobs ADD COLUMN blob_type INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN sequence_number INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN append_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS blob_ranges (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    offset INTEGER NOT NULL, length INTEGER NOT NULL,
    extent BLOB NOT NULL, extent_offset INTEGER NOT NULL,
    PRIMARY KEY (account, container, name, offset),
    FOREIGN KEY (account, container, name) REFERENCES blobs (account, container, name)
        ON DELETE CASCADE ON UPDATE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS blob_ranges_extent ON blob_ranges (extent);
CREATE TABLE IF NOT EXISTS blob_extents (
    id BLOB NOT NULL PRIMARY KEY, length INTEGER NOT NULL, bytes BLOB NOT NULL
) STRICT;";

/// Version 3 (ADR-0018, ADR-0019): snapshots, versions, and soft-deleted blobs as
/// `blob_history` rows that reference the same immutable content as the current
/// blob; their committed block lists; blob index tags; and the accounts that
/// keep versions. `blobs.version_id` holds the current version's ticks (0: none).
/// `blob_history.kind` is 1 snapshot, 2 version, 3 soft-deleted blob; `state_id`
/// is the snapshot or version ticks (0 for a deleted blob); `deleted_at` and
/// `expires_at` (Unix milliseconds) mark a soft-deleted row until retention ends.
/// `blob_tags.state` is 0 for the current blob or a version's ticks.
const V3: &str = "
ALTER TABLE blobs ADD COLUMN version_id INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS blob_history (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    kind INTEGER NOT NULL, state_id INTEGER NOT NULL, content_id BLOB NOT NULL,
    modified INTEGER NOT NULL, etag BLOB NOT NULL, created INTEGER NOT NULL, length INTEGER NOT NULL,
    content_type TEXT NOT NULL, content_encoding TEXT NOT NULL, content_language TEXT NOT NULL,
    content_disposition TEXT NOT NULL, cache_control TEXT NOT NULL, md5 TEXT NOT NULL,
    metadata TEXT NOT NULL, access_tier TEXT NOT NULL, access_tier_changed INTEGER NOT NULL,
    copy_id TEXT NOT NULL, copy_source TEXT NOT NULL, copy_completed INTEGER NOT NULL,
    bytes BLOB, deleted_at INTEGER, expires_at INTEGER,
    PRIMARY KEY (account, container, name, kind, state_id),
    FOREIGN KEY (account, container) REFERENCES containers (account, name) ON DELETE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS blob_history_content ON blob_history (content_id);
CREATE TABLE IF NOT EXISTS history_blocks (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    kind INTEGER NOT NULL, state_id INTEGER NOT NULL,
    position INTEGER NOT NULL, block_id TEXT NOT NULL, offset INTEGER NOT NULL, length INTEGER NOT NULL,
    PRIMARY KEY (account, container, name, kind, state_id, position),
    FOREIGN KEY (account, container, name, kind, state_id)
        REFERENCES blob_history (account, container, name, kind, state_id) ON DELETE CASCADE
) STRICT;
CREATE TABLE IF NOT EXISTS blob_tags (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    state INTEGER NOT NULL, key TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (account, container, name, state, key),
    FOREIGN KEY (account, container) REFERENCES containers (account, name) ON DELETE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS blob_tags_lookup ON blob_tags (account, key, value);
CREATE TABLE IF NOT EXISTS versioned_accounts (account TEXT NOT NULL PRIMARY KEY) STRICT;";

/// Version 6 (ADR-0015, ADR-0018, ADR-0019): page and append blobs in history,
/// per-blob lifecycle state, and soft-deleted containers. History rows gain the
/// blob type columns and `history_ranges` holds the range map of a snapshot,
/// version, or soft-deleted page or append blob over the same immutable extents
/// as the live blob. `blob_lifecycle` holds a blob's expiry and immutability
/// state in Unix milliseconds, plus the snapshots of an incremental copy blob.
/// `deleted_containers` records a soft-deleted container: its data stays in the
/// `containers` row named `hidden` until `expires_at` or a restore.
const V6: &str = "
ALTER TABLE blob_history ADD COLUMN blob_type INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blob_history ADD COLUMN sequence_number INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blob_history ADD COLUMN append_count INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blob_history ADD COLUMN sealed INTEGER NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS history_ranges (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    kind INTEGER NOT NULL, state_id INTEGER NOT NULL,
    offset INTEGER NOT NULL, length INTEGER NOT NULL,
    extent BLOB NOT NULL, extent_offset INTEGER NOT NULL,
    PRIMARY KEY (account, container, name, kind, state_id, offset),
    FOREIGN KEY (account, container, name, kind, state_id)
        REFERENCES blob_history (account, container, name, kind, state_id) ON DELETE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS history_ranges_extent ON history_ranges (extent);
CREATE TABLE IF NOT EXISTS blob_lifecycle (
    account TEXT NOT NULL, container TEXT NOT NULL, name TEXT NOT NULL,
    expires_at INTEGER, immutable_until INTEGER,
    immutability_mode TEXT NOT NULL DEFAULT '', legal_hold INTEGER NOT NULL DEFAULT 0,
    incremental_source INTEGER, incremental_destination INTEGER,
    PRIMARY KEY (account, container, name),
    FOREIGN KEY (account, container, name) REFERENCES blobs (account, container, name)
        ON DELETE CASCADE ON UPDATE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS blob_lifecycle_expiry ON blob_lifecycle (expires_at)
    WHERE expires_at IS NOT NULL;
CREATE TABLE IF NOT EXISTS deleted_containers (
    account TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, hidden TEXT NOT NULL,
    deleted_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
    PRIMARY KEY (account, name, version)
) STRICT;";

/// Version 7 (ADR-0039): per-version and per-snapshot immutability policies and legal
/// holds on `blob_history`, so retired versions and snapshots carry their own WORM state.
const V7: &str = "
ALTER TABLE blob_history ADD COLUMN immutable_until INTEGER;
ALTER TABLE blob_history ADD COLUMN immutability_mode TEXT NOT NULL DEFAULT '';
ALTER TABLE blob_history ADD COLUMN legal_hold INTEGER NOT NULL DEFAULT 0;";

/// Version 8 (ADR-0060): container-level time-based immutability retention policies
/// (`immutability_retention_days > 0` when active).
const V8: &str = "
ALTER TABLE containers ADD COLUMN immutability_retention_days INTEGER NOT NULL DEFAULT 0;
ALTER TABLE containers ADD COLUMN immutability_locked INTEGER NOT NULL DEFAULT 0;
ALTER TABLE containers ADD COLUMN immutability_etag TEXT NOT NULL DEFAULT '';";

/// Version 9 (ADR-0064): container default encryption scope / override policy, and
/// blob/history/staged-block encryption scope + CPK SHA-256 digest (raw keys are never stored).
const V9: &str = "
ALTER TABLE containers ADD COLUMN default_encryption_scope TEXT NOT NULL DEFAULT '';
ALTER TABLE containers ADD COLUMN deny_encryption_scope_override INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blobs ADD COLUMN encryption_scope TEXT NOT NULL DEFAULT '';
ALTER TABLE blobs ADD COLUMN cpk_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE blob_history ADD COLUMN encryption_scope TEXT NOT NULL DEFAULT '';
ALTER TABLE blob_history ADD COLUMN cpk_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE staged_blocks ADD COLUMN encryption_scope TEXT NOT NULL DEFAULT '';
ALTER TABLE staged_blocks ADD COLUMN cpk_sha256 TEXT NOT NULL DEFAULT '';";

/// Version 10 (ADR-0067): directory encryption scope / CPK digest columns and
/// `dfs_deleted_paths` for HNS path soft delete, deleted-path listing, and `Undelete Path`.
const V10: &str = "
ALTER TABLE directories ADD COLUMN encryption_scope TEXT NOT NULL DEFAULT '';
ALTER TABLE directories ADD COLUMN cpk_sha256 TEXT NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS dfs_deleted_paths (
    account TEXT NOT NULL,
    container TEXT NOT NULL,
    name TEXT NOT NULL,
    deletion_id TEXT NOT NULL,
    is_directory INTEGER NOT NULL,
    parent_deletion_id TEXT NOT NULL DEFAULT '',
    content_id BLOB,
    etag BLOB NOT NULL,
    modified INTEGER NOT NULL,
    created INTEGER NOT NULL,
    length INTEGER NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    content_encoding TEXT NOT NULL DEFAULT '',
    content_language TEXT NOT NULL DEFAULT '',
    content_disposition TEXT NOT NULL DEFAULT '',
    cache_control TEXT NOT NULL DEFAULT '',
    md5 TEXT NOT NULL DEFAULT '',
    metadata TEXT NOT NULL DEFAULT '{}',
    access_tier TEXT NOT NULL DEFAULT '',
    access_tier_changed INTEGER NOT NULL DEFAULT 0,
    blob_type INTEGER NOT NULL DEFAULT 0,
    sequence_number INTEGER NOT NULL DEFAULT 0,
    append_count INTEGER NOT NULL DEFAULT 0,
    sealed INTEGER NOT NULL DEFAULT 0,
    posix_owner TEXT NOT NULL DEFAULT '',
    posix_group TEXT NOT NULL DEFAULT '',
    posix_acl TEXT NOT NULL DEFAULT '',
    posix_sticky INTEGER NOT NULL DEFAULT 0,
    encryption_scope TEXT NOT NULL DEFAULT '',
    cpk_sha256 TEXT NOT NULL DEFAULT '',
    bytes BLOB,
    deleted_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    PRIMARY KEY (account, container, name, deletion_id),
    FOREIGN KEY (account, container) REFERENCES containers (account, name) ON DELETE CASCADE
) STRICT;
CREATE INDEX IF NOT EXISTS dfs_deleted_paths_content
    ON dfs_deleted_paths (content_id) WHERE content_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS dfs_deleted_paths_expiry
    ON dfs_deleted_paths (expires_at);
CREATE INDEX IF NOT EXISTS dfs_deleted_paths_parent
    ON dfs_deleted_paths (account, container, parent_deletion_id) WHERE parent_deletion_id != '';";

/// Version 11 (ADR-0068): `blobs.copy_state` (a held, aborted or failed Copy Blob; empty for a
/// copy that completed) and the per-container version-level WORM flag that Azure sets outside
/// the data plane.
const V11: &str = "
ALTER TABLE blobs ADD COLUMN copy_state TEXT NOT NULL DEFAULT '';
ALTER TABLE containers ADD COLUMN immutable_storage_with_versioning INTEGER NOT NULL DEFAULT 0;";

/// Version 14 (ADR-0085): 1 for a file that Data Lake Path - Create made, which Put Block and Put
/// Block List cannot overwrite. Files from an earlier release have an unknown origin and stay 0.
const V14: &str = "
ALTER TABLE blobs ADD COLUMN dfs_created INTEGER NOT NULL DEFAULT 0;
ALTER TABLE blob_history ADD COLUMN dfs_created INTEGER NOT NULL DEFAULT 0;
ALTER TABLE dfs_deleted_paths ADD COLUMN dfs_created INTEGER NOT NULL DEFAULT 0;";

/// Each migration is keyed by the `PRAGMA user_version` it leaves behind. Numbers
/// need not be consecutive: branches that add migrations in parallel reserve their
/// own number, and a database applies every migration above its version.
const MIGRATIONS: &[Migration] = &[
    Migration::sql(1, V1),
    Migration::sql(2, super::namespace::SCHEMA),
    Migration::sql(3, V3),
    Migration::sql(4, V4),
    Migration::sql(5, super::dfs_paths::SCHEMA),
    Migration::sql(6, V6),
    Migration::sql(7, V7),
    Migration::sql(8, V8),
    Migration::sql(9, V9),
    Migration::sql(10, V10),
    Migration::sql(11, V11),
    Migration::sql(12, super::snapshots::roots::SCHEMA),
    Migration::sql(13, super::block_content::SCHEMA),
    Migration::sql(14, V14),
    Migration::sql(15, super::uncommitted::V15),
    Migration::sql(16, super::uncommitted::V16),
];

const SCHEMA: Schema = sqlite::schema("Blob and DFS", MIGRATIONS);

/// The newest schema this build writes.
pub(crate) fn supported() -> i64 {
    SCHEMA.supported()
}

/// Brings the database to the newest schema, or refuses one a newer release wrote.
pub(super) fn migrate(db: &mut Connection) -> anyhow::Result<()> {
    sqlite::migrate(db, &SCHEMA, BASE)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    /// Brings `db` to the schema an older release left: `BASE` and every migration below `below`.
    pub(in crate::store) fn migrate_below(db: &mut Connection, below: i64) {
        let older = MIGRATIONS
            .iter()
            .filter(|step| i64::from(step.version()) < below)
            .count();
        sqlite::migrate(
            db,
            &sqlite::schema("Blob and DFS", &MIGRATIONS[..older]),
            BASE,
        )
        .unwrap();
    }

    #[test]
    fn a_database_from_the_previous_schema_gains_defaults() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(BASE).unwrap();
        db.execute_batch(
            "INSERT INTO containers VALUES ('acct', 'box', x'01', 5);
             INSERT INTO blobs VALUES ('acct', 'box', 'a', x'02', 7, 3, 'text/plain', '', '{}', NULL);",
        )
        .unwrap();
        migrate(&mut db).unwrap();
        migrate(&mut db).unwrap();
        let (state, tier, created, public): (i64, String, i64, String) = db
            .query_row(
                "SELECT b.lease_state, b.access_tier, b.created, c.public_access
                 FROM blobs b JOIN containers c ON b.container = c.name",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            (state, tier.as_str(), created, public.as_str()),
            (0, "", 0, "")
        );
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, supported());
        let (days, locked, etag, scope, deny): (i64, i64, String, String, i64) = db
            .query_row(
                "SELECT immutability_retention_days, immutability_locked, immutability_etag,
                        default_encryption_scope, deny_encryption_scope_override FROM containers",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            (days, locked, etag.as_str(), scope.as_str(), deny),
            (0, 0, "", "", 0)
        );
        db.execute_batch(
            "INSERT INTO directories (account, container, name, id, modified, etag)
             VALUES ('acct', 'box', 'd', x'03', 8, x'03');",
        )
        .unwrap();
        let (dir_scope, dir_cpk, deleted_count): (String, String, i64) = db
            .query_row(
                "SELECT d.encryption_scope, d.cpk_sha256, (SELECT COUNT(*) FROM dfs_deleted_paths)
                 FROM directories d WHERE d.name='d'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            (dir_scope.as_str(), dir_cpk.as_str(), deleted_count),
            ("", "", 0)
        );
    }

    #[test]
    fn page_and_append_columns_and_tables_arrive_with_their_migration() {
        let mut db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "foreign_keys", true).unwrap();
        db.execute_batch(BASE).unwrap();
        db.execute_batch(V1).unwrap();
        db.pragma_update(None, "user_version", 1).unwrap();
        db.execute_batch(
            "INSERT INTO containers (account, name, id, modified) VALUES ('acct', 'box', x'01', 5);
             INSERT INTO blobs (account, container, name, id, modified, length, content_type, md5, metadata)
             VALUES ('acct', 'box', 'a', x'02', 7, 3, 'text/plain', '', '{}');",
        )
        .unwrap();
        migrate(&mut db).unwrap();
        db.execute_batch("INSERT INTO blob_ranges VALUES ('acct', 'box', 'a', 0, 3, x'0a', 0);")
            .unwrap();
        let (kind, sequence, count, sealed): (i64, i64, i64, i64) = db
            .query_row(
                "SELECT blob_type, sequence_number, append_count, sealed FROM blobs",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!((kind, sequence, count, sealed), (0, 0, 0, 0));
        db.execute("DELETE FROM blobs", []).unwrap();
        let ranges: i64 = db
            .query_row("SELECT COUNT(*) FROM blob_ranges", [], |row| row.get(0))
            .unwrap();
        assert_eq!(ranges, 0, "deleting a blob drops its ranges");
    }

    #[test]
    fn snapshot_history_tags_and_versioned_accounts_arrive_with_their_migration() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(BASE).unwrap();
        db.execute_batch(V1).unwrap();
        db.pragma_update(None, "user_version", 1).unwrap();
        db.execute_batch(
            "INSERT INTO containers (account, name, id, modified) VALUES ('acct', 'box', x'01', 5);
             INSERT INTO blobs (account, container, name, id, modified, length, content_type, md5, metadata)
             VALUES ('acct', 'box', 'a', x'02', 7, 3, 'text/plain', '', '{}');",
        )
        .unwrap();
        migrate(&mut db).unwrap();
        db.execute_batch(
            "INSERT INTO versioned_accounts VALUES ('acct');
             INSERT INTO blob_tags VALUES ('acct', 'box', 'a', 0, 'k', 'v');",
        )
        .unwrap();
        let (version_id, history): (i64, i64) = db
            .query_row(
                "SELECT (SELECT version_id FROM blobs), (SELECT COUNT(*) FROM blob_history)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((version_id, history), (0, 0));
    }

    #[test]
    fn page_history_lifecycle_and_deleted_container_tables_arrive_with_their_migration() {
        let mut db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "foreign_keys", true).unwrap();
        db.execute_batch(BASE).unwrap();
        db.execute_batch(V1).unwrap();
        db.pragma_update(None, "user_version", 1).unwrap();
        db.execute_batch(
            "INSERT INTO containers (account, name, id, modified) VALUES ('acct', 'box', x'01', 5);
             INSERT INTO blobs (account, container, name, id, modified, length, content_type, md5, metadata)
             VALUES ('acct', 'box', 'a', x'02', 7, 3, 'text/plain', '', '{}');",
        )
        .unwrap();
        migrate(&mut db).unwrap();
        db.execute_batch(
            "INSERT INTO blob_lifecycle (account, container, name, expires_at, legal_hold)
             VALUES ('acct', 'box', 'a', 99, 1);
             INSERT INTO blob_history
               (account, container, name, kind, state_id, content_id, modified, etag, created, length,
                content_type, content_encoding, content_language, content_disposition, cache_control,
                md5, metadata, access_tier, access_tier_changed, copy_id, copy_source, copy_completed,
                blob_type)
             VALUES ('acct', 'box', 'a', 1, 5, x'02', 7, x'02', 7, 3, '', '', '', '', '', '', '{}',
                '', 0, '', '', 0, 1);
             INSERT INTO history_ranges VALUES ('acct', 'box', 'a', 1, 5, 0, 3, x'0a', 0);
             INSERT INTO deleted_containers VALUES ('acct', 'old', '01D', 'deleted~01D~old', 5, 9);",
        )
        .unwrap();
        let count = |sql: &str| -> i64 { db.query_row(sql, [], |row| row.get(0)).unwrap() };
        assert_eq!(count("SELECT blob_type FROM blob_history"), 1);
        assert_eq!(count("SELECT COUNT(*) FROM history_ranges"), 1);
        db.execute("DELETE FROM blob_history", []).unwrap();
        assert_eq!(
            count("SELECT COUNT(*) FROM history_ranges"),
            0,
            "deleting a history row drops its ranges"
        );
        db.execute("DELETE FROM blobs", []).unwrap();
        assert_eq!(
            count("SELECT COUNT(*) FROM blob_lifecycle"),
            0,
            "deleting a blob drops its lifecycle row"
        );
    }

    #[test]
    fn a_database_from_a_newer_release_is_refused_and_left_alone() {
        let mut db = Connection::open_in_memory().unwrap();
        migrate(&mut db).unwrap();
        db.execute_batch("PRAGMA user_version = 99; CREATE TABLE added_later (x)")
            .unwrap();
        let error = migrate(&mut db).unwrap_err().to_string();
        assert!(
            error.contains("newer Azuifer") && error.contains("99"),
            "{error}"
        );
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, 99, "the version is not lowered");
        assert!(supported() >= 11);
    }

    #[test]
    fn a_migration_applies_after_a_gap_in_the_numbering() {
        let mut db = Connection::open_in_memory().unwrap();
        db.execute_batch(BASE).unwrap();
        db.execute_batch(V1).unwrap();
        db.execute_batch(super::super::namespace::SCHEMA).unwrap();
        db.execute_batch("PRAGMA user_version = 2").unwrap();
        migrate(&mut db).unwrap();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, supported());
    }

    #[test]
    fn v6_database_migrates_to_v8_preserving_current_lifecycle_and_adding_protection_columns() {
        let mut db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "foreign_keys", true).unwrap();
        migrate_below(&mut db, 7);
        db.execute_batch(
            "INSERT INTO containers (account, name, id, modified) VALUES ('acct', 'box', x'01', 5);
             INSERT INTO blobs (account, container, name, id, modified, length, content_type, md5, metadata)
             VALUES ('acct', 'box', 'a', x'02', 7, 3, 'text/plain', '', '{}');
             INSERT INTO blob_lifecycle (account, container, name, immutable_until, immutability_mode, legal_hold)
             VALUES ('acct', 'box', 'a', 9000, 'locked', 1);
             INSERT INTO blob_history
               (account, container, name, kind, state_id, content_id, modified, etag, created, length,
                content_type, content_encoding, content_language, content_disposition, cache_control,
                md5, metadata, access_tier, access_tier_changed, copy_id, copy_source, copy_completed)
             VALUES ('acct', 'box', 'a', 2, 10, x'02', 7, x'02', 7, 3, '', '', '', '', '', '', '{}',
                '', 0, '', '', 0);",
        )
        .unwrap();
        migrate(&mut db).unwrap();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, supported());
        let lifecycle: (Option<i64>, String, i64) = db
            .query_row(
                "SELECT immutable_until, immutability_mode, legal_hold FROM blob_lifecycle",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(lifecycle, (Some(9000), "locked".into(), 1));
        let history: (Option<i64>, String, i64) = db
            .query_row(
                "SELECT immutable_until, immutability_mode, legal_hold FROM blob_history",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(history, (None, String::new(), 0));
        db.execute(
            "UPDATE blob_history SET immutable_until=12000, immutability_mode='unlocked', legal_hold=1",
            [],
        )
        .unwrap();
        let updated: (Option<i64>, String, i64) = db
            .query_row(
                "SELECT immutable_until, immutability_mode, legal_hold FROM blob_history",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(updated, (Some(12000), "unlocked".into(), 1));
    }

    const COPY_STATE_VERSION: i64 = 11;

    fn has_table(db: &Connection, table: &str) -> bool {
        db.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name=?1",
            [table],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
            > 0
    }

    fn has_column(db: &Connection, table: &str, column: &str) -> bool {
        db.query_row(
            "SELECT COUNT(*) FROM pragma_table_info(?1) WHERE name=?2",
            [table, column],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
            > 0
    }

    /// Writes a data directory as the schema before ADR-0068 left it: every migration below
    /// this one applied, with rows in the tables earlier decisions own. Whatever migrations
    /// sit below it on the branch (the Data Lake soft-delete one included) are the real ones.
    fn write_previous_directory(root: &std::path::Path) {
        std::fs::create_dir_all(root.join("content")).unwrap();
        let mut db = Connection::open(root.join("metadata.sqlite3")).unwrap();
        db.pragma_update(None, "foreign_keys", true).unwrap();
        db.pragma_update(None, "journal_mode", "WAL").unwrap();
        migrate_below(&mut db, COPY_STATE_VERSION);
        db.execute_batch(
            "INSERT INTO containers (account, name, id, modified) VALUES ('acct', 'box', x'00000000000000000000000000000001', 5);
             INSERT INTO blobs (account, container, name, id, modified, length, content_type, md5,
                                metadata, bytes, copy_id, copy_source, copy_completed)
             VALUES ('acct', 'box', 'a', x'00000000000000000000000000000002', 7, 3, 'text/plain', '', '{\"k\":\"v\"}', x'616263',
                     'copy-1', 'http://127.0.0.1:10000/acct/box/src', 7);
             INSERT INTO blobs (account, container, name, id, modified, length, content_type, md5, metadata)
             VALUES ('acct', 'box', 'plain', x'00000000000000000000000000000005', 7, 0, '', '', '{}');
             INSERT INTO directories (account, container, name, id, modified, etag)
             VALUES ('acct', 'box', 'dir', x'00000000000000000000000000000003', 7, x'00000000000000000000000000000003');",
        )
        .unwrap();
        if has_table(&db, "dfs_deleted_paths") {
            db.execute_batch(
                "INSERT INTO dfs_deleted_paths (account, container, name, deletion_id, is_directory,
                    etag, modified, created, length, deleted_at, expires_at)
                 VALUES ('acct', 'box', 'gone', 'd-1', 0, x'00000000000000000000000000000004', 7, 7, 3, 8, 9000000000000000000);",
            )
            .unwrap();
        }
    }

    async fn upgrade_and_check(root: &std::path::Path) {
        use crate::{
            domain::BlobRead,
            store::{PathRead, Store},
        };
        use azuifer_core::clock::Clock;
        use azuifer_core::domain::{AccountName, BlobKey, BlobPath, ContainerKey, ContainerName};
        let container = ContainerKey {
            account: AccountName::parse("acct").unwrap(),
            name: ContainerName::parse("box").unwrap(),
        };
        let read = |name: &str| BlobKey {
            container: container.clone(),
            path: BlobPath::parse(name.to_owned()).unwrap(),
        };
        let options = || BlobRead {
            guard: Default::default(),
            range: None,
            with_body: false,
            range_checksum: None,
            customer_key: None,
        };
        let store = Store::open(Some(root), 0, Clock::new(), Default::default()).unwrap();
        let PathRead::File(copied) = store.read_path(read("a"), options()).await.unwrap() else {
            panic!("a file");
        };
        let copy = copied
            .info
            .copy
            .expect("the finished copy is still reported");
        assert_eq!(copy.id, "copy-1");
        assert!(!copy.state.is_pending());
        assert_eq!(copy.state.progress(copied.info.length.0), "3/3");
        assert_eq!(copy.completed, 7);
        assert_eq!(copied.info.length.0, 3);
        assert_eq!(copied.info.headers.content_type, "text/plain");
        assert_eq!(copied.info.metadata.get("k").map(String::as_str), Some("v"));
        let PathRead::File(plain) = store.read_path(read("plain"), options()).await.unwrap() else {
            panic!("a file");
        };
        assert!(plain.info.copy.is_none());
        assert!(
            !store
                .container(container, None)
                .await
                .unwrap()
                .immutable_versioning
        );
        drop(store);

        let db = Connection::open(root.join("metadata.sqlite3")).unwrap();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, supported());
        for (table, column) in [
            ("blobs", "copy_state"),
            ("containers", "immutable_storage_with_versioning"),
        ] {
            assert!(has_column(&db, table, column), "{table}.{column}");
        }
        let (state, flag): (String, i64) = db
            .query_row(
                "SELECT (SELECT copy_state FROM blobs WHERE name='a'),
                        (SELECT immutable_storage_with_versioning FROM containers WHERE name='box')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((state.as_str(), flag), ("", 0));
        let directory: (i64, i64) = db
            .query_row(
                "SELECT COUNT(*), SUM(modified) FROM directories WHERE name='dir'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(directory, (1, 7));
        if has_table(&db, "dfs_deleted_paths") {
            assert!(has_column(&db, "directories", "encryption_scope"));
            let kept: (String, i64) = db
                .query_row(
                    "SELECT deletion_id, length FROM dfs_deleted_paths WHERE name='gone'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(kept, ("d-1".to_owned(), 3));
        }
    }

    #[tokio::test]
    async fn a_populated_database_from_the_previous_schema_keeps_its_data_and_reopens_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        write_previous_directory(dir.path());
        upgrade_and_check(dir.path()).await;
        upgrade_and_check(dir.path()).await;
    }

    #[tokio::test]
    async fn a_fresh_directory_gets_the_newest_schema_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = crate::store::Store::open(
                Some(dir.path()),
                0,
                azuifer_core::clock::Clock::new(),
                Default::default(),
            )
            .unwrap();
            drop(store);
        }
        let db = Connection::open(dir.path().join("metadata.sqlite3")).unwrap();
        let version: i64 = db
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(version, supported());
        db.execute_batch(
            "INSERT INTO containers (account, name, id, modified) VALUES ('acct', 'box', x'01', 5);
             INSERT INTO blobs (account, container, name, id, modified, length, content_type, md5, metadata)
             VALUES ('acct', 'box', 'a', x'02', 7, 0, '', '', '{}');",
        )
        .unwrap();
        let (state, flag): (String, i64) = db
            .query_row(
                "SELECT (SELECT copy_state FROM blobs), (SELECT immutable_storage_with_versioning FROM containers)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!((state.as_str(), flag), ("", 0));
    }
}
