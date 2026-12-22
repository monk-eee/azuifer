//! Connection-local accounting commits and rolls back with the content it measures.

use super::{Mode, db_error, internal, row_uint};
use azuifer_core::{
    domain::{Error, Result},
    sqlite::MAX_VALUE_BYTES,
};
use rusqlite::Connection;

const SUM: &str = "SELECT (SELECT COALESCE(SUM(length),0) FROM blobs WHERE blob_type=0)
     + (SELECT COALESCE(SUM(length),0) FROM staged_blocks)
     + (SELECT COALESCE(SUM(length),0) FROM blob_extents)
     + (SELECT COALESCE(SUM(length),0) FROM blob_history WHERE bytes IS NOT NULL)
     + (SELECT COALESCE(SUM(length),0) FROM dfs_deleted_paths WHERE bytes IS NOT NULL)
     + (SELECT COALESCE(SUM(length(bytes)),0) FROM dfs_staged_bytes)";

const SOURCES: [(&str, &str); 6] = [
    (
        "blobs",
        "CASE WHEN {row}.blob_type=0 THEN {row}.length ELSE 0 END",
    ),
    ("staged_blocks", "{row}.length"),
    ("blob_extents", "{row}.length"),
    (
        "blob_history",
        "CASE WHEN {row}.bytes IS NOT NULL THEN {row}.length ELSE 0 END",
    ),
    (
        "dfs_deleted_paths",
        "CASE WHEN {row}.bytes IS NOT NULL THEN {row}.length ELSE 0 END",
    ),
    ("dfs_staged_bytes", "length({row}.bytes)"),
];

pub(super) fn initialize(db: &Connection, mode: &Mode) -> Result<()> {
    if !matches!(mode, Mode::Memory { .. }) {
        return Ok(());
    }
    db.pragma_update(None, "temp_store", "MEMORY")
        .map_err(db_error)?;
    // REPLACE runs its implicit DELETE triggers only when recursive triggers are enabled.
    db.pragma_update(None, "recursive_triggers", true)
        .map_err(db_error)?;
    db.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS namespace_memory_bytes (
            singleton INTEGER PRIMARY KEY CHECK(singleton=0),
            stored INTEGER NOT NULL CHECK(stored>=0)
         ) STRICT;
         DELETE FROM temp.namespace_memory_bytes;",
    )
    .map_err(db_error)?;
    for (table, value) in SOURCES {
        let old = value.replace("{row}", "OLD");
        let new = value.replace("{row}", "NEW");
        for (event, delta, when) in [
            ("INSERT", format!("stored+({new})"), format!("({new})!=0")),
            ("DELETE", format!("stored-({old})"), format!("({old})!=0")),
            (
                "UPDATE",
                format!("stored-({old})+({new})"),
                format!("({old})!=({new})"),
            ),
        ] {
            db.execute_batch(&format!(
                "CREATE TEMP TRIGGER IF NOT EXISTS memory_{table}_{event}
                 AFTER {event} ON main.{table} WHEN {when}
                 BEGIN UPDATE namespace_memory_bytes SET stored={delta} WHERE singleton=0; END;"
            ))
            .map_err(db_error)?;
        }
    }
    db.execute(
        &format!("INSERT INTO temp.namespace_memory_bytes VALUES (0, ({SUM}))"),
        [],
    )
    .map_err(db_error)?;
    Ok(())
}

fn stored(db: &Connection) -> Result<u64> {
    db.query_row(
        "SELECT stored FROM temp.namespace_memory_bytes WHERE singleton=0",
        [],
        |row| row_uint(row, 0),
    )
    .map_err(db_error)
}

pub(super) fn check(db: &Connection, mode: &Mode, removed: u64, added: u64) -> Result<()> {
    if let Mode::Memory { limit, .. } = mode {
        if added > MAX_VALUE_BYTES {
            return Err(Error::MemoryValueTooLarge);
        }
        let remaining = stored(db)?
            .checked_sub(removed)
            .ok_or_else(|| internal("invalid memory quota accounting"))?;
        if remaining
            .checked_add(added)
            .is_none_or(|total| total > *limit)
        {
            return Err(Error::QuotaExceeded);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Connection, Mode) {
        let db = azuifer_core::sqlite::open_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE parent (id INTEGER PRIMARY KEY); INSERT INTO parent VALUES (1);",
        )
        .unwrap();
        for (table, _) in SOURCES {
            db.execute_batch(&format!(
                "CREATE TABLE {table} (
                    parent INTEGER REFERENCES parent(id) ON DELETE CASCADE,
                    length INTEGER NOT NULL, bytes BLOB, blob_type INTEGER NOT NULL DEFAULT 0
                 );"
            ))
            .unwrap();
        }
        let mode = Mode::Memory {
            limit: 64,
            in_flight: Default::default(),
        };
        initialize(&db, &mode).unwrap();
        for ((table, _), length) in SOURCES.into_iter().zip([3, 5, 7, 11, 13, 17]) {
            db.execute(
                &format!("INSERT INTO {table}(parent,length,bytes) VALUES (1,?1,zeroblob(?1))"),
                [length],
            )
            .unwrap();
        }
        assert_eq!(oracle(&db), 56);
        (db, mode)
    }

    fn oracle(db: &Connection) -> u64 {
        let expected = db.query_row(SUM, [], |row| row_uint(row, 0)).unwrap();
        assert_eq!(stored(db).unwrap(), expected);
        expected
    }

    #[test]
    fn committed_deltas_cover_all_sources_null_transitions_and_cascades() {
        let (db, _) = fixture();
        for sql in [
            "UPDATE blobs SET length=99, blob_type=1",
            "UPDATE staged_blocks SET length=10",
            "UPDATE blob_extents SET length=14",
            "UPDATE blob_history SET bytes=NULL",
            "UPDATE dfs_deleted_paths SET length=29",
            "UPDATE dfs_staged_bytes SET bytes=zeroblob(0)",
        ] {
            db.execute(sql, []).unwrap();
            oracle(&db);
        }
        assert_eq!(oracle(&db), 53);
        db.execute("DELETE FROM parent", []).unwrap();
        assert_eq!(oracle(&db), 0);
    }

    #[test]
    fn replacing_a_row_subtracts_the_replaced_content_before_adding_the_new_bytes() {
        let (db, _) = fixture();
        db.execute(
            "INSERT OR REPLACE INTO blobs(rowid,parent,length,bytes,blob_type)
             VALUES (1,1,8,zeroblob(8),0)",
            [],
        )
        .unwrap();
        assert_eq!(oracle(&db), 61);
    }

    #[test]
    fn rollback_restores_counter_and_releases_quota_with_the_rows() {
        let (mut db, mode) = fixture();
        assert!(matches!(check(&db, &mode, 0, 9), Err(Error::QuotaExceeded)));
        {
            let tx = db.transaction().unwrap();
            tx.execute("DELETE FROM staged_blocks", []).unwrap();
            assert_eq!(oracle(&tx), 51);
            check(&tx, &mode, 0, 13).unwrap();
            tx.execute("UPDATE dfs_staged_bytes SET bytes=zeroblob(30)", [])
                .unwrap();
            assert_eq!(oracle(&tx), 64);
        }
        assert_eq!(oracle(&db), 56);
        assert!(matches!(check(&db, &mode, 0, 9), Err(Error::QuotaExceeded)));
        assert!(matches!(
            check(&db, &mode, 0, MAX_VALUE_BYTES),
            Err(Error::QuotaExceeded)
        ));
        assert!(matches!(
            check(&db, &mode, 0, MAX_VALUE_BYTES + 1),
            Err(Error::MemoryValueTooLarge)
        ));
        assert!(matches!(check(&db, &mode, 57, 0), Err(Error::Internal)));
    }

    #[test]
    fn restoring_main_rebuilds_temporary_accounting_and_keeps_delta_triggers() {
        let (mut db, mode) = fixture();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("saved.sqlite3");
        db.backup(
            rusqlite::MAIN_DB,
            &path,
            None::<fn(rusqlite::backup::Progress)>,
        )
        .unwrap();
        let image = Connection::open(&path).unwrap();
        assert_eq!(
            image
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_schema WHERE name='namespace_memory_bytes'",
                    [],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap(),
            0
        );
        drop(image);
        db.execute("DELETE FROM parent", []).unwrap();
        assert_eq!(oracle(&db), 0);
        db.restore(
            rusqlite::MAIN_DB,
            &path,
            None::<fn(rusqlite::backup::Progress)>,
        )
        .unwrap();
        initialize(&db, &mode).unwrap();
        assert_eq!(oracle(&db), 56);
        db.execute("UPDATE staged_blocks SET length=1", []).unwrap();
        assert_eq!(oracle(&db), 52);
    }

    #[tokio::test]
    async fn store_reset_and_checkpoint_restore_reinitialize_the_accounted_bytes() {
        let store = super::super::Store::open(
            None,
            64,
            azuifer_core::clock::Clock::new(),
            Default::default(),
        )
        .unwrap();
        store.run(|db, _, _| {
            db.execute_batch(
                "INSERT INTO containers(account,name,id,modified)
                 VALUES ('acct','box',randomblob(16),0);
                 INSERT INTO blobs(account,container,name,id,modified,length,content_type,md5,metadata,bytes)
                 VALUES ('acct','box','data',randomblob(16),0,4,'application/octet-stream','','{}',X'74657374');",
            ).map_err(db_error)
        }).await.unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("checkpoint.sqlite3");
        store
            .with_checkpoint_source(|db, _, _| {
                assert_eq!(oracle(db), 4);
                db.backup(
                    rusqlite::MAIN_DB,
                    &path,
                    None::<fn(rusqlite::backup::Progress)>,
                )?;
                Ok(())
            })
            .unwrap();
        for _ in 0..2 {
            store.reset().await.unwrap();
            store
                .with_checkpoint_source(|db, _, _| {
                    assert_eq!(oracle(db), 0);
                    Ok(())
                })
                .unwrap();
            store
                .with_checkpoint_target(
                    &Default::default(),
                    Vec::new(),
                    |_| anyhow::bail!("unexpected pending copy"),
                    |_, _| anyhow::bail!("unexpected pending copy"),
                    |db, _| {
                        db.restore(
                            rusqlite::MAIN_DB,
                            &path,
                            None::<fn(rusqlite::backup::Progress)>,
                        )?;
                        Ok(())
                    },
                )
                .unwrap();
            store
                .with_checkpoint_source(|db, _, _| {
                    assert_eq!(oracle(db), 4);
                    Ok(())
                })
                .unwrap();
        }
    }
}
