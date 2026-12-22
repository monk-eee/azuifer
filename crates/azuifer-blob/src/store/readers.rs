//! Metadata references decide when content can be passed to the shared reader tracker.

use super::{Mode, db_error, extent};
use azuifer_core::domain::Result;
use rusqlite::Connection;
use std::sync::PoisonError;
use uuid::Uuid;

pub(super) fn referenced(db: &Connection, id: Uuid) -> Result<bool> {
    db.prepare_cached("SELECT EXISTS(SELECT 1 FROM namespace_content_refs WHERE id=?1)")
        .map_err(db_error)?
        .query_row([id], |row| row.get(0))
        .map_err(db_error)
}

/// Frees content that the committed metadata no longer needs. The writer connection is held. A
/// manifest can own slices of legacy content or of staged blocks shared by other manifests and
/// readers.
///
/// The change is already committed, so nothing here may fail the request: what cannot be freed now,
/// for example because the disk is full, waits for [`retry_leftovers`] or the next start.
pub(super) fn reclaim(db: &Connection, mode: &Mode, id: Uuid) {
    if let Err(error) = try_reclaim(db, mode, id) {
        tracing::warn!(?error, "could not free unused content; trying again later");
        if let Mode::Disk { leftovers, .. } = mode {
            leftovers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(id);
        }
    }
}

fn try_reclaim(db: &Connection, mode: &Mode, id: Uuid) -> Result<()> {
    // All or nothing, so that a retry still finds the slices of a manifest.
    let tx = db.unchecked_transaction().map_err(db_error)?;
    let mut files = Vec::new();
    retire(&tx, id, &mut files)?;
    tx.commit().map_err(db_error)?;
    for id in files {
        match mode {
            Mode::Disk {
                extents, read_pool, ..
            } => read_pool.reclaim(&extent(extents, id)),
            Mode::Memory { contents, .. } => contents.remove(id),
        }
    }
    Ok(())
}

/// Frees what an earlier [`reclaim`] could not. Stops at the first failure, so a disk that is
/// still full costs each request one attempt.
pub(super) fn retry_leftovers(db: &Connection, mode: &Mode) {
    let Mode::Disk { leftovers, .. } = mode else {
        return;
    };
    let mut leftovers = leftovers.lock().unwrap_or_else(PoisonError::into_inner);
    while let Some(id) = leftovers.last() {
        if try_reclaim(db, mode, *id).is_err() {
            return;
        }
        leftovers.pop();
    }
}

/// Remove unreachable metadata under the writer; never unlink until commit.
pub(super) fn retire(db: &Connection, id: Uuid, files: &mut Vec<Uuid>) -> Result<()> {
    if referenced(db, id)? {
        return Ok(());
    }
    let mut statement = db
        .prepare_cached("SELECT DISTINCT extent FROM block_content_ranges WHERE content_id=?1")
        .map_err(db_error)?;
    let slices = statement
        .query_map([id], |row| row.get::<_, Uuid>(0))
        .map_err(db_error)?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(db_error)?;
    drop(statement);
    let deleted = db
        .prepare_cached("DELETE FROM block_contents WHERE id=?1")
        .map_err(db_error)?
        .execute([id])
        .map_err(db_error)?;
    if deleted == 0 {
        files.push(id);
    }
    for physical in slices {
        if !referenced(db, physical)? {
            files.push(physical);
        }
    }
    Ok(())
}

pub(super) fn unlink(mode: &Mode, files: Vec<Uuid>) {
    match mode {
        Mode::Disk {
            extents, read_pool, ..
        } => read_pool.unlink(extents, files),
        Mode::Memory { contents, .. } => files.into_iter().for_each(|id| contents.remove(id)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Store;
    use azuifer_core::clock::Clock;
    use std::{fs, sync::mpsc};

    #[test]
    fn restore_drains_queued_unlinks_before_reusing_an_extent_name() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let store =
                Store::open(Some(directory.path()), 0, Clock::new(), Default::default()).unwrap();
            let mode = &store.0.mode;
            let Mode::Disk {
                extents, read_pool, ..
            } = mode
            else {
                unreachable!()
            };
            let create = || {
                let id = Uuid::new_v4();
                fs::write(extent(extents, id), b"old").unwrap();
                id
            };
            let ids = [create(), create()];
            let restored = extent(extents, ids[0]);
            let (release, held) = mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || held.recv());
            unlink(mode, ids.to_vec());
            assert!(restored.exists(), "writer performed the queued unlink");
            let overflow = [create(), create()];
            unlink(mode, overflow.to_vec());
            assert!(!extent(extents, overflow[0]).exists(), "cleanup queue grew");
            let paused = read_pool.pause().unwrap();
            assert!(
                !restored.exists(),
                "restore must drain even an unscheduled batch"
            );
            fs::write(&restored, b"restored").unwrap();
            drop(paused);
            let after_restore = [create(), create()];
            unlink(mode, after_restore.to_vec());
            assert!(
                !extent(extents, after_restore[0]).exists(),
                "queued a second worker"
            );
            release.send(()).unwrap();
            blocker.await.unwrap().unwrap();
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert_eq!(fs::read(restored).unwrap(), b"restored");
        });
    }
}
