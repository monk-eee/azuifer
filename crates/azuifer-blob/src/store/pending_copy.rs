//! Copy Blob operations held pending until the injected clock reaches their due time
//! (ADR-0068).
//!
//! A held copy commits its destination as an empty block blob whose copy state is
//! `pending`, and keeps the source bytes in memory. Every metadata action first completes
//! the copies that are due, as it already sweeps expired blobs, so the clock alone (the
//! system clock, or `--test-clock`) moves a copy from `pending` to `success`. The staged
//! bytes do not survive a restart: reopening a store fails the copies it finds pending.

use super::{
    Mode, Store, Uploaded, blob, blob_params, check_memory_quota, db_error, internal, new_entity,
    reclaim, require_blob, sqlite_int,
};
use crate::{blob::encryption::BlobEncryption, domain::BlobWrite};
use azuifer_core::{
    copy_state::{CopyState, CopyStatus},
    domain::{BlobKey, ContentLength, CopyRecord, Entity, Error, Result},
    lease::{LeaseId, LeaseNeed, LeaseOwner},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rusqlite::{Connection, params};
use std::{collections::HashMap, sync::Mutex, time::Duration};
mod checkpoint;
pub use checkpoint::HeldCopy;

/// A held copy: the bytes to deliver and what the destination reports meanwhile.
pub(super) struct Staged {
    key: BlobKey,
    id: String,
    md5: [u8; 16],
    length: ContentLength,
    data: super::UploadedData,
    due: i64,
}

/// Held copies by destination (`account`, `container`, `name`); a destination holds at most one.
pub(super) type Registry = Mutex<HashMap<[String; 3], Staged>>;

pub(super) fn has_due(registry: &Registry, now: i64) -> Result<bool> {
    let held = registry
        .lock()
        .map_err(|_| internal("poisoned pending copies"))?;
    Ok(held.values().any(|staged| staged.due <= now))
}

fn slot(key: &BlobKey) -> [String; 3] {
    blob_params(key).map(str::to_owned)
}

const INTERRUPTED: &str = "The copy was interrupted before it finished.";
const OUT_OF_MEMORY: &str = "The destination could not hold the copied bytes.";

impl Store {
    /// Copy Blob held pending: publishes the destination empty with `pending` copy state
    /// and delivers `upload` once `delay` has passed on the store's clock.
    pub(crate) async fn put_blob_pending(
        &self,
        key: BlobKey,
        mut options: BlobWrite,
        upload: Uploaded,
        delay: Duration,
    ) -> Result<(Entity, BlobEncryption)> {
        let record = options
            .copy
            .clone()
            .ok_or_else(|| internal("a held copy needs a copy record"))?;
        let delay = i64::try_from(delay.as_millis()).unwrap_or(i64::MAX);
        let due = self.0.clock.now_millis().saturating_add(delay);
        let total = upload.length.0;
        let md5 = options
            .md5
            .or(upload.checksums.md5)
            .ok_or_else(|| internal("a copied body has no MD5"))?;
        options.copy = Some(CopyRecord {
            state: CopyState::pending(due, total),
            ..record.clone()
        });
        let placeholder = self
            .begin_upload(ContentLength(0))
            .await?
            .finish(None)
            .await?;
        let (entity, encryption) = self.put_blob(key.clone(), options, placeholder).await?;
        self.0
            .pending_copies
            .lock()
            .map_err(|_| internal("poisoned pending copies"))?
            .insert(
                slot(&key),
                Staged {
                    key,
                    id: record.id,
                    md5,
                    length: upload.length,
                    data: upload.data,
                    due,
                },
            );
        Ok((entity, encryption))
    }

    /// Abort Copy Blob: cancels a pending copy, leaving the destination empty with its
    /// properties and metadata. A copy that is not pending is `NoPendingCopyOperation`.
    pub(crate) async fn abort_copy(
        &self,
        key: BlobKey,
        copy_id: String,
        lease: Option<LeaseId>,
    ) -> Result<()> {
        let aborted = key.clone();
        // Live Azure answers the nil GUID for a pending copy with `InvalidInput` (B-60).
        let nil = copy_id.trim_matches(['0', '-']).is_empty();
        self.run(move |db, _, now| {
            let row = require_blob(db, &key, now)?;
            row.lease
                .check(lease, LeaseNeed::Optional, LeaseOwner::Blob, now)?;
            match row.info.copy {
                Some(copy) if nil && copy.state.is_pending() => Err(Error::InvalidCopyId),
                Some(copy) if copy.id != copy_id => Err(Error::CopyIdMismatch),
                Some(copy) if copy.state.is_pending() => {
                    set_state(db, &key, &copy.state.ended(CopyStatus::Aborted, ""), now)
                }
                _ => Err(Error::NoPendingCopy),
            }
        })
        .await?;
        self.0
            .pending_copies
            .lock()
            .map_err(|_| internal("poisoned pending copies"))?
            .remove(&slot(&aborted));
        Ok(())
    }
}

/// Completes every held copy whose due time has come. Runs before each metadata action.
pub(super) fn complete_due(
    db: &mut Connection,
    mode: &Mode,
    registry: &Registry,
    now: i64,
) -> Result<()> {
    let due: Vec<Staged> = {
        let mut held = registry
            .lock()
            .map_err(|_| internal("poisoned pending copies"))?;
        if held.is_empty() {
            return Ok(());
        }
        let ready: Vec<[String; 3]> = held
            .iter()
            .filter(|(_, staged)| staged.due <= now)
            .map(|(slot, _)| slot.clone())
            .collect();
        ready.iter().filter_map(|slot| held.remove(slot)).collect()
    };
    due.into_iter()
        .try_for_each(|staged| deliver(db, mode, staged, now))
}

/// Replaces the empty destination with the copied bytes, leaving its tags, protection,
/// version and creation time as the start of the copy set them.
fn deliver(db: &mut Connection, mode: &Mode, staged: Staged, now: i64) -> Result<()> {
    let Staged {
        key,
        id,
        md5,
        length,
        data,
        ..
    } = staged;
    let tx = db.transaction().map_err(db_error)?;
    let Some(row) = blob(&tx, &key, now)? else {
        return Ok(());
    };
    let Some(copy) = row
        .info
        .copy
        .as_ref()
        .filter(|copy| copy.id == id && copy.state.is_pending())
    else {
        return Ok(());
    };
    let state = copy.state.clone();
    let length = length.0;
    if check_memory_quota(&tx, mode, 0, length).is_err() {
        drop(tx);
        return set_state(
            db,
            &key,
            &state.ended(CopyStatus::Failed, OUT_OF_MEMORY),
            now,
        );
    }
    let entity = new_entity(now)?;
    let [account, container, name] = blob_params(&key);
    tx.execute(
        "UPDATE blobs SET id=?1, etag=?1, modified=?2, length=?3, md5=?4, bytes=?5,
                copy_completed=?2, copy_state=''
         WHERE account=?6 AND container=?7 AND name=?8",
        params![
            entity.id,
            sqlite_int(entity.modified)?,
            sqlite_int(length)?,
            STANDARD.encode(md5),
            data.bytes(),
            account,
            container,
            name
        ],
    )
    .map_err(db_error)?;
    data.persist(mode, entity.id)?;
    tx.commit().map_err(db_error)?;
    reclaim(db, mode, row.info.entity.id)?;
    Ok(())
}

/// Records how a copy ended and when, without touching the blob's content or ETag.
fn set_state(db: &Connection, key: &BlobKey, state: &CopyState, now: i64) -> Result<()> {
    let [account, container, name] = blob_params(key);
    db.execute(
        "UPDATE blobs SET copy_state=?1, copy_completed=?2
         WHERE account=?3 AND container=?4 AND name=?5",
        params![state.encode(), now / 1000, account, container, name],
    )
    .map_err(db_error)?;
    Ok(())
}

/// Fails the copies a previous process left pending: their bytes were only in memory.
pub(super) fn fail_interrupted(db: &Connection, now: i64) -> Result<()> {
    let held: Vec<(String, String, String, String)> = db
        .prepare("SELECT account, container, name, copy_state FROM blobs WHERE copy_state LIKE 'pending|%'")
        .map_err(db_error)?
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(db_error)?
        .collect::<rusqlite::Result<_>>()
        .map_err(db_error)?;
    for (account, container, name, text) in held {
        let state = CopyState::decode(&text).ended(CopyStatus::Failed, INTERRUPTED);
        db.execute(
            "UPDATE blobs SET copy_state=?1, copy_completed=?2
             WHERE account=?3 AND container=?4 AND name=?5",
            params![state.encode(), now / 1000, account, container, name],
        )
        .map_err(db_error)?;
    }
    Ok(())
}
