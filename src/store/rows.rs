//! Row mappers shared by the store modules.

use super::{BlobRow, entity_row, metadata_column, row_uint};
use crate::{
    blob_tags::Tags,
    domain::{BlobInfo, ContentHeaders, ContentLength, CopyInfo},
    lease::{LeaseId, LeaseKind, StoredLease},
};
use rusqlite::Row;

/// Reads the four lease columns starting at `first`.
pub(super) fn lease_row(row: &Row<'_>, first: usize) -> rusqlite::Result<StoredLease> {
    let id: Option<String> = row.get(first)?;
    let id = id
        .map(|text| LeaseId::parse(&text))
        .transpose()
        .map_err(|_| {
            rusqlite::Error::InvalidColumnType(
                first,
                "lease_id".into(),
                rusqlite::types::Type::Text,
            )
        })?;
    Ok(StoredLease {
        id,
        kind: LeaseKind::from_code(row.get(first + 1)?),
        duration: row.get(first + 2)?,
        deadline: row.get(first + 3)?,
    })
}

pub(super) fn blob_row(row: &Row<'_>, now: i64) -> rusqlite::Result<BlobRow> {
    let md5: String = row.get(10)?;
    let entity = entity_row(row)?;
    let created = row_uint(row, 3)?;
    let tier: String = row.get(12)?;
    let copy_id: String = row.get(18)?;
    let lease = lease_row(row, 14)?;
    Ok(BlobRow {
        info: BlobInfo {
            entity,
            created: if created == 0 {
                entity.modified
            } else {
                created
            },
            length: ContentLength(row_uint(row, 4)?),
            headers: ContentHeaders {
                content_type: row.get(5)?,
                encoding: row.get(6)?,
                language: row.get(7)?,
                disposition: row.get(8)?,
                cache_control: row.get(9)?,
            },
            md5: (!md5.is_empty()).then_some(md5),
            metadata: metadata_column(row, 11)?,
            tier: crate::domain::AccessTier::parse(&tier)
                .ok()
                .map(|tier| Ok::<_, rusqlite::Error>((tier, row_uint(row, 13)?)))
                .transpose()?,
            lease: lease.view(now),
            copy: if copy_id.is_empty() {
                None
            } else {
                Some(CopyInfo {
                    id: copy_id,
                    source: row.get(19)?,
                    completed: row_uint(row, 20)?,
                    state: crate::copy_state::CopyState::decode(&row.get::<_, String>(27)?),
                })
            },
            uncommitted: false,
            kind: crate::blob_page::BlobKind::from_stored(
                row.get(21)?,
                row.get(22)?,
                row.get(23)?,
                row.get(24)?,
            ),
            tags: Tags::new(),
            lifecycle: Default::default(),
            encryption: crate::blob_encryption::BlobEncryption::from_stored(
                row.get(25)?,
                row.get(26)?,
            ),
        },
        lease,
    })
}
