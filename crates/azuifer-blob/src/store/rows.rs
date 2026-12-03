//! Row mappers shared by the store modules.

use super::{BlobRow, entity_row, metadata_column, row_uint};
use crate::{blob::tags::Tags, domain::BlobInfo};
use azuifer_core::{
    domain::{ContentHeaders, ContentLength, CopyInfo},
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

pub(super) fn content_headers(row: &Row<'_>, first: usize) -> rusqlite::Result<ContentHeaders> {
    Ok(ContentHeaders {
        content_type: row.get(first)?,
        encoding: row.get(first + 1)?,
        language: row.get(first + 2)?,
        disposition: row.get(first + 3)?,
        cache_control: row.get(first + 4)?,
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
            headers: content_headers(row, 5)?,
            md5: (!md5.is_empty()).then_some(md5),
            metadata: metadata_column(row, 11)?,
            tier: azuifer_core::domain::AccessTier::parse(&tier)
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
                    state: azuifer_core::copy_state::CopyState::decode(&row.get::<_, String>(27)?),
                })
            },
            uncommitted: false,
            kind: crate::blob::page::BlobKind::from_stored(
                row.get(21)?,
                row.get(22)?,
                row.get(23)?,
                row.get(24)?,
            ),
            tags: Tags::new(),
            lifecycle: Default::default(),
            encryption: crate::blob::encryption::BlobEncryption::from_stored(
                row.get(25)?,
                row.get(26)?,
            ),
        },
        lease,
    })
}

#[cfg(test)]
mod tests {
    use super::lease_row;

    fn read(id: &str) -> rusqlite::Result<azuifer_core::lease::StoredLease> {
        let connection = rusqlite::Connection::open_in_memory().unwrap();
        connection.query_row("SELECT ?1, 1, -1, 0", [id], |row| lease_row(row, 0))
    }

    #[test]
    fn a_stored_lease_id_that_is_not_a_guid_is_a_typed_column_error_not_a_panic() {
        let error = read("not-a-lease-id").unwrap_err();
        assert!(
            matches!(error, rusqlite::Error::InvalidColumnType(0, ref name, _) if name == "lease_id"),
            "{error:?}"
        );
        let lease = read("5b5a8f56-6bd1-4a08-b2a5-3c0c1d6e0a55").unwrap();
        assert_eq!(
            lease.id.map(|id| id.text()).as_deref(),
            Some("5b5a8f56-6bd1-4a08-b2a5-3c0c1d6e0a55")
        );
    }

    fn one<T>(
        sql: &str,
        map: impl FnOnce(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
    ) -> rusqlite::Result<T> {
        rusqlite::Connection::open_in_memory()
            .unwrap()
            .query_row(sql, [], |row| map(row))
    }

    #[test]
    fn corrupt_numeric_and_metadata_columns_are_typed_errors_not_panics() {
        let negative = one("SELECT -1", |row| crate::store::row_uint(row, 0)).unwrap_err();
        assert!(
            matches!(negative, rusqlite::Error::IntegralValueOutOfRange(0, -1)),
            "{negative:?}"
        );
        assert_eq!(
            one("SELECT 7", |row| crate::store::row_uint(row, 0)).unwrap(),
            7
        );

        let broken = one("SELECT '{not json'", |row| {
            crate::store::metadata_column(row, 0)
        })
        .unwrap_err();
        assert!(
            matches!(broken, rusqlite::Error::FromSqlConversionFailure(0, _, _)),
            "{broken:?}"
        );
        assert!(
            one("SELECT '{}'", |row| crate::store::metadata_column(row, 0))
                .unwrap()
                .is_empty()
        );
    }
}
