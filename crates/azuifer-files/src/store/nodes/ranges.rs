//! Byte ranges of a file: Put Range, Clear Range, reads with an optional MD5, and the
//! allocated-range listing.

use super::{
    Env, ShareRow, Store, Want, begin, check_file_lease, check_not_read_only, check_quota, content,
    db_error, find, finish, is_nfs, resolve, save_node,
    shares::{self, ShareRef, load_share},
    touch,
};
use crate::{
    error::{Error, Result},
    lease::{Kind, Use, after_write},
    model::{NodeInfo, TimeSpec},
    name::EntryPath,
    store::Mode,
    time::TICKS_PER_MILLI,
};
use azuifer_core::{extent_readers::READ_AT_ONCE, ranges::RangeMap};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use md5::{Digest as _, Md5};
use rusqlite::Connection;
use std::ops::Range;

const MAX_MD5_RANGE: u64 = 4 * 1024 * 1024;
const SECTOR: u64 = 512;

/// How an SMB `Clear Range` splits `[offset, offset + length)` against 512-byte sectors:
/// completely covered sectors (`free`) are deallocated, while any partly covered sectors
/// (`zero_fills`) are zero-filled in place so they stay or become allocated (live, F-39).
#[derive(Debug, Default, Eq, PartialEq)]
struct SectorClearPlan {
    free: Option<Range<u64>>,
    zero_fills: [Option<Range<u64>>; 2],
}

impl SectorClearPlan {
    fn zero_fills(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        self.zero_fills.iter().flatten().cloned()
    }
}

fn sector_clear_plan(offset: u64, length: u64, file_length: u64) -> SectorClearPlan {
    let end = offset.saturating_add(length).min(file_length);
    if offset >= end {
        return SectorClearPlan::default();
    }
    let full_start = offset.div_ceil(SECTOR).saturating_mul(SECTOR);
    let full_end = if end == file_length {
        file_length
    } else {
        (end / SECTOR) * SECTOR
    };
    if full_start < full_end {
        SectorClearPlan {
            free: Some(full_start..full_end),
            zero_fills: [
                (offset < full_start).then_some(offset..full_start),
                (full_end < end).then_some(full_end..end),
            ],
        }
    } else {
        SectorClearPlan {
            free: None,
            zero_fills: [Some(offset..end), None],
        }
    }
}

/// A `bytes=start-end` read range; `end` is inclusive and optional.
#[derive(Clone, Copy)]
pub(crate) struct ReadRange {
    pub(crate) start: u64,
    pub(crate) end: Option<u64>,
}

pub(crate) struct ReadOptions {
    pub(crate) lease_id: Option<String>,
    pub(crate) conditions: crate::model::Conditions,
    pub(crate) range: Option<ReadRange>,
    /// Return the MD5 of the returned range (`x-ms-range-get-content-md5`).
    pub(crate) want_md5: bool,
    /// False for Get File Properties, which reads no bytes.
    pub(crate) with_body: bool,
}

pub(crate) struct FileRead {
    pub(crate) info: NodeInfo,
    /// The returned byte range when the read was ranged.
    pub(crate) range: Option<Range<u64>>,
    pub(crate) body: content::FileBody,
    pub(crate) md5: Option<String>,
}

pub(crate) struct RangeListing {
    pub(crate) info: NodeInfo,
    pub(crate) ranges: Vec<Range<u64>>,
    pub(crate) cleared: Vec<Range<u64>>,
}

impl Store {
    /// Writes staged bytes at `offset` as a new extent (Put Range, `x-ms-write: update`).
    pub(crate) async fn put_range(
        &self,
        target: ShareRef,
        path: EntryPath,
        lease_id: Option<String>,
        offset: u64,
        data: content::Staged,
        last_write: TimeSpec,
    ) -> Result<NodeInfo> {
        self.run_with(Some(data), move |db, env, extent| {
            let extent = extent.ok_or(Error::Internal)?;
            let now = env.clock.now_millis();
            let (tx, share) = begin(db, &target)?;
            let mut node = find(&tx, &share, &path, Want::Regular)?;
            check_file_lease(&node, now, lease_id.as_deref(), Use::Write)?;
            check_not_read_only(&node)?;
            stamp_write(&mut node, last_write, now);
            publish_range(tx, env, &share, node, offset, extent)
        })
        .await
    }
}

fn stamp_write(node: &mut NodeInfo, last_write: TimeSpec, now: i64) {
    node.last_write = last_write.resolve(now, node.last_write);
    node.change = now * TICKS_PER_MILLI;
    after_write(Kind::File, &mut node.lease, now);
    touch(node, now);
}

pub(super) fn publish_range(
    tx: rusqlite::Transaction<'_>,
    env: &Env,
    share: &ShareRow,
    node: NodeInfo,
    offset: u64,
    extent: content::Extent,
) -> Result<NodeInfo> {
    let end = offset
        .checked_add(extent.length)
        .filter(|end| *end <= node.length)
        .ok_or(Error::InvalidRange)?;
    let old = content::load_window(&tx, share.id, node.file_id, node.length, offset..end)?;
    let mut new = old.clone();
    new.write(offset, extent.length, extent.id.clone(), 0)
        .map_err(|_| Error::InvalidRange)?;
    check_quota(&tx, share, new.allocated_bytes(), old.allocated_bytes())?;
    content::save_map(&tx, share.id, node.file_id, &old, &new)?;
    let mut reclaim = content::Reclaim::default();
    reclaim.add_map(&old);
    save_node(&tx, share.id, &node)?;
    finish(tx, env, reclaim, Some(extent))?;
    Ok(node)
}

impl Store {
    /// Clears a range (Put Range, `x-ms-write: clear`). On SMB shares, sectors completely
    /// covered by the clear are deallocated while sectors only partly covered are zero-filled
    /// and remain/become allocated (live, F-39 / WD-071). NFS stays byte-exact pending live
    /// NFS evidence.
    pub(crate) async fn clear_range(
        &self,
        target: ShareRef,
        path: EntryPath,
        lease_id: Option<String>,
        offset: u64,
        length: u64,
        last_write: TimeSpec,
    ) -> Result<NodeInfo> {
        self.run(move |db, env| {
            let now = env.clock.now_millis();
            let (tx, share) = begin(db, &target)?;
            let mut node = find(&tx, &share, &path, Want::Regular)?;
            check_file_lease(&node, now, lease_id.as_deref(), Use::Write)?;
            check_not_read_only(&node)?;
            if offset
                .checked_add(length)
                .is_none_or(|end| end > node.length)
            {
                return Err(Error::InvalidRange);
            }
            let old = content::load_map(&tx, share.id, node.file_id, node.length)?;
            let mut new = old.clone();
            let mut created_extent = None;
            if is_nfs(&share) {
                new.clear(offset, length).map_err(|_| Error::InvalidRange)?;
            } else {
                let plan = sector_clear_plan(offset, length, node.length);
                if let Some(free) = &plan.free {
                    new.clear(free.start, free.end - free.start)
                        .map_err(|_| Error::InvalidRange)?;
                }
                if let Some(extent_len) = plan.zero_fills().map(|part| part.end - part.start).max()
                {
                    let extent = content::new_extent_id();
                    for part in plan.zero_fills() {
                        new.write(part.start, part.end - part.start, extent.clone(), 0)
                            .map_err(|_| Error::InvalidRange)?;
                    }
                    check_quota(&tx, &share, new.allocated_bytes(), old.allocated_bytes())?;
                    if let Err(error) = content::publish_zeros(&env.mode, &extent, extent_len) {
                        content::discard(env, &[extent]);
                        return Err(error);
                    }
                    created_extent = Some(extent);
                }
            }
            let result = (|| {
                content::save_map(&tx, share.id, node.file_id, &old, &new)?;
                let mut reclaim = content::Reclaim::default();
                reclaim.add_map(&old);
                stamp_write(&mut node, last_write, now);
                save_node(&tx, share.id, &node)?;
                let free = reclaim.finish(&tx)?;
                Ok(free)
            })();
            match result {
                Ok(free) => {
                    if let Err(error) = azuifer_core::durable::commit(tx).map_err(db_error) {
                        if let Some(extent) = created_extent {
                            content::discard(env, std::slice::from_ref(&extent));
                        }
                        return Err(error);
                    }
                    content::discard(env, &free);
                    Ok(node)
                }
                Err(error) => {
                    drop(tx);
                    if let Some(extent) = created_extent {
                        content::discard(env, std::slice::from_ref(&extent));
                    }
                    Err(error)
                }
            }
        })
        .await
    }

    pub(crate) async fn read_file(
        &self,
        target: ShareRef,
        path: EntryPath,
        options: ReadOptions,
    ) -> Result<FileRead> {
        let find = move |db: &mut Connection, env: &Env| {
            let ReadOptions {
                lease_id,
                conditions,
                range,
                want_md5,
                with_body,
            } = options;
            let share = shares::load_share(db, &target)?;
            let node = find(
                db,
                &share,
                &path,
                if with_body { Want::Regular } else { Want::File },
            )?;
            check_file_lease(
                &node,
                env.clock.now_millis(),
                lease_id.as_deref(),
                Use::Read,
            )?;
            conditions.check(&node.etag, node.modified)?;
            let window = match range {
                Some(range) => {
                    if range.start >= node.length {
                        return Err(Error::InvalidRange);
                    }
                    let end = range
                        .end
                        .map_or(node.length, |end| end.saturating_add(1).min(node.length));
                    Some(range.start..end)
                }
                None => None,
            };
            let span = window.clone().unwrap_or(0..node.length);
            if want_md5 && span.end - span.start > MAX_MD5_RANGE {
                return Err(Error::InvalidHeaderValue);
            }
            if !with_body {
                return Ok((node, window, content::FileBody::empty(), None));
            }
            let map = content::load_window(db, share.id, node.file_id, node.length, span.clone())?;
            let body = content::FileBody::open(env, &map, span.start, span.end - span.start)?;
            // Pinned, so nothing can remove it once the lock is free.
            let small = span.end - span.start <= READ_AT_ONCE;
            let whole = want_md5 || small && matches!(env.mode, Mode::Disk { .. });
            Ok((node, window, body, whole.then_some(want_md5)))
        };
        self.read_then(find, |(info, range, mut body, whole)| {
            let mut md5 = None;
            if let Some(want_md5) = whole {
                let bytes = body.into_vec()?;
                md5 = want_md5.then(|| STANDARD.encode(Md5::digest(&bytes)));
                body = content::FileBody::from_vec(bytes);
            }
            Ok(FileRead {
                info,
                range,
                body,
                md5,
            })
        })
        .await
    }

    /// Allocated ranges of a file, or the difference against an earlier share snapshot.
    pub(crate) async fn list_ranges(
        &self,
        target: ShareRef,
        path: EntryPath,
        lease_id: Option<String>,
        window: Option<Range<u64>>,
        previous: Option<i64>,
    ) -> Result<RangeListing> {
        self.read(move |db, env| {
            // A symbolic link lists as a file with no allocated ranges (live, F-17).
            let share = shares::load_share(db, &target)?;
            let node = find(db, &share, &path, Want::File)?;
            check_file_lease(
                &node,
                env.clock.now_millis(),
                lease_id.as_deref(),
                Use::Read,
            )?;
            let map = content::load_map(db, share.id, node.file_id, node.length)?;
            let window = window.unwrap_or(0..node.length);
            let clip = |ranges: Vec<Range<u64>>| -> Vec<Range<u64>> {
                ranges
                    .into_iter()
                    .filter_map(|range| {
                        let (start, end) =
                            (range.start.max(window.start), range.end.min(window.end));
                        (start < end).then_some(start..end)
                    })
                    .collect()
            };
            let (ranges, cleared) = if let Some(previous) = previous {
                if target.snapshot.is_some_and(|current| previous >= current) {
                    return Err(Error::PreviousSnapshotCannotBeNewer);
                }
                let earlier = ShareRef {
                    snapshot: Some(previous),
                    ..target.clone()
                };
                let earlier_share = load_share(db, &earlier).map_err(|error| match error {
                    Error::ShareSnapshotNotFound => Error::PreviousSnapshotNotFound,
                    other => other,
                })?;
                let before = match resolve(db, earlier_share.id, &path)?.node {
                    Some(old) if !old.directory => {
                        if old.file_id != node.file_id {
                            return Err(Error::FileGenerationMismatch);
                        }
                        content::load_map(db, earlier_share.id, old.file_id, old.length)?
                    }
                    _ => RangeMap::new(0),
                };
                let diff = map.diff(&before);
                (clip(diff.changed), clip(diff.cleared))
            } else {
                let allocated = map.allocated_ranges();
                // Sectors were recorded on SMB shares only.
                let allocated = if is_nfs(&share) {
                    allocated
                } else {
                    sector_aligned(allocated, node.length)
                };
                (clip(allocated), Vec::new())
            };
            Ok(RangeListing {
                info: node,
                ranges,
                cleared,
            })
        })
        .await
    }
}

/// Azure Files allocates in 512-byte sectors, so List Ranges reports whole sectors, joins the
/// ones that touch and stops at the end of the file (live, F-05 and F-39).
pub(in crate::store) fn sector_aligned(ranges: Vec<Range<u64>>, length: u64) -> Vec<Range<u64>> {
    let mut aligned: Vec<Range<u64>> = Vec::new();
    for range in ranges {
        let start = range.start / SECTOR * SECTOR;
        let end = range
            .end
            .div_ceil(SECTOR)
            .saturating_mul(SECTOR)
            .min(length);
        if start >= end {
            continue;
        }
        match aligned.last_mut() {
            Some(last) if start <= last.end => last.end = last.end.max(end),
            _ => aligned.push(start..end),
        }
    }
    aligned
}

#[cfg(test)]
#[allow(clippy::single_range_in_vec_init)] // one-range lists are the cases under test
mod tests {
    use super::{sector_aligned, sector_clear_plan};

    #[test]
    fn allocation_is_reported_in_whole_sectors_cut_at_the_end_of_the_file() {
        assert_eq!(sector_aligned(vec![0..8], 16), [0..16]);
        assert_eq!(sector_aligned(vec![0..8], 1 << 20), [0..512]);
        assert_eq!(
            sector_aligned(vec![10_000..10_008], 1 << 20),
            [9728..10_240]
        );
        assert_eq!(sector_aligned(vec![900..1000], 1000), [512..1000]);
        assert_eq!(
            sector_aligned(Vec::new(), 1000),
            Vec::<std::ops::Range<u64>>::new()
        );
    }

    #[test]
    fn ranges_in_touching_sectors_are_joined_and_others_are_not() {
        assert_eq!(sector_aligned(vec![0..8, 512..520], 4096), [0..1024]);
        assert_eq!(
            sector_aligned(vec![0..8, 1024..1032], 4096),
            [0..512, 1024..1536]
        );
        assert_eq!(sector_aligned(vec![0..600, 700..800], 4096), [0..1024]);
    }

    #[test]
    fn sector_clear_plan_splits_full_and_partial_sectors_including_unaligned_eof() {
        let check =
            |offset, len, file_len, expected_free, expected_fills: &[std::ops::Range<u64>]| {
                let plan = sector_clear_plan(offset, len, file_len);
                assert_eq!(plan.free, expected_free);
                assert_eq!(plan.zero_fills().collect::<Vec<_>>(), expected_fills);
            };
        // F-39 partial clear across four sectors: left partial, two full, right partial.
        check(100, 1900, 1 << 20, Some(512..1536), &[100..512, 1536..2000]);
        // F-39 clear strictly inside sector 0.
        check(0, 8, 1 << 20, None, &[0..8]);
        // Straddling one sector boundary with no completely covered sector.
        check(100, 500, 1 << 20, None, &[100..600]);
        // Full sector aligned clear frees without zero-fill.
        check(512, 1024, 4096, Some(512..1536), &[]);
        // Non-512-aligned EOF: aligned start to exact EOF frees the tail sector; unaligned start keeps it.
        check(512, 488, 1000, Some(512..1000), &[]);
        check(600, 400, 1000, None, &[600..1000]);
        check(100, 900, 1000, Some(512..1000), &[100..512]);
    }

    #[tokio::test]
    async fn a_panic_in_the_clean_up_after_a_commit_keeps_the_new_content() {
        use super::*;
        use crate::store::tests::{create_share, new_file, path, read, share_ref, stage, write};

        let directory = tempfile::tempdir().unwrap();
        for location in [None, Some(directory.path())] {
            let clock = azuifer_core::clock::Clock::new();
            let store = Store::open(location, 1 << 20, clock).unwrap();
            create_share(&store, "share").await;
            new_file(&store, "share", "file", 4).await;
            write(&store, "share", "file", 0, b"old!").await.unwrap();
            let staged = stage(&store, b"new!").await;
            let interrupted = store
                .run_with(Some(staged), |db, env, extent| {
                    let (tx, share) = begin(db, &share_ref("share"))?;
                    let node = find(&tx, &share, &path("file"), Want::Regular)?;
                    content::PANIC_IN_DISCARD.set(true);
                    publish_range(tx, env, &share, node, 0, extent.unwrap())
                })
                .await;
            assert_eq!(interrupted.err(), Some(Error::Internal));
            assert_eq!(read(&store, "share", "file").await, b"new!");
        }
    }
}
