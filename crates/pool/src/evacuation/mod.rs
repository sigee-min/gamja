//! Drain-only evacuation: preserve every logical B+Tree row (including branch overlays and
//! history) and rewrite all B+Tree and out-of-line value pages onto non-excluded devices.
use crate::Pool;
use model::{Error, Result};
use replication::RebalanceThrottle;
use std::sync::{Arc, atomic::AtomicU32};
use volume::{
    PAGE_BYTES, SEGMENT_BYTES,
    tree::{BulkBuilder, BulkEstimate, WISK_KEY_INLINE_MAX_BYTES},
};
#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub copied_chunks: u64,
    pub copied_bytes: u64,
    pub rows: u64,
    pub generation: u64,
}
pub fn remove(
    pool: &Pool,
    device: u32,
    progress: impl FnMut(u64, u64) -> Result<()>,
) -> Result<Stats> {
    remove_with_throttle(pool, device, None, progress)
}

/// Evacuate `device` while pacing copied payload chunks against a live MB/s limit (`0` = uncapped).
pub fn remove_with_limit_mbps(
    pool: &Pool,
    device: u32,
    limit_mbps: Arc<AtomicU32>,
    progress: impl FnMut(u64, u64) -> Result<()>,
) -> Result<Stats> {
    let throttle = RebalanceThrottle::with_monotonic_clock(limit_mbps);
    remove_with_throttle(pool, device, Some(&throttle), progress)
}

/// Evacuate `device` while pacing copied payload chunks through `throttle` (`None` = uncapped).
pub fn remove_with_throttle(
    pool: &Pool,
    device: u32,
    throttle: Option<&RebalanceThrottle>,
    mut progress: impl FnMut(u64, u64) -> Result<()>,
) -> Result<Stats> {
    let store = pool.raw_store();
    store.maintenance(|session| {
        let _memory = session.reserve_memory(6 * 1024 * 1024)?;
        session.group().exclude_device(device)?;
        let source = session.snapshot()?;
        let mut estimate = BulkEstimate::default();
        let mut total = 0u64;
        let mut chunks = 0u64;
        let mut rows = source.try_clone()?.export(None)?;
        while let Some(row) = rows.next_row()? {
            estimate.add(row.key().len(), row.value().len())?;
            if let Some((a, n)) =
                crate::blob::NativeBlob::payload_reference(row.key(), row.value())?
                && a.device == device
            {
                total = total
                    .checked_add(n as u64)
                    .ok_or(Error::InvalidArgument("evacuation size overflow".into()))?;
                chunks += 1;
            } else if row.value().len() > WISK_KEY_INLINE_MAX_BYTES {
                total = total
                    .checked_add(row.value().len() as u64)
                    .ok_or(Error::InvalidArgument("evacuation size overflow".into()))?;
                chunks += 1;
            }
            if estimate.entries().is_multiple_of(256) {
                progress(0, 0)?;
            }
        }
        drop(rows);
        let per = SEGMENT_BYTES - PAGE_BYTES as u64;
        let needed = estimate
            .pages_upper_bound()?
            .div_ceil(per / PAGE_BYTES as u64)
            + (total + chunks * PAGE_BYTES as u64).div_ceil(per - model::cdc::MAX_BYTES as u64)
            + 2;
        if session.group().empty_segment_capacity(per as usize)? < needed {
            return Err(Error::ResourceExhausted(
                "insufficient destination extents for evacuation and COW rewrite".into(),
            ));
        }
        let mut builder = BulkBuilder::new();
        let mut stats = Stats::default();
        let mut rows = source.try_clone()?.export(None)?;
        progress(0, total)?;
        while let Some(row) = rows.next_row()? {
            if row.value().len() > WISK_KEY_INLINE_MAX_BYTES {
                let len = row.value().len() as u64;
                if let Some(throttle) = throttle {
                    throttle.pace_checked(len, || progress(stats.copied_bytes, total))?;
                }
                stats.copied_chunks += 1;
                stats.copied_bytes += len;
                progress(stats.copied_bytes, total)?;
            }
            builder.push(session.group(), row.key(), row.value())?;
            stats.rows += 1;
            if stats.rows.is_multiple_of(256) {
                progress(stats.copied_bytes, total)?;
            }
        }
        let tree = builder.finish(session.group())?;
        drop(rows);
        drop(source);
        session.group().commit(tree.root())?;
        stats.generation = session.group().finish_remove_device(device, |reader| {
            crate::blob::references::visit(reader, reader.root(), &mut |address, _| {
                if address.device == device {
                    return Err(Error::Corruption(
                        "payload still references retiring device".into(),
                    ));
                }
                Ok(())
            })?;
            Ok(())
        })?;
        Ok(stats)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::branch::BranchStore;
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq};
    use volume::Limits;

    #[test]
    fn evacuation_relocates_out_of_line_rows_and_branch_overlays() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let [a, b, c] = ["a.img", "b.img", "c.img"].map(|n| dir.path().join(n));
        let pool = Pool::create_image(&a, 16 << 20, Limits::default())?;
        pool.raw_store().join_online_image(&b, 128 << 20)?;

        // Fill device 0's btree_region capacity with out-of-line B+Tree rows so subsequent rows spill onto device 1.
        for i in 0..80u32 {
            let filler = vec![(i as u8).wrapping_add(11); 64 * 1024];
            pool.raw_store()
                .transaction(|tx| tx.put(format!("filler/{i:02}").as_bytes(), &filler))?;
        }
        assert!(
            pool.raw_store()
                .stats()?
                .devices
                .iter()
                .any(|d| d.id == 1 && d.committed_tail > volume::format::DATA_START),
            "expected filler rows to spill onto device 1"
        );

        let main_key = b"\x82tbl/vec/evac-main";
        let main_payload = vec![0xA5u8; 64 * 1024];
        let br_key = b"\x82tbl/vec/evac-branch";
        let br_payload_v1 = vec![0x5Au8; 32 * 1024];
        let br_payload_v2 = vec![0x3Cu8; 32 * 1024];

        pool.raw_store()
            .transaction(|tx| tx.put(main_key, &main_payload))?;

        // Also test branch overlay + parent overlay history (`\x82branch_ohist/`) rows on device 1.
        let branches = BranchStore::new(
            pool.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let parent = BranchId::parse("evac-parent")?;
        branches.create_branch(&CreateBranchReq {
            branch_id: parent.clone(),
            parent_branch: None,
            scope: BranchScope::Table("vec".into()),
            as_of: None,
            owner: None,
        })?;
        branches
            .open_view(&parent, None)?
            .put(br_key, &br_payload_v1)?;

        let child = BranchId::parse("evac-child")?;
        branches.create_branch(&CreateBranchReq {
            branch_id: child.clone(),
            parent_branch: Some(parent.clone()),
            scope: BranchScope::Table("vec".into()),
            as_of: None,
            owner: None,
        })?;
        branches
            .open_view(&parent, None)?
            .put(br_key, &br_payload_v2)?;

        pool.raw_store().join_online_image(&c, 512 << 20)?;
        pool.drain(std::time::Duration::from_secs(3))?;
        let stats = remove(&pool, 1, |_, _| Ok(()))?;
        assert!(stats.copied_chunks >= 3);
        drop(branches);
        drop(pool);

        // Reopen without device 1 (`b.img`) and verify all 3 payloads read cleanly.
        let reopened = Pool::open(&[a, c], Limits::default())?;
        let snap = reopened.raw_store().snapshot()?;
        assert_eq!(snap.get(main_key)?.unwrap().as_ref(), main_payload);

        let r_branches = BranchStore::new(
            reopened.raw_store(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let p_view = r_branches.open_view(&parent, None)?;
        assert_eq!(p_view.get(br_key)?.unwrap().as_ref(), br_payload_v2);

        let c_view = r_branches.open_view(&child, None)?;
        assert_eq!(c_view.get(br_key)?.unwrap().as_ref(), br_payload_v1);
        Ok(())
    }
}
