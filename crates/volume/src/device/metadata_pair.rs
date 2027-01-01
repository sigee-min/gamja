//! Store-only two-page metadata coalescing. Public direct Groups remain unbuffered.
use super::*;
pub(super) struct MetadataPair {
    pub bytes: Box<AlignedPair>,
    pub device: usize,
    pub offset: u64,
    pub used: usize,
}
impl Group {
    /// Caller holds a Store-lifetime General lease for [`AlignedPair::BYTES`] payload bytes.
    pub(crate) fn enable_metadata_pair(&mut self) {
        self.staging.metadata_pair = Some(MetadataPair {
            bytes: Box::new(AlignedPair::zeroed()),
            device: 0,
            offset: 0,
            used: 0,
        });
    }
    pub(super) fn prepare_metadata_pair(&mut self, index: usize, offset: u64) -> Result<()> {
        let flush = self.staging.metadata_pair.as_ref().is_some_and(|pair| {
            pair.used != 0
                && (self.mode.maintenance
                    || self.health.fault.is_some()
                    || pair.device != index
                    || pair.offset + pair.used as u64 != offset)
        });
        if flush {
            self.flush_metadata_pair()?;
        }
        Ok(())
    }
    pub(super) fn flush_metadata_pair(&mut self) -> Result<()> {
        let Some(mut pair) = self.staging.metadata_pair.take() else {
            return Ok(());
        };
        let result = if pair.used == 0 {
            Ok(())
        } else {
            self.write_pages(pair.device, pair.offset, &pair.bytes[..pair.used])
        };
        if result.is_ok() {
            pair.used = 0;
        }
        self.staging.metadata_pair = Some(pair);
        result
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn metadata_pair_reserves_payload_bytes_at_exact_budget_threshold() {
        use crate::{Limits, Store};

        let dir = tempfile::tempdir().unwrap();
        let payload_bytes = std::mem::size_of::<AlignedPair>();
        let threshold = Limits::min_memory_bytes() + payload_bytes;
        for (memory_bytes, expected_charge) in [(threshold - 1, 0), (threshold, payload_bytes)] {
            let group =
                Group::create_image(dir.path().join(memory_bytes.to_string()), 16 << 20).unwrap();
            let store = Store::new(
                group,
                Limits {
                    memory_bytes,
                    cache_bytes: 0,
                    max_result_bytes: Limits::min_memory_bytes(),
                    ..Limits::default()
                },
            )
            .unwrap();

            let group = store.inner.group.lock().unwrap();
            let staged_bytes = group
                .staging
                .metadata_pair
                .as_ref()
                .map_or(0, |pair| pair.bytes.len());
            assert_eq!(staged_bytes, expected_charge, "budget {memory_bytes}");
            assert_eq!(store.budget_stats().used_bytes, expected_charge);
        }
    }

    #[test]
    fn metadata_pair_coalesces_rolls_over_respects_min_limits_and_fences_on_faults() {
        // 1. Coalescing halves two-page writes, serves unflushed bytes, handles rollback/class switch, and flushes on rollover.
        {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("pairs");
            let mut group = Group::create_image(&path, 16 << 20).unwrap();
            group.append_page(&[1; PAGE_BYTES]).unwrap();
            let before = io::write_syscalls();
            group.append_page(&[2; PAGE_BYTES]).unwrap();
            group.append_page(&[3; PAGE_BYTES]).unwrap();
            assert_eq!(io::write_syscalls() - before, 2);
            group.commit(None).unwrap();
            group.enable_metadata_pair();
            let before = io::write_syscalls();
            let first = group.append_page(&[4; PAGE_BYTES]).unwrap();
            assert_eq!(io::write_syscalls() - before, 0);
            validate_range(&Access::device(&group.devices[0]), first, PAGE_BYTES).unwrap();
            let reads = io::read_syscalls();
            assert_eq!(group.read_page(first).unwrap(), [4; PAGE_BYTES]);
            assert_eq!(io::read_syscalls() - reads, 0);
            let second = group.append_page(&[5; PAGE_BYTES]).unwrap();
            assert_eq!(io::write_syscalls() - before, 1);
            assert_eq!(group.read_page(second).unwrap(), [5; PAGE_BYTES]);
            let discarded = group.append_page(&[6; PAGE_BYTES]).unwrap();
            group.rollback_uncommitted().unwrap();
            let reused = group.append_page(&[7; PAGE_BYTES]).unwrap();
            assert_eq!(first, reused);
            assert!(group.read_page(discarded).is_err());
            group.commit(Some(reused)).unwrap();
            let reader = group.snapshot_reader().unwrap();
            let next = group.append_page(&[8; PAGE_BYTES]).unwrap();
            assert!(reader.validate_read(next, PAGE_BYTES).is_err());
            group.commit(None).unwrap();
            assert_eq!(group.staging.metadata_pair.as_ref().unwrap().used, 0);
            drop((reader, group));
            let group = Group::open(&[path]).unwrap();
            assert_eq!(group.read_page(next).unwrap(), [8; PAGE_BYTES]);

            // Odd buffered metadata page flushes cleanly before segment rollover.
            let roll = dir.path().join("rollover");
            let mut group =
                Group::create_image(&roll, 16 * (format::DATA_START + 2 * SEGMENT_BYTES)).unwrap();
            // Leave the open extent room for exactly one more page.
            group.append_page(&[11; PAGE_BYTES]).unwrap();
            let device = &mut group.devices[0];
            let cursor = device.data.as_mut().unwrap();
            cursor.used = (SEGMENT_BYTES - PAGE_BYTES as u64) as u32;
            device.tail = format::DATA_START + (cursor.segment + 1) * SEGMENT_BYTES - 4096;
            group.commit(None).unwrap();
            group.enable_metadata_pair();
            let last = group.append_page(&[4; PAGE_BYTES]).unwrap();
            let next = group.append_page(&[5; PAGE_BYTES]).unwrap();
            assert_eq!(last.segment + 1, next.segment);
            group.commit(Some(next)).unwrap();
            drop(group);
            let group = Group::open(&[roll]).unwrap();
            assert_eq!(group.read_page(last).unwrap(), [4; PAGE_BYTES]);
            assert_eq!(group.read_page(next).unwrap(), [5; PAGE_BYTES]);
        }

        // 2. Optional pair lease preserves minimum limits and writes maintenance pages through.
        {
            let dir = tempfile::tempdir().unwrap();
            let minimum = crate::tree::WORKING_BYTES
                + crate::budget::VIEW_BYTES
                + crate::budget::BACKEND_WORKING_BYTES
                + crate::tree::MAX_VALUE_BYTES
                + 128;
            let minimal = crate::Store::new(
                Group::create_image(dir.path().join("min"), 16 << 20).unwrap(),
                crate::Limits {
                    memory_bytes: minimum,
                    cache_bytes: 0,
                    max_result_bytes: minimum,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(minimal.budget_stats().used_bytes, 0);
            assert!(
                minimal
                    .inner
                    .group
                    .lock()
                    .unwrap()
                    .staging
                    .metadata_pair
                    .is_none()
            );

            let store = crate::Store::new(
                Group::create_image(dir.path().join("norm"), 16 << 20).unwrap(),
                crate::Limits {
                    cache_bytes: 0,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(store.budget_stats().used_bytes, AlignedPair::BYTES);
            store.drain(std::time::Duration::from_secs(1)).unwrap();
            store
                .maintenance(|session| {
                    let group = session.group();
                    group.append_page(&[0; PAGE_BYTES])?;
                    group.append_page(&[1; PAGE_BYTES])?;
                    let third = group.append_page(&[2; PAGE_BYTES])?;
                    assert_eq!(group.read_page(third)?, [2; PAGE_BYTES]);
                    assert_eq!(
                        session.group().staging.metadata_pair.as_ref().unwrap().used,
                        0
                    );
                    Ok(())
                })
                .unwrap();
            let budget = store.inner.budget.clone();
            drop(store);
            assert_eq!(budget.stats().used_bytes, 0);
        }

        // 3. Flush errors fence cleanly without publishing buffered pages.
        for action in [
            FaultAction::FailBefore,
            FaultAction::FailAfter,
            FaultAction::Tear { bytes: 777 },
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("fault");
            let mut group = Group::create_image(&path, 16 << 20).unwrap();
            let old = group.append_page(&[1; PAGE_BYTES]).unwrap();
            group.commit(Some(old)).unwrap();
            let snapshot = group.snapshot_reader().unwrap();
            group.enable_metadata_pair();
            let pending = group.append_page(&[2; PAGE_BYTES]).unwrap();
            group
                .inject_fault(Some(FaultInjection { event: 1, action }))
                .unwrap();
            assert!(group.append_page(&[3; PAGE_BYTES]).is_err());
            assert!(group.is_fenced());
            assert!(group.commit(Some(pending)).is_err());
            assert_eq!(snapshot.read_page(old).unwrap(), [1; PAGE_BYTES]);
            drop((snapshot, group));
            let group = Group::open(&[path]).unwrap();
            assert_eq!(group.root(), Some(old));
            assert!(group.read_page(pending).is_err());
        }
    }
}
