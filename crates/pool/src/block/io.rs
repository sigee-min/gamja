//! `BlockOwner` data-plane I/O implementation and sector read/write helpers.

use super::{
    Access, BlockOwner, CoalescePairing, Error, NativeBlockShard, Result, SCOPE_BYTES,
    SECTOR_BYTES, SECTOR_KEY_BYTES, Scope, State, Transaction, WRITE_WAIT, checked_end, pair, tier,
};
use contracts::block::{BufferedSectorWrite, ReadySectorPairing};
use std::time::Duration;

impl BlockOwner for NativeBlockShard {
    fn background_checkpoint_interval(&self) -> Option<Duration> {
        self.cold.as_ref().map(|_| tier::SCAN_INTERVAL)
    }

    fn has_background_checkpoint(&self) -> bool {
        self.cold.is_some()
    }

    fn checkpoint_background(&self) -> Result<()> {
        if let Some(cold) = &self.cold {
            return model::io::with_class(model::io::Class::Background, || cold.step(self));
        }
        Ok(())
    }

    fn coalesces_sector_writes(&self) -> bool {
        self.pairing.is_some()
    }

    fn ready_sector_pairing(&self) -> ReadySectorPairing {
        if matches!(self.pairing, Some(CoalescePairing::SameVolume)) {
            ReadySectorPairing::AtWriter
        } else {
            ReadySectorPairing::Disabled
        }
    }

    fn write_and_claim_ready_peer(
        &self,
        first: BufferedSectorWrite,
        take: &mut dyn FnMut() -> Option<BufferedSectorWrite>,
    ) -> (Result<()>, Option<Result<()>>) {
        let scope = if self.ready_sector_pairing() == ReadySectorPairing::AtWriter {
            self.access_scope(first.access)
        } else {
            Err(Error::InvalidArgument(
                "Block owner does not pair sectors at writer acquisition".into(),
            ))
        };
        pair::write_cow_offered(self, scope, first, take)
    }

    fn write_buffered(&self, access: Access, offset: u64, input: bytes::Bytes) -> Result<()> {
        self.write(access, offset, &input)
    }

    fn write_and_flush(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        // Prior writes have completed and each native write becomes durable while
        // its authoritative attachment is still protected.
        self.write(access, offset, input)
    }

    fn write_buffered_and_flush(
        &self,
        access: Access,
        offset: u64,
        input: bytes::Bytes,
    ) -> Result<()> {
        self.write_buffered(access, offset, input)
    }

    fn max_io_bytes(&self) -> usize {
        super::max_io_bytes_for(self.store.limits())
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        let scope = self.access_scope(access)?;
        self.check_transfer(output.len())?;
        let view = self.store.snapshot()?;
        let state = load_state_from_snapshot(&view, &scope)?;
        state.check_access(access)?;
        checked_end(state.bytes, offset, output.len())?;
        if let Some(cold) = &self.cold {
            cold.read_access(access.volume, offset, output.len());
        }
        let mut cold = tier::ReadFrames::default();
        let first = offset / SECTOR_BYTES as u64;
        let limit = state.bytes / SECTOR_BYTES as u64;
        let (sectors, _) = output.as_chunks_mut::<SECTOR_BYTES>();
        if let [sector] = sectors {
            let hit = view.get_with(&scope.sector(first), |data| {
                if data.len() == SECTOR_BYTES {
                    sector.copy_from_slice(data);
                    Ok(())
                } else {
                    cold.sector(
                        &view,
                        tier::SectorRead {
                            slab: self.slab.as_ref(),
                            scope: &scope,
                            index: first,
                            limit,
                        },
                        data,
                        sector,
                    )
                }
            })?;
            if hit.is_none() {
                sector.fill(0);
            }
        } else {
            read_multi_sector(
                &view,
                self.slab.as_ref(),
                &scope,
                first,
                limit,
                sectors,
                &mut cold,
            )?;
        }
        Ok(())
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        match self.prepare_write_route(access, offset, input.len())? {
            WriteRoute::Unpinned(scope, _guard) => {
                let first = offset / SECTOR_BYTES as u64;
                let (sectors, _) = input.as_chunks::<SECTOR_BYTES>();
                if let [sector] = sectors {
                    let key = scope.sector(first);
                    let op = sector_kv_op(&key, sector);
                    return self
                        .store
                        .commit_kv_ops(std::slice::from_ref(&op), WRITE_WAIT);
                }
                let keys: Vec<_> = (0..sectors.len())
                    .map(|i| scope.sector(first + i as u64))
                    .collect();
                let ops: Vec<_> = keys
                    .iter()
                    .zip(sectors.iter())
                    .map(|(key, sector)| sector_kv_op(key, sector))
                    .collect();
                self.store.commit_kv_ops(&ops, WRITE_WAIT)
            }
            WriteRoute::Pinned(scope, _guard) => {
                self.mutate_locked(&scope, access, offset, input.len(), |tx| {
                    let write_gen = crate::branch::allocate_main_generation(tx)?;
                    let first = offset / SECTOR_BYTES as u64;
                    for (index, sector) in input.as_chunks::<SECTOR_BYTES>().0.iter().enumerate() {
                        let key = scope.sector(first + index as u64);
                        let change = if is_zero_sector(sector) {
                            branch::keys::HistoryChangeKind::Delete
                        } else {
                            branch::keys::HistoryChangeKind::Put
                        };
                        crate::branch::record_main_preimage(tx, &key, write_gen, change)?;
                        write_sector(tx, &key, sector)?;
                    }
                    Ok(())
                })
            }
        }
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        match self.prepare_write_route(access, offset, bytes)? {
            WriteRoute::Unpinned(scope, _guard) => {
                let first = offset / SECTOR_BYTES as u64;
                let count = bytes / SECTOR_BYTES;
                if count == 1 {
                    let key = scope.sector(first);
                    let op = volume::KvOp::Delete(&key);
                    return self
                        .store
                        .commit_kv_ops(std::slice::from_ref(&op), WRITE_WAIT);
                }
                let keys: Vec<_> = (0..count).map(|i| scope.sector(first + i as u64)).collect();
                let ops: Vec<_> = keys.iter().map(|key| volume::KvOp::Delete(key)).collect();
                self.store.commit_kv_ops(&ops, WRITE_WAIT)
            }
            WriteRoute::Pinned(scope, _guard) => {
                self.mutate_locked(&scope, access, offset, bytes, |tx| {
                    let write_gen = crate::branch::allocate_main_generation(tx)?;
                    let first = offset / SECTOR_BYTES as u64;
                    for sector in first..first + (bytes / SECTOR_BYTES) as u64 {
                        let key = scope.sector(sector);
                        crate::branch::record_main_preimage(
                            tx,
                            &key,
                            write_gen,
                            branch::keys::HistoryChangeKind::Delete,
                        )?;
                        tx.delete(&key)?;
                    }
                    Ok(())
                })
            }
        }
    }

    fn flush(&self, access: Access) -> Result<()> {
        let scope = self.access_scope(access)?;
        // Callers finish earlier shard requests first. Their durable commits precede this view.
        let view = self.store.snapshot()?;
        load_state_from_snapshot(&view, &scope)?.check_access(access)
    }
}

enum WriteRoute<'a> {
    Unpinned(Scope, parking_lot::RwLockReadGuard<'a, ()>),
    Pinned(Scope, parking_lot::RwLockReadGuard<'a, ()>),
}

impl NativeBlockShard {
    fn prepare_write_route(
        &self,
        access: Access,
        offset: u64,
        bytes: usize,
    ) -> Result<WriteRoute<'_>> {
        let scope = self.access_scope(access)?;
        self.check_transfer(bytes)?;
        let guard = self.volume_locks.read(access.volume);
        let snap = self.store.snapshot()?;
        if self.has_any_pins(&snap)? {
            drop(snap);
            return Ok(WriteRoute::Pinned(scope, guard));
        }
        let state = load_state_from_snapshot(&snap, &scope)?;
        state.check_access(access)?;
        checked_end(state.bytes, offset, bytes)?;
        drop(snap);
        self.record_access(access, offset, bytes);
        Ok(WriteRoute::Unpinned(scope, guard))
    }
}

pub(super) fn load_state_from_snapshot(view: &volume::Snapshot, scope: &Scope) -> Result<State> {
    view.get_with(scope.key(), State::decode)?
        .ok_or(Error::NotFound)
}

pub(super) fn sector_kv_op<'a>(key: &'a [u8], sector: &'a [u8; SECTOR_BYTES]) -> volume::KvOp<'a> {
    if is_zero_sector(sector) {
        volume::KvOp::Delete(key)
    } else {
        volume::KvOp::Put(key, sector)
    }
}

fn read_multi_sector(
    view: &volume::Snapshot,
    slab: &dyn contracts::slab::SlabPort,
    scope: &Scope,
    first: u64,
    limit: u64,
    sectors: &mut [[u8; SECTOR_BYTES]],
    cold: &mut tier::ReadFrames,
) -> Result<()> {
    let end = first + sectors.len() as u64;
    let prev;
    let after = if first == 0 {
        scope.key().as_slice()
    } else {
        prev = scope.sector(first - 1);
        prev.as_slice()
    };
    let mut rows = volume::Export::from_snapshot(view, Some(after))?;
    let mut next_index = first;
    while next_index < end {
        let Some(row) = rows.next_row()? else {
            break;
        };
        if !row.key().starts_with(scope.key()) {
            break;
        }
        let key: &[u8; SECTOR_KEY_BYTES] = row
            .key()
            .try_into()
            .map_err(|_| Error::Corruption("invalid persisted block sector key".into()))?;
        let index = model::binary::read_u64_be(&key[SCOPE_BYTES..])?;
        if index >= end {
            break;
        }
        if index < next_index {
            continue;
        }
        let cur = (next_index - first) as usize;
        let pos = (index - first) as usize;
        if cur < pos {
            sectors[cur..pos].as_flattened_mut().fill(0);
        }
        let sector = &mut sectors[pos];
        if row.value().len() == SECTOR_BYTES {
            sector.copy_from_slice(row.value());
        } else {
            cold.sector(
                view,
                tier::SectorRead {
                    slab,
                    scope,
                    index,
                    limit,
                },
                row.value(),
                sector,
            )?;
        }
        next_index = index + 1;
    }
    let rem = (next_index - first) as usize;
    if rem < sectors.len() {
        sectors[rem..].as_flattened_mut().fill(0);
    }
    Ok(())
}

pub(super) fn is_zero_sector(sector: &[u8]) -> bool {
    let (words, tail) = sector.as_chunks::<8>();
    words.iter().all(|&word| u64::from_ne_bytes(word) == 0) && tail.iter().all(|&byte| byte == 0)
}

pub(super) fn write_sector(tx: &mut Transaction<'_>, key: &[u8], sector: &[u8]) -> Result<()> {
    if is_zero_sector(sector) {
        tx.delete(key)
    } else {
        tx.put_if_changed(key, sector)
    }
}

#[cfg(test)]
mod batch_read_tests {
    use super::super::*;
    use super::is_zero_sector;
    use crate::Pool;
    use volume::Limits;

    #[test]
    fn is_zero_sector_detects_nonzero_bytes_at_word_and_tail_boundaries() {
        let mut buf = [0u8; SECTOR_BYTES];
        assert!(is_zero_sector(&buf));
        for pos in [0, 1, 7, 8, 63, SECTOR_BYTES / 2, SECTOR_BYTES - 1] {
            buf[pos] = 1;
            assert!(!is_zero_sector(&buf), "missed non-zero byte at {pos}");
            buf[pos] = 0;
        }
        let tail_only = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80];
        assert!(!is_zero_sector(&tail_only));
        assert!(is_zero_sector(&[0; 11]));
    }

    #[test]
    fn multi_sector_read_preserves_sparse_holes_subranges_zero_writes_and_cold_frames() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(dir.path().join("batch.img"), 128 << 20, Limits::default())?;
        let shard = ShardId(2);
        let volume = VolumeId([7; 16]);
        let epoch = OwnerEpoch(1);
        let attachment = Attachment {
            generation: 1,
            writer: [4; 16],
        };
        let access = Access {
            volume,
            shard,
            owner_epoch: epoch,
            attachment,
        };
        let total_sectors = 160usize;
        let capacity = (total_sectors * SECTOR_BYTES) as u64;
        let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard)
            .with_cold_storage(ColdConfig::new(4 * SECTOR_BYTES, 0)?)?;
        owner.create_volume(volume, epoch, capacity)?;
        owner.attach(volume, epoch, attachment)?;

        // Write a 4-sector frame at 0..4 and compress it into a Cold frame.
        let mut expected = vec![0u8; total_sectors * SECTOR_BYTES];
        for s in 0..4 {
            expected[s * SECTOR_BYTES..(s + 1) * SECTOR_BYTES].fill((s + 10) as u8);
        }
        owner.write_and_flush(access, 0, &expected[..4 * SECTOR_BYTES])?;
        for _ in 0..4 {
            owner.checkpoint_background()?;
        }

        // Write hot sectors with sparse holes spanning > MAX_SCAN (128) sectors.
        for s in (10..145).step_by(3) {
            let start = s * SECTOR_BYTES;
            expected[start..start + SECTOR_BYTES].fill((s % 251 + 1) as u8);
            owner.write(access, start as u64, &expected[start..start + SECTOR_BYTES])?;
        }
        // Overwrite sector 13 with zeros and verify zero-detection deletes the key.
        expected[13 * SECTOR_BYTES..14 * SECTOR_BYTES].fill(0);
        owner.write(access, (13 * SECTOR_BYTES) as u64, &[0u8; SECTOR_BYTES])?;
        let scope = Scope::new(shard, volume)?;
        assert!(owner.store.get(&scope.sector(13))?.is_none());

        // Write final sector to test end boundary.
        let last = (total_sectors - 1) * SECTOR_BYTES;
        expected[last..last + SECTOR_BYTES].fill(0x5a);
        owner.write(access, last as u64, &expected[last..last + SECTOR_BYTES])?;

        // Full contiguous read across cold frame + hot sectors + sparse holes.
        let mut actual = vec![0xffu8; expected.len()];
        owner.read(access, 0, &mut actual)?;
        assert_eq!(actual, expected);

        // Partial subrange starting inside a hole and ending inside a hole.
        let sub_off = 2 * SECTOR_BYTES;
        let sub_len = 20 * SECTOR_BYTES;
        let mut sub_actual = vec![0xffu8; sub_len];
        owner.read(access, sub_off as u64, &mut sub_actual)?;
        assert_eq!(sub_actual, expected[sub_off..sub_off + sub_len]);

        // All-hole multi-sector range.
        let mut hole_actual = vec![0xffu8; 4 * SECTOR_BYTES];
        owner.read(access, (146 * SECTOR_BYTES) as u64, &mut hole_actual)?;
        assert!(hole_actual.iter().all(|&b| b == 0));

        // Single-sector read (hit and hole).
        let mut single = [0xffu8; SECTOR_BYTES];
        owner.read(access, (10 * SECTOR_BYTES) as u64, &mut single)?;
        assert_eq!(single[..], expected[10 * SECTOR_BYTES..11 * SECTOR_BYTES]);
        owner.read(access, (147 * SECTOR_BYTES) as u64, &mut single)?;
        assert_eq!(single, [0u8; SECTOR_BYTES]);
        Ok(())
    }
}
