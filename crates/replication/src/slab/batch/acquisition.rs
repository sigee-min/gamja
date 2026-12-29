//! Stage a logical batch without taking durable references. Write pins keep
//! every hit and newly packed stripe alive until journal projection finishes.
use super::*;

impl SlabFabric {
    pub(in crate::slab) fn stage_acquisition<T>(
        &self,
        chunks: &[&[u8]],
        publish: impl FnOnce(&[ExtentPtr]) -> Result<T>,
    ) -> Result<T> {
        let wal = self
            .wal
            .as_ref()
            .ok_or_else(|| Error::Conflict("acquisition requires MetaWal".into()))?;
        let mut pins = self.cas.slab_write_pins();
        let mut resolved = Vec::with_capacity(chunks.len());
        let mut seen = HashMap::with_capacity(chunks.len());
        let mut order = Vec::with_capacity(chunks.len());
        let mut items = Vec::new();
        let mut misses = Vec::new();
        for &raw in chunks {
            if raw.is_empty() || raw.len() > MAX_CHUNK_BYTES as usize {
                return Err(Error::InvalidArgument(
                    "invalid slab acquisition length".into(),
                ));
            }
            if is_all_zero(raw) {
                order.push(OrderSlot::Zero(ExtentPtr::zero(raw.len() as u32)));
                continue;
            }
            let cid = ContentId::from_bytes(raw);
            if let Some(&idx) = seen.get(&cid) {
                order.push(OrderSlot::Unique(idx));
                continue;
            }
            let idx = items.len();
            seen.insert(cid, idx);
            order.push(OrderSlot::Unique(idx));
            let hit = self.cas.lookup_live_ptr(cid);
            let sketch = if let Some(ptr) = hit {
                self.writable(ptr.slab_id)?;
                pins.pin(ptr.slab_id)?;
                if self.cas.lookup_live_ptr(cid) != hit {
                    return Err(Error::Conflict("dedup candidate moved".into()));
                }
                Sketch::ZERO
            } else {
                self.settled(cid)?;
                misses.push(idx);
                model::cdc::GearTable::DEFAULT.sketch(raw)
            };
            resolved.push(hit);
            items.push(UniqueBatchChunk {
                raw,
                sketch,
                cid,
                ref_delta: 1,
            });
        }
        if !misses.is_empty() {
            let limit = self.effective_max_slab_bytes();
            self.checkpoint_wal_if_needed()?;
            let staged =
                self.stage_batch_misses(&items, &misses, limit, (&mut resolved, &mut pins), false)?;
            let ready =
                self.append_staged_stripes(staged.stripes, self.cas.epoch(), limit, &mut pins)?;
            for (_, extents, meta) in &ready {
                for (&ptr, &(idx, _)) in extents.iter().zip(meta) {
                    resolved[idx as usize] = Some(ptr);
                }
            }
            // Persist stripe locations together, without CommitLive. A lost
            // conditional race leaves only reclaimable bytes.
            if let Err(err) = wal.apply_committed_stripes(
                || {
                    Ok((
                        (),
                        ready.iter().map(|(r, _, _)| Arc::clone(r)).collect(),
                        vec![],
                        vec![],
                    ))
                },
                |()| {
                    for (record, _, _) in &ready {
                        self.directory.insert_arc(Arc::clone(record));
                        self.cas.register_slab_bytes(
                            record.header.slab_id,
                            u64::from(record.header.payload_bytes),
                        );
                    }
                    Ok(())
                },
            ) {
                self.record_abandoned_records(ready.iter().map(|(r, _, _)| r.as_ref()));
                return Err(err);
            }
        }
        publish(&collect_order_results(order, &resolved)?)
    }
}
