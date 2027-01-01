//! Hedged `crates/erasure` `RS` and `LRC` stripe reconstruction for [`Reader`].
#![forbid(unsafe_code)]

use super::{
    codec::{DeltaDict, decode_chunk_bytes},
    format::{ErasureProfile, SlabDescribePayload},
    reader::{Reader, borrowed_delta_dict},
    transport::BUSY,
    writer::{StripeRecord, get_lrc_codec, get_rs_codec},
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{ContentId, ExtentPtr, SlabLoc, SlabRef},
};
use erasure::reconstruct_verified;
use model::{ChunkId, Error, Result, exec::global_fanout_pool};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    sync::Arc,
};

struct LrcLocalRepairSpec {
    missing_shard: usize,
    local_off: usize,
    data_shards: u8,
    local_parities: u8,
    global_parities: u8,
}

impl Reader {
    fn try_lrc_local_repair(
        &self,
        ptr: &ExtentPtr,
        record: &StripeRecord,
        delta_dict: Option<&DeltaDict<'_>>,
        failed: &mut Vec<usize>,
        spec: LrcLocalRepairSpec,
    ) -> Option<Bytes> {
        let lrc =
            get_lrc_codec(spec.data_shards, spec.local_parities, spec.global_parities).ok()?;
        let inputs = lrc.local_repair_inputs(spec.missing_shard).ok()?;
        let shard_len = record.header.shard_bytes as usize;
        let slab_id = ptr.slab_id;

        let mut jobs = Vec::with_capacity(inputs.len());
        for &idx in &inputs {
            if failed.contains(&idx) {
                return None;
            }
            let disk_off = record.shard_disk_offsets[idx]?;
            let replica = ReplicaId(record.location.shards[idx].replica);
            if !self.is_replica_available(replica) {
                failed.push(idx);
                return None;
            }
            let transport = Arc::clone(&self.transport);
            jobs.push((idx, disk_off, replica, transport));
        }

        let fetched = global_fanout_pool()
            .map(jobs, move |(idx, disk_off, replica, transport)| {
                let res = transport.read_range(replica, slab_id, idx as u8, disk_off, shard_len);
                (idx, res)
            })
            .ok()?;

        let mut peer_shards = Vec::with_capacity(inputs.len());
        for (idx, res) in fetched {
            match res {
                Ok(buf)
                    if buf.len() == shard_len
                        && ChunkId::from_bytes(&buf) == record.shard_digests[idx] =>
                {
                    peer_shards.push(buf);
                }
                _ => {
                    failed.push(idx);
                    return None;
                }
            }
        }

        let mut recovered = vec![0u8; shard_len];
        if lrc
            .reconstruct_local(spec.missing_shard, &peer_shards, &mut recovered)
            .is_err()
            || ChunkId::from_bytes(&recovered) != record.shard_digests[spec.missing_shard]
        {
            return None;
        }
        let stored = &recovered[spec.local_off..spec.local_off + ptr.stored_len as usize];
        let plaintext = decode_chunk_bytes(
            ptr.codec,
            stored,
            ptr.raw_len,
            borrowed_delta_dict(delta_dict),
        )
        .ok()?;
        verify_plaintext(ptr.content_id, &plaintext).ok()?;
        Some(Bytes::from(plaintext))
    }

    pub(super) fn reconstruct_and_decode(
        &self,
        ptr: &ExtentPtr,
        record: &StripeRecord,
        delta_dict: Option<&DeltaDict<'_>>,
        failed_systematic: &[usize],
    ) -> Result<Bytes> {
        let profile = record.header.profile;
        let total = profile.total_shards();
        let shard_len = record.header.shard_bytes as usize;
        let slab_id = ptr.slab_id;
        let rel_start = (ptr.byte_offset - record.header.logical_offset) as usize;
        let rel_end = rel_start + ptr.stored_len as usize;
        let first_shard = rel_start / shard_len;
        let last_shard = (rel_end - 1) / shard_len;

        let mut skip_shards: Vec<usize> = failed_systematic.to_vec();
        if first_shard == last_shard
            && skip_shards == [first_shard]
            && let ErasureProfile::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } = profile
            && let Some(plaintext) = self.try_lrc_local_repair(
                ptr,
                record,
                delta_dict,
                &mut skip_shards,
                LrcLocalRepairSpec {
                    missing_shard: first_shard,
                    local_off: rel_start % shard_len,
                    data_shards,
                    local_parities,
                    global_parities,
                },
            )
        {
            return Ok(plaintext);
        }

        let mut jobs = Vec::with_capacity(total);
        for s in 0..total {
            if skip_shards.contains(&s) {
                jobs.push((s, None, ReplicaId([0u8; 16]), Arc::clone(&self.transport)));
                continue;
            }
            let disk_off = record.shard_disk_offsets[s];
            let replica = ReplicaId(record.location.shards[s].replica);
            let skip = disk_off.is_none() || !self.is_replica_available(replica);
            let transport = Arc::clone(&self.transport);
            jobs.push((s, if skip { None } else { disk_off }, replica, transport));
        }

        let fetched =
            global_fanout_pool().map(jobs, move |(s, disk_off, replica, transport)| {
                let Some(off) = disk_off else {
                    return (s, None);
                };
                match transport.read_range(replica, slab_id, s as u8, off, shard_len) {
                    Ok(buf) if buf.len() == shard_len => (s, Some(buf)),
                    _ => (s, None),
                }
            })?;

        let mut shards: Vec<Vec<u8>> = (0..total).map(|_| Vec::new()).collect();
        let mut present = vec![false; total];
        for (s, maybe_buf) in fetched {
            if let Some(buf) = maybe_buf {
                shards[s] = buf;
                present[s] = true;
            }
        }
        for (idx, shard) in shards.iter_mut().enumerate() {
            if !present[idx] {
                shard.resize(shard_len, 0);
            }
        }

        match profile {
            ErasureProfile::Single => {
                return Err(Error::Corruption(
                    "cannot EC-reconstruct single-replica slab".into(),
                ));
            }
            ErasureProfile::Rs {
                data_shards,
                parity_shards,
            } => {
                let rs = get_rs_codec(data_shards, parity_shards)?;
                reconstruct_verified(rs.as_ref(), &mut shards, &present, &record.shard_digests)?;
            }
            ErasureProfile::Lrc {
                data_shards,
                local_parities,
                global_parities,
            } => {
                let lrc = get_lrc_codec(data_shards, local_parities, global_parities)?;
                reconstruct_verified(lrc.as_ref(), &mut shards, &present, &record.shard_digests)?;
            }
        }

        let plaintext = if first_shard == last_shard {
            let local_off = rel_start % shard_len;
            let stored = &shards[first_shard][local_off..local_off + ptr.stored_len as usize];
            decode_chunk_bytes(
                ptr.codec,
                stored,
                ptr.raw_len,
                borrowed_delta_dict(delta_dict),
            )?
        } else {
            let mut stored = Vec::with_capacity(ptr.stored_len as usize);
            for (offset_idx, shard) in shards
                .iter()
                .enumerate()
                .take(last_shard + 1)
                .skip(first_shard)
            {
                let shard_begin = offset_idx * shard_len;
                let s_start = rel_start.saturating_sub(shard_begin);
                let s_end = (rel_end - shard_begin).min(shard_len);
                stored.extend_from_slice(&shard[s_start..s_end]);
            }
            decode_chunk_bytes(
                ptr.codec,
                &stored,
                ptr.raw_len,
                borrowed_delta_dict(delta_dict),
            )?
        };
        verify_plaintext(ptr.content_id, &plaintext)?;
        Ok(Bytes::from(plaintext))
    }

    /// The stripes of `slab_id` as the disks hold them. A member proof passes
    /// the disk it writes, which is not asked, and the members' disks, which
    /// are asked whether or not placement knows them. Each fragment is named after the disk it was found on, which may differ
    /// from the written one; the written location is returned beside them.
    pub(super) fn held_stripes(
        &self,
        slab_id: SlabRef,
        proof: Option<(ReplicaId, Vec<ReplicaId>)>,
        background: bool,
    ) -> Result<(SlabLoc, Vec<StripeRecord>)> {
        let (without, members) = proof.unzip();
        // Absent only if every holder asked says so; a silent one may have it.
        let mut silent = false;
        let mut busy = false;
        let initial_replicas: Vec<ReplicaId> = {
            let cfg = self.config.read();
            let mut reps = Vec::with_capacity(cfg.targets.len());
            for t in &cfg.targets {
                if reps.contains(&t.replica) || Some(t.replica) == without {
                    continue;
                }
                // Proof probes every source, including the outgoing disk.
                // A placement health hint cannot establish absence.
                if without.is_none() && (t.unhealthy || !self.is_replica_available(t.replica)) {
                    silent = true;
                } else {
                    reps.push(t.replica);
                }
            }
            for disk in members.into_iter().flatten() {
                if Some(disk) != without && !reps.contains(&disk) {
                    reps.push(disk);
                }
            }
            reps
        };

        let queried: HashSet<ReplicaId> = initial_replicas.iter().copied().collect();
        let mut ask = |replicas: Vec<ReplicaId>| -> Result<Vec<(ReplicaId, SlabDescribePayload)>> {
            let transport = Arc::clone(&self.transport);
            let replies = global_fanout_pool().map(replicas, move |rep| {
                (rep, transport.described(rep, slab_id, background))
            })?;
            Ok(replies
                .into_iter()
                .filter_map(|(rep, reply)| {
                    let refused = |error: &Error| {
                        silent = true;
                        busy |= matches!(error, Error::Conflict(message) if message == BUSY);
                    };
                    let found = reply.inspect_err(refused).ok().flatten();
                    found.map(|found| (rep, found))
                })
                .collect())
        };
        let mut payloads = ask(initial_replicas)?;
        if let Some((_, first)) = payloads.first() {
            let extra_replicas: Vec<ReplicaId> = first
                .location
                .shards
                .iter()
                .map(|s| ReplicaId(s.replica))
                .filter(|rep| {
                    !queried.contains(rep)
                        && Some(*rep) != without
                        && (without.is_some() || self.is_replica_available(*rep))
                })
                .collect();
            if !extra_replicas.is_empty() {
                payloads.extend(ask(extra_replicas)?);
            }
        }
        if busy {
            return Err(Error::Conflict(BUSY.into()));
        }
        // Every answer is about this slab, or none of them is taken: one that
        // does not fit is never an absence.
        let absent = || {
            if silent {
                Error::OutcomeUnknown("not every holder of the slab answered".into())
            } else {
                Error::NotFound
            }
        };
        self.assemble(slab_id, payloads)?.ok_or_else(absent)
    }

    /// The written location and the stripes the replies agree on; `None` when
    /// they show no stripe.
    pub(super) fn assemble(
        &self,
        slab_id: SlabRef,
        payloads: Vec<(ReplicaId, SlabDescribePayload)>,
    ) -> Result<Option<(SlabLoc, Vec<StripeRecord>)>> {
        let Some((written, binding)) = payloads
            .first()
            .map(|(_, p)| (p.location.clone(), Arc::new(p.binding.clone())))
        else {
            return Ok(None);
        };
        let total = written.shards.len();
        let fits = |p: &SlabDescribePayload| {
            let mut stripes = p.stripes.iter();
            p.location.slab_id == slab_id
                && p.binding == *binding
                && p.location.shards.len() == total
                && stripes.all(|s| s.frame.shard_digests.len() == total)
        };
        let known = self.directory.binding(slab_id);
        if known.is_some_and(|known| known != binding) || !payloads.iter().all(|(_, p)| fits(p)) {
            return Err(Error::conflict("holders disagree on the slab"));
        }

        // A disk with a partial copy loses to one with more stripes, and the
        // written disk wins a tie.
        let mut location = written.clone();
        for (index, shard) in location.shards.iter_mut().enumerate() {
            let named = shard.replica;
            let holder = payloads.iter().map(|(disk, p)| {
                let stripes = p.stripes.iter();
                let held = stripes.filter(|s| usize::from(s.shard_index) == index);
                let offsets = held.map(|s| s.frame.header.logical_offset);
                let distinct = offsets.collect::<BTreeSet<_>>().len();
                (distinct, disk.0 == named, disk.0)
            });
            if let Some((1.., _, disk)) = holder.max() {
                shard.replica = disk;
            }
        }
        let location = Arc::new(location);

        let mut by_offset: BTreeMap<u32, StripeRecord> = BTreeMap::new();
        for (disk, payload) in payloads {
            for s in payload.stripes {
                let idx = usize::from(s.shard_index);
                let named = location.shards.get(idx).map(|shard| shard.replica);
                if named != Some(disk.0) {
                    continue;
                }
                let digests = || s.frame.shard_digests.iter().copied().map(ChunkId);
                let rec = by_offset
                    .entry(s.frame.header.logical_offset)
                    .or_insert_with(|| StripeRecord {
                        header: s.frame.header,
                        location: Arc::clone(&location),
                        binding: Arc::clone(&binding),
                        shard_disk_offsets: vec![None; total],
                        shard_digests: digests().collect(),
                    });
                if rec.header != s.frame.header || !rec.shard_digests.iter().copied().eq(digests())
                {
                    return Err(Error::conflict("holders disagree on the stripe"));
                }
                rec.shard_disk_offsets[idx] = Some(s.disk_offset);
            }
        }

        if by_offset.is_empty() {
            return Ok(None);
        }
        Ok(Some((written, by_offset.into_values().collect())))
    }

    /// Reconstruct `StripeDir` entries for `slab_id` across surviving cluster peers (`SF-27`).
    pub(super) fn discover_slab_directory(&self, slab_id: SlabRef) -> Result<()> {
        for record in self.held_stripes(slab_id, None, false)?.1 {
            self.directory.discover(record);
        }
        Ok(())
    }

    /// Name each fragment in the directory after a disk that holds it now, for
    /// a read that the named one failed. False when nothing changes.
    pub(super) fn rename_holders(&self, slab_id: SlabRef) -> bool {
        let Some(named) = self.directory.locate_arc(slab_id) else {
            return false;
        };
        let Ok((_, held)) = self.held_stripes(slab_id, None, false) else {
            return false;
        };
        let location = Arc::clone(&held[0].location);
        let moved: Vec<usize> = named
            .shards
            .iter()
            .zip(&location.shards)
            .enumerate()
            .filter_map(|(index, (old, new))| (old.replica != new.replica).then_some(index))
            .collect();
        if moved.is_empty() || named.shards.len() != location.shards.len() {
            return false;
        }
        let stripes = self
            .directory
            .slab_stripes(slab_id)
            .into_iter()
            .map(|record| {
                let mut record = Arc::unwrap_or_clone(record);
                let found = held.iter().find(|held| {
                    held.header == record.header && held.shard_digests == record.shard_digests
                });
                for &index in &moved {
                    record.shard_disk_offsets[index] =
                        found.and_then(|found| found.shard_disk_offsets[index]);
                }
                record.location = Arc::clone(&location);
                Arc::new(record)
            });
        self.directory
            .replace_slab_records(slab_id, Arc::clone(&location), stripes.collect())
    }
}

#[inline]
pub(super) fn verify_plaintext(expected: ContentId, plaintext: &[u8]) -> Result<()> {
    if !model::crypto::ct_eq(&ContentId::from_bytes(plaintext).0, &expected.0) {
        return Err(Error::Corruption(
            "slab chunk failed BLAKE3 plaintext verification".into(),
        ));
    }
    Ok(())
}
