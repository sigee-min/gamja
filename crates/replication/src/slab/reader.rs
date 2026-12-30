//! Read Path: Zero-hash sharded `S3-FIFO` RAM hit -> `1-Hop` direct systematic shard range
//! read with unhealthy-peer bypass -> hedged `crates/erasure` RS/LRC reconstruction.
#![forbid(unsafe_code)]

use super::{
    cache::ReadCache,
    cas::CasIndex,
    codec::{DeltaDict, DeltaIndex, decode_chunk_bytes},
    format::ErasureProfile,
    reader_repair::verify_plaintext,
    store::SlabConfig,
    transport::ShardTransport,
    writer::{StripeDir, StripeRecord, get_lrc_codec, get_rs_codec},
};
use bytes::Bytes;
use contracts::{
    replication::ReplicaId,
    slab::{Codec, ContentId, ExtentPtr, ZERO_BYTES},
};
use erasure::reconstruct_verified;
use model::{CachePadded, ChunkId, Error, Result, exec::global_fanout_pool};
use parking_lot::RwLock;
use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// Options controlling cache admission on slab reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadOpts {
    /// When `true` (e.g. background compaction), skips `S3-FIFO` cache admission.
    pub bypass_cache: bool,
}

/// Telemetry counters tracked by [`Reader`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadStats {
    pub direct_1hop_reads: u64,
    pub hedged_ec_repairs: u64,
}

#[derive(Default)]
struct ReadCounters {
    direct_1hop_reads: CachePadded<AtomicU64>,
    hedged_ec_repairs: CachePadded<AtomicU64>,
}

/// Fail-closed `SlabFabric` reader:
/// 1. Sharded `S3-FIFO` bounded RAM cache (zero re-hash `< 50 ns` on RAM hit)
/// 2. Direct `1-hop` systematic data-shard byte-range fetch + `BLAKE3` verification
/// 3. Fast unhealthy-peer bypass + hedged `crates/erasure` `RS`/`LRC` recovery
#[derive(Clone)]
pub struct Reader {
    pub(super) directory: Arc<StripeDir>,
    pub(super) transport: Arc<dyn ShardTransport>,
    cache: Arc<ReadCache>,
    pub(super) cas: Arc<CasIndex>,
    delta_index: Arc<DeltaIndex>,
    unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
    pub(super) config: Arc<RwLock<SlabConfig>>,
    stats: Arc<ReadCounters>,
}

impl Reader {
    pub fn new(
        directory: Arc<StripeDir>,
        transport: Arc<dyn ShardTransport>,
        cache: Arc<ReadCache>,
        cas: Arc<CasIndex>,
        delta_index: Arc<DeltaIndex>,
        unhealthy_replicas: Arc<RwLock<HashSet<ReplicaId>>>,
        config: Arc<RwLock<SlabConfig>>,
    ) -> Self {
        Self {
            directory,
            transport,
            cache,
            cas,
            delta_index,
            unhealthy_replicas,
            config,
            stats: Arc::new(ReadCounters::default()),
        }
    }

    pub fn stats(&self) -> ReadStats {
        ReadStats {
            direct_1hop_reads: self.stats.direct_1hop_reads.load(Ordering::Relaxed),
            hedged_ec_repairs: self.stats.hedged_ec_repairs.load(Ordering::Relaxed),
        }
    }

    #[inline]
    pub(super) fn is_replica_available(&self, replica: ReplicaId) -> bool {
        !self.unhealthy_replicas.read().contains(&replica) && self.transport.is_healthy(replica)
    }

    /// Read and `BLAKE3`-verify one `ExtentPtr`.
    pub fn get(&self, ptr: &ExtentPtr, opts: ReadOpts) -> Result<Bytes> {
        ptr.validate()?;
        if ptr.codec == Codec::Zero {
            return resolve_zero_extent(ptr);
        }

        let opts = ReadOpts {
            bypass_cache: opts.bypass_cache || self.cas.is_profile_slab(ptr.slab_id),
        };
        if opts.bypass_cache {
            self.cache.record_bypass();
        } else if self.cas.entry_ptr(ptr.content_id) == Some(self.cas.forwards.read().resolve(*ptr))
            && let Some(cached) = self.cache.get(ptr.content_id)
        {
            if cached.len() == ptr.raw_len as usize {
                return Ok(cached);
            }
            return Err(Error::Corruption(
                "cached slab chunk length failed verification".into(),
            ));
        }
        self.get_uncached(ptr, opts)
    }

    fn get_uncached(&self, ptr: &ExtentPtr, opts: ReadOpts) -> Result<Bytes> {
        let place = self.cas.forwards.read().resolve(*ptr);
        self.read_at(&place, opts).or_else(|err| {
            // A move decided during this read leaves the old place empty.
            let moved = self.cas.forwards.read().resolve(*ptr);
            if moved == place {
                return Err(err);
            }
            self.read_at(&moved, opts)
        })
    }

    fn read_at(&self, active_ptr: &ExtentPtr, opts: ReadOpts) -> Result<Bytes> {
        let mut pins = self.cas.slab_write_pins();
        pins.pin(active_ptr.slab_id)?;
        if let Some(base) = active_ptr.delta_base {
            pins.pin(base.slab_id)?;
        }
        let lookup = || {
            self.directory
                .lookup_stripe(active_ptr.slab_id, active_ptr.byte_offset)
        };
        let mut record = match lookup() {
            Ok(rec) => rec,
            Err(Error::NotFound) if !self.cas.is_profile_slab(active_ptr.slab_id) => {
                self.discover_slab_directory(active_ptr.slab_id)?;
                lookup()?
            }
            Err(err) => return Err(err),
        };

        let cached_base;
        let raw_base;
        let delta_dict = match active_ptr.delta_base {
            Some(base) => {
                if let Some(entry) = self
                    .delta_index
                    .get_base(base.content_id)
                    .filter(|entry| entry.ptr == base)
                {
                    cached_base = Some(entry);
                    cached_base
                        .as_ref()
                        .map(|e| DeltaDict::Prepared(e.decoder_dict()))
                } else {
                    raw_base = Some(self.get(&base.into_ptr(), opts)?);
                    raw_base.as_deref().map(DeltaDict::Raw)
                }
            }
            None => None,
        };

        let mut failed_systematic = Vec::new();
        let mut direct = self.try_direct_systematic(
            active_ptr,
            &record,
            delta_dict.as_ref(),
            &mut failed_systematic,
        );
        // The named disk may be gone: ask who holds the slab now.
        if direct.is_err() && self.rename_holders(active_ptr.slab_id) {
            record = self
                .directory
                .lookup_stripe(active_ptr.slab_id, active_ptr.byte_offset)?;
            failed_systematic.clear();
            direct = self.try_direct_systematic(
                active_ptr,
                &record,
                delta_dict.as_ref(),
                &mut failed_systematic,
            );
        }
        let out = match direct {
            Ok(bytes) => {
                self.stats.direct_1hop_reads.fetch_add(1, Ordering::Relaxed);
                bytes
            }
            Err(direct_err) => {
                if record.header.profile == ErasureProfile::Single {
                    return Err(direct_err);
                }
                let recovered = self
                    .reconstruct_and_decode(
                        active_ptr,
                        &record,
                        delta_dict.as_ref(),
                        &failed_systematic,
                    )
                    .map_err(|_| direct_err)?;
                self.stats.hedged_ec_repairs.fetch_add(1, Ordering::Relaxed);
                recovered
            }
        };

        if !opts.bypass_cache {
            self.cache.insert(active_ptr.content_id, out.clone());
        }
        Ok(out)
    }

    /// Resolve `Codec::Zero` and `ReadCache` hits inline (`C-10`), dispatching only misses
    /// to `global_fanout_pool()`.
    pub fn get_batch(&self, ptrs: &[ExtentPtr], opts: ReadOpts) -> Result<Vec<Bytes>> {
        if ptrs.is_empty() {
            return Ok(Vec::new());
        }
        if ptrs.len() == 1 {
            return Ok(vec![self.get(&ptrs[0], opts)?]);
        }

        let mut out: Vec<Option<Bytes>> = vec![None; ptrs.len()];
        let mut miss_jobs: Vec<(usize, ExtentPtr)> = Vec::new();
        for (idx, ptr) in ptrs.iter().enumerate() {
            ptr.validate()?;
            if ptr.codec == Codec::Zero {
                out[idx] = Some(resolve_zero_extent(ptr)?);
                continue;
            }
            let eff_bypass = opts.bypass_cache || self.cas.is_profile_slab(ptr.slab_id);
            if eff_bypass {
                self.cache.record_bypass();
            } else if self.cas.entry_ptr(ptr.content_id)
                == Some(self.cas.forwards.read().resolve(*ptr))
                && let Some(cached) = self.cache.get(ptr.content_id)
            {
                if cached.len() == ptr.raw_len as usize {
                    out[idx] = Some(cached);
                    continue;
                }
                return Err(Error::Corruption(
                    "cached slab chunk length failed verification".into(),
                ));
            }
            miss_jobs.push((idx, *ptr));
        }

        if miss_jobs.len() == 1 {
            let (idx, ptr) = miss_jobs[0];
            let eff = ReadOpts {
                bypass_cache: opts.bypass_cache || self.cas.is_profile_slab(ptr.slab_id),
            };
            out[idx] = Some(self.get_uncached(&ptr, eff)?);
        } else if miss_jobs.len() > 1 {
            let reader = self.clone();
            let fetched = global_fanout_pool().map(miss_jobs, move |(idx, ptr)| {
                let eff = ReadOpts {
                    bypass_cache: opts.bypass_cache || reader.cas.is_profile_slab(ptr.slab_id),
                };
                (idx, reader.get_uncached(&ptr, eff))
            })?;
            for (idx, res) in fetched {
                out[idx] = Some(res?);
            }
        }

        out.into_iter()
            .map(|slot| slot.ok_or_else(|| Error::backend_message("missing batch read result")))
            .collect()
    }

    /// Read and BLAKE3-verify all `k` systematic data shards of a stripe once, falling back
    /// to EC reconstruction only if any systematic shard is unavailable or corrupt (`SF-37`).
    pub(super) fn read_verified_stripe_payload(&self, record: &StripeRecord) -> Result<Bytes> {
        let profile = record.header.profile;
        let k = profile.data_shards();
        let total = profile.total_shards();
        let shard_len = record.header.shard_bytes as usize;
        let slab_id = record.header.slab_id;

        let mut jobs = Vec::with_capacity(k);
        for s in 0..k {
            let disk_off = record.shard_disk_offsets[s];
            let replica = ReplicaId(record.location.shards[s].replica);
            let skip = disk_off.is_none()
                || (profile != ErasureProfile::Single && !self.is_replica_available(replica));
            let transport = Arc::clone(&self.transport);
            let expected = record.shard_digests[s];
            jobs.push((
                s,
                if skip { None } else { disk_off },
                replica,
                expected,
                transport,
            ));
        }

        let fetched = global_fanout_pool().map(
            jobs,
            move |(s, disk_off, replica, expected, transport)| {
                let Some(off) = disk_off else {
                    return (s, None);
                };
                match transport.read_range(replica, slab_id, s as u8, off, shard_len) {
                    Ok(buf) if buf.len() == shard_len && ChunkId::from_bytes(&buf) == expected => {
                        (s, Some(buf))
                    }
                    _ => (s, None),
                }
            },
        )?;

        let mut shards: Vec<Vec<u8>> = (0..total).map(|_| Vec::new()).collect();
        let mut present = vec![false; total];
        let mut missing_systematic = 0usize;
        for (s, maybe_buf) in fetched {
            if let Some(buf) = maybe_buf {
                shards[s] = buf;
                present[s] = true;
            } else {
                missing_systematic += 1;
            }
        }

        if missing_systematic > 0 {
            if profile == ErasureProfile::Single {
                return Err(Error::OutcomeUnknown(
                    "single-replica stripe shard missing or corrupt".into(),
                ));
            }
            let parity_jobs: Vec<_> = (k..total)
                .map(|s| {
                    let disk_off = record.shard_disk_offsets[s];
                    let replica = ReplicaId(record.location.shards[s].replica);
                    let skip = disk_off.is_none() || !self.is_replica_available(replica);
                    let transport = Arc::clone(&self.transport);
                    let expected = record.shard_digests[s];
                    (
                        s,
                        if skip { None } else { disk_off },
                        replica,
                        expected,
                        transport,
                    )
                })
                .collect();
            let parity_fetched = global_fanout_pool().map(
                parity_jobs,
                move |(s, disk_off, replica, expected, transport)| {
                    let Some(off) = disk_off else {
                        return (s, None);
                    };
                    match transport.read_range(replica, slab_id, s as u8, off, shard_len) {
                        Ok(buf)
                            if buf.len() == shard_len && ChunkId::from_bytes(&buf) == expected =>
                        {
                            (s, Some(buf))
                        }
                        _ => (s, None),
                    }
                },
            )?;
            for (s, maybe_buf) in parity_fetched {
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
                ErasureProfile::Single => unreachable!(),
                ErasureProfile::Rs {
                    data_shards,
                    parity_shards,
                } => {
                    let rs = get_rs_codec(data_shards, parity_shards)?;
                    reconstruct_verified(
                        rs.as_ref(),
                        &mut shards,
                        &present,
                        &record.shard_digests,
                    )?;
                }
                ErasureProfile::Lrc {
                    data_shards,
                    local_parities,
                    global_parities,
                } => {
                    let lrc = get_lrc_codec(data_shards, local_parities, global_parities)?;
                    reconstruct_verified(
                        lrc.as_ref(),
                        &mut shards,
                        &present,
                        &record.shard_digests,
                    )?;
                }
            }
        }

        let total_len = usize::try_from(record.header.padded_stripe_bytes)
            .unwrap_or_else(|_| k.saturating_mul(shard_len));
        let mut stripe = Vec::with_capacity(total_len);
        for shard in shards.iter().take(k) {
            let take = total_len.saturating_sub(stripe.len()).min(shard.len());
            stripe.extend_from_slice(&shard[..take]);
        }
        Ok(Bytes::from(stripe))
    }

    fn try_direct_systematic(
        &self,
        ptr: &ExtentPtr,
        record: &StripeRecord,
        delta_dict: Option<&DeltaDict<'_>>,
        failed_shards: &mut Vec<usize>,
    ) -> Result<Bytes> {
        let rel_start = ptr
            .byte_offset
            .checked_sub(record.header.logical_offset)
            .ok_or_else(|| Error::Corruption("extent offset precedes stripe start".into()))?;
        let rel_end = rel_start
            .checked_add(ptr.stored_len)
            .filter(|&e| e <= record.header.padded_stripe_bytes)
            .ok_or_else(|| Error::Corruption("extent range exceeds stripe bounds".into()))?;

        let shard_len = record.header.shard_bytes;
        let first_shard = (rel_start / shard_len) as usize;
        let last_shard = ((rel_end - 1) / shard_len) as usize;

        if first_shard == last_shard {
            let local_off = u64::from(rel_start % shard_len);
            let Some(disk_off) = record.shard_disk_offsets[first_shard] else {
                failed_shards.push(first_shard);
                return Err(Error::OutcomeUnknown(
                    "systematic shard missed write quorum".into(),
                ));
            };
            let replica = ReplicaId(record.location.shards[first_shard].replica);
            if record.header.profile != ErasureProfile::Single
                && !self.is_replica_available(replica)
            {
                failed_shards.push(first_shard);
                return Err(Error::OutcomeUnknown(
                    "systematic shard peer marked unhealthy".into(),
                ));
            }
            let slice = match self.transport.read_range(
                replica,
                ptr.slab_id,
                first_shard as u8,
                disk_off + local_off,
                ptr.stored_len as usize,
            ) {
                Ok(buf) if buf.len() == ptr.stored_len as usize => buf,
                Ok(_) => {
                    failed_shards.push(first_shard);
                    return Err(Error::Corruption(
                        "short systematic shard slice read".into(),
                    ));
                }
                Err(err) => {
                    failed_shards.push(first_shard);
                    return Err(err);
                }
            };
            if ptr.codec == Codec::Raw {
                if verify_plaintext(ptr.content_id, &slice).is_err() {
                    failed_shards.push(first_shard);
                    return Err(Error::Corruption(
                        "slab chunk failed BLAKE3 plaintext verification".into(),
                    ));
                }
                return Ok(Bytes::from(slice));
            }
            return match decode_chunk_bytes(
                ptr.codec,
                &slice,
                ptr.raw_len,
                borrowed_delta_dict(delta_dict),
            )
            .and_then(|pt| verify_plaintext(ptr.content_id, &pt).map(|()| Bytes::from(pt)))
            {
                Ok(plaintext) => Ok(plaintext),
                Err(err) => {
                    failed_shards.push(first_shard);
                    Err(err)
                }
            };
        }

        let mut stored = Vec::with_capacity(ptr.stored_len as usize);
        let mut jobs = Vec::with_capacity(last_shard - first_shard + 1);
        let mut unavailable = false;
        for s in first_shard..=last_shard {
            let shard_begin = (s as u32) * shard_len;
            let local_start = rel_start.saturating_sub(shard_begin);
            let local_end = (rel_end - shard_begin).min(shard_len);
            let Some(disk_off) = record.shard_disk_offsets[s] else {
                failed_shards.push(s);
                unavailable = true;
                continue;
            };
            let replica = ReplicaId(record.location.shards[s].replica);
            if record.header.profile != ErasureProfile::Single
                && !self.is_replica_available(replica)
            {
                failed_shards.push(s);
                unavailable = true;
                continue;
            }
            let transport = Arc::clone(&self.transport);
            let slab_id = ptr.slab_id;
            let expect_len = (local_end - local_start) as usize;
            jobs.push((
                s,
                replica,
                slab_id,
                disk_off + u64::from(local_start),
                expect_len,
                transport,
            ));
        }
        if unavailable {
            return Err(Error::OutcomeUnknown(
                "systematic shard unavailable or missed write quorum".into(),
            ));
        }
        let pieces =
            global_fanout_pool().map(jobs, |(s, replica, slab_id, off, len, transport)| {
                let res = transport.read_range(replica, slab_id, s as u8, off, len);
                (s, len, res)
            })?;
        let mut first_err: Option<Error> = None;
        for (s, expect_len, res) in pieces {
            match res {
                Ok(piece) if piece.len() == expect_len => stored.extend_from_slice(&piece),
                Ok(_) => {
                    failed_shards.push(s);
                    if first_err.is_none() {
                        first_err = Some(Error::Corruption(
                            "short systematic shard slice read".into(),
                        ));
                    }
                }
                Err(err) => {
                    failed_shards.push(s);
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }

        let plaintext = decode_chunk_bytes(
            ptr.codec,
            &stored,
            ptr.raw_len,
            borrowed_delta_dict(delta_dict),
        )?;
        verify_plaintext(ptr.content_id, &plaintext)?;
        Ok(Bytes::from(plaintext))
    }
}

pub(super) fn borrowed_delta_dict<'a>(
    delta_dict: Option<&'a DeltaDict<'a>>,
) -> Option<DeltaDict<'a>> {
    match delta_dict? {
        DeltaDict::Prepared(d) => Some(DeltaDict::Prepared(d)),
        DeltaDict::Raw(b) => Some(DeltaDict::Raw(b)),
    }
}

#[inline]
fn resolve_zero_extent(ptr: &ExtentPtr) -> Result<Bytes> {
    if ptr.raw_len > 0 {
        let expected = ContentId::of_zeros(ptr.raw_len);
        if ptr.content_id != expected {
            return Err(Error::Corruption(
                "ZERO extent content_id failed BLAKE3 check".into(),
            ));
        }
    }
    Ok(Bytes::from_static(&ZERO_BYTES[..ptr.raw_len as usize]))
}
