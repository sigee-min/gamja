use super::{FRAME_FLAG, corrupt, heat::Heat, is_reference, supported_size};
use crate::block::{NativeBlockShard, SCOPE_BYTES, SECTOR_BYTES, SECTOR_KEY_BYTES, Scope, Status};
use contracts::slab::{ExtentPtr, ScopedSlabWrite, StagedExtents};
use model::{ChunkId, Error, Result};
use std::{
    collections::VecDeque,
    sync::Arc,
    time::{Duration, Instant},
};
use volume::{Snapshot, Transaction, budget::MemoryLease};

const PENDING: usize = 64;
/// Release-intent domain for cold frames whose descriptor the sweep deleted.
const COLD_RECLAIM_DOMAIN: &[u8] = b"pool-block-cold-reclaim";

#[derive(Clone, Copy)]
pub struct ColdConfig {
    frame_bytes: Option<usize>,
    min_age: Duration,
}

impl ColdConfig {
    pub fn new(frame_bytes: usize, min_idle_seconds: u64) -> Result<Self> {
        if !supported_size(frame_bytes) || min_idle_seconds > 86_400 {
            return Err(Error::InvalidArgument(
                "Cold frames require 4096, 16384 or 65536 bytes and an idle age at most 86400s"
                    .into(),
            ));
        }
        Ok(Self {
            frame_bytes: Some(frame_bytes),
            min_age: Duration::from_secs(min_idle_seconds),
        })
    }

    pub fn adaptive(min_idle_seconds: u64) -> Result<Self> {
        let mut config = Self::new(16384, min_idle_seconds)?;
        config.frame_bytes = None;
        Ok(config)
    }

    pub(super) fn is_adaptive(self) -> bool {
        self.frame_bytes.is_none()
    }

    pub(super) fn idle_seconds(self) -> u64 {
        self.min_age.as_secs()
    }
}

struct Candidate {
    scope: Scope,
    start: u64,
    owner_epoch: contracts::routing::OwnerEpoch,
    digest: ChunkId,
    frame_bytes: usize,
    observed: Instant,
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct ColdStats {
    pub frames_published: u64,
    pub frames_reclaimed: u64,
}

pub(in crate::block) struct Sweep {
    config: ColdConfig,
    pub(in crate::block) stats: ColdStats,
    after: Vec<u8>,
    pending: VecDeque<Candidate>,
    /// Durable release intents may be pending: set on open (crash replay) and after every
    /// reclamation commit, cleared only once the idempotent drain succeeds.
    replay: bool,
    _memory: MemoryLease,
}

impl Sweep {
    pub(in crate::block) fn new(owner: &NativeBlockShard, config: ColdConfig) -> Result<Self> {
        let memory = owner
            .store
            .reserve_memory(PENDING * std::mem::size_of::<Candidate>() + 2 * SECTOR_KEY_BYTES)?;
        Ok(Self {
            config,
            stats: ColdStats::default(),
            after: Scope::shard_prefix(owner.shard).to_vec(),
            pending: VecDeque::with_capacity(PENDING),
            replay: true,
            _memory: memory,
        })
    }

    /// One bounded frame or cursor step. Busy foreground writers keep priority.
    pub(super) fn step(&mut self, owner: &NativeBlockShard, heat: &Heat) -> Result<()> {
        if self.replay {
            self.replay_release_intents(owner)?;
        }
        if let Some(candidate) = self
            .pending
            .pop_front_if(|candidate| candidate.observed.elapsed() >= self.config.min_age)
        {
            if self.convert(owner, candidate, heat)? {
                self.stats.frames_published += 1;
            }
            return Ok(());
        }
        if self.pending.len() == PENDING {
            return Ok(());
        }
        let view = owner.store.snapshot()?;
        let mut rows = volume::Export::from_snapshot(&view, Some(&self.after))?;
        let prefix = Scope::shard_prefix(owner.shard);
        let Some(row) = rows
            .next_row()?
            .filter(|row| row.key().starts_with(&prefix))
        else {
            self.after.clear();
            self.after.extend_from_slice(&prefix);
            return Ok(());
        };
        self.after.clear();
        self.after.extend_from_slice(row.key());
        let Some(index) = sector_index(row.key()) else {
            return Ok(());
        };
        let scope = Scope::from_sector_key(row.key())?;
        if index >= u64::MAX - 1 {
            return Ok(());
        }
        let state = crate::block::load(view.get(scope.key())?)?;
        if !matches!(state.status, Status::Detached | Status::Attached) {
            self.after.copy_from_slice(&scope.sector(u64::MAX));
            return Ok(());
        }
        if index & FRAME_FLAG != 0 {
            let start = index & !FRAME_FLAG;
            let ptr = ExtentPtr::decode(row.value()).map_err(|_| corrupt())?;
            let frame_len = ptr.raw_len as usize;
            if !supported_size(frame_len) {
                return Err(corrupt());
            }
            let count = frame_len / SECTOR_BYTES;
            if start >= state.bytes / SECTOR_BYTES as u64
                || count as u64 > state.bytes / SECTOR_BYTES as u64 - start
            {
                return Err(corrupt());
            }
            let unreferenced = !references(&view, &scope, start, count)?;
            let pinned = owner.volume_has_branches(&view, scope.volume())?;
            drop(rows);
            drop(view);
            if unreferenced {
                let key = scope.sector(FRAME_FLAG | start);
                // The descriptor is the only durable record of this extent reference, so its
                // deletion and the release intent commit atomically; the extent is released
                // only by the idempotent intent drain, never directly.
                let intent = if pinned {
                    None
                } else {
                    contracts::slab::release_intent::build_release_intent_entry(
                        COLD_RECLAIM_DOMAIN,
                        &key,
                        std::slice::from_ref(&ptr),
                    )?
                };
                let reclaimed = owner.store.transaction(|tx| {
                    if tx.get(&key)?.as_deref() == Some(row.value())
                        && !references(&mut *tx, &scope, start, count)?
                    {
                        tx.delete(&key)?;
                        if let Some((intent_key, intent_value)) = &intent {
                            tx.put(intent_key, intent_value)?;
                        }
                        return Ok(true);
                    }
                    Ok(false)
                })?;
                if reclaimed {
                    self.stats.frames_reclaimed += 1;
                    if intent.is_some() {
                        self.replay = true;
                        return self.replay_release_intents(owner);
                    }
                }
            }
            return Ok(());
        }
        if index >= state.bytes / SECTOR_BYTES as u64 {
            return Err(corrupt());
        }
        if !heat.eligible(scope.volume(), index * SECTOR_BYTES as u64) {
            let segment_sectors = volume::SEGMENT_BYTES / SECTOR_BYTES as u64;
            self.after
                .copy_from_slice(&scope.sector(index | (segment_sectors - 1)));
            return Ok(());
        }
        let frame_bytes = self
            .config
            .frame_bytes
            .unwrap_or_else(|| heat.frame_bytes(scope.volume(), index * SECTOR_BYTES as u64));
        let sectors = frame_bytes / SECTOR_BYTES;
        let start = index / sectors as u64 * sectors as u64;
        self.after
            .copy_from_slice(&scope.sector(start + sectors as u64 - 1));
        let convertible = row.value().len() == SECTOR_BYTES
            || crate::block::approval::ApprovedSector::decode(row.value())?.is_some();
        if start >= state.bytes / SECTOR_BYTES as u64
            || sectors as u64 > state.bytes / SECTOR_BYTES as u64 - start
            || !convertible
            || view.get(&scope.sector(FRAME_FLAG | start))?.is_some()
        {
            return Ok(());
        }
        drop((row, rows));
        // A first pass fingerprints raw sectors. Slab insertion is postponed until
        // a later, matching observation reaches the idle age.
        if let Some((digest, _)) = fingerprint(&view, &scope, start, sectors, None)? {
            self.pending.push_back(Candidate {
                scope,
                start,
                digest,
                frame_bytes,
                owner_epoch: state.owner_epoch,
                observed: Instant::now(),
            });
        }
        Ok(())
    }

    /// Drain durable release intents; `replay` stays set on failure so the next step retries.
    fn replay_release_intents(&mut self, owner: &NativeBlockShard) -> Result<()> {
        let _ = owner.drain_pending_release_intents()?;
        self.replay = false;
        Ok(())
    }

    fn convert(&self, owner: &NativeBlockShard, candidate: Candidate, heat: &Heat) -> Result<bool> {
        let Candidate {
            scope,
            start,
            digest,
            frame_bytes,
            owner_epoch,
            ..
        } = candidate;
        let eligible = || heat.eligible(scope.volume(), start * SECTOR_BYTES as u64);
        if !eligible() {
            return Ok(false);
        }
        let sectors = frame_bytes / SECTOR_BYTES;
        let view = owner.store.snapshot()?;
        let _memory = view.reserve_memory(frame_bytes + 4096)?;
        let mut raw = vec![0; frame_bytes];
        let Some((current, mask)) = fingerprint(&view, &scope, start, sectors, Some(&mut raw))?
        else {
            return Ok(false);
        };
        if current != digest || mask == 0 {
            return Ok(false);
        }
        let key = scope.sector(FRAME_FLAG | start);
        if view.get(&key)?.is_some() {
            return Ok(false);
        }
        drop(view);
        // The staged frame is released on drop unless the publishing commit takes it over.
        let mut guard = ScopedSlabWrite::with_capacity(owner.slab.as_ref(), 1);
        let ptr = match guard.put_aligned(&raw, frame_bytes)?.as_slice() {
            [ptr] => *ptr,
            _ => {
                return Err(Error::backend_message(
                    "put_aligned returned unexpected extent count",
                ));
            }
        };
        let encoded = ptr.encode()?;
        drop(raw);
        let mut held = volume::CommitGuards::new();
        held.push(Box::new(StagedExtents::from_extents(
            Arc::clone(&owner.slab),
            guard.disarm_after_kv_commit(),
        )));
        let published = owner.store.transaction(|tx| {
            let state = owner.load_state(tx.get(scope.key())?)?;
            if !eligible()
                || state.owner_epoch != owner_epoch
                || !matches!(state.status, Status::Detached | Status::Attached)
                || tx.get(&key)?.is_some()
                || fingerprint(&mut *tx, &scope, start, sectors, None)? != Some((digest, mask))
            {
                return Ok(false);
            }
            // The replacement extent descriptor and every changed reference share a single
            // root publication. Reader pins and recovery roots retain the old data.
            tx.put(&key, &encoded)?;
            for i in 0..sectors {
                if mask & (1 << i) != 0 {
                    tx.put(&scope.sector(start + i as u64), &start.to_be_bytes())?;
                }
            }
            tx.attach_commit_guards(&mut held);
            Ok(true)
        })?;
        Ok(published)
    }
}

trait ReadRows {
    fn value(&mut self, key: &[u8]) -> Result<Option<volume::Value>>;
    fn read_bytes(&mut self, address: volume::Address, output: &mut [u8]) -> Result<()>;
}

impl ReadRows for &Snapshot {
    fn value(&mut self, key: &[u8]) -> Result<Option<volume::Value>> {
        self.get(key)
    }

    fn read_bytes(&mut self, address: volume::Address, output: &mut [u8]) -> Result<()> {
        Snapshot::read_bytes(self, address, output)
    }
}

impl ReadRows for &mut Transaction<'_> {
    fn value(&mut self, key: &[u8]) -> Result<Option<volume::Value>> {
        self.get(key)
    }

    fn read_bytes(&mut self, address: volume::Address, output: &mut [u8]) -> Result<()> {
        Transaction::read_bytes(self, address, output)
    }
}

fn sector_index(key: &[u8]) -> Option<u64> {
    let key: &[u8; SECTOR_KEY_BYTES] = key.try_into().ok()?;
    model::binary::read_u64_be(&key[SCOPE_BYTES..]).ok()
}

fn references(mut rows: impl ReadRows, scope: &Scope, start: u64, count: usize) -> Result<bool> {
    for sector in start..start + count as u64 {
        if is_reference(rows.value(&scope.sector(sector))?.as_ref(), start) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn fingerprint(
    mut rows: impl ReadRows,
    scope: &Scope,
    start: u64,
    count: usize,
    mut raw: Option<&mut [u8]>,
) -> Result<Option<(ChunkId, u16)>> {
    let mut hasher = blake3::Hasher::new();
    let mut mask = 0u16;
    let mut scratch = [0u8; SECTOR_BYTES];
    for i in 0..count {
        let data = rows.value(&scope.sector(start + i as u64))?;
        match data.as_deref() {
            Some(data) if data.len() == SECTOR_BYTES => {
                mask |= 1 << i;
                hasher.update(data);
                if let Some(raw) = raw.as_deref_mut() {
                    raw[i * SECTOR_BYTES..(i + 1) * SECTOR_BYTES].copy_from_slice(data);
                }
            }
            Some(data) if data.len() == 8 => return Ok(None),
            Some(data) => {
                let reference =
                    crate::block::approval::ApprovedSector::decode(data)?.ok_or_else(corrupt)?;
                let target = match raw.as_deref_mut() {
                    Some(raw) => &mut raw[i * SECTOR_BYTES..(i + 1) * SECTOR_BYTES],
                    None => &mut scratch,
                };
                reference.read_with(|address, out| rows.read_bytes(address, out), target)?;
                mask |= 1 << i;
                hasher.update(target);
            }
            None => {}
        }
    }
    hasher.update(&mask.to_be_bytes());
    Ok(Some((ChunkId(*hasher.finalize().as_bytes()), mask)))
}
