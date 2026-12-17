//! Block range decisions, sector integrity proofs, and bounded read projection.

use super::{
    Access, MAX_BLOCK_IO_BYTES, NativeBlockShard, SECTOR_BYTES, SECTOR_KEY_BYTES, Scope, VolumeId,
    checked_end,
};
use crate::approval::{
    Footprint, Resource,
    runtime::{EncodedDecision, PreparedPayload, PreparedWrite},
    slot_window::{SlotEntry, SlotWindow},
};
use bytes::Bytes;
use contracts::routing::ShardId;
use model::{Error, Result};
use std::sync::Arc;
use volume::{
    Address, Store, Transaction,
    budget::{MemoryLease, WriteCost},
    journal::{
        Record,
        approval::{Access as RangeAccess, BatchPublication, Checkpoint, Decision, Payload},
    },
};

const MAX_SECTORS: usize = MAX_BLOCK_IO_BYTES / SECTOR_BYTES;
const DIGEST_BYTES: usize = 12;
const KIND: &[u8; 4] = &model::binary::Magic::PoolBlockApproval.as_4();
const RANGE_BYTES: usize = 36;
const REFERENCE: &[u8; 4] = &model::binary::Magic::PoolBlockApprovalRef.as_4();
const REFERENCE_BYTES: usize = 4 + Address::ENCODED_BYTES + DIGEST_BYTES;

pub(super) use SectorReference as ApprovedSector;

/// Route a durable Store decision to the Block projection and checkpoint codec.
pub fn matches(decision: &Decision<'_>) -> bool {
    decision.mutation.starts_with(KIND)
}

pub(crate) const ROOT_PREFIX: &[u8] = super::format::PREFIX;

pub(crate) fn checkpointed_reference(key: &[u8], value: &[u8]) -> Result<Option<Address>> {
    if key.len() != SECTOR_KEY_BYTES || !key.starts_with(ROOT_PREFIX) {
        return Ok(None);
    }
    let Some(reference) = SectorReference::decode(value)? else {
        return Ok(None);
    };
    let index = model::binary::read_u64_be(&key[super::SCOPE_BYTES..])?;
    if index >= u64::MAX / SECTOR_BYTES as u64
        || !volume::journal::is_segment_address(reference.address)
    {
        return Err(Error::Corruption(
            "invalid checkpointed Block approval reference".into(),
        ));
    }
    Ok(Some(reference.address))
}

pub fn barrier(access: Access) -> Footprint {
    volume_barrier(access.shard, access.volume)
}

pub(crate) fn volume_barrier(shard: ShardId, volume: VolumeId) -> Footprint {
    Footprint::Single([RangeAccess {
        resource: Resource::Block(shard.0, volume.0),
        start: 0,
        end: u64::MAX,
        write: true,
    }])
}

pub(crate) fn validate_barrier(
    owner: &NativeBlockShard,
    view: &View,
    access: Access,
) -> Result<()> {
    view.check_owner(owner)?;
    owner.checked_journal_scope(access)?;
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) struct Range {
    pub(crate) shard: ShardId,
    pub(crate) volume: VolumeId,
    pub(crate) first: u64,
    pub(crate) count: usize,
}

impl Range {
    fn end(self) -> u64 {
        self.first + self.count as u64
    }

    fn encoded_len(self, data: bool) -> usize {
        RANGE_BYTES + if data { self.count * DIGEST_BYTES } else { 0 }
    }

    fn encode(self, input: Option<&[u8]>, out: &mut [u8]) {
        out[..4].copy_from_slice(KIND);
        out[4..8].copy_from_slice(&self.shard.0.to_be_bytes());
        out[8..24].copy_from_slice(&self.volume.0);
        out[24..32].copy_from_slice(&self.first.to_be_bytes());
        out[32..36].copy_from_slice(&(self.count as u32).to_be_bytes());
        if let Some(input) = input {
            for (sector, slot) in input
                .as_chunks::<SECTOR_BYTES>()
                .0
                .iter()
                .zip(out[RANGE_BYTES..].as_chunks_mut::<DIGEST_BYTES>().0)
            {
                slot.copy_from_slice(&digest(sector));
            }
        }
    }
}

pub(crate) fn validate_range(access: Access, offset: u64, bytes: usize) -> Result<Range> {
    access.volume.validate()?;
    access.attachment.validate()?;
    if bytes > MAX_BLOCK_IO_BYTES {
        return Err(Error::InvalidArgument(
            "Block approval exceeds transfer bound".into(),
        ));
    }
    checked_end(u64::MAX, offset, bytes)?;
    Ok(Range {
        shard: access.shard,
        volume: access.volume,
        first: offset / SECTOR_BYTES as u64,
        count: bytes / SECTOR_BYTES,
    })
}

pub(crate) fn range_footprint(access: Access, span: Range) -> Footprint {
    Footprint::Single([RangeAccess {
        resource: Resource::Block(access.shard.0, access.volume.0),
        start: span.first,
        end: span.end(),
        write: true,
    }])
}

pub(crate) struct StagedWrite {
    owner: Arc<NativeBlockShard>,
    access: Access,
    span: Range,
    body: Option<Bytes>,
    encoded: Vec<u8>,
    memory: MemoryLease,
}

/// Encode integrity proofs before acquiring a physical approval lane.
/// The ingress caller retains its byte credit for the owned body.
pub(crate) fn stage_write(
    owner: Arc<NativeBlockShard>,
    access: Access,
    span: Range,
    body: Option<Bytes>,
) -> Result<StagedWrite> {
    let bytes = span.count * SECTOR_BYTES;
    owner.check_transfer(bytes)?;
    owner.access_scope(access)?;
    if body.as_ref().is_some_and(|data| data.len() != bytes) {
        return Err(Error::InvalidArgument(
            "Block body length differs from admitted range".into(),
        ));
    }
    let cost = range_checkpoint_cost(span.count);
    if !cost.fits(owner.store.limits().write_limit()) {
        return Err(volume::journal::approval::ApprovalJournal::request_unfit(
            "Block",
        ));
    }
    let size = Decision::HEADER_BYTES + span.encoded_len(body.is_some());
    let memory = owner.store.reserve_memory(size)?;
    let mut encoded = Vec::new();
    encoded.try_reserve_exact(size).map_err(|_| {
        Error::ResourceExhausted("Block approval descriptor allocation failed".into())
    })?;
    encoded.resize(size, 0);
    span.encode(body.as_deref(), &mut encoded[Decision::HEADER_BYTES..]);
    Ok(StagedWrite {
        owner,
        access,
        span,
        body,
        encoded,
        memory,
    })
}

/// Validate ownership, attachment/epoch scope, and capacity before lane sequence assignment.
pub(crate) fn prepare_write(
    staged: StagedWrite,
    view: &View,
    publication: &BatchPublication<'_>,
) -> Result<PreparedWrite> {
    view.check_owner(&staged.owner)?;
    if !publication.belongs_to(&staged.owner.store)
        || !staged.owner.store.owns_memory_lease(&staged.memory)
    {
        return Err(Error::Conflict(
            "Block request was dispatched by a different Store".into(),
        ));
    }
    let bytes = staged.span.count * SECTOR_BYTES;
    let offset = staged.span.first * SECTOR_BYTES as u64;
    let (_, capacity) = staged.owner.checked_journal_scope(staged.access)?;
    checked_end(capacity, offset, bytes)?;
    Ok(PreparedWrite {
        epoch: staged.access.owner_epoch.0,
        encoded: EncodedDecision::Heap(staged.encoded),
        payload: PreparedPayload::Block {
            owner: staged.owner,
            access: staged.access,
            offset,
            bytes,
            body: staged.body,
            _memory: staged.memory,
        },
    })
}

struct Entry {
    order: u64,
    span: Range,
    address: Option<Address>,
    digests: [[u8; DIGEST_BYTES]; MAX_SECTORS],
}

impl Entry {
    fn decode(payload: &Payload<'_>, record: &Record, decision: Decision<'_>) -> Result<Self> {
        let mutation = decision.mutation;
        if mutation.len() < RANGE_BYTES || !mutation.starts_with(KIND) {
            return Err(corrupt());
        }
        let span = Range {
            shard: ShardId(model::binary::read_u32_be(&mutation[4..8])?),
            volume: VolumeId(model::binary::read_bytes::<16>(&mutation[8..24])?),
            first: model::binary::read_u64_be(&mutation[24..32])?,
            count: model::binary::read_u32_be(&mutation[32..36])? as usize,
        };
        if !(1..=MAX_SECTORS).contains(&span.count)
            || span
                .first
                .checked_add(span.count as u64)
                .is_none_or(|end| end > u64::MAX / SECTOR_BYTES as u64)
            || span.volume.validate().is_err()
        {
            return Err(corrupt());
        }
        let tail = &mutation[RANGE_BYTES..];
        let address = if tail.is_empty() && record.payload_bytes() == 0 {
            None
        } else if tail.len() == span.count * DIGEST_BYTES
            && record.payload_bytes() == (span.count * SECTOR_BYTES) as u64
        {
            Some(payload.segment_address(0, span.count * SECTOR_BYTES)?)
        } else {
            return Err(corrupt());
        };
        let mut digests = [[0; DIGEST_BYTES]; MAX_SECTORS];
        for (digest, stored) in digests.iter_mut().zip(tail.as_chunks::<DIGEST_BYTES>().0) {
            digest.copy_from_slice(stored);
        }
        Ok(Self {
            order: decision.order,
            span,
            address,
            digests,
        })
    }

    fn sector(&self, index: u64) -> Option<SectorReference> {
        let address = self.address?;
        let relative = (index - self.span.first) as usize;
        Some(SectorReference {
            address: Address {
                offset: address.offset + (relative * SECTOR_BYTES) as u32,
                ..address
            },
            digest: self.digests[relative],
        })
    }

    fn checkpoint(&self, tx: &mut Transaction<'_>, pinned: bool) -> Result<()> {
        let scope = Scope::new(self.span.shard, self.span.volume)?;
        let write_gen = if pinned {
            crate::branch::allocate_main_generation(tx)?
        } else {
            0
        };
        for index in self.span.first..self.span.end() {
            let key = scope.sector(index);
            let sector = self.sector(index);
            if pinned {
                let change = if sector.is_some() {
                    branch::keys::HistoryChangeKind::Put
                } else {
                    branch::keys::HistoryChangeKind::Delete
                };
                crate::branch::record_main_preimage(tx, &key, write_gen, change)?;
            }
            if let Some(reference) = sector {
                tx.put(&key, &reference.encode())?;
            } else {
                tx.delete(&key)?;
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(in crate::block) struct SectorReference {
    pub address: Address,
    digest: [u8; DIGEST_BYTES],
}

impl SectorReference {
    fn encode(self) -> [u8; REFERENCE_BYTES] {
        let mut value = [0; REFERENCE_BYTES];
        value[..4].copy_from_slice(REFERENCE);
        value[4..4 + Address::ENCODED_BYTES].copy_from_slice(&self.address.encode());
        value[4 + Address::ENCODED_BYTES..].copy_from_slice(&self.digest);
        value
    }

    pub fn decode(value: &[u8]) -> Result<Option<Self>> {
        if !value.starts_with(REFERENCE) || value.len() == SECTOR_BYTES {
            return Ok(None);
        }
        if value.len() != REFERENCE_BYTES {
            return Err(corrupt());
        }
        let address = Address::decode(&value[4..4 + Address::ENCODED_BYTES])?;
        let digest =
            model::binary::read_bytes::<DIGEST_BYTES>(&value[4 + Address::ENCODED_BYTES..])?;
        Ok(Some(Self { address, digest }))
    }

    pub fn read(self, view: &volume::Snapshot, out: &mut [u8]) -> Result<()> {
        self.read_with(|address, bytes| view.read_bytes(address, bytes), out)
    }

    pub fn read_with(
        self,
        read: impl FnOnce(Address, &mut [u8]) -> Result<()>,
        out: &mut [u8],
    ) -> Result<()> {
        read(self.address, out)?;
        if self.digest != digest(out) {
            return Err(corrupt());
        }
        Ok(())
    }
}

fn digest(bytes: &[u8]) -> [u8; DIGEST_BYTES] {
    let hash = blake3::hash(bytes);
    let mut out = [0; DIGEST_BYTES];
    out.copy_from_slice(&hash.as_bytes()[..DIGEST_BYTES]);
    out
}

fn corrupt() -> Error {
    Error::Corruption("invalid Block approval range or sector".into())
}

/// A bounded read overlay keyed by physical proof slot. The journal cannot
/// reuse a slot until the old decision is present in the checkpoint tree.
pub struct View {
    entries: SlotWindow<Published>,
    store: Arc<Store>,
    _pin_cache: Arc<crate::branch::BranchPinPresenceCache>,
}

struct Published {
    incarnation: [u8; 16],
    sequence: u64,
    entry: Entry,
}

impl SlotEntry for Published {
    fn incarnation(&self) -> [u8; 16] {
        self.incarnation
    }

    fn sequence(&self) -> u64 {
        self.sequence
    }
}

#[derive(Clone, Copy)]
struct Projected {
    order: u64,
    sector: Option<SectorReference>,
}

impl View {
    pub fn new(store: Arc<Store>) -> Result<Self> {
        let entries = SlotWindow::new(store.clone(), "Block approval projection")?;
        let pin_cache = crate::branch::pin_cache_for_store(store.id());
        Ok(Self {
            entries,
            store,
            _pin_cache: pin_cache,
        })
    }

    fn check_owner(&self, owner: &NativeBlockShard) -> Result<()> {
        if !Arc::ptr_eq(&self.store, &owner.store) {
            return Err(Error::Conflict(
                "Block approval view requires this Store's Block owner".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn has_pending_volume(&self, shard: ShardId, volume: VolumeId) -> Result<bool> {
        self.entries.any(|published| {
            published.entry.span.shard == shard && published.entry.span.volume == volume
        })
    }

    pub fn project(
        &self,
        payload: Payload<'_>,
        record: &Record,
        decision: Decision<'_>,
    ) -> Result<()> {
        self.entries.check_payload(&payload)?;
        let entry = Entry::decode(&payload, record, decision)?;
        self.entries.insert(
            &payload,
            record,
            Arc::new(Published {
                incarnation: payload.incarnation(),
                sequence: record.sequence(),
                entry,
            }),
        )
    }

    /// Retire only projections covered by the committed root. Slot reuse can
    /// race with this cleanup, so test the incarnation and sequence again.
    pub fn retire(&self, cut: &Checkpoint) -> Result<()> {
        self.entries.retire(cut)
    }

    pub fn read(
        &self,
        owner: &NativeBlockShard,
        access: Access,
        offset: u64,
        output: &mut [u8],
    ) -> Result<()> {
        self.check_owner(owner)?;
        owner.check_transfer(output.len())?;
        let scope = owner.access_scope(access)?;
        let first = offset / SECTOR_BYTES as u64;
        let end = checked_end(u64::MAX, offset, output.len())? / SECTOR_BYTES as u64;
        let mut plan = [None::<Projected>; MAX_SECTORS];
        let (snapshot, _) = self.entries.snapshot_and_read(
            || (),
            |entries| {
                for entry in entries
                    .iter()
                    .flatten()
                    .map(|published| &published.entry)
                    .filter(|entry| {
                        entry.span.shard == access.shard
                            && entry.span.volume == access.volume
                            && entry.span.first < end
                            && entry.span.end() > first
                    })
                {
                    for index in first.max(entry.span.first)..end.min(entry.span.end()) {
                        let selected = &mut plan[(index - first) as usize];
                        if selected.is_none_or(|previous| previous.order < entry.order) {
                            *selected = Some(Projected {
                                order: entry.order,
                                sector: entry.sector(index),
                            });
                        }
                    }
                }
                Ok(())
            },
        )?;
        let state = owner.load_state(snapshot.get(scope.key())?)?;
        state.check_access(access)?;
        checked_end(state.bytes, offset, output.len())?;
        owner.record_read_access(access, offset, output.len());
        let capacity = state.bytes / SECTOR_BYTES as u64;
        let mut cold = super::tier::ReadFrames::default();
        for (index, sector) in output
            .as_chunks_mut::<SECTOR_BYTES>()
            .0
            .iter_mut()
            .enumerate()
        {
            match plan[index] {
                Some(Projected {
                    sector: Some(reference),
                    ..
                }) => reference.read(&snapshot, sector)?,
                Some(Projected { sector: None, .. }) => sector.fill(0),
                None => match snapshot.get(&scope.sector(first + index as u64))? {
                    Some(value) => cold.sector(
                        &snapshot,
                        super::tier::SectorRead {
                            slab: owner.slab.as_ref(),
                            scope: &scope,
                            index: first + index as u64,
                            limit: capacity,
                        },
                        &value,
                        sector,
                    )?,
                    None => sector.fill(0),
                },
            }
        }
        Ok(())
    }
}

fn range_checkpoint_cost(sectors: usize) -> WriteCost {
    WriteCost {
        operations: sectors + 3,
        bytes: sectors * (SECTOR_KEY_BYTES + REFERENCE_BYTES) + 256,
    }
}

/// Materialize the approved range using canonical payload addresses. Both
/// lane cursors and these edits advance in the executor's same transaction.
/// Returns `Ok((tx, false))` without mutating `tx` when the next record would
/// exceed the transaction write budget, allowing clean batch splits.
pub fn checkpoint<'store>(
    mut tx: Transaction<'store>,
    payload: Payload<'_>,
    record: &Record,
    decision: Decision<'_>,
) -> Result<(Transaction<'store>, bool)> {
    let entry = Entry::decode(&payload, record, decision)?;
    let pinned = crate::branch::has_any_branch_pins_cached_tx(&mut tx)?;
    let cost = if pinned {
        WriteCost {
            operations: entry.span.count * 2 + 3,
            bytes: entry.span.count * (SECTOR_KEY_BYTES * 2 + REFERENCE_BYTES * 2 + 32) + 256,
        }
    } else {
        range_checkpoint_cost(entry.span.count)
    };
    if tx.write_cost().operations > 0 && !(tx.write_cost() + cost).fits(tx.limits().write_limit()) {
        return Ok((tx, false));
    }
    entry.checkpoint(&mut tx, pinned)?;
    Ok((tx, true))
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::{
        Pool,
        approval::{Outcome, Runtime},
    };
    use contracts::block::{Attachment, BlockOwner};
    use contracts::routing::OwnerEpoch;
    use std::{
        fs,
        os::unix::process::ExitStatusExt,
        path::Path,
        process::Command,
        time::{Duration, Instant},
    };
    use volume::Limits;

    const VOLUME: VolumeId = VolumeId([11; 16]);
    const SHARD: ShardId = ShardId(3);
    const EPOCH: OwnerEpoch = OwnerEpoch(5);
    const GRANT: Attachment = Attachment {
        generation: 1,
        writer: [7; 16],
    };
    const REPLACEMENT: Attachment = Attachment {
        generation: 2,
        writer: [8; 16],
    };

    fn approve_block_writes(dir: &Path, acknowledged: impl FnOnce() -> Result<()>) -> Result<()> {
        let mut access = Access {
            volume: VOLUME,
            shard: SHARD,
            owner_epoch: EPOCH,
            attachment: GRANT,
        };
        let image = dir.join("pool");
        {
            let pool = Pool::create_image(&image, 64 << 20, Limits::default())?;
            let owner = NativeBlockShard::new_for_test(pool.raw_store(), SHARD);
            owner.create_volume(VOLUME, EPOCH, (4 * SECTOR_BYTES) as u64)?;
            owner.attach(VOLUME, EPOCH, GRANT)?;
            owner.write(access, 0, &[3; 3 * SECTOR_BYTES])?;
        }
        let rt = Runtime::open(std::slice::from_ref(&image), Limits::default())?;
        let block = rt.block_owner(SHARD);
        let dispatch_one = |completion: crate::approval::Completion| -> Result<()> {
            assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
            match completion.blocking_wait_raw()? {
                Outcome::Complete => Ok(()),
                _ => Err(Error::Corruption("unexpected outcome".into())),
            }
        };

        let mut read = [0; 3 * SECTOR_BYTES];
        let raw = rt.pool().raw_store();
        let writer = raw.begin_write()?;
        std::thread::scope(|scope| -> Result<()> {
            scope
                .spawn(|| -> Result<()> {
                    let write = block.submit_range(
                        access,
                        SECTOR_BYTES as u64,
                        2 * SECTOR_BYTES,
                        Some(Bytes::from_static(&[19; 2 * SECTOR_BYTES])),
                    )?;
                    dispatch_one(write)
                })
                .join()
                .unwrap()
        })?;
        block.read(access, 0, &mut read)?;
        assert_eq!(
            (&read[..SECTOR_BYTES], &read[SECTOR_BYTES..]),
            (&[3; SECTOR_BYTES][..], &[19; 2 * SECTOR_BYTES][..])
        );
        writer.abort()?;

        assert_eq!(rt.checkpoint(1)?, 1);
        block.native().read(access, 0, &mut read)?;
        assert_eq!(read[SECTOR_BYTES..], [19; 2 * SECTOR_BYTES]);

        let stale = block.submit_range(
            access,
            2 * SECTOR_BYTES as u64,
            SECTOR_BYTES,
            Some(Bytes::from_static(&[91; SECTOR_BYTES])),
        )?;
        block.native().detach(VOLUME, EPOCH, GRANT)?;
        block.native().attach(VOLUME, EPOCH, REPLACEMENT)?;
        access.attachment = REPLACEMENT;
        assert_eq!(rt.dispatch_batch(Duration::ZERO)?, 1);
        assert!(matches!(
            stale.blocking_wait_raw(),
            Err(Error::Unauthorized)
        ));

        let discard = block.submit_range(access, SECTOR_BYTES as u64, SECTOR_BYTES, None)?;
        dispatch_one(discard)?;
        acknowledged()
    }

    #[test]
    #[ignore = "executed by the Block approval SIGKILL test"]
    fn block_approval_crash_child() -> Result<()> {
        let path = std::env::var_os("GAMJA_BLOCK_APPROVAL_CRASH").ok_or(Error::InvalidArgument(
            "missing Block approval crash fixture".into(),
        ))?;
        let dir = Path::new(&path);
        approve_block_writes(dir, || {
            fs::write(dir.join("acknowledged"), [])?;
            loop {
                std::thread::park();
            }
        })
    }

    #[test]
    fn block_range_recovers_acknowledged_discard_after_sigkill() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut child = Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "block::approval::tests::block_approval_crash_child",
                "--ignored",
            ])
            .env("GAMJA_BLOCK_APPROVAL_CRASH", dir.path())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while !dir.path().join("acknowledged").exists() {
            if child.try_wait()?.is_some() || Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("Block fixture did not reach its acknowledged discard");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill()?;
        assert_eq!(child.wait()?.signal(), Some(9));

        let access = Access {
            volume: VOLUME,
            shard: SHARD,
            owner_epoch: EPOCH,
            attachment: REPLACEMENT,
        };
        let mut read = [0; 3 * SECTOR_BYTES];
        let rt = Runtime::open(&[dir.path().join("pool")], Limits::default())?;
        let block = rt.block_owner(SHARD);
        block.read(access, 0, &mut read)?;
        assert_eq!(
            (
                &read[..SECTOR_BYTES],
                &read[SECTOR_BYTES..2 * SECTOR_BYTES],
                &read[2 * SECTOR_BYTES..]
            ),
            (
                &[3; SECTOR_BYTES][..],
                &[0; SECTOR_BYTES][..],
                &[19; SECTOR_BYTES][..]
            )
        );

        assert_eq!(rt.checkpoint(1)?, 1);
        block.native().read(access, 0, &mut read)?;
        assert_eq!(
            (
                &read[SECTOR_BYTES..2 * SECTOR_BYTES],
                &read[2 * SECTOR_BYTES..]
            ),
            (&[0; SECTOR_BYTES][..], &[19; SECTOR_BYTES][..])
        );
        Ok(())
    }
}
