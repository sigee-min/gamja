//! Cold-extent reclamation proofs for `NativeBlockShard::delete_volume` and the cold-frame sweep.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::{ColdConfig, NativeBlockShard, Scope};
use crate::{Pool, branch::BranchStore, test_support::create_image};
use bytes::Bytes;
use contracts::{
    block::{Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    branch::{BranchId, BranchScope, CreateBranchReq},
    routing::{OwnerEpoch, ShardId},
    slab::{CompactReport, ExtentPtr, SlabPort},
};
use model::{Result, cdc::Sketch};
use std::{
    io::Read,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
};
use volume::Limits;

const STRIPES: u32 = 4;
const FRAME: usize = SECTOR_BYTES * 4;
const FRAMES_PER_VOLUME: usize = 4;
const EPOCH: OwnerEpoch = OwnerEpoch(1);
const ATTACHMENT: Attachment = Attachment {
    generation: 1,
    writer: [9; 16],
};

/// Exact live-reference accounting over a real [`SlabPort`]: `+n` per acquired extent, `-n` per release.
struct RefCountingSlab {
    inner: Arc<dyn SlabPort>,
    live: AtomicI64,
    applied_tokens: parking_lot::Mutex<std::collections::HashSet<[u8; 32]>>,
    fail_idempotent: std::sync::atomic::AtomicBool,
}

impl RefCountingSlab {
    fn acquired(&self, count: usize) {
        self.live.fetch_add(count as i64, Ordering::SeqCst);
    }

    fn live(&self) -> i64 {
        self.live.load(Ordering::SeqCst)
    }
}

impl SlabPort for RefCountingSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        let ptr = self.inner.put(raw)?;
        self.acquired(1);
        Ok(ptr)
    }
    fn put_batch(&self, chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.inner.put_batch(chunks)?;
        self.acquired(ptrs.len());
        Ok(ptrs)
    }
    fn put_stream(&self, input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.inner.put_stream(input)?;
        self.acquired(ptrs.len());
        Ok(ptrs)
    }
    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        let ptrs = self.inner.put_aligned(raw, frame_bytes)?;
        self.acquired(ptrs.len());
        Ok(ptrs)
    }
    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let pinned = self.inner.pin(ptr)?;
        self.acquired(1);
        Ok(pinned)
    }
    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.inner.get(ptr)
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.inner.get_batch(ptrs)
    }
    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.inner.release(ptr)?;
        self.live.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        self.inner.release_batch(ptrs)?;
        self.live.fetch_sub(ptrs.len() as i64, Ordering::SeqCst);
        Ok(())
    }
    fn release_idempotent_batch(&self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        if self.fail_idempotent.load(Ordering::SeqCst) {
            return Err(model::Error::OutcomeUnknown(
                "injected crash before draining block delete release intents".into(),
            ));
        }
        self.inner.release_idempotent_batch(items)?;
        let mut seen = self.applied_tokens.lock();
        let mut applied_here = 0i64;
        for &(tok, _) in items {
            if seen.insert(tok) {
                applied_here += 1;
            }
        }
        self.live.fetch_sub(applied_here, Ordering::SeqCst);
        Ok(())
    }
    fn compact(&self) -> Result<CompactReport> {
        self.inner.compact()
    }
}

fn volume(stripe: u32) -> VolumeId {
    let mut id = [0x40; 16];
    id[15] = stripe as u8 + 1;
    VolumeId(id)
}

/// `STRIPES` independent block stripes on one store, each holding one fully cold-tiered volume.
fn tiered_stripes(pool: &Pool, slab: &Arc<RefCountingSlab>) -> Result<Vec<NativeBlockShard>> {
    let mut owners = Vec::new();
    for stripe in 0..STRIPES {
        let owner = pool
            .block_owner(
                ShardId(stripe),
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            )
            .with_slab_port(Arc::clone(slab) as Arc<dyn SlabPort>)
            .with_cold_storage(ColdConfig::new(FRAME, 0)?)?;
        let vol = volume(stripe);
        owner.create_volume(vol, EPOCH, (FRAME * FRAMES_PER_VOLUME) as u64)?;
        owner.attach(vol, EPOCH, ATTACHMENT)?;
        let access = contracts::block::Access {
            volume: vol,
            shard: ShardId(stripe),
            owner_epoch: EPOCH,
            attachment: ATTACHMENT,
        };
        for frame in 0..FRAMES_PER_VOLUME {
            let fill = vec![(stripe as u8) * 16 + frame as u8 + 1; FRAME];
            owner.write_and_flush(access, (frame * FRAME) as u64, &fill)?;
        }
        for _ in 0..256 {
            if owner.cold_stats().map_or(0, |s| s.frames_published) >= FRAMES_PER_VOLUME as u64 {
                break;
            }
            owner.checkpoint_background()?;
        }
        assert_eq!(
            owner.cold_stats().map(|s| s.frames_published),
            Some(FRAMES_PER_VOLUME as u64),
            "stripe {stripe} must publish every cold frame"
        );
        BlockAdmin::revoke(&owner, vol, EPOCH, ATTACHMENT)?;
        owners.push(owner);
    }
    Ok(owners)
}

/// Sector and cold-frame rows left under the volume scope (the retired-state fence row is kept).
fn scope_keys(pool: &Pool, stripe: u32) -> Result<usize> {
    let scope = Scope::new(ShardId(stripe), volume(stripe))?;
    let fence = scope.sector(u64::MAX - 1);
    let snap = pool.raw_store().snapshot()?;
    Ok(snap
        .scan_prefix(scope.key(), None, 128)?
        .entries
        .iter()
        .filter(|(key, _)| {
            key.len() == super::SECTOR_KEY_BYTES && key.as_slice() < fence.as_slice()
        })
        .count())
}

fn open_pool(dir: &tempfile::TempDir) -> Result<(Pool, Arc<RefCountingSlab>)> {
    let img = create_image(dir.path(), "reclaim", 768 << 20, Limits::default())?;
    let pool = Pool::open(&[img], Limits::default())?;
    let slab = Arc::new(RefCountingSlab {
        inner: super::tier::test_slab_port_for_store(&pool.raw_store()),
        live: AtomicI64::new(0),
        applied_tokens: parking_lot::Mutex::new(std::collections::HashSet::new()),
        fail_idempotent: std::sync::atomic::AtomicBool::new(false),
    });
    Ok((pool, slab))
}

#[test]
fn unbranched_delete_releases_every_cold_extent_despite_unrelated_dataset_branch_pins() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let (pool, slab) = open_pool(&dir)?;
    let owners = tiered_stripes(&pool, &slab)?;
    assert_eq!(slab.live(), i64::from(STRIPES) * FRAMES_PER_VOLUME as i64);

    // Unrelated S3 bucket and table branches pin store generations on the very same shard.
    let branches = BranchStore::new(
        pool.raw_store(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    for (name, scope) in [
        ("bucket-feat", BranchScope::Bucket("photos".into())),
        ("table-feat", BranchScope::Table("orders".into())),
    ] {
        branches.create_branch(&CreateBranchReq {
            branch_id: BranchId::parse(name)?,
            parent_branch: None,
            scope,
            as_of: None,
            owner: None,
        })?;
    }
    assert!(crate::branch::active_pin_count(&pool.raw_store().snapshot()?)? >= 2);

    for (stripe, owner) in owners.iter().enumerate() {
        BlockAdmin::delete(owner, volume(stripe as u32), EPOCH)?;
        assert_eq!(scope_keys(&pool, stripe as u32)?, 0, "0 orphaned KV keys");
    }
    assert_eq!(slab.live(), 0, "0 leaked cold SlabPort refcounts");
    Ok(())
}

#[test]
fn volume_scoped_branch_retains_only_its_own_cold_extents() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (pool, slab) = open_pool(&dir)?;
    let owners = tiered_stripes(&pool, &slab)?;
    // Only stripe 0's volume is branched; its base generation still reads the cold frames.
    owners[0].clone_volume_cow_branch(volume(0), BranchId::parse("vol0-snap")?, None)?;

    for (stripe, owner) in owners.iter().enumerate() {
        BlockAdmin::delete(owner, volume(stripe as u32), EPOCH)?;
        assert_eq!(scope_keys(&pool, stripe as u32)?, 0);
    }
    assert_eq!(slab.live(), FRAMES_PER_VOLUME as i64);
    Ok(())
}

#[test]
fn interrupted_block_delete_recovers_durable_release_intents() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (pool, slab) = open_pool(&dir)?;
    let owners = tiered_stripes(&pool, &slab)?;
    assert_eq!(slab.live(), i64::from(STRIPES) * FRAMES_PER_VOLUME as i64);

    // Inject a crash right after KV sector deletion commits and before slab release drains.
    slab.fail_idempotent.store(true, Ordering::SeqCst);
    let err = BlockAdmin::delete(&owners[0], volume(0), EPOCH)
        .expect_err("injected release fault must surface");
    assert!(matches!(err, model::Error::OutcomeUnknown(_)));

    // Durable release intent key must remain persisted in volume::Store.
    let intent_count = pool
        .raw_store()
        .snapshot()?
        .scan_prefix(
            contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
            None,
            64,
        )?
        .entries
        .len();
    assert!(
        intent_count > 0,
        "durable release intents must persist after interrupted delete"
    );

    // Recover after restart: clear fault and drain pending release intents (twice for idempotency).
    slab.fail_idempotent.store(false, Ordering::SeqCst);
    let released = owners[0].drain_pending_release_intents()?;
    assert!(released > 0);
    assert_eq!(owners[0].drain_pending_release_intents()?, 0);

    // Complete remaining deletes and verify exact 0 leaked refcounts and 0 leftover intents.
    for (stripe, owner) in owners.iter().enumerate() {
        BlockAdmin::delete(owner, volume(stripe as u32), EPOCH)?;
        assert_eq!(scope_keys(&pool, stripe as u32)?, 0);
    }
    assert_eq!(slab.live(), 0, "0 leaked cold SlabPort refcounts");
    assert!(
        pool.raw_store()
            .snapshot()?
            .scan_prefix(
                contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
                None,
                16,
            )?
            .entries
            .is_empty(),
        "0 leftover durable release intent keys"
    );
    Ok(())
}

fn release_intent_count(pool: &Pool) -> Result<usize> {
    Ok(pool
        .raw_store()
        .snapshot()?
        .scan_prefix(
            contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
            None,
            64,
        )?
        .entries
        .len())
}

fn cold_frame_rows(pool: &Pool, scope: &Scope) -> Result<i64> {
    let snap = pool.raw_store().snapshot()?;
    let page = snap.scan_prefix(scope.key(), None, 128)?;
    let mut frames = 0;
    for (key, value) in &page.entries {
        if super::tier::decode_cold_frame_ptr(key, value)?.is_some() {
            frames += 1;
        }
    }
    Ok(frames)
}

#[test]
fn interrupted_cold_frame_reclamation_replays_durable_release_intent_after_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (pool, slab) = open_pool(&dir)?;
    let shard = ShardId(0);
    let vol = volume(0);
    let scope = Scope::new(shard, vol)?;
    let access = contracts::block::Access {
        volume: vol,
        shard,
        owner_epoch: EPOCH,
        attachment: ATTACHMENT,
    };
    let open_owner = || -> Result<NativeBlockShard> {
        pool.block_owner(
            shard,
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )
        .with_slab_port(Arc::clone(&slab) as Arc<dyn SlabPort>)
        .with_cold_storage(ColdConfig::new(FRAME, 0)?)
    };
    let owner = open_owner()?;
    owner.create_volume(vol, EPOCH, (FRAME * FRAMES_PER_VOLUME) as u64)?;
    owner.attach(vol, EPOCH, ATTACHMENT)?;
    for frame in 0..FRAMES_PER_VOLUME {
        owner.write_and_flush(
            access,
            (frame * FRAME) as u64,
            &vec![frame as u8 + 1; FRAME],
        )?;
    }
    for _ in 0..256 {
        if owner.cold_stats().map_or(0, |s| s.frames_published) >= FRAMES_PER_VOLUME as u64 {
            break;
        }
        owner.checkpoint_background()?;
    }
    assert_eq!(slab.live(), FRAMES_PER_VOLUME as i64);

    // Overwrite every sector of frame 0 so its descriptor becomes unreferenced, then crash the
    // slab release right after the descriptor deletion commits.
    owner.write_and_flush(access, 0, &vec![0xEE; FRAME])?;
    slab.fail_idempotent.store(true, Ordering::SeqCst);
    let mut injected = None;
    for _ in 0..256 {
        if let Err(err) = owner.checkpoint_background() {
            injected = Some(err);
            break;
        }
    }
    let err = injected.expect("injected release fault must surface from cold reclamation");
    assert!(matches!(err, model::Error::OutcomeUnknown(_)), "{err:?}");
    assert_eq!(owner.cold_stats().map(|s| s.frames_reclaimed), Some(1));
    assert_eq!(
        release_intent_count(&pool)?,
        1,
        "durable release intent persisted"
    );
    let frames_after_crash = cold_frame_rows(&pool, &scope)?;
    assert_eq!(
        slab.live(),
        frames_after_crash + 1,
        "the reclaimed frame reference is still held, recorded only by its intent"
    );

    // A retry on the same runtime still fails closed and keeps the intent.
    assert!(owner.checkpoint_background().is_err());
    assert_eq!(release_intent_count(&pool)?, 1);

    // Restart: a fresh owner replays the intent on its first background step.
    drop(owner);
    slab.fail_idempotent.store(false, Ordering::SeqCst);
    let owner = open_owner()?;
    owner.checkpoint_background()?;
    assert_eq!(
        release_intent_count(&pool)?,
        0,
        "intent cleared after release"
    );
    assert_eq!(
        slab.live(),
        cold_frame_rows(&pool, &scope)?,
        "0 leaked references"
    );
    assert_eq!(
        owner.drain_pending_release_intents()?,
        0,
        "no double release"
    );

    BlockAdmin::revoke(&owner, vol, EPOCH, ATTACHMENT)?;
    BlockAdmin::delete(&owner, vol, EPOCH)?;
    assert_eq!(scope_keys(&pool, 0)?, 0, "0 orphaned KV keys");
    assert_eq!(slab.live(), 0, "0 leaked cold SlabPort refcounts");
    assert_eq!(release_intent_count(&pool)?, 0);
    Ok(())
}
