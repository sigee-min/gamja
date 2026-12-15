//! Wave 18C (`K = 4`) multi-shard Pool integration harness & storage-invariant tests (`Item 18-9`):
//! - Reusable `K4PoolReplica` & `K4PoolPair` defaulting to `DEFAULT_TEST_SHARD_COUNT = 4`
//! - `assert_zero_residual_storage`: proves `0` remaining blob manifest/stage, block volume,
//!   branch overlay, and user object KV keys across all `K = 4` shards AND `0` leaked live
//!   `CasIndex` bytes/extents in `SlabFabric` after delete + Online GC + `SlabPort::compact()`
//! - `assert_primary_to_follower_failover_parity`: proves Primary -> Follower replication,
//!   Follower write-fencing (`Error::Conflict`), Primary shutdown + Follower restart survival,
//!   and exact Object / Block / Branch read parity across all `K = 4` shards.

use crate::{
    replication_support::{DispatchWorkers, FaultyQuorumPeer, grp_id, make_cluster_slab, rep_id},
    support::{pattern_bytes, run_online_gc},
};
use contracts::{
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq},
    replication::{AuthorityTerm, ReplicaGroupId},
    routing::{OwnerEpoch, ShardId},
    slab::SlabPort,
    storage::{KvBatchOp, encode_tkv1_ops},
};
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
use replication::{
    DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState,
    ReplicaApplier, slab::SlabFabric,
};
use std::{path::Path, sync::Arc, time::Duration};

/// Constitutional default multi-shard count (`Law 4`: `K >= 4`).
pub use contracts::test_support::k4::SHARDS as DEFAULT_TEST_SHARD_COUNT;
use contracts::test_support::k4::{Fixture, K4};

/// Blob manifest/shared-manifest and branch prefixes expected to reach `0`
/// after deleting all user blobs, block volumes, and branches + running Online GC.
pub const POOL_ZERO_RESIDUAL_PREFIXES: &[&[u8]] =
    &[b"\x80pool/blob/v1/m", b"\x80pool/blob/v1/n", b"\x82br/"];

const BLOCK_V1_PREFIX: &[u8] = b"\x82pool/block/v1/";
const BLOCK_SCOPE_KEY_BYTES: usize = BLOCK_V1_PREFIX.len() + 4 + 16;

pub struct ReplicaImages {
    root: std::path::PathBuf,
    tag: &'static str,
    group: ReplicaGroupId,
    index: u8,
    fabric: Arc<SlabFabric>,
}
impl Fixture for ReplicaImages {
    type Running = K4PoolReplica;
    fn open(&self, _: bool) -> Result<K4PoolReplica> {
        K4PoolReplica::open(
            &self.root,
            self.tag,
            self.group,
            self.index,
            self.fabric.clone(),
        )
    }
}

pub struct K4PoolReplica {
    pub router: Arc<MicroStoreRouter>,
    pub state: Arc<ReplState>,
    pub applier: Arc<ReplicaApplier>,
    pub peer: Arc<FaultyQuorumPeer>,
}

impl K4PoolReplica {
    pub fn open(
        dir: &Path,
        tag: &str,
        group: ReplicaGroupId,
        replica_idx: u8,
        fabric: Arc<SlabFabric>,
    ) -> Result<Self> {
        let disks: Vec<DiskSpec> = (0..DEFAULT_TEST_SHARD_COUNT as u32)
            .map(|s| DiskSpec {
                disk_id: format!("{tag}-disk-{s}"),
                control_path: dir.join(format!("{tag}-shard-{s}.img")),
                devices: Vec::new(),
                media_class: placement::MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            disks,
            32 << 20,
            Some(fabric),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        assert_eq!(router.shards().len(), DEFAULT_TEST_SHARD_COUNT);
        router.project_secondary_tails()?;
        router.install_shard_replication_router();
        let primary_shard = router.primary_shard();
        let rt0 = primary_shard.owner.runtime().clone();
        let state = Arc::new(primary_shard.repl_state());
        let archive = Arc::new(
            primary_shard
                .open_catchup_log(dir.join(format!("clog-{tag}")), DEFAULT_MAX_CATCHUP_BYTES)?,
        );
        let applier = Arc::new(ReplicaApplier::new(
            group,
            rep_id(replica_idx),
            rt0,
            state.clone(),
            archive,
        )?);
        let peer = FaultyQuorumPeer::new(applier.clone());
        Ok(Self {
            router,
            state,
            applier,
            peer,
        })
    }

    pub fn start_workers(&self) -> Vec<DispatchWorkers> {
        self.router
            .shards()
            .iter()
            .map(|s| DispatchWorkers::start(s.owner.runtime(), 1))
            .collect()
    }
}

pub fn attach_k4_quorum(
    group: ReplicaGroupId,
    primary_idx: u8,
    term: u64,
    primary: &K4PoolReplica,
    followers: &[&K4PoolReplica],
) -> Result<Arc<QuorumCoordinator>> {
    let peers = followers
        .iter()
        .map(|f| QuorumPeer {
            replica: f.peer.replica,
            node: format!("node-{}", f.peer.replica.0[15]),
            client: f.peer.clone(),
        })
        .collect();
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_id(primary_idx), AuthorityTerm(term)),
        peers,
        primary.state.clone(),
        primary.applier.replicated_log().clone(),
    )?;
    primary.applier.attach_coordinator(&coord);
    primary.router.attach_quorum_all(&coord)?;
    for f in followers {
        f.router.set_all_follower_mode();
    }
    Ok(coord)
}

/// Count live extents across every slab in `SlabFabric::cas_index()`.
pub fn slab_live_extent_count(slab: &SlabFabric) -> u64 {
    let cas = slab.cas_index();
    slab.directory()
        .list_slab_ids(None, usize::MAX)
        .into_iter()
        .filter_map(|id| cas.slab_live_extents(id))
        .sum()
}

/// Exact Zero-Residual storage assertion (`Law 4`):
/// proves `0` remaining KV keys under every given prefix across all `K = 4` shards
/// AND `0` leaked live bytes & extents in `SlabFabric::cas_index()`.
pub fn assert_zero_residual_storage(
    router: &MicroStoreRouter,
    prefixes: &[&[u8]],
    slab: &SlabFabric,
) -> Result<()> {
    assert!(
        router.shards().len() >= DEFAULT_TEST_SHARD_COUNT,
        "Law 4 requires shard_count >= {DEFAULT_TEST_SHARD_COUNT}, got {}",
        router.shards().len()
    );
    for shard in router.shards().iter() {
        let snap = shard.snapshot()?;
        for &prefix in prefixes {
            let count = snap
                .scan_prefix_iter(prefix, volume::tree::MAX_SCAN)
                .count();
            assert_eq!(
                count,
                0,
                "shard {} leaked {count} KV keys under prefix {:?}",
                shard.shard_id,
                String::from_utf8_lossy(prefix)
            );
        }
        // Block volumes retain only the 35-byte `Status::Deleted` fence tombstone; assert 0 sector keys remain.
        let leaked_block_sectors = snap
            .scan_prefix_iter(BLOCK_V1_PREFIX, volume::tree::MAX_SCAN)
            .filter(|entry| {
                entry
                    .as_ref()
                    .map(|(k, _)| k.len() > BLOCK_SCOPE_KEY_BYTES)
                    .unwrap_or(true)
            })
            .count();
        assert_eq!(
            leaked_block_sectors, 0,
            "shard {} leaked {leaked_block_sectors} block sector KV keys after volume delete",
            shard.shard_id
        );
    }
    let live_bytes = slab.cas_index().live_bytes();
    let live_extents = slab_live_extent_count(slab);
    assert_eq!(
        live_bytes, 0,
        "SlabFabric CasIndex leaked {live_bytes} live bytes"
    );
    assert_eq!(
        live_extents, 0,
        "SlabFabric CasIndex leaked {live_extents} live extents"
    );
    Ok(())
}

/// Expected per-shard state verified across Primary -> Follower failover and Follower restart.
pub struct ExpectedShardState {
    pub shard_id: u32,
    pub dataset: DatasetId,
    pub object_key: String,
    pub object_bytes: Vec<u8>,
    pub block_access: Access,
    pub block_sector: Vec<u8>,
    pub branch_id: BranchId,
    pub branch_key: Vec<u8>,
    pub branch_val: Vec<u8>,
}

/// Bundled Primary + Follower `K = 4` replicated pool pair for failover parity verification.
pub struct K4PoolFailoverPair {
    pub primary: K4<ReplicaImages>,
    pub follower: K4<ReplicaImages>,
    pub coord: Arc<QuorumCoordinator>,
    pub workers: Vec<DispatchWorkers>,
}

/// Primary -> Follower failover parity assertion (`Law 4`):
/// verifies uniform Follower write-fencing on all `K = 4` shards, live replication parity,
/// Primary step-down/shutdown + Follower reopen from disk, and exact post-failover read parity.
pub fn assert_primary_to_follower_failover_parity(
    pair: K4PoolFailoverPair,
    expected: &[ExpectedShardState],
) -> Result<()> {
    let K4PoolFailoverPair {
        primary,
        mut follower,
        coord,
        workers,
    } = pair;
    assert_eq!(expected.len(), DEFAULT_TEST_SHARD_COUNT);

    // 1. Follower write-fencing MUST reject Object, Branch, and TKV1 writes on EVERY shard 0..4.
    for s in expected {
        let f_shard = follower
            .router
            .shard_by_id(s.shard_id)
            .expect("follower shard");
        assert!(
            matches!(
                f_shard.user_objects().put_object_bytes(
                    s.dataset,
                    "fenced-obj",
                    b"blocked",
                    ObjectCondition::Missing,
                    b"",
                ),
                Err(Error::Conflict(_))
            ),
            "follower shard {} must fence direct Object writes",
            s.shard_id
        );
        let denied_tkv1 = encode_tkv1_ops([KvBatchOp::Put(b"\x82tbl/fenced", b"no")], 64)?;
        assert!(
            matches!(
                f_shard
                    .kv_durability()
                    .commit_kv_ops(u64::from(s.shard_id), &denied_tkv1),
                Err(Error::Conflict(_))
            ),
            "follower shard {} must fence KvDurabilityPort writes",
            s.shard_id
        );
        assert!(
            matches!(
                f_shard
                    .branch_store()
                    .open_view(&s.branch_id, None)?
                    .put(b"\x82tbl/fenced-br", b"no"),
                Err(Error::Conflict(_))
            ),
            "follower shard {} must fence BranchStore overlay writes",
            s.shard_id
        );
    }

    // 2. Verify live pre-restart read parity on Follower across all 4 shards.
    for s in expected {
        let p_shard = primary
            .router
            .shard_by_id(s.shard_id)
            .expect("primary shard");
        let f_shard = follower
            .router
            .shard_by_id(s.shard_id)
            .expect("follower shard");
        p_shard.runtime().read_fence()?;

        let mut got_obj = Vec::new();
        f_shard
            .runtime()
            .copy_object(s.dataset, &s.object_key, &mut got_obj)?;
        assert_eq!(
            got_obj, s.object_bytes,
            "shard {} object parity mismatch",
            s.shard_id
        );

        let mut got_blk = vec![0u8; s.block_sector.len()];
        let f_blk = f_shard.block_owner(s.block_access.shard);
        BlockOwner::read(&f_blk, s.block_access, 0, &mut got_blk)?;
        assert_eq!(
            got_blk, s.block_sector,
            "shard {} block parity mismatch",
            s.shard_id
        );

        let got_br = f_shard
            .branch_store()
            .open_view(&s.branch_id, None)?
            .get(&s.branch_key)?;
        assert_eq!(
            got_br.as_deref(),
            Some(s.branch_val.as_slice()),
            "shard {} branch parity mismatch",
            s.shard_id
        );
    }

    // 3. Step down & shut down Primary, shut down Follower, then reopen Follower from disk.
    let _ = coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
    for w in workers {
        w.shutdown()?;
    }
    drop(coord);
    primary.shutdown()?;
    follower.restart(|_| {})?;
    let restarted = follower;
    for s in expected {
        let r_shard = restarted
            .router
            .shard_by_id(s.shard_id)
            .expect("restarted follower shard");
        let mut got_obj = Vec::new();
        r_shard
            .runtime()
            .copy_object(s.dataset, &s.object_key, &mut got_obj)?;
        assert_eq!(
            got_obj, s.object_bytes,
            "restarted follower shard {} lost object",
            s.shard_id
        );

        let mut got_blk = vec![0u8; s.block_sector.len()];
        let r_blk = r_shard.block_owner(s.block_access.shard);
        BlockOwner::read(&r_blk, s.block_access, 0, &mut got_blk)?;
        assert_eq!(
            got_blk, s.block_sector,
            "restarted follower shard {} lost block sector",
            s.shard_id
        );

        let branches = r_shard.branch_store();
        let child = BranchId::parse(format!("{}/child", s.branch_id))?;
        assert!(branch::view::has_live_child(
            &branches.store().snapshot()?,
            &s.branch_id
        )?);
        assert_eq!(branches.open_view(&child, None)?.get(&s.branch_key)?, None);
        let got_br = r_shard
            .branch_store()
            .open_view(&s.branch_id, None)?
            .get(&s.branch_key)?;
        assert_eq!(
            got_br.as_deref(),
            Some(s.branch_val.as_slice()),
            "restarted follower shard {} lost branch overlay",
            s.shard_id
        );
    }
    Ok(())
}

#[test]
fn wave18c_k4_pool_blob_block_branch_zero_residual_and_failover() -> Result<()> {
    // Part 1: K=4 Primary -> Follower failover parity across Blob (large slab-backed), Block, and Branch.
    {
        let dir = tempfile::tempdir()?;
        let group = grp_id(18);
        let fabric = make_cluster_slab(&dir.path().join("repl-slab"))?;

        // Provision block volumes across all 4 shards on both Primary & Follower.
        let open = |tag, index| {
            K4::start(
                ReplicaImages {
                    root: dir.path().to_owned(),
                    tag,
                    group,
                    index,
                    fabric: fabric.clone(),
                },
                true,
            )
        };
        let mut primary = open("p", 1)?;
        let mut follower = open("f", 2)?;
        for node in [&primary, &follower] {
            let ws = node.start_workers();
            for s in 0..DEFAULT_TEST_SHARD_COUNT as u32 {
                let shard = node.router.shard_by_id(s).unwrap();
                let blk = shard.block_owner(ShardId(20 + s));
                let vol = VolumeId([0x40 + s as u8; 16]);
                let epoch = OwnerEpoch(1);
                let att = Attachment {
                    generation: 1,
                    writer: [0x77; 16],
                };
                BlockAdmin::create(&blk, vol, epoch, (2 * SECTOR_BYTES) as u64)?;
                BlockAdmin::grant(&blk, vol, epoch, att)?;
            }
            for w in ws {
                w.shutdown()?;
            }
        }
        primary.stop()?;
        follower.stop()?;
        primary.restart(|_| {})?;
        follower.restart(|_| {})?;
        let coord = attach_k4_quorum(group, 1, 1, &primary, &[&follower])?;
        let workers = primary.start_workers();

        let mut expected = Vec::with_capacity(DEFAULT_TEST_SHARD_COUNT);
        for s in 0..DEFAULT_TEST_SHARD_COUNT as u32 {
            let p_shard = primary.router.shard_by_id(s).unwrap();
            let ds = DatasetId(1800 + u64::from(s));
            // 96 KiB object payload to guarantee SlabFabric extent allocation.
            let obj_bytes = pattern_bytes(96 * 1024, 180 + u64::from(s));
            p_shard.user_objects().put_object_bytes(
                ds,
                "large-blob.bin",
                &obj_bytes,
                ObjectCondition::Missing,
                b"w18c",
            )?;

            let blk_access = Access {
                volume: VolumeId([0x40 + s as u8; 16]),
                shard: ShardId(20 + s),
                owner_epoch: OwnerEpoch(1),
                attachment: Attachment {
                    generation: 1,
                    writer: [0x77; 16],
                },
            };
            let blk_sector = pattern_bytes(SECTOR_BYTES, 280 + u64::from(s));
            BlockOwner::write_and_flush(
                &p_shard.block_owner(blk_access.shard),
                blk_access,
                0,
                &blk_sector,
            )?;

            let branch_id = BranchId::parse(format!("feat/w18c-pool-s{s}"))?;
            p_shard.branch_store().create_branch(&CreateBranchReq {
                branch_id: branch_id.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket(format!("w18c-pool-s{s}")),
                as_of: None,
                owner: None,
            })?;
            p_shard.branch_store().create_branch(&CreateBranchReq {
                branch_id: BranchId::parse(format!("{branch_id}/child"))?,
                parent_branch: Some(branch_id.clone()),
                scope: BranchScope::Bucket(format!("w18c-pool-s{s}")),
                as_of: None,
                owner: None,
            })?;
            let mut branch_key = b"\x82tbl/w18c/s".to_vec();
            branch_key.extend_from_slice(format!("{s}/k").as_bytes());
            let branch_val = format!("branch-payload-s{s}").into_bytes();
            p_shard
                .branch_store()
                .open_view(&branch_id, None)?
                .put(&branch_key, &branch_val)?;

            expected.push(ExpectedShardState {
                shard_id: s,
                dataset: ds,
                object_key: "large-blob.bin".into(),
                object_bytes: obj_bytes,
                block_access: blk_access,
                block_sector: blk_sector,
                branch_id,
                branch_key,
                branch_val,
            });
        }

        assert_primary_to_follower_failover_parity(
            K4PoolFailoverPair {
                primary,
                follower,
                coord,
                workers,
            },
            &expected,
        )?;
    }

    // Part 2: K=4 Exact Zero-Residual proof across Blob + Block + Branch delete -> Online GC -> Compact.
    {
        let dir = tempfile::tempdir()?;
        let fabric = make_cluster_slab(&dir.path().join("gc-slab"))?;
        let node = K4PoolReplica::open(dir.path(), "gc", grp_id(19), 3, Arc::clone(&fabric))?;
        let workers = node.start_workers();

        for s in 0..DEFAULT_TEST_SHARD_COUNT as u32 {
            let shard = node.router.shard_by_id(s).unwrap();
            let ds = DatasetId(1900 + u64::from(s));
            let payload = pattern_bytes(96 * 1024, 390 + u64::from(s));
            shard.user_objects().put_object_bytes(
                ds,
                "gc-blob.bin",
                &payload,
                ObjectCondition::Missing,
                b"",
            )?;

            let blk_shard = ShardId(30 + s);
            let vol = VolumeId([0x80 + s as u8; 16]);
            let epoch = OwnerEpoch(1);
            let att = Attachment {
                generation: 1,
                writer: [0x99; 16],
            };
            let blk = shard.block_owner(blk_shard);
            BlockAdmin::create(&blk, vol, epoch, (2 * SECTOR_BYTES) as u64)?;
            BlockAdmin::grant(&blk, vol, epoch, att)?;
            let access = Access {
                volume: vol,
                shard: blk_shard,
                owner_epoch: epoch,
                attachment: att,
            };
            BlockOwner::write_and_flush(
                &blk,
                access,
                0,
                &pattern_bytes(SECTOR_BYTES, 490 + u64::from(s)),
            )?;

            let branch_id = BranchId::parse(format!("feat/w18c-gc-s{s}"))?;
            shard.branch_store().create_branch(&CreateBranchReq {
                branch_id: branch_id.clone(),
                parent_branch: None,
                scope: BranchScope::Bucket(format!("w18c-gc-s{s}")),
                as_of: None,
                owner: None,
            })?;
            shard
                .branch_store()
                .open_view(&branch_id, None)?
                .put(b"\x82tbl/w18c/gc-key", b"gc-val")?;

            verify_child_retention(&shard.branch_store(), &branch_id, s)?;

            // Delete object, revoke & delete block volume, and delete branch on shard `s`.
            shard
                .user_objects()
                .delete_object(ds, "gc-blob.bin", ObjectCondition::Any)?;
            BlockAdmin::revoke(&blk, vol, epoch, att)?;
            BlockAdmin::delete(&blk, vol, epoch)?;
            shard
                .branch_store()
                .delete_branch(&DeleteBranchReq { branch_id })?;
        }

        // Drain pending approval checkpoints so Blob stage records finalize, then run Online GC
        // on all 4 shards and seal + compact SlabFabric.
        for w in workers {
            w.shutdown()?;
        }
        for shard in node.router.shards().iter() {
            let rt = shard.runtime();
            let batch = rt.checkpoint_batch_limit();
            while !rt.pending_status()?.is_empty() {
                let _ = rt.checkpoint(batch)?;
            }
            let _ = run_online_gc(shard.pool())?;
        }
        let _ = fabric.seal_active_slab()?;
        let _ = fabric.compact()?;

        assert_zero_residual_storage(&node.router, POOL_ZERO_RESIDUAL_PREFIXES, &fabric)?;
    }

    Ok(())
}

fn verify_child_retention(
    branches: &pool::branch::BranchStore,
    parent: &BranchId,
    shard: u32,
) -> Result<()> {
    let view = branches.open_view(parent, None)?;
    let fork = |name: &str| {
        branches.create_branch(&CreateBranchReq {
            branch_id: BranchId::parse(format!("{parent}/{name}"))?,
            parent_branch: Some(parent.clone()),
            scope: BranchScope::Bucket(format!("w18c-gc-s{shard}")),
            as_of: None,
            owner: None,
        })
    };
    let key = b"nested";
    view.put(key, b"v1")?;
    let first = fork("first")?;
    view.write_batch(&[(key, Some(b"intermediate")), (key, Some(b"v2"))])?;
    let second = fork("second")?;
    view.delete(key)?;
    let read = |id: &BranchId| branches.open_view(id, None)?.get(key);
    assert_eq!(read(&first.branch_id)?.as_deref(), Some(b"v1".as_slice()));
    branches.delete_branch(&DeleteBranchReq {
        branch_id: first.branch_id,
    })?;
    assert_eq!(read(&second.branch_id)?.as_deref(), Some(b"v2".as_slice()));
    branches.delete_branch(&DeleteBranchReq {
        branch_id: second.branch_id,
    })?;
    // Either stripe acquisition order is legal. The child's durable cut
    // identifies which value it must retain after the next parent write.
    let start = std::sync::Barrier::new(2);
    let raced = std::thread::scope(|scope| -> Result<_> {
        let child = scope.spawn(|| {
            start.wait();
            fork("raced")
        });
        start.wait();
        view.put(key, b"raced")?;
        child.join().unwrap()
    })?;
    let snap = branches.store().snapshot()?;
    let state =
        |id: &BranchId| snap.get_with(&branch::keys::branch_state_key(id), branch::State::decode);
    let cutoff = state(&raced.branch_id)?.unwrap().base_target_overlay_gen;
    let latest = state(parent)?.unwrap().last_overlay_gen;
    drop(snap);
    view.put(key, b"later")?;
    assert_eq!(
        read(&raced.branch_id)?,
        (cutoff == latest).then(|| b"raced".to_vec())
    );
    std::thread::scope(|scope| -> Result<()> {
        let deletion = scope.spawn(|| {
            start.wait();
            branches.delete_branch(&DeleteBranchReq {
                branch_id: raced.branch_id,
            })
        });
        start.wait();
        view.put(key, b"leaf")?;
        deletion.join().unwrap()
    })?;
    view.put(key, b"leaf")?;
    let snap = branches.store().snapshot()?;
    for prefix in [
        branch::view::child_prefix(parent),
        branch::keys::branch_ohist_branch_prefix(parent),
    ] {
        assert!(snap.scan_prefix(&prefix, None, 1)?.entries.is_empty());
    }
    Ok(())
}
