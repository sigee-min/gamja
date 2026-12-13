//! Regression tests for #575: WORM lock IDs are shard-local, so two healthy shards may hold the
//! same `lock_id` for different targets. ILM must keep protecting both targets, and every
//! ID-addressed WORM operation must fail closed on the ambiguous identity.

use super::{super::shield::AgentShieldRuntime, AgentShieldRpc};
use crate::{
    catalog::Catalog,
    lifecycle::{ApprovalWorkers, ResolvedDataset, collect_active_worm_locks, is_worm_protected},
};
use contracts::{containers::UploadActivity, security_shield::WormLockTarget};
use model::{DatasetId, Error, Result};
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter, SealWormSnapshotReq};
use std::sync::Arc;
use tempfile::TempDir;
use transport::{RestoreWormRequest, SealWormRequest};

const SHARED_LOCK_ID: &str = "worm-shared-575";
const NOW_MS: u64 = 20_000;

struct NoUploads;

impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

struct TwoShardAgent {
    rpc: AgentShieldRpc,
    router: Arc<MicroStoreRouter>,
    workers: ApprovalWorkers,
    _dir: TempDir,
}

impl Drop for TwoShardAgent {
    fn drop(&mut self) {
        let _ = self.workers.shutdown();
    }
}

impl TwoShardAgent {
    fn open() -> Result<Self> {
        let dir = TempDir::new()?;
        let limits = volume::Limits::default();
        let primary_img = dir.path().join("primary.img");
        drop(pool::Pool::create_image(
            &primary_img,
            32 << 20,
            limits.clone(),
        )?);
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            std::slice::from_ref(&primary_img),
            limits.clone(),
        )?);
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            dir.path().join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let disks = (0..2)
            .map(|i| DiskSpec {
                disk_id: format!("disk-{i}"),
                control_path: dir.path().join(format!("disk-{i}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig {
                limits,
                ..MicroStoreConfig::default()
            },
            disks,
            16 << 20,
            Some(fabric),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        )?);
        let shards = router.shards();
        let mut specs: Vec<(&pool::approval::Owner, usize)> = vec![(owner.as_ref(), 1)];
        specs.extend(shards.iter().map(|s| (s.owner.as_ref(), 1)));
        let workers = ApprovalWorkers::start(&specs)?;
        drop(shards);
        let cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
        let catalog = Catalog::open(
            Arc::clone(&owner),
            Arc::clone(&router),
            &cfg,
            None,
            Arc::new(NoUploads),
        )?;
        let shield = Arc::new(AgentShieldRuntime::new(
            "agent-worm-575",
            Arc::clone(&router),
            catalog,
        ));
        Ok(Self {
            rpc: AgentShieldRpc::new(shield),
            router,
            workers,
            _dir: dir,
        })
    }

    /// Seal `SHARED_LOCK_ID` directly on shard `idx` for `scope`, as a shard-local writer would.
    fn seal_on_shard(&self, idx: usize, scope: &str) -> Result<()> {
        let shard = Arc::clone(&self.router.healthy_shards()[idx]);
        shard
            .worm_lock_store()
            .seal_worm_snapshot(&SealWormSnapshotReq {
                lock_id: SHARED_LOCK_ID.into(),
                target: target(scope),
                sealed_at_ms: 10_000,
                retain_secs: 3600,
                sealed_by: "controller".into(),
                objects: Vec::new(),
                pinned_receipts: Vec::new(),
            })?;
        Ok(())
    }

    fn lock_count_per_shard(&self) -> Result<Vec<usize>> {
        self.router
            .healthy_shards()
            .iter()
            .map(|s| Ok(s.worm_lock_store().list_worm_locks()?.len()))
            .collect()
    }
}

fn target(scope: &str) -> WormLockTarget {
    WormLockTarget {
        scope: scope.into(),
        snapshot_id: "snap-575".into(),
        branch_id: None,
        base_generation: 1,
        principal_id: "user:alice".into(),
        reason: "lock identity collision regression".into(),
    }
}

fn dataset(id: u64) -> ResolvedDataset {
    ResolvedDataset {
        name: format!("bucket-{id}"),
        dataset_id: DatasetId(id),
    }
}

#[test]
fn ilm_keeps_protecting_both_targets_of_a_same_id_lock_on_two_shards() -> Result<()> {
    let agent = TwoShardAgent::open()?;
    assert_eq!(agent.router.healthy_shards().len(), 2);
    agent.seal_on_shard(0, "dataset-10")?;
    agent.seal_on_shard(1, "dataset-20")?;

    let active = collect_active_worm_locks(&agent.router.shards(), NOW_MS)?;
    assert_eq!(
        active.len(),
        2,
        "same-ID locks on distinct shards must not collapse"
    );
    assert!(active.iter().all(|lock| lock.lock_id == SHARED_LOCK_ID));
    for id in [10, 20] {
        assert!(
            is_worm_protected(&dataset(id), "logs/old.bin", None, &active, NOW_MS),
            "dataset {id} lost WORM protection to a colliding lock ID"
        );
    }
    assert!(!is_worm_protected(
        &dataset(30),
        "logs/old.bin",
        None,
        &active,
        NOW_MS
    ));

    // The status surface reports every shard's record instead of deduplicating by ID.
    assert_eq!(agent.rpc.runtime.status_reply().active_worm_locks.len(), 2);
    Ok(())
}

#[test]
fn id_addressed_worm_operations_fail_closed_on_ambiguous_lock_identity() -> Result<()> {
    let agent = TwoShardAgent::open()?;
    agent.seal_on_shard(0, "dataset-10")?;
    agent.seal_on_shard(1, "dataset-20")?;

    assert!(matches!(
        agent.rpc.resolve_worm_lock_shard(SHARED_LOCK_ID),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        agent.rpc.handle_worm_delete(SHARED_LOCK_ID),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        agent.rpc.handle_worm_restore(&RestoreWormRequest {
            lock_id: SHARED_LOCK_ID.into(),
            target_scope: None,
            target_generation: None,
            reason: None,
        }),
        Err(Error::Conflict(_))
    ));
    assert_eq!(agent.lock_count_per_shard()?, vec![1, 1]);
    assert!(matches!(
        agent.rpc.resolve_worm_lock_shard("worm-absent-575"),
        Err(Error::NotFound)
    ));
    Ok(())
}

#[test]
fn seal_rejects_reusing_a_lock_id_bound_on_another_shard() -> Result<()> {
    let agent = TwoShardAgent::open()?;
    // Bind the ID on the non-primary shard; a `*` scope routes the agent seal to the primary.
    agent.seal_on_shard(1, "dataset-20")?;
    let req = SealWormRequest {
        lock_id: Some(SHARED_LOCK_ID.into()),
        target: target("*"),
        retain_secs: 3600,
        sealed_at_ms: Some(10_000),
        retain_until_ms: None,
        sealed_by: Some("controller".into()),
    };
    assert!(matches!(
        agent.rpc.handle_worm_seal(&req),
        Err(Error::Conflict(_))
    ));
    assert_eq!(agent.lock_count_per_shard()?, vec![0, 1]);

    // A fresh ID seals on the primary and its idempotent retry resolves to the same shard.
    let fresh = SealWormRequest {
        lock_id: Some("worm-fresh-575".into()),
        ..req
    };
    agent.rpc.handle_worm_seal(&fresh)?;
    agent.rpc.handle_worm_seal(&fresh)?;
    assert_eq!(agent.lock_count_per_shard()?, vec![1, 1]);
    assert_eq!(
        agent
            .rpc
            .resolve_worm_lock_shard("worm-fresh-575")?
            .shard_id,
        agent.router.healthy_shards()[0].shard_id
    );
    Ok(())
}
