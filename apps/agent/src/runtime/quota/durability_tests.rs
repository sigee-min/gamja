//! Observable durability, failure-atomicity, concurrency, retirement, and promotion
//! contracts for agent quota accounting.

use super::AgentQuotaRuntime;
use crate::{
    catalog::Catalog,
    config::{EcSettings, ReplicationConfig, ReplicationPeer, ReplicationRole},
    lifecycle::{ApprovalWorkers, ReplicationCluster, ReplicationOpenParams},
    runtime::microstore_routing::MicroStoreObjectRouter,
};
use contracts::{
    MAX_OBJECT_BATCH,
    agent::{PromotePeer, PromoteTermRequest},
    containers::{Create, Directory, Kind as ContainerKind, UploadActivity},
    files::{
        EntryCondition, FileKind, FileSetAttributes, FilesError, FilesNamespaceReadPort,
        FilesNamespaceWritePort, FilesReadIoPort, FilesTreePort, FilesWriteIoPort, ROOT_INODE,
        TreeEditKind, TreeEditRequest, TreeEntrySpec,
    },
    ops::{QuotaRule, TenantQuota, quota_dataset_bytes_key},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use gateway_kit::ShutdownSignal;
use model::{DatasetId, Error, ObjectCondition, Result};
use placement::MediaClass;
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter, MicroStoreShard, PrimaryMicroStoreSpec};
use std::{
    collections::{BTreeSet, VecDeque},
    io::Cursor,
    path::Path,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};
use tempfile::TempDir;

struct NoUploads;
impl UploadActivity for NoUploads {
    fn has_pending(&self, _: DatasetId) -> Result<bool> {
        Ok(false)
    }
}

fn quota_rule(tenant_id: &str, hard_bytes: u64) -> TenantQuota {
    TenantQuota {
        tenant_id: tenant_id.into(),
        limits: QuotaRule {
            soft_bytes: 0,
            hard_bytes,
            max_iops: 0,
            max_bandwidth_bps: 0,
            warn_at_pct: 80,
        },
    }
}

fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_f491_4f6c_dd1d)
}

struct MultiShardEnv {
    quota: Arc<AgentQuotaRuntime>,
    catalog: Arc<Catalog>,
    router: Arc<MicroStoreRouter>,
    owner: Arc<pool::approval::Owner>,
    workers: ApprovalWorkers,
    _dir: Option<TempDir>,
}

impl MultiShardEnv {
    fn open_in(dir: &Path, shard_count: usize, create: bool) -> Result<Self> {
        Self::open_with_workers(dir, shard_count, create, true)
    }

    fn open_with_workers(
        dir: &Path,
        shard_count: usize,
        create: bool,
        workers_enabled: bool,
    ) -> Result<Self> {
        let limits = volume::Limits::default();
        let primary_img = dir.join("primary.img");
        if create {
            drop(pool::Pool::create_image(
                &primary_img,
                32 << 20,
                limits.clone(),
            )?);
        }
        let owner = Arc::new(pool::approval::Owner::open_for_serving(
            std::slice::from_ref(&primary_img),
            limits.clone(),
        )?);
        let fabric = Arc::new(replication::slab::SlabFabric::open_embedded_image(
            dir.join("slabs.img"),
            volume::block_container::MIN_CONTAINER_CAPACITY,
            None,
        )?);
        let extra_disks = (1..shard_count)
            .map(|i| DiskSpec {
                disk_id: format!("disk-{i}"),
                control_path: dir.join(format!("disk-{i}")),
                devices: Vec::new(),
                media_class: MediaClass::Nvme,
                shards_override: Some(1),
            })
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_primary_and_fabric(
            PrimaryMicroStoreSpec {
                config: MicroStoreConfig {
                    limits,
                    ..MicroStoreConfig::default()
                },
                primary_owner: Arc::clone(&owner),
                primary_disk_id: "disk-0".into(),
                primary_media_class: MediaClass::Nvme,
                extra_disks,
                image_capacity: 16 << 20,
                fabric: Some(fabric),
            },
        )?);
        assert_eq!(router.shards().len(), shard_count);
        let shards_guard = router.shards();
        let specs: Vec<_> = shards_guard.iter().map(|s| (s.owner.as_ref(), 2)).collect();
        let workers = ApprovalWorkers::start(if workers_enabled { &specs } else { &[] })?;
        drop(shards_guard);

        let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
        cfg.datasets.buckets_enabled = true;
        cfg.datasets.shares_enabled = true;
        let catalog = Catalog::open(
            Arc::clone(&owner),
            Arc::clone(&router),
            &cfg,
            None,
            Arc::new(NoUploads),
        )?;
        let quota = Arc::new(AgentQuotaRuntime::new(
            Arc::clone(&router),
            Arc::clone(&catalog),
        )?);
        Ok(Self {
            quota,
            catalog,
            router,
            owner,
            workers,
            _dir: None,
        })
    }

    fn create(shard_count: usize) -> Result<(Self, TempDir)> {
        let dir = TempDir::new()?;
        let env = Self::open_in(dir.path(), shard_count, true)?;
        Ok((env, dir))
    }

    fn create_owned(shard_count: usize) -> Result<Self> {
        let (mut env, dir) = Self::create(shard_count)?;
        env._dir = Some(dir);
        Ok(env)
    }

    fn create_container(&self, kind: ContainerKind, name: &str) -> Result<(DatasetId, u64)> {
        let c = self.catalog.create(Create {
            kind,
            name: name.into(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        Ok((DatasetId(c.dataset), c.revision))
    }

    fn create_bucket(&self, name: &str) -> Result<DatasetId> {
        Ok(self.create_container(ContainerKind::Bucket, name)?.0)
    }

    fn create_share(&self, name: &str) -> Result<DatasetId> {
        Ok(self.create_container(ContainerKind::Share, name)?.0)
    }

    fn wrapped_objects(&self) -> Arc<dyn contracts::ObjectService> {
        self.quota
            .wrap_objects(Arc::new(MicroStoreObjectRouter::new(Arc::clone(
                &self.router,
            ))))
    }

    fn checkpoint_all(&self) -> Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        for shard in self.router.healthy_shards() {
            while !shard.runtime().pending_status()?.is_empty() {
                assert!(std::time::Instant::now() < deadline, "checkpoint stalled");
                shard.runtime().wait_checkpoint(Duration::from_millis(20));
            }
        }
        Ok(())
    }

    fn shutdown(self) -> Result<()> {
        let Self {
            quota,
            catalog,
            router,
            owner,
            mut workers,
            _dir,
        } = self;
        drop((quota, catalog, router, owner));
        workers.shutdown()?;
        drop(_dir);
        Ok(())
    }
}

fn scan_bucket_bytes(shard: &MicroStoreShard, dataset: DatasetId) -> Result<u64> {
    let objects = shard.user_objects();
    let (mut total, mut after) = (0u64, None);
    loop {
        let page = objects.list_objects(dataset, "", after.as_deref(), MAX_OBJECT_BATCH)?;
        if page.objects.is_empty() {
            break;
        }
        total = page
            .objects
            .iter()
            .fold(total, |acc, o| acc.saturating_add(o.size));
        after = page.next_cursor;
        if after.is_none() {
            break;
        }
    }
    Ok(total)
}

fn scan_share_bytes(shard: &MicroStoreShard, dataset: DatasetId) -> Result<u64> {
    let files = shard.filesystem(dataset, false)?;
    let (mut total, mut seen, mut dirs) = (0u64, BTreeSet::new(), VecDeque::from([ROOT_INODE]));
    while let Some(dir) = dirs.pop_front() {
        let mut cookie = 0u64;
        loop {
            let page = files.readdir_plus(dir, cookie, 64).map_err(Error::from)?;
            for entry in &page.entries {
                let attrs = match &entry.attrs {
                    Some(a) => a.clone(),
                    None => files.getattr(entry.inode).map_err(Error::from)?,
                };
                match attrs.kind {
                    FileKind::File if attrs.nlink > 0 && seen.insert(attrs.inode) => {
                        total = total.saturating_add(attrs.size);
                    }
                    FileKind::Directory => dirs.push_back(attrs.inode),
                    _ => {}
                }
            }
            if page.eof || page.entries.is_empty() {
                break;
            }
            cookie = page.entries.last().map_or(0, |e| e.cookie);
        }
    }
    Ok(total)
}

fn assert_retired_storage(node: &MultiShardEnv, ds: DatasetId) -> Result<()> {
    for shard in &*node.router.shards() {
        assert!(shard.pool().metadata().is_retired(ds)?);
        let counts = shard.pool().dataset_residual_counts(ds)?;
        assert!(
            shard
                .snapshot()?
                .scan_prefix(
                    contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
                    None,
                    1
                )?
                .entries
                .is_empty()
        );
        assert!(counts.is_zero(), "{counts:?}");
        assert_eq!(
            shard
                .pool()
                .blob()
                .fabric()
                .unwrap()
                .cas_index()
                .live_bytes(),
            0
        );
        assert!(matches!(
            shard.runtime().head_object(ds, "journal-0"),
            Err(Error::NotFound)
        ));
    }
    Ok(())
}

fn retired_dropped() -> u64 {
    pool::approval::Runtime::table_kv_projection_openmetrics()
        .lines()
        .find_map(|line| line.strip_prefix("gamja_approval_retired_dropped_total "))
        .unwrap()
        .parse()
        .unwrap()
}

fn retirement_promotion(
    pause_checkpoint: bool,
    before: impl FnOnce(&MultiShardEnv, &MultiShardEnv) -> Result<DatasetId>,
    after: impl FnOnce(&MultiShardEnv, DatasetId) -> Result<()>,
) -> Result<()> {
    use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier};

    let (primary, primary_dir) = MultiShardEnv::create(4)?;
    let follower_dir = TempDir::new()?;
    let follower =
        MultiShardEnv::open_with_workers(follower_dir.path(), 4, true, !pause_checkpoint)?;
    let dir = TempDir::new()?;
    let (group, primary_id, follower_id) = (
        ReplicaGroupId([91; 16]),
        ReplicaId([1; 16]),
        ReplicaId([2; 16]),
    );

    let make_applier = |env: &MultiShardEnv, tag: &str, replica| -> Result<_> {
        env.router.project_secondary_tails()?;
        env.router.install_shard_replication_router();
        let shard = env.router.primary_shard();
        let state = Arc::new(shard.repl_state());
        let log = Arc::new(shard.open_catchup_log(dir.path().join(tag), 1 << 20)?);
        let applier = Arc::new(ReplicaApplier::new(
            group,
            replica,
            shard.runtime().clone(),
            Arc::clone(&state),
            log,
        )?);
        Ok((applier, state))
    };
    let (p_applier, p_state) = make_applier(&primary, "primary", primary_id)?;
    let (f_applier, _) = make_applier(&follower, "follower", follower_id)?;
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, primary_id, AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: follower_id,
            node: "follower".into(),
            client: f_applier.clone(),
        }],
        p_state,
        p_applier.replicated_log().clone(),
    )?;
    p_applier.attach_coordinator(&coord);
    primary.router.attach_quorum_all(&coord)?;
    follower.router.set_all_follower_mode();

    let retired = before(&primary, &follower)?;
    let (_, final_order) = coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
    primary.router.demote_all_shards_to_follower();
    coord.shutdown();
    f_applier.promote_to_term(AuthorityTerm(2), final_order)?;
    let next = f_applier.assume_leadership(
        QuorumConfig::new(group, follower_id, AuthorityTerm(2)),
        vec![QuorumPeer {
            replica: primary_id,
            node: "old-primary".into(),
            client: p_applier.clone(),
        }],
    )?;
    f_applier.attach_coordinator(&next);
    follower.router.replace_quorum_all(&next)?;
    assert!(
        primary
            .owner
            .runtime()
            .purge_dataset_metadata_batch(retired)
            .is_err()
    );
    after(&follower, retired)?;
    if pause_checkpoint {
        follower.owner.runtime().read_fence()?;
        assert_retired_storage(&primary, retired)?;
    }
    next.shutdown();
    drop((next, coord, p_applier, f_applier));
    primary.shutdown()?;
    follower.shutdown()?;
    if pause_checkpoint {
        for dir in [primary_dir, follower_dir] {
            let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
            assert_retired_storage(&reopened, retired)?;
            assert!(!reopened.catalog.retire_step_once()?);
            reopened.shutdown()?;
        }
    }
    Ok(())
}

#[test]
fn crash_after_owner_commit_before_memory_update_recovers_exact_usage_for_objects_and_files()
-> Result<()> {
    let (env, dir) = MultiShardEnv::create(4)?;
    let bucket_ds = env.create_bucket("crash-bucket")?;
    let share_ds = env.create_share("crash-share")?;

    // Mutate directly through owning shards without memory refresh to simulate crash after commit.
    let bucket_shard = env.router.shard_for_dataset_healthy(bucket_ds)?;
    let objects = bucket_shard.user_objects();
    objects.put_object_bytes(bucket_ds, "k1", &vec![b'a'; 300], ObjectCondition::Any, &[])?;
    objects.put_object_bytes(bucket_ds, "k1", &vec![b'b'; 500], ObjectCondition::Any, &[])?;
    objects.put_object(
        bucket_ds,
        "k2",
        &mut Cursor::new(vec![b'c'; 700]),
        ObjectCondition::Any,
        &[],
    )?;
    objects.put_object_bytes(bucket_ds, "k3", &vec![b'd'; 400], ObjectCondition::Any, &[])?;
    objects.rename_object(bucket_ds, "k2", "k3")?;
    objects.delete_object(bucket_ds, "k1", ObjectCondition::Any)?;
    objects.put_object_bytes(bucket_ds, "k4", &[b'e'; 123], ObjectCondition::Any, &[])?;

    let share_shard = env.router.shard_for_dataset_healthy(share_ds)?;
    let files = share_shard.filesystem(share_ds, true)?;
    let f1 = files
        .create(
            ROOT_INODE,
            "f1",
            FileKind::File,
            &FileSetAttributes {
                size: Some(256),
                ..Default::default()
            },
            None,
        )
        .map_err(Error::from)?;
    files.write(f1, 200, &[b'x'; 200]).map_err(Error::from)?;
    let f2 = files
        .create(
            ROOT_INODE,
            "f2",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .map_err(Error::from)?;
    files.write(f2, 0, &vec![b'y'; 500]).map_err(Error::from)?;
    files
        .setattr(
            f2,
            &FileSetAttributes {
                size: Some(150),
                ..Default::default()
            },
        )
        .map_err(Error::from)?;
    let f3 = files
        .create(
            ROOT_INODE,
            "f3",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .map_err(Error::from)?;
    files.write(f3, 0, &[b'z'; 90]).map_err(Error::from)?;
    files.remove(ROOT_INODE, "f3").map_err(Error::from)?;

    assert_eq!(env.quota.tracked_dataset_bytes(bucket_ds), 0);
    assert_eq!(env.quota.tracked_dataset_bytes(share_ds), 0);
    let expected_bucket = scan_bucket_bytes(&bucket_shard, bucket_ds)?;
    let expected_share = scan_share_bytes(&share_shard, share_ds)?;
    assert_eq!((expected_bucket, expected_share), (823, 550));

    drop((files, share_shard, objects, bucket_shard));
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    assert_eq!(
        reopened.quota.tracked_dataset_bytes(bucket_ds),
        expected_bucket
    );
    assert_eq!(
        reopened.quota.tracked_dataset_bytes(share_ds),
        expected_share
    );
    for _ in 0..2 {
        assert_eq!(
            reopened
                .router
                .shard_for_dataset_healthy(bucket_ds)?
                .durable_dataset_bytes(bucket_ds)?,
            Some(expected_bucket)
        );
        assert_eq!(
            reopened
                .router
                .shard_for_dataset_healthy(share_ds)?
                .durable_dataset_bytes(share_ds)?,
            Some(expected_share)
        );
        reopened.checkpoint_all()?;
    }
    reopened.shutdown()
}

#[test]
fn injected_accounting_failure_commits_neither_payload_nor_counter() -> Result<()> {
    let env = MultiShardEnv::create_owned(4)?;
    let bucket_ds = env.create_bucket("fault-bucket")?;
    let share_ds = env.create_share("fault-share")?;
    let b_shard = env.router.shard_for_dataset_healthy(bucket_ds)?;
    let s_shard = env.router.shard_for_dataset_healthy(share_ds)?;
    let (b_key, s_key) = (
        quota_dataset_bytes_key(bucket_ds),
        quota_dataset_bytes_key(share_ds),
    );
    let objects = env.wrapped_objects();
    let files = env
        .quota
        .wrap_files(share_ds, s_shard.files_port(share_ds, true)?);

    // Interrupted first writes leave counter keys absent.
    pool::inject_next_guarded_counter_failure(b_shard.store_id(), &b_key);
    assert!(
        objects
            .put_object_bytes(bucket_ds, "first", &[1], ObjectCondition::Any, &[])
            .is_err()
    );
    assert!(matches!(
        objects.head_object(bucket_ds, "first"),
        Err(Error::NotFound)
    ));
    assert!(b_shard.snapshot()?.get(&b_key)?.is_none());

    objects.put_object_bytes(bucket_ds, "seed", &[1u8; 100], ObjectCondition::Any, &[])?;
    let seed_inode = files
        .create(
            ROOT_INODE,
            "seed.bin",
            FileKind::File,
            &FileSetAttributes::default(),
            None,
        )
        .map_err(Error::from)?;
    pool::inject_next_guarded_counter_failure(s_shard.store_id(), &s_key);
    assert!(files.write(seed_inode, 0, &[1]).is_err());
    assert_eq!(files.getattr(seed_inode).map_err(Error::from)?.size, 0);
    assert!(s_shard.snapshot()?.get(&s_key)?.is_none());
    files
        .write(seed_inode, 0, &[2u8; 128])
        .map_err(Error::from)?;
    env.checkpoint_all()?;

    // Injected failures on object put/delete and file write/remove leave payload & counter unchanged.
    pool::inject_next_guarded_counter_failure(b_shard.store_id(), &b_key);
    assert!(
        objects
            .put_object_bytes(
                bucket_ds,
                "fail-obj2",
                &vec![9u8; 250],
                ObjectCondition::Any,
                &[]
            )
            .is_err()
    );
    assert!(matches!(
        objects.head_object(bucket_ds, "fail-obj2"),
        Err(Error::NotFound)
    ));
    pool::inject_next_guarded_counter_failure(b_shard.store_id(), &b_key);
    assert!(
        objects
            .delete_object(bucket_ds, "seed", ObjectCondition::Any)
            .is_err()
    );
    let seed = objects.head_object(bucket_ds, "seed")?;
    let mut body = Vec::new();
    objects.get_range(&seed, 0, seed.size, &mut body)?;
    assert_eq!(body, [1; 100]);
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(100));

    pool::inject_next_guarded_counter_failure(s_shard.store_id(), &s_key);
    assert!(files.write(seed_inode, 128, &vec![3u8; 256]).is_err());
    pool::inject_next_guarded_counter_failure(s_shard.store_id(), &s_key);
    assert!(files.remove(ROOT_INODE, "seed.bin").is_err());
    assert_eq!(
        files.lookup(ROOT_INODE, "seed.bin").map_err(Error::from)?,
        seed_inode
    );
    let mut contents = [0; 128];
    assert_eq!(
        files
            .read(seed_inode, 0, &mut contents)
            .map_err(Error::from)?,
        128
    );
    assert_eq!(contents, [2; 128]);
    assert_eq!(s_shard.durable_dataset_bytes(share_ds)?, Some(128));

    // Un-injected mutations succeed cleanly.
    objects.put_object_bytes(bucket_ds, "ok", &[4u8; 50], ObjectCondition::Any, &[])?;
    objects.delete_object(bucket_ds, "seed", ObjectCondition::Any)?;
    files.remove(ROOT_INODE, "seed.bin").map_err(Error::from)?;
    assert_eq!(
        (
            b_shard.durable_dataset_bytes(bucket_ds)?,
            env.quota.tracked_dataset_bytes(bucket_ds)
        ),
        (Some(50), 50)
    );
    assert_eq!(
        (
            s_shard.durable_dataset_bytes(share_ds)?,
            env.quota.tracked_dataset_bytes(share_ds)
        ),
        (Some(0), 0)
    );

    pool::clear_guarded_counter_failures(b_shard.store_id());
    pool::clear_guarded_counter_failures(s_shard.store_id());
    drop((files, objects, s_shard, b_shard));
    env.shutdown()
}

#[test]
fn malformed_counter_blocks_publication_and_is_never_repaired() -> Result<()> {
    let env = MultiShardEnv::create_owned(4)?;
    let ds = env.create_bucket("corrupt-counter")?;
    let shard = env.router.shard_for_dataset_healthy(ds)?;
    let key = quota_dataset_bytes_key(ds);
    contracts::storage::KvDurabilityPort::commit_replicated_batch(
        shard.runtime().as_ref(),
        ds.0,
        &[contracts::storage::KvBatchOp::Put(&key, &[1])],
        64,
    )?;
    assert!(matches!(
        shard.durable_dataset_bytes(ds),
        Err(Error::Corruption(_))
    ));
    let objects = shard.user_objects();
    assert!(
        objects
            .put_object_bytes(ds, "first", &[1], ObjectCondition::Any, &[])
            .is_err()
    );
    assert!(matches!(
        objects.head_object(ds, "first"),
        Err(Error::NotFound)
    ));
    assert_eq!(shard.snapshot()?.get(&key)?.unwrap().as_slice(), &[1]);
    Ok(())
}

#[test]
fn concurrent_writers_property_converges_to_exact_metadata_sum() -> Result<()> {
    let (env, dir) = MultiShardEnv::create(4)?;
    let bucket_ds = env.create_bucket("prop-bucket")?;
    let share_ds = env.create_share("prop-share")?;
    let objects = env.wrapped_objects();
    let files = env.quota.wrap_files(
        share_ds,
        env.router
            .shard_for_dataset_healthy(share_ds)?
            .files_port(share_ds, true)?,
    );

    let barrier = Arc::new(Barrier::new(6));
    let mut handles = Vec::with_capacity(6);
    for tid in 0..3usize {
        let (objects_t, barrier_b) = (Arc::clone(&objects), Arc::clone(&barrier));
        handles.push(std::thread::spawn(move || -> Result<()> {
            let mut rng =
                0x9e37_79b9_7f4a_7c15u64 ^ (tid as u64 + 1).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            barrier_b.wait();
            for _ in 0..20 {
                let key = format!("k-{}", xorshift(&mut rng) % 8);
                let size = ((xorshift(&mut rng) % 512) + 1) as usize;
                match xorshift(&mut rng) % 4 {
                    0..=1 => {
                        let _ = objects_t.put_object_bytes(
                            bucket_ds,
                            &key,
                            &vec![tid as u8; size],
                            ObjectCondition::Any,
                            &[],
                        );
                    }
                    2 => {
                        let _ = objects_t.delete_object(bucket_ds, &key, ObjectCondition::Any);
                    }
                    _ => {
                        let _ = objects_t.rename_object(
                            bucket_ds,
                            &key,
                            &format!("k-{}", xorshift(&mut rng) % 8),
                        );
                    }
                }
            }
            Ok(())
        }));
        let (files_t, barrier_f) = (Arc::clone(&files), Arc::clone(&barrier));
        handles.push(std::thread::spawn(move || -> Result<()> {
            let mut rng =
                0xd1b5_4a32_d192_ed03u64 ^ (tid as u64 + 1).wrapping_mul(0x94d0_49bb_1331_11eb);
            barrier_f.wait();
            for _ in 0..16 {
                let name = format!("f-{}", xorshift(&mut rng) % 6);
                match xorshift(&mut rng) % 3 {
                    0 => {
                        let _ = files_t.create(
                            ROOT_INODE,
                            &name,
                            FileKind::File,
                            &FileSetAttributes {
                                size: Some((xorshift(&mut rng) % 256) + 1),
                                ..Default::default()
                            },
                            None,
                        );
                    }
                    1 => {
                        if let Ok(inode) = files_t.lookup(ROOT_INODE, &name) {
                            let _ =
                                files_t.write(inode, xorshift(&mut rng) % 256, &[tid as u8; 64]);
                        }
                    }
                    _ => {
                        let _ = files_t.remove(ROOT_INODE, &name);
                    }
                }
            }
            Ok(())
        }));
    }
    for h in handles {
        h.join().expect("worker panicked")?;
    }

    let b_shard = env.router.shard_for_dataset_healthy(bucket_ds)?;
    let s_shard = env.router.shard_for_dataset_healthy(share_ds)?;
    let (bucket_sum, share_sum) = (
        scan_bucket_bytes(&b_shard, bucket_ds)?,
        scan_share_bytes(&s_shard, share_ds)?,
    );
    assert_eq!(
        (
            b_shard.durable_dataset_bytes(bucket_ds)?,
            env.quota.tracked_dataset_bytes(bucket_ds)
        ),
        (Some(bucket_sum), bucket_sum)
    );
    assert_eq!(
        (
            s_shard.durable_dataset_bytes(share_ds)?,
            env.quota.tracked_dataset_bytes(share_ds)
        ),
        (Some(share_sum), share_sum)
    );
    env.checkpoint_all()?;
    drop((files, objects, b_shard, s_shard));
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    assert_eq!(reopened.quota.tracked_dataset_bytes(bucket_ds), bucket_sum);
    assert_eq!(reopened.quota.tracked_dataset_bytes(share_ds), share_sum);
    reopened.shutdown()
}

#[test]
fn retirement_deletes_counter_and_counts_residual_on_failure_across_four_shards() -> Result<()> {
    let (env, dir) = MultiShardEnv::create(4)?;
    let (sk_name, sk_ds, sk_rev) = (0..32)
        .find_map(|i| {
            let name = format!("retire-b-{i}");
            let (ds, rev) = env.create_container(ContainerKind::Bucket, &name).ok()?;
            (env.router.shard_for_dataset_healthy(ds).ok()?.shard_id > 0).then_some((name, ds, rev))
        })
        .expect("bucket on secondary shard");

    let objects = env.wrapped_objects();
    objects.put_object_bytes(sk_ds, "b", &vec![2u8; 640], ObjectCondition::Any, &[])?;
    objects.delete_object(sk_ds, "b", ObjectCondition::Any)?;
    env.checkpoint_all()?;

    env.catalog
        .delete(ContainerKind::Bucket, &sk_name, sk_rev)?;
    let sk_shard = env.router.shard_for_dataset_healthy(sk_ds)?;
    for _ in 0..64 {
        let res = sk_shard.pool().dataset_residual_counts(sk_ds)?;
        if res.storage_is_zero() {
            assert!(res.quota_counter_present && !res.is_zero());
            break;
        }
        assert!(env.catalog.retire_step_once()?);
    }
    sk_shard.runtime().set_follower_mode();
    assert!(env.catalog.retire_all_with_finalized(128).is_err());
    assert!(
        sk_shard
            .pool()
            .dataset_residual_counts(sk_ds)?
            .quota_counter_present
    );

    drop((sk_shard, objects));
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    assert_eq!(
        reopened.catalog.retire_all_with_finalized(128)?.1,
        vec![sk_ds]
    );
    let sk_shard = reopened.router.shard_for_dataset_healthy(sk_ds)?;
    assert!(sk_shard.pool().dataset_residual_counts(sk_ds)?.is_zero());
    assert!(
        sk_shard
            .snapshot()?
            .get(&quota_dataset_bytes_key(sk_ds))?
            .is_none()
    );
    drop(sk_shard);
    reopened.shutdown()
}

#[test]
fn promotion_reloads_durable_counters_before_serving_writes() -> Result<()> {
    const TOKEN: &str = "promote-quota-test-bearer-token-32bytes-ok";
    let dir = TempDir::new()?;
    let (group, primary_id, follower_id) = (
        ReplicaGroupId([77; 16]),
        ReplicaId([1; 16]),
        ReplicaId([2; 16]),
    );

    let open_node = |sub: &str,
                     replica: ReplicaId,
                     role: ReplicationRole,
                     peers: Vec<ReplicationPeer>|
     -> Result<_> {
        let base = dir.path().join(sub);
        std::fs::create_dir_all(&base)?;
        let env = MultiShardEnv::open_in(&base, 1, true)?;
        let local = Arc::new(replication::BlockTransport::new());
        local.register_container(replica, env.router.primary_shard().block_container());
        let target = placement::replication::ReplicaTarget {
            replica,
            pool: replica.to_hex(),
            node: sub.into(),
            zone: None,
            rack: Some("r1".into()),
            backing_devices: Vec::new(),
            capacity_bytes: 32 << 20,
            unavailable_bytes: 0,
            weight: 1,
            media_class: MediaClass::default(),
            tier_role: placement::TierRole::default(),
            labels: Default::default(),
            primary_affinity: placement::default_primary_affinity(),
            draining: false,
            unhealthy: false,
        };
        let fabric = Arc::new(replication::SlabFabric::new(
            replication::SlabConfig::new(vec![target]),
            Arc::clone(&local) as Arc<dyn replication::ShardTransport>,
        )?);
        let cfg = ReplicationConfig {
            replica_id: replica,
            group_id: group,
            role,
            term: 1,
            catchup_directory: base.join("clog"),
            max_catchup_bytes: 1 << 20,
            rpc_timeout_ms: 5_000,
            backing_devices: Vec::new(),
            peers,
            reconcile: Default::default(),
        };
        let cluster = ReplicationCluster::open(ReplicationOpenParams {
            node_id: sub,
            config: &cfg,
            ec: &EcSettings::default(),
            microstore_router: Arc::clone(&env.router),
            tls: None,
            bearer: Some(TOKEN),
            heartbeat_wake: ShutdownSignal::new(),
            rebalance_throttle_mbps: Arc::new(AtomicU32::new(0)),
            slab_fabric: fabric,
            local_shards: local as Arc<dyn replication::ShardTransport>,
        })?;
        let srv = transport::start_replication(
            transport::ServerConfig::loopback(0, TOKEN),
            Some(cluster.quorum_service()),
        )?;
        cluster.set_quota_runtime(Arc::clone(&env.quota));
        Ok((env, cluster, srv))
    };

    let (f_env, f_cluster, f_srv) = open_node(
        "follower",
        follower_id,
        ReplicationRole::Follower,
        Vec::new(),
    )?;
    let (p_env, p_cluster, p_srv) = open_node(
        "primary",
        primary_id,
        ReplicationRole::Primary,
        vec![ReplicationPeer {
            replica_id: follower_id,
            node: "follower".into(),
            rack: None,
            pool: None,
            address: f_srv.address(),
            quorum: true,
            backing_devices: Vec::new(),
            capacity_bytes: 32 << 20,
            unavailable_bytes: 0,
            weight: 1,
            draining: false,
            unhealthy: false,
        }],
    )?;
    f_env
        .quota
        .sync_from_quotas(&[quota_rule("bucket:promo-b", 1_000)])?;

    let ds = p_env.create_bucket("promo-b")?;
    let p_objects = p_env.wrapped_objects();
    p_objects.put_object_bytes(ds, "obj-1", &vec![b'p'; 900], ObjectCondition::Any, &[])?;
    assert_eq!(
        (
            p_env.quota.tracked_dataset_bytes(ds),
            f_env.quota.tracked_dataset_bytes(ds)
        ),
        (900, 0)
    );

    let promoted = f_cluster.promote_term(PromoteTermRequest {
        group,
        new_term: AuthorityTerm(2),
        min_required_order: p_env.owner.runtime().last_order(),
        peers: vec![PromotePeer {
            replica: primary_id,
            node: "primary".into(),
            rpc_addr: p_srv.address().to_string(),
        }],
        force_subquorum: false,
    })?;
    assert_eq!(
        (promoted.term, promoted.leader),
        (AuthorityTerm(2), follower_id)
    );
    assert_eq!(f_env.quota.tracked_dataset_bytes(ds), 900);

    let f_objects = f_env.wrapped_objects();
    assert!(matches!(
        f_objects.put_object_bytes(ds, "too-big", &[b'x'; 200], ObjectCondition::Any, &[]),
        Err(Error::ResourceExhausted(_))
    ));
    f_objects.put_object_bytes(ds, "fits", &[b'y'; 50], ObjectCondition::Any, &[])?;
    assert_eq!(f_env.quota.tracked_dataset_bytes(ds), 950);

    drop((f_objects, p_objects, p_srv, f_srv, p_cluster, f_cluster));
    p_env.shutdown()?;
    f_env.shutdown()
}

#[test]
fn failed_post_commit_refresh_reports_success_and_resyncs_the_stale_cache() -> Result<()> {
    let env = MultiShardEnv::create_owned(4)?;
    let bucket_ds = env.create_bucket("refresh-bucket")?;
    let b_shard = env.router.shard_for_dataset_healthy(bucket_ds)?;
    let objects = env.wrapped_objects();
    let inject = || {
        env.quota
            .inject_refresh_failure
            .store(true, Ordering::Release)
    };

    objects.put_object_bytes(bucket_ds, "seed", &[1u8; 100], ObjectCondition::Any, &[])?;
    let scope = pool::QuotaScope::bucket("refresh-bucket");
    env.quota
        .sync_from_quotas(&[quota_rule("bucket:refresh-bucket", 450)])?;
    let hold = env
        .quota
        .admit_known_write(bucket_ds, std::slice::from_ref(&scope), 25, 0)?;
    b_shard.user_objects().put_object_bytes(
        bucket_ds,
        "unseen",
        &[2u8; 40],
        ObjectCondition::Any,
        &[],
    )?;

    inject();
    objects.put_object_bytes(bucket_ds, "after", &[3u8; 250], ObjectCondition::Any, &[])?;
    assert_eq!(b_shard.durable_dataset_bytes(bucket_ds)?, Some(390));
    assert_eq!(
        (
            env.quota.tracked_dataset_bytes(bucket_ds),
            env.quota.stale_dataset_count()
        ),
        (350, 1)
    );

    let global = pool::QuotaScope::tenant("*");
    env.quota.sync_from_quotas(&[
        quota_rule("bucket:refresh-bucket", 450),
        quota_rule("*", 1_000),
    ])?;
    assert_eq!(env.quota.enforcer().usage(&scope)?.logical_bytes, 390);
    assert_eq!(env.quota.enforcer().usage(&global)?.logical_bytes, 390);
    assert_eq!(env.quota.enforcer().reserved_bytes(&scope), 25);
    assert!(matches!(
        objects.put_object_bytes(bucket_ds, "too-big", &[0; 36], ObjectCondition::Any, &[]),
        Err(Error::ResourceExhausted(_))
    ));
    drop(hold);
    assert_eq!(env.quota.stale_dataset_count(), 0);

    b_shard
        .user_objects()
        .delete_object(bucket_ds, "unseen", ObjectCondition::Any)?;
    inject();
    objects.delete_object(bucket_ds, "seed", ObjectCondition::Any)?;
    assert_eq!(env.quota.resync_stale_dataset_caches(), 1);
    assert_eq!(env.quota.enforcer().usage(&scope)?.logical_bytes, 250);
    drop((objects, b_shard));
    env.shutdown()
}

#[test]
fn failed_colocated_finalize_keeps_the_route_pin_until_the_counter_is_deleted() -> Result<()> {
    let probe = MultiShardEnv::create_owned(5)?;
    let (env, dir) = MultiShardEnv::create(4)?;
    let (name, ds, rev) = (0..64)
        .find_map(|i| {
            let name = format!("moved-{i}");
            let (ds, rev) = env.create_container(ContainerKind::Bucket, &name).ok()?;
            (env.router.shard_for_dataset_healthy(ds).ok()?.shard_id == 0
                && probe.router.shard_for_dataset_healthy(ds).ok()?.shard_id != 0)
                .then_some((name, ds, rev))
        })
        .expect("colocated bucket whose placement moves");
    probe.shutdown()?;
    let counter_key = quota_dataset_bytes_key(ds);
    let objects = env.wrapped_objects();
    objects.put_object_bytes(ds, "a", &[1u8; 320], ObjectCondition::Any, &[])?;
    objects.delete_object(ds, "a", ObjectCondition::Any)?;
    env.checkpoint_all()?;
    let owner = env.router.shard_for_dataset_healthy(ds)?;
    let pins = env.router.pinned_route_count();

    env.catalog.delete(ContainerKind::Bucket, &name, rev)?;
    while !env.catalog.next_retire_step_is_finalize()? {
        assert!(env.catalog.retire_step_once()?);
    }
    env.catalog.fail_next_finalize_commit(ds);
    assert!(env.catalog.retire_step_once().is_err());
    assert!(owner.snapshot()?.get(&counter_key)?.is_some());
    assert_eq!(env.router.pinned_route_count(), pins);

    drop((owner, objects));
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 5, false)?;
    let pinned = reopened.router.shard_for_dataset_healthy(ds)?;
    assert_eq!(pinned.shard_id, 0);
    let pins = reopened.router.pinned_route_count();
    reopened.router.unpin_dataset(ds)?;
    assert_ne!(reopened.router.shard_for_dataset_healthy(ds)?.shard_id, 0);
    reopened.router.reconcile_routes()?;
    assert_eq!(
        (
            reopened.router.shard_for_dataset_healthy(ds)?.shard_id,
            reopened.router.pinned_route_count()
        ),
        (0, pins)
    );
    assert_eq!(reopened.catalog.retire_all_with_finalized(128)?.1, vec![ds]);
    assert!(pinned.pool().dataset_residual_counts(ds)?.is_zero());
    assert_eq!(reopened.router.pinned_route_count(), pins - 1);
    drop(pinned);
    reopened.shutdown()
}

#[test]
fn retirement_promotes_mid_drain_and_clears_retired_storage() -> Result<()> {
    retirement_promotion(
        true,
        |primary, follower| {
            let ds = (1000..1100)
                .map(DatasetId)
                .find(|ds| {
                    primary.router.shard_for_dataset(*ds).shard_id == 1
                        && follower.router.shard_for_dataset(*ds).shard_id == 1
                })
                .unwrap();
            let shard = primary.router.shard_by_id(1).unwrap();
            let offline = shard.pool().offline_user_objects();
            for i in 0..100 {
                offline.put_object_bytes(
                    ds,
                    &format!("row-{i}"),
                    &[i + 1; 4096],
                    ObjectCondition::Missing,
                    b"",
                )?;
            }
            drop(offline);
            let rt = shard.runtime();
            for i in 0..=rt.checkpoint_batch_limit() {
                shard.user_objects().put_object_bytes(
                    ds,
                    &format!("journal-{i}"),
                    b"",
                    ObjectCondition::Missing,
                    b"",
                )?;
            }
            rt.read_fence()?;
            assert!(
                follower
                    .router
                    .shard_by_id(1)
                    .unwrap()
                    .runtime()
                    .head_object(ds, "journal-0")
                    .is_ok()
            );
            primary.catalog.retire_registry_dataset(ds)?;
            assert!(primary.catalog.retire_step_once()?);
            assert!(primary.catalog.retire_step_once()?);
            assert!(primary.catalog.retirement_draining(ds)?);
            let initial = shard.pool().dataset_residual_counts(ds)?;
            let mut interrupted = false;
            for _ in 0..32 {
                assert!(primary.catalog.retire_step_once()?);
                let counts = shard.pool().dataset_residual_counts(ds)?;
                if counts.metadata_keys > 0 && counts.metadata_keys < initial.metadata_keys {
                    assert!(shard.pool().metadata().is_retired(ds)? && counts.blob_keys > 64);
                    interrupted = true;
                    break;
                }
            }
            assert!(interrupted, "missed mid-metadata drain cut");
            rt.read_fence()?;
            let f_shard = follower.router.shard_by_id(1).unwrap();
            assert!(f_shard.pool().metadata().is_retired(ds)?);
            assert!(matches!(
                f_shard.runtime().head_object(ds, "journal-0"),
                Err(Error::NotFound)
            ));
            Ok(ds)
        },
        |node, ds| {
            let shard = node.router.shard_by_id(1).unwrap();
            let rt = shard.runtime();
            assert!(!rt.pending_status()?.is_empty());
            let dropped = retired_dropped();
            node.router.reconcile_routes()?;
            assert!(retired_dropped() > dropped + rt.checkpoint_batch_limit() as u64);
            assert!(rt.pending_status()?.is_empty() && rt.checkpoint_for_retirement(ds)?);
            for s in &*node.router.shards() {
                node.workers.attach_owner(&s.owner, 1)?;
            }
            assert_eq!(node.catalog.retire_all_with_finalized(128)?.1, vec![ds]);
            node.checkpoint_all()?;
            assert_retired_storage(node, ds)?;
            assert!(matches!(
                shard
                    .user_objects()
                    .put_object_bytes(ds, "reuse", b"x", ObjectCondition::Any, b""),
                Err(Error::DatasetRetiring)
            ));
            Ok(())
        },
    )
}

#[test]
fn retired_inode_writes_and_visibility_changing_links_account_and_enforce_hard_limits() -> Result<()>
{
    let (env, dir) = MultiShardEnv::create(4)?;
    let ds = env.create_share("retained-handles")?;
    let shard = env.router.shard_for_dataset_healthy(ds)?;
    let fs = shard.filesystem(ds, true)?;
    fs.suspend_reclamation();
    let create = |parent, name: &str, kind| {
        fs.create_node(parent, name, kind, &FileSetAttributes::default(), None)
    };

    let visible = create(ROOT_INODE, "visible", FileKind::File)?;
    let src = create(ROOT_INODE, "src", FileKind::Directory)?;
    let dst = create(ROOT_INODE, "dst", FileKind::Directory)?;
    let source = create(src, "source", FileKind::File)?;
    let old = create(dst, "old", FileKind::File)?;
    let shared = create(dst, "shared", FileKind::File)?;
    fs.write(visible, 0, &[1; 40])?;
    fs.write(source, 0, &[1; 20])?;
    fs.write(old, 0, &[2; 30])?;
    fs.write(shared, 0, &[3; 40])?;
    fs.link(shared, ROOT_INODE, "outside")?;
    for n in 0..70 {
        fs.link(old, dst, &format!("internal-{n}"))?;
    }
    fs.open_inode(old)?;

    // CopyTree reducing live usage (130 -> 120) succeeds even at the current hard limit.
    env.quota.reload_durable_counters()?;
    assert_eq!(env.quota.tracked_dataset_bytes(ds), 130);
    let scope = pool::QuotaScope::Volume("retained-handles".into());
    env.quota
        .sync_from_quotas(&[quota_rule("volume:retained-handles", 130)])?;
    let port = env.quota.wrap_files(ds, fs.clone());
    port.tree_edit(
        &TreeEditRequest {
            kind: TreeEditKind::CopyTree,
            source: TreeEntrySpec {
                parent: ROOT_INODE,
                name: "src".into(),
                condition: EntryCondition::Any,
            },
            target: TreeEntrySpec {
                parent: ROOT_INODE,
                name: "dst".into(),
                condition: EntryCondition::Any,
            },
            epoch: fs.live_epoch()?,
            recursive: true,
        },
        &AtomicBool::new(false),
    )?;
    assert_eq!(
        (
            env.quota.enforcer().usage(&scope)?.logical_bytes,
            shard.durable_dataset_bytes(ds)?
        ),
        (120, Some(120))
    );

    // Retained unreachable inode writes do not add to live bytes; visible shared inode writes do.
    fs.write(old, 100, &[4; 12])?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(120));
    fs.write(shared, 40, &[5; 12])?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(132));
    env.checkpoint_all()?;
    drop((port, fs, shard));
    env.shutdown()?;

    let reopened = MultiShardEnv::open_in(dir.path(), 4, false)?;
    let shard = reopened.router.shard_for_dataset_healthy(ds)?;
    let fs = shard.filesystem(ds, false)?;
    fs.open_inode(old)?;
    fs.write(old, 200, &[6; 12])?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(132));
    fs.remove(ROOT_INODE, "outside")?;
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));
    fs.write(shared, 100, &[7; 12])?; // retired shared inode now 112 bytes; live stays 80
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));

    // At hard limit = 80: ordinary hardlink succeeds; visibility-changing link of `shared` fails NoSpace.
    reopened.quota.reload_durable_counters()?;
    reopened
        .quota
        .sync_from_quotas(&[quota_rule("volume:retained-handles", 80)])?;
    let quota_port = reopened.quota.wrap_files(ds, fs.clone());
    quota_port.link(visible, ROOT_INODE, "visible-hardlink")?;
    assert!(matches!(
        quota_port.link(shared, ROOT_INODE, "blocked"),
        Err(FilesError::NoSpace)
    ));
    assert!(matches!(
        fs.lookup(ROOT_INODE, "blocked"),
        Err(FilesError::NotFound)
    ));

    // Precondition rejects concurrent size change; stale-usage fence blocks even with headroom.
    let stale_precond = fs.link_byte_precondition(shared, ROOT_INODE)?;
    fs.write(shared, 112, &[8; 20])?; // now 132 bytes
    assert!(matches!(
        fs.link_with_precondition(shared, ROOT_INODE, "stale-precond", stale_precond),
        Err(filesystem::model::Error::Conflict)
    ));
    reopened
        .quota
        .sync_from_quotas(&[quota_rule("volume:retained-handles", 500)])?;
    reopened.quota.stale_datasets.lock().insert(ds);
    reopened
        .quota
        .inject_refresh_failure
        .store(true, Ordering::Release);
    assert!(matches!(
        quota_port.link(shared, ROOT_INODE, "stale-fenced"),
        Err(FilesError::NoSpace)
    ));

    // After refresh recovers, visibility-changing link succeeds and accounts exact bytes (80 + 132 = 212).
    reopened
        .quota
        .inject_refresh_failure
        .store(false, Ordering::Release);
    quota_port.link(shared, ROOT_INODE, "restored")?;
    assert_eq!(
        (
            shard.durable_dataset_bytes(ds)?,
            reopened.quota.tracked_dataset_bytes(ds)
        ),
        (Some(212), 212)
    );
    quota_port.remove(ROOT_INODE, "restored")?;
    assert_eq!(reopened.quota.tracked_dataset_bytes(ds), 80);

    drop(quota_port);
    fs.close_inode(old)?;
    fs.resume_reclamation();
    for _ in 0..8 {
        fs.reap_orphans(None, 32)?;
    }
    assert!(fs.getattr(old).is_err() && fs.getattr(shared).is_err());
    assert_eq!(shard.durable_dataset_bytes(ds)?, Some(80));
    drop((fs, shard));
    reopened.shutdown()
}
