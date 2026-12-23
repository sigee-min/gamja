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
        FileKind, FileSetAttributes, FilesNamespaceReadPort, FilesNamespaceWritePort,
        FilesReadIoPort, FilesWriteIoPort, ROOT_INODE,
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
    sync::{Arc, atomic::AtomicU32},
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
            .collect::<Vec<_>>();
        pool::microstore::create_missing_images(&Default::default(), &extra_disks, 16 << 20)?;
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
            disk_id: None,
            disk_class: None,
            inventory_generation: 0,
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
