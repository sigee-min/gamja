use super::*;
use crate::{
    server::test_state,
    storage,
    upload::{self, Intent, Upload},
};
use contracts::{
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
    storage::{KvBatchOp, KvDurabilityPort, encode_tkv1_ops},
};
use pool::{DiskSpec, MicroStoreConfig, MicroStoreRouter};
use replication::{
    DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier,
};
use std::{path::Path, sync::Arc, time::Duration};

fn put(state: &State, item: Item) {
    state
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id: state.tables.repos().unwrap(),
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
}

struct Node {
    router: Arc<MicroStoreRouter>,
    applier: Arc<ReplicaApplier>,
}

const GROUP: ReplicaGroupId = ReplicaGroupId([7; 16]);
impl Node {
    fn open(dir: &Path, n: u8) -> model::Result<Self> {
        Self::with_fabric(dir, n, None)
    }
    fn with_fabric(
        dir: &Path,
        n: u8,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> model::Result<Self> {
        let disks = (0..4)
            .map(|s| DiskSpec {
                disk_id: format!("node-{n}-{s}"),
                control_path: dir.join(format!("node-{n}-{s}.img")),
                devices: vec![],
                media_class: Default::default(),
                shards_override: Some(1),
            })
            .collect::<Vec<_>>();
        let cfg = MicroStoreConfig::default();
        if !disks.iter().any(|d| d.control_path.exists()) {
            pool::microstore::create_missing_images(&cfg, &disks, 32 << 20)?;
        }
        let router = Arc::new(MicroStoreRouter::open_with_fabric(cfg, disks, fabric)?);
        assert_eq!(router.shards().len(), 4);
        router.project_secondary_tails()?;
        router.install_shard_replication_router();
        let primary = router.primary_shard();
        let state = Arc::new(primary.repl_state());
        let archive = Arc::new(
            primary.open_catchup_log(dir.join(format!("log-{n}")), DEFAULT_MAX_CATCHUP_BYTES)?,
        );
        let applier = Arc::new(ReplicaApplier::new(
            GROUP,
            ReplicaId([n; 16]),
            primary.owner.runtime().clone(),
            state,
            archive,
            [ReplicaId([1; 16]), ReplicaId([2; 16])],
            [(ReplicaId([n; 16]), primary.block_container().store_id())].into(),
        )?);
        Ok(Self { router, applier })
    }
    fn attach_quorum(&self, follower: &Self) -> model::Result<Arc<QuorumCoordinator>> {
        let coord = self.applier.campaign(
            QuorumConfig::new(GROUP, ReplicaId([1; 16])),
            vec![QuorumPeer {
                replica: ReplicaId([2; 16]),
                node: "secondary".into(),
                client: follower.applier.clone(),
            }],
        )?;
        self.router.attach_quorum_all(&coord)?;
        follower.router.set_all_follower_mode();
        Ok(coord)
    }
}

#[test]
fn current_lookup_survives_four_shard_restart_and_promotion() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut expected = vec![];
    let order = {
        let primary = Node::open(dir.path(), 1)?;
        let follower = Node::open(dir.path(), 2)?;
        let coord = primary.attach_quorum(&follower)?;
        let state = test_state();
        let workers = primary.start();
        for (s, shard) in primary.router.shards().iter().enumerate() {
            let name = format!("orbits/cobalt-{s}");
            let record = ensure_repo(&state, &name).unwrap();
            let item = lifecycle::read_marker(&state, &name).unwrap().unwrap();
            let bytes = serde_json::to_vec(&item).unwrap();
            let key = format!("tbl/registry/{s}");
            let key = [&[0x82], key.as_bytes()].concat();
            let ops = encode_tkv1_ops([KvBatchOp::Put(&key, &bytes)], 4096)?;
            assert!(shard.owner.runtime().commit_kv_ops(s as u64, &ops)?);
            shard.owner.runtime().read_fence()?;
            expected.push((key, record));
        }
        let (_, order) = coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
        primary.stop(workers)?;
        coord.shutdown();
        order
    };
    let promoted = Node::open(dir.path(), 2)?;
    let peer = Node::open(dir.path(), 1)?;
    assert_eq!(promoted.applier.last_log().order, order);
    let _coord = promoted.applier.campaign(
        QuorumConfig::new(GROUP, ReplicaId([2; 16])),
        vec![QuorumPeer {
            replica: ReplicaId([1; 16]),
            node: "peer".into(),
            client: peer.applier.clone(),
        }],
    )?;
    let tables = Arc::new(crate::console::tests::CountingTables::default());
    let mut restarted = test_state();
    restarted.tables = storage::RegistryTables::ensure(tables.client()).unwrap();
    for (shard, (key, record)) in promoted.router.shards().iter().zip(expected) {
        let bytes = shard.snapshot()?.get(&key)?.unwrap();
        put(&restarted, serde_json::from_slice(&bytes).unwrap());
        *tables.fail_write_after.lock() = Some(0);
        assert_eq!(ensure_repo(&restarted, &record.name).unwrap(), record);
        recover_deletes(&restarted, 10).unwrap();
        assert_eq!(tables.fail_write_after.lock().take(), Some(0));
        assert_eq!(
            serde_json::to_vec(
                &lifecycle::read_marker(&restarted, &record.name)
                    .unwrap()
                    .unwrap()
            )
            .unwrap(),
            bytes.as_slice()
        );
    }
    Ok(())
}

type Workers = Vec<std::thread::JoinHandle<model::Result<()>>>;
impl Node {
    fn start(&self) -> Workers {
        self.router
            .shards()
            .iter()
            .map(|shard| {
                let rt = shard.owner.runtime().clone();
                std::thread::spawn(move || -> model::Result<()> {
                    while !rt.is_closed_and_idle()? {
                        rt.dispatch_batch(Duration::from_millis(10))?;
                    }
                    Ok(())
                })
            })
            .collect()
    }
    fn stop(&self, workers: Workers) -> model::Result<()> {
        for shard in self.router.shards().iter() {
            shard.owner.runtime().close_admission()?;
        }
        for w in workers {
            w.join().unwrap()?;
        }
        Ok(())
    }
}

mod retirement;
