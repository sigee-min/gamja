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
    DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState,
    ReplicaApplier,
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

pub(crate) fn tag_fixture(
    tables: &impl contracts::table::TablePort,
    table_id: TableId,
    repo: &str,
    tag: &crate::manifest::Tag,
) -> Item {
    let item = tables
        .get_item(&GetItemReq {
            table_id,
            key: repo_key(repo),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item
        .unwrap();
    let (record, _) = extract_val::<RepoRecord>(&item).unwrap();
    storage::tag_index::tag_item(&record, tag).unwrap()
}

#[test]
fn fence_and_reuse_reject_old_admission_intent_and_registration() {
    let mut state = test_state();
    let repo = "clover/harbor";
    let sibling = upload::create(&state, "clover/harbor-2", "u").unwrap();
    let value = upload::create(&state, repo, "u").unwrap();
    let id = &value.binding.id;
    let upload_key = format!("upload/{id}");
    let (_, rev) = upload::get(&state, repo, id, "u").unwrap();
    let nonce = wire::id().unwrap();
    let intent = Intent {
        claimed: false,
        binding: value.binding.clone(),
        key: format!("upload-data/{id}/{nonce}"),
        bytes: 3,
    };
    let ik = format!("intent/{:020}/{id}/{nonce}", value.expires);
    let ir = storage::put_intent(&state, &ik, &intent, value.expires).unwrap();
    let mut next = value.clone();
    next.parts = 1;
    next.bytes = 3;
    let pk = format!("part/{id}/00000000");
    let commit = storage::AppendPartCommit {
        upload_k: &upload_key,
        upload_rev: rev,
        next: &next,
        part_k: &pk,
        part: &upload::Part {
            binding: value.binding.clone(),
            key: intent.key.clone(),
            bytes: 3,
            sha256: String::new(),
            object_version: String::new(),
        },
        intent_k: &ik,
        intent_rev: ir,
    };
    let marker = ensure_repo(&state, repo).unwrap();
    let mut fenced = marker.clone();
    fenced.delete_operation = Some(DeleteOperation::IfEmpty {
        if_empty: wire::id().unwrap(),
        client_operation: None,
    });
    put(&state, repo_record_item(&fenced).unwrap());
    assert!(storage::commit_append_part(&state, &commit).is_err());
    assert!(upload::create(&state, repo, "u").is_err());
    assert!(storage::put_intent(&state, "intent/new", &intent, value.expires).is_err());
    let replacement = RepoRecord::new(
        &state,
        repo,
        marker.created_at_secs,
        marker.image_tag_mutability,
    )
    .unwrap();
    put(&state, repo_record_item(&replacement).unwrap());
    let mut stale = value.clone();
    stale.binding.id = wire::id().unwrap();
    assert!(
        storage::create_upload_tx(&state, &format!("upload/{}", stale.binding.id), &stale, 100)
            .is_err()
    );
    assert!(storage::put_intent(&state, "intent/new", &intent, value.expires).is_err());
    assert!(storage::commit_append_part(&state, &commit).is_err());
    assert!(upload::get(&state, repo, id, "u").is_err());
    assert!(
        storage::load_upload_kv::<Intent>(&state, &ik)
            .unwrap()
            .is_some()
    );
    assert!(
        storage::load_upload_kv::<Upload>(&state, &upload_key)
            .unwrap()
            .is_some()
    );
    assert!(
        storage::load_upload_kv::<Item>(&state, &pk)
            .unwrap()
            .is_none()
    );
    assert!(upload::get(&state, &sibling.binding.repo, &sibling.binding.id, "u").is_ok());
    state.config.dataset = model::DatasetId(22);
    assert!(upload::get(&state, &sibling.binding.repo, &sibling.binding.id, "u").is_err());
}

// Replicate serialized registry table rows through four actual pool shards.
// The registry itself continues to see only its platform table port.
struct Node {
    router: Arc<MicroStoreRouter>,
    state: Arc<ReplState>,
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
            .collect();
        let router = Arc::new(MicroStoreRouter::open_with_fabric(
            MicroStoreConfig::default(),
            disks,
            32 << 20,
            fabric,
        )?);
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
            state.clone(),
            archive,
        )?);
        Ok(Self {
            router,
            state,
            applier,
        })
    }
    fn attach_quorum(&self, follower: &Self) -> model::Result<Arc<QuorumCoordinator>> {
        let coord = QuorumCoordinator::new(
            QuorumConfig::new(GROUP, ReplicaId([1; 16]), AuthorityTerm(1)),
            vec![QuorumPeer {
                replica: ReplicaId([2; 16]),
                node: "secondary".into(),
                client: follower.applier.clone(),
            }],
            self.state.clone(),
            self.applier.replicated_log().clone(),
        )?;
        self.applier.attach_coordinator(&coord);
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
    assert_eq!(
        promoted.applier.promote_to_term(AuthorityTerm(2), order)?,
        order
    );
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
