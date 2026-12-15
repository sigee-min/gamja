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

pub(crate) fn publish_blob(state: &Arc<State>, name: &str, bytes: &[u8]) {
    let value = upload::create(state, name, "writer").unwrap();
    let id = value.binding.id.clone();
    if !bytes.is_empty() {
        let (_, rev) = upload::get(state, name, &id, "writer").unwrap();
        upload::append_inline(state, &id, value, rev, bytes, true).unwrap();
    }
    upload::finish(state, name, &id, "writer", &wire::sha(bytes)).unwrap();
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

fn unsupported(state: &State, name: &str, json: serde_json::Value) -> Item {
    let raw = encoded(&json).unwrap();
    let item = BTreeMap::from([
        ("repo".into(), AttributeValue::S(name.into())),
        ("catalog".into(), AttributeValue::S(REPO_CATALOG_PK.into())),
        (
            "rev".into(),
            AttributeValue::B(ChunkId::from_bytes(&raw).0.to_vec()),
        ),
        ("val".into(), AttributeValue::B(raw)),
    ]);
    put(state, item.clone());
    item
}

#[test]
fn unsupported_records_leave_catalog_and_blob_bytes_untouched() {
    let mut state = test_state();
    state.objects = Arc::new(contracts::test_support::MemObjects::new());
    let name = "azimuth/mist";
    let digest = wire::sha(b"original");
    let key = wire::blob_key(name, &digest);
    let original_blob = state
        .objects
        .put_object_bytes(
            state.config.dataset,
            &key,
            b"original",
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap()
        .into_info();
    let previous = ensure_repo(&state, name).unwrap();
    let original = repo_record_item(&previous).unwrap();
    let mut old = serde_json::to_value(&previous).unwrap();
    old.as_object_mut().unwrap().remove("tag_index");
    let mut partial = old.clone();
    partial["tag_index"] = serde_json::json!({"After":"tag"});
    let mut migrating = serde_json::to_value(&previous).unwrap();
    migrating["migrating_blobs"] = true.into();
    for json in [
        serde_json::json!({"name":name,"created_at_secs":42,"image_tag_mutability":"IMMUTABLE"}),
        old,
        partial,
        migrating,
    ] {
        let stale = unsupported(&state, name, json);
        assert!(ensure_repo(&state, name).is_err());
        assert!(list_repos(&state, "", None, 10).is_err());
        assert!(delete_repo(&state, name, true, None, None).is_err());
        assert!(storage::blobs::resolve(&state, name, &digest).is_err());
        recover_deletes(&state, 10).unwrap();
        assert_eq!(
            state
                .objects
                .head_object(state.config.dataset, &key)
                .unwrap()
                .version,
            original_blob.version
        );
        assert!(
            state
                .objects
                .list_objects(state.config.dataset, "private/blobs/", None, 1)
                .unwrap()
                .objects
                .is_empty()
        );
        assert_eq!(
            lifecycle::read_marker(&state, name).unwrap(),
            Some(stale.clone())
        );
        put(&state, original.clone());
        assert!(current(&state, &stale).is_err());
        assert_eq!(ensure_repo(&state, name).unwrap(), previous);
    }
    delete_repo(&state, name, false, Some(&previous.incarnation), None).unwrap();
    let winner = create_repo(&state, name, ImageTagMutability::Mutable).unwrap();
    assert_ne!(previous.incarnation, winner.incarnation);
    assert!(delete_repo(&state, name, true, Some(&previous.incarnation), None).is_err());
    assert_eq!(ensure_repo(&state, name).unwrap(), winner);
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
}

#[test]
fn current_lookup_survives_four_shard_restart_and_promotion() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut expected = vec![];
    let order = {
        let primary = Node::open(dir.path(), 1)?;
        let follower = Node::open(dir.path(), 2)?;
        let coord = QuorumCoordinator::new(
            QuorumConfig::new(GROUP, ReplicaId([1; 16]), AuthorityTerm(1)),
            vec![QuorumPeer {
                replica: ReplicaId([2; 16]),
                node: "secondary".into(),
                client: follower.applier.clone(),
            }],
            primary.state.clone(),
            primary.applier.replicated_log().clone(),
        )?;
        primary.applier.attach_coordinator(&coord);
        primary.router.attach_quorum_all(&coord)?;
        follower.router.set_all_follower_mode();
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

#[test]
fn interrupted_staging_retains_private_ownership_and_blocks_legacy_rows() {
    let mut state = test_state();
    state.objects = Arc::new(contracts::test_support::MemObjects::new());
    let repo = "marigold/bay";
    let value = upload::create(&state, repo, "writer").unwrap();
    let id = &value.binding.id;
    let nonce = wire::id().unwrap();
    let intent = Intent {
        claimed: false,
        binding: value.binding.clone(),
        key: format!("upload-data/{id}/{nonce}"),
        bytes: 0,
    };
    let key = format!("intent/{:020}/{id}/{nonce}", value.expires);
    let rev = storage::put_intent(&state, &key, &intent, value.expires).unwrap();
    let mut restart = test_state();
    restart.tables = state.tables.clone();
    restart.objects = state.objects.clone();
    drop(state);
    let (mut recovered, r) = storage::load_upload_kv::<Intent>(&restart, &key)
        .unwrap()
        .unwrap();
    assert_eq!(r, rev);
    assert_eq!(recovered.binding, value.binding);
    assert!(upload::get(&restart, repo, id, "writer").is_ok());
    let ds = restart.config.dataset;
    assert!(restart.objects.head_object(ds, &intent.key).is_err());
    restart
        .objects
        .put_object_bytes(
            ds,
            &intent.key,
            b"ice",
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    assert!(
        restart
            .objects
            .list_objects(ds, "upload-data/", None, 10)
            .unwrap()
            .objects
            .len()
            == 1
    );
    assert!(
        restart
            .objects
            .list_objects(ds, &wire::repo_key(repo), None, 10)
            .unwrap()
            .objects
            .is_empty()
    );
    recovered.bytes = 3;
    let updated =
        storage::bind_reservation(&restart, &key, &recovered, value.expires, rev).unwrap();
    assert_ne!(updated, rev);
    let (stored, stored_rev) = storage::load_upload_kv::<Intent>(&restart, &key)
        .unwrap()
        .unwrap();
    assert_eq!(stored_rev, updated);
    assert_eq!(stored.binding, value.binding);
    assert_eq!(stored.bytes, 3);
    let mut ambiguous = serde_json::to_value(&value).unwrap();
    ambiguous.as_object_mut().unwrap().remove("incarnation");
    ambiguous.as_object_mut().unwrap().remove("dataset");
    let raw = serde_json::to_vec(&ambiguous).unwrap();
    let table_id = restart.tables.uploads().unwrap();
    restart
        .tables
        .client
        .tables()
        .put_item(&PutItemReq {
            table_id,
            item: BTreeMap::from([
                ("record_kind".into(), AttributeValue::S("upload".into())),
                ("item_key".into(), AttributeValue::S(id.clone())),
                ("val".into(), AttributeValue::B(raw.clone())),
                (
                    "rev".into(),
                    AttributeValue::B(ChunkId::from_bytes(&raw).0.to_vec()),
                ),
            ]),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    assert!(upload::get(&restart, repo, id, "writer").is_err());
    assert!(storage::load_upload_kv::<Upload>(&restart, &format!("upload/{id}")).is_err());
    assert_eq!(
        storage::load_upload_kv::<serde_json::Value>(&restart, &format!("upload/{id}"))
            .unwrap()
            .unwrap()
            .0,
        ambiguous
    );
    assert!(
        storage::load_upload_kv::<Intent>(&restart, &key)
            .unwrap()
            .is_some()
    );
}

#[test]
fn registered_part_tracks_its_owner_and_a_prepared_guard_cannot_cross_recreation() {
    let state = test_state();
    let name = "basil/quartz";
    let mut record = create_repo(&state, name, ImageTagMutability::Mutable).unwrap();
    let mut upload = upload::create(&state, name, "api").unwrap();
    let id = upload.binding.id.clone();
    record.image_tag_mutability = ImageTagMutability::Immutable;
    put(&state, repo_record_item(&record).unwrap());
    let (_, rev) = upload::get(&state, name, &id, "api").unwrap();
    let nonce = wire::id().unwrap();
    let intent = Intent {
        claimed: false,
        key: format!("upload-data/{id}/{nonce}"),
        bytes: 9,
        binding: upload.binding.clone(),
    };
    let key = format!("intent/{:020}/{id}/{nonce}", upload.expires);
    let ir = storage::put_intent(&state, &key, &intent, upload.expires).unwrap();
    let mut part = upload::Part {
        binding: upload.binding.clone(),
        key: intent.key.clone(),
        bytes: intent.bytes,
        object_version: "01".repeat(32),
        sha256: format!("sha256:{}", "42".repeat(32)),
    };
    upload.parts = 1;
    upload.bytes = intent.bytes;
    let pk = format!("part/{id}/00000000");
    let commit = |part: &upload::Part| {
        storage::commit_append_part(
            &state,
            &storage::AppendPartCommit {
                upload_k: &format!("upload/{id}"),
                upload_rev: rev,
                next: &upload,
                part_k: &pk,
                part,
                intent_k: &key,
                intent_rev: ir,
            },
        )
    };
    part.binding.incarnation = wire::id().unwrap();
    assert!(commit(&part).is_err());
    part.binding = upload.binding.clone();
    commit(&part).unwrap();
    assert!(
        storage::load_upload_kv::<Intent>(&state, &key)
            .unwrap()
            .is_none()
    );
    let (registered, _) = storage::load_upload_kv::<upload::Part>(&state, &pk)
        .unwrap()
        .unwrap();
    assert_eq!(registered.binding, upload.binding);
    let prepared = guard(&state, name, &record.incarnation).unwrap();
    let operation = wire::id().unwrap();
    assert!(delete_repo(&state, name, true, None, Some(&operation)).is_err());
    delete_repo(
        &state,
        name,
        true,
        Some(&record.incarnation),
        Some(&operation),
    )
    .unwrap();
    let replacement = ensure_repo(&state, name).unwrap();
    assert_ne!(record.incarnation, replacement.incarnation);
    assert!(
        delete_repo(
            &state,
            name,
            true,
            Some(&record.incarnation),
            Some(&operation)
        )
        .is_err()
    );
    assert!(matches!(
        state
            .tables
            .client
            .tables()
            .transact_write(&TransactWriteReq {
                client_request_token: None,
                items: vec![prepared.into()],
            }),
        Err(model::Error::Conflict(_))
    ));
    assert!(
        storage::load_upload_kv::<upload::Part>(&state, &pk)
            .unwrap()
            .is_none()
    );
    let state = Arc::new(state);
    assert!(upload::finish(&state, name, &id, "api", &part.sha256).is_err());
    assert_eq!(ensure_repo(&state, name).unwrap(), replacement);
}

#[test]
fn current_tag_projection_is_read_without_rewriting_pages() {
    use crate::console::tests::{CountingTables, seed_manifest_record, seed_tag_record};
    let tables = Arc::new(CountingTables::default());
    let mut state = test_state();
    state.tables = storage::RegistryTables::ensure(tables.client()).unwrap();
    let name = "legacy/app";
    let marker = ensure_repo(&state, name).unwrap();
    let digest = wire::sha(b"test");
    seed_manifest_record(&tables, name, &digest, "live");
    for i in 0..17 {
        seed_tag_record(&tables, name, &format!("tag{i}"), &digest, "live");
    }
    *tables.fail_write_after.lock() = Some(0);
    assert_eq!(ensure_repo(&state, name).unwrap(), marker);
    let rec = crate::manifest::by_digest(&state, name, &digest).unwrap();
    assert_eq!(
        storage::digest_tags(&state, &marker, &rec, None, 20)
            .unwrap()
            .len(),
        17
    );
    assert_eq!(tables.fail_write_after.lock().take(), Some(0));

    let tag = crate::manifest::Tag {
        name: "old".into(),
        digest: digest.clone(),
        incarnation: "live".into(),
    };
    let mut row = storage::tag_index::tag_item(&marker, &tag).unwrap();
    row.insert("digest".into(), AttributeValue::S(digest));
    row.insert("repo_tag".into(), AttributeValue::S(format!("{name}\0old")));
    let table_id = state.tables.tags().unwrap();
    tables
        .client()
        .tables()
        .put_item(&PutItemReq {
            table_id,
            item: row.clone(),
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    assert!(storage::load_tag(&state, name, "old").is_err());
    assert!(storage::list_tags(&state, name, None, 20).is_err());
    assert!(delete_repo(&state, name, true, None, None).is_err());
    recover_deletes(&state, 10).unwrap();
    let stored = tables
        .client()
        .tables()
        .get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(name.into()),
                sk: Some(KeyScalar::String(storage::tag_sk("old"))),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .unwrap()
        .item;
    assert_eq!(stored, Some(row));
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

mod recovery;
mod retirement;

#[test]
fn listing_advances_over_consecutive_fenced_names() {
    let state = test_state();
    for name in ["aaa", "bbb", "ccc", "ddd"] {
        let mut marker = ensure_repo(&state, name).unwrap();
        if name < "ccc" {
            marker.delete_operation = Some(DeleteOperation::IfEmpty {
                if_empty: wire::id().unwrap(),
                client_operation: None,
            });
            put(&state, repo_record_item(&marker).unwrap());
        }
    }
    assert_eq!(
        list_repos(&state, "", None, 1).unwrap(),
        (vec!["ccc".into()], true)
    );
    assert_eq!(
        list_repos(&state, "", Some("ccc"), 1).unwrap(),
        (vec!["ddd".into()], false)
    );
}
