use super::fixtures::{
    branch_context, branch_req, create_table_branch, merge_replay_body, table_spec_with_stream,
    test_merge_req, test_put,
};
use super::observations::cdc_count;
use crate::{
    bind_ephemeral_listeners, test_pki,
    wave16a_multishard::{ReplSpec, attach_repl, k4_agent_cfg},
};
use contracts::{
    BlobPort, ObjectService,
    branch::{
        ApplyOutcome, BranchDiffEntry, BranchId, BranchMergeApplier, BranchScope, BranchSelector,
        BranchStatus, DeleteBranchReq, MemberService, MergeBranchReq, MergeCtx, TypedChangePayload,
    },
    branch_cow::{OVERLAY_LIVE, branch_hist_pair_keys, branch_obj_key},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    containers::{Create, Directory, Kind as ContainerKind},
    table::{TableBranchContext, TableId, TableSchema},
};
use gamja_agent::{AgentConfig, AgentNode, table_runtime::TableRuntime};
use model::{ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectReference, Result};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

struct InterruptMerge {
    inner: Arc<dyn BranchMergeApplier>,
    calls: AtomicUsize,
    fail_after: usize,
}

impl InterruptMerge {
    fn new(inner: Arc<dyn BranchMergeApplier>, fail_after: usize) -> Arc<Self> {
        Arc::new(Self {
            inner,
            calls: AtomicUsize::new(0),
            fail_after,
        })
    }
}

impl BranchMergeApplier for InterruptMerge {
    fn service(&self) -> MemberService {
        self.inner.service()
    }
    fn apply(
        &self,
        entry: &BranchDiffEntry,
        payload: TypedChangePayload,
        ctx: &MergeCtx,
    ) -> Result<ApplyOutcome> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let report = self.inner.apply(entry, payload, ctx)?;
        if call == self.fail_after {
            return Err(Error::OutcomeUnknown(
                "injected loss after committed service effect".into(),
            ));
        }
        Ok(report)
    }
}

pub(super) fn interrupted_store(rt: &TableRuntime, fail_after: usize) -> pool::branch::BranchStore {
    let store = rt.branch_store();
    let registry = store.merge_registry().as_ref().clone();
    let inner = Arc::clone(
        registry
            .applier(MemberService::Table)
            .expect("real table applier"),
    );
    store.with_merge_registry(Arc::new(
        registry.with_applier(InterruptMerge::new(inner, fail_after)),
    ))
}

fn assert_source_fenced(
    rt: &TableRuntime,
    id: &BranchId,
    branch: &TableBranchContext,
    tid: TableId,
) -> Result<()> {
    assert_eq!(
        rt.branch_store().get_branch(id)?.status,
        BranchStatus::Merging
    );
    assert!(
        rt.engine()
            .put_item_branch(&test_put(tid, "0-behind-cursor", "late"), Some(branch))
            .is_err()
    );
    Ok(())
}

type StagedTable = (TableSchema, BranchId, TableBranchContext, MergeBranchReq);

fn stage_interrupted_table(
    node: &AgentNode,
    table_name: &str,
    branch_name: &str,
    merge_id: &str,
    fail_after: usize,
    page_size: Option<usize>,
) -> Result<(StagedTable, Arc<TableRuntime>)> {
    let router = node.table_router().expect("table router");
    let schema = router.create_table(&table_spec_with_stream(table_name))?;
    let rt = router.engine_for_table(schema.id)?;
    let id = BranchId::parse(branch_name)?;
    create_table_branch(&rt, &id, &schema.name, None)?;
    let branch = branch_context(&id);
    for pk in ["a", "b"] {
        rt.engine()
            .put_item_branch(&test_put(schema.id, pk, "branch"), Some(&branch))?;
    }
    let req = test_merge_req(&id, merge_id);
    let injected = interrupted_store(&rt, fail_after);
    let outcome = match page_size {
        Some(sz) => injected.merge_branch_with_page_size(&req, sz).map(|_| ()),
        None => injected.merge_branch(&req).map(|_| ()),
    };
    assert!(matches!(outcome, Err(Error::OutcomeUnknown(_))));
    assert_eq!(cdc_count(&rt, schema.id)?, fail_after);
    Ok(((schema, id, branch, req), rt))
}

pub(super) fn run_interrupted_table_merge(
    cfg: AgentConfig,
    fail_after: usize,
    page_size: usize,
) -> Result<StagedTable> {
    let node = AgentNode::start(cfg)?;
    assert_eq!(node.microstore_router().shards().len(), 4);
    let ((schema, id, branch, req), rt) = stage_interrupted_table(
        &node,
        "merge_restart",
        "merge-restart-source",
        "merge-restart-id",
        fail_after,
        Some(page_size),
    )?;
    assert_source_fenced(&rt, &id, &branch, schema.id)?;
    let del = DeleteBranchReq {
        branch_id: id.clone(),
    };
    assert!(rt.branch_store().delete_branch(&del).is_err());
    drop(rt);
    node.shutdown()?;
    Ok((schema, id, branch, req))
}

pub(super) fn verify_restarted_table_merge(
    cfg: AgentConfig,
    (schema, id, branch, req): &StagedTable,
) -> Result<()> {
    let restarted = AgentNode::start(cfg)?;
    let router = restarted.table_router().expect("table router");
    let rt = router.engine_for_table(schema.id)?;
    let bs = rt.branch_store();
    assert_source_fenced(&rt, id, branch, schema.id)?;

    // Same merge ID concurrent invocations serialize; both report the same committed result.
    let (left, right) = std::thread::scope(|scope| {
        let left = scope.spawn(|| bs.merge_branch(req));
        let right = scope.spawn(|| bs.merge_branch(req));
        (left.join().unwrap(), right.join().unwrap())
    });
    let (left, right) = (left?, right?);
    assert_eq!((left.applied, right.applied), (2, 2));
    assert_eq!(left.committed_generation, right.committed_generation);
    assert!(left.committed_generation.is_some());
    assert_eq!(cdc_count(&rt, schema.id)?, 2);
    bs.delete_branch(&DeleteBranchReq {
        branch_id: id.clone(),
    })?;
    {
        let snap = bs.store().snapshot()?;
        assert_eq!(pool::branch::active_pin_count(&snap)?, 0);
        assert_eq!(pool::branch::overlay_entry_count(&snap)?, 0);
    }
    create_table_branch(&rt, id, &schema.name, None)?;
    assert!(matches!(bs.merge_branch(req), Err(Error::Conflict(_))));
    assert_eq!(bs.get_branch(id)?.overlay_key_count, 0);
    assert_eq!(cdc_count(&rt, schema.id)?, 2);
    drop((bs, rt, router));
    restarted.shutdown()
}

pub(super) fn start_replicated_pair(
    dir: &tempfile::TempDir,
) -> Result<(AgentNode, AgentNode, AgentConfig)> {
    let mut listeners = bind_ephemeral_listeners(2).into_iter();
    let (p_listener, f_listener) = (listeners.next().unwrap(), listeners.next().unwrap());
    let roles = [
        ("primary", 1, "rack-a", p_listener.addr()),
        ("follower", 2, "rack-b", f_listener.addr()),
    ];
    let mut cfgs = (0..2).map(|i| {
        let (role, replica_id, rack, addr) = roles[i];
        let (peer_role, peer_id, peer_rack, peer_addr) = roles[1 - i];
        let root = dir.path().join(role);
        let mut cfg = k4_agent_cfg(
            &format!("merge-{role}"),
            rack,
            &root.join("data"),
            addr,
            false,
            32,
        );
        let peer_node = format!("merge-{peer_role}");
        attach_repl(
            &mut cfg,
            ReplSpec {
                role,
                replica_id,
                group_id: 27,
                peer_id,
                peer_node: &peer_node,
                peer_rack,
                peer_addr,
                root: &root,
            },
        );
        cfg
    });
    let (p_cfg, f_cfg) = (cfgs.next().unwrap(), cfgs.next().unwrap());
    let primary = AgentNode::start_with_listener(p_cfg, p_listener)?;
    let follower = AgentNode::start_with_listener(f_cfg.clone(), f_listener)?;
    for node in [&primary, &follower] {
        assert_eq!(node.microstore_router().shards().len(), 4);
    }
    Ok((primary, follower, f_cfg))
}

pub(super) fn replicate_bucket_prefix(
    primary: &AgentNode,
) -> Result<(DatasetId, ObjectInfo, ObjectInfo)> {
    let pki = test_pki();
    let catalog = pki.catalog(primary.rpc_addr())?;
    let objects = pki.objects(primary.rpc_addr(), 1, "user")?;
    let client = pki
        .console_peer_pool()
        .branch_client(primary.rpc_addr(), Duration::from_secs(5))?;
    let name = "repl-merge-bucket";
    let dataset = DatasetId(
        catalog
            .create(Create {
                kind: ContainerKind::Bucket,
                name: name.into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            })?
            .dataset,
    );
    let shard = primary.microstore_router().pin_dataset_healthy(dataset)?;
    let stage = |name_id: &str, body: &[u8]| -> Result<BranchId> {
        let id = BranchId::parse(name_id)?;
        let req = branch_req(&id, None, BranchScope::Bucket(name.into()));
        client.call(&BranchRpcReq::CreateBranch(req))?;
        let key = BranchSelector {
            branch_name: Some(id.to_string()),
            as_of_ms: None,
        }
        .encode_envelope("key")?;
        objects.put_object_bytes(dataset, &key, body, ObjectCondition::Any, b"")?;
        Ok(id)
    };
    let first = stage("replicated-base", b"before")?;
    let BranchRpcResp::Merge(report) = client.call(&BranchRpcReq::MergeBranch(test_merge_req(
        &first,
        "bucket-base",
    )))?
    else {
        panic!("expected bucket merge")
    };
    assert_eq!(report.applied, 1);
    let previous = shard.user_objects().head_object(dataset, "key")?;
    let id = stage("replicated-change", &merge_replay_body())?;
    let objects = shard.user_objects();
    let registry = pool::branch::MergeApplierRegistry::new()
        .with_s3_objects(objects.clone())
        .with_applier(InterruptMerge::new(
            Arc::new(pool::branch::S3MergeApplier::new(objects.clone())),
            1,
        ));
    let store = shard.branch_store().with_merge_registry(Arc::new(registry));
    assert!(matches!(
        store.merge_branch(&test_merge_req(&id, "bucket-prefix")),
        Err(Error::OutcomeUnknown(_))
    ));
    shard.runtime().read_fence()?;
    Ok((dataset, objects.head_object(dataset, "key")?, previous))
}

pub(super) fn verify_bucket_prefix(
    router: &pool::MicroStoreRouter,
    dataset: DatasetId,
    expected: &ObjectInfo,
    previous: &ObjectInfo,
) -> Result<()> {
    let shard = router.shard_for_dataset_healthy(dataset)?;
    let store = shard.branch_store();
    let key = branch_obj_key(dataset, "key")?;
    let progress = store.merge_progress("bucket-prefix")?;
    assert_eq!(progress.next_cursor.as_ref(), Some(&key));
    assert_eq!(
        (progress.applied, progress.skipped, progress.completed),
        (1, 0, false)
    );
    let objects = shard.user_objects();
    let current = objects.head_object(dataset, "key")?;
    assert_eq!(current.version, expected.version);
    assert_eq!(current.reference, expected.reference);
    let mut bytes = vec![];
    objects.get_range(&current, 0, current.size, &mut bytes)?;
    assert_eq!(bytes, merge_replay_body());
    assert_eq!(current.content_hash, Some(ChunkId::from_bytes(&bytes)));
    let changes = store.changed_since(Some(&key), 0, None, 4)?;
    assert_eq!(changes.keys.len(), 2);
    let (history, index) = branch_hist_pair_keys(&key, changes.keys[1].generation)?;
    let snap = store.store().snapshot()?;
    assert!(snap.get(&index)?.is_some());
    let raw = snap.get(&history)?.expect("retained preimage");
    assert_eq!(raw[0], OVERLAY_LIVE);
    let filesystem::objects::BranchObjectEntry::LiveReceipt { receipt, .. } =
        filesystem::objects::decode_branch_entry(&raw[1..])?
    else {
        panic!("missing retained object")
    };
    assert_eq!(ObjectReference::Blob(receipt.clone()), previous.reference);
    bytes.clear();
    shard
        .pool()
        .blob()
        .read_range(&receipt, 0, receipt.logical_bytes, &mut bytes)?;
    assert_eq!(bytes, b"before");
    Ok(())
}

pub(super) fn stage_replicated_table_merge(
    primary: &AgentNode,
) -> Result<(TableId, BranchId, MergeBranchReq, u32)> {
    let ((schema, id, _, req), rt) = stage_interrupted_table(
        primary,
        "replicated_merge",
        "replicated-merge",
        "replicated-merge-id",
        1,
        None,
    )?;
    let tid = schema.id;
    drop(rt);
    let p_router = primary.microstore_router();
    let shard_id = p_router
        .shard_for_key_healthy(&tid.0.to_be_bytes())?
        .shard_id;
    p_router
        .shard_by_id(shard_id)
        .unwrap()
        .runtime()
        .read_fence()?;
    Ok((tid, id, req, shard_id))
}

pub(super) fn assert_replicated_merge_pending(
    router: &pool::MicroStoreRouter,
    shard_id: u32,
    id: &BranchId,
    merge_id: &str,
) -> Result<()> {
    let shard = router.shard_by_id(shard_id).unwrap();
    let bs = shard.branch_store();
    assert_eq!(bs.get_branch(id)?.status, BranchStatus::Merging);
    assert!(bs.has_merge_id(merge_id)?);
    Ok(())
}
