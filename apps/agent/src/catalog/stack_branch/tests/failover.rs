use super::*;
use crate::{AgentNode, replicated_pair as k4};

fn service(node: &AgentNode, clock: &Arc<FakeClock>) -> StackBranchService {
    let catalog = node.test_catalog();
    let table_router = node.table_router().unwrap();
    StackBranchService::new(StackBranchDeps {
        branch_router: Arc::new(MicroStoreBranchRouter::new(
            node.microstore_router(),
            catalog.clone(),
            table_router.clone(),
        )),
        catalog,
        table_port: table_router.clone(),
        ensure_port: table_router.clone(),
        table_router,
    })
    .with_clock(clock.clone())
}

use contracts::slab::{ContentId, TracedExtentRoot};

fn slow_service(node: &AgentNode, clock: &Arc<FakeClock>) -> StackBranchService {
    let time = clock.clone();
    service(node, clock).with_fault_hook(Arc::new(move |point| {
        if matches!(
            point,
            SagaFaultPoint::AnchorCommitted
                | SagaFaultPoint::AnchorShard(_)
                | SagaFaultPoint::CompensateDelete(..)
                | SagaFaultPoint::DeleteMember(..)
        ) {
            time.advance(4_000);
        }
        SagaFaultAction::Continue
    }))
}

fn plan_extents(node: &AgentNode) -> Result<Vec<ContentId>> {
    let mut ids = Vec::new();
    for shard in node.microstore_router().shards().iter() {
        table::engine::visit_table_snapshot_extents(
            &shard.snapshot()?,
            node.slab_fabric().as_ref(),
            &mut |root: TracedExtentRoot| {
                ids.push(root.ptr.content_id);
                Ok(())
            },
        )?;
    }
    assert!(!ids.is_empty());
    for &id in &ids {
        assert!(node.slab_fabric().cas_index().inspect_entry(id).is_some());
    }
    Ok(ids)
}

fn assert_no_member_state(node: &AgentNode) -> Result<()> {
    for shard in node.microstore_router().shards().iter() {
        use contracts::table::decision::{BranchPhase, BranchReservation};
        let snap = shard.snapshot()?;
        let mut cursor = None;
        let mut ready = false;
        loop {
            let page = snap.scan_prefix(BRANCH_STATE_PREFIX, cursor.as_deref(), 128)?;
            for (key, bytes) in &page.entries {
                if key == contracts::branch_cow::BRANCH_CHILD_READY {
                    assert!(bytes.is_empty() && !ready);
                    ready = true;
                    continue;
                }
                // Only terminal ABA fences survive member cleanup.
                let stamp = BranchReservation::decode(bytes)?;
                assert_eq!(stamp.phase, BranchPhase::Deleting);
                assert_eq!(stamp.placement.shard, shard.shard_id);
                assert_eq!(
                    *key,
                    BranchReservation::stamp_key(&BranchId::parse(&stamp.branch)?)
                );
            }
            let Some(next) = page.next_cursor.clone() else {
                break;
            };
            cursor = Some(next);
        }
        assert!(ready);
    }
    Ok(())
}

fn assert_clean(
    node: &AgentNode,
    prefixes: &[&[u8]],
    ids: &[ContentId],
    stacks: &[&str],
) -> Result<()> {
    k4::assert_zero_residual_storage(node, prefixes)?;
    assert_no_member_state(node)?;
    for &id in ids {
        assert!(node.slab_fabric().cas_index().inspect_entry(id).is_none());
    }
    // Pool retains exactly one terminal fence per incarnation to reject stale creators.
    let expected: BTreeSet<_> = stacks
        .iter()
        .map(|id| contracts::branch_cow::branch_anchor_key(id))
        .collect();
    for shard in node.microstore_router().shards().iter() {
        let page = shard
            .snapshot()?
            .scan_prefix(BRANCH_ANCHOR_PREFIX, None, stacks.len() + 1)?;
        assert_eq!(
            page.entries
                .iter()
                .map(|(key, _)| key.clone())
                .collect::<BTreeSet<_>>(),
            expected
        );
        for id in stacks {
            assert!(shard.branch_store().get_snapshot_anchor(id)?.is_none());
        }
    }
    Ok(())
}

fn settle(node: &AgentNode, id: contracts::table::TableId) -> Result<()> {
    node.table_router()
        .unwrap()
        .engine_for_table(id)?
        .engine()
        .prune_unpinned_branch_history()?;
    for shard in node.microstore_router().shards().iter() {
        shard.runtime().read_fence()?;
    }
    Ok(())
}

#[test]
fn stack_publication_and_compensation_survive_promotion() -> Result<()> {
    let mut pair = k4::K4ReplicatedAgentPair::start("stack-plan", 92)?;
    let clock = FakeClock::new(model::time::now_ms());
    let ctx = alice_ctx();
    let name = "replicated";
    // Cross the inline threshold so the member plan owns a real slab extent.
    let mut members = Vec::new();
    let mut covered = BTreeSet::new();
    let catalog = pair.primary().test_catalog();
    for i in 0..64 {
        let bucket = format!("plan-source-{i}");
        let created = catalog.create(CreateContainer {
            kind: ContainerKind::Bucket,
            name: bucket.clone(),
            read_only: false,
            uid: None,
            gid: None,
            mode: None,
            creation_token: None,
        })?;
        let shard = pair
            .primary()
            .microstore_router()
            .shard_for_dataset_healthy(DatasetId(created.dataset))?;
        covered.insert(shard.shard_id);
        members.push(MemberSpec::new(MemberService::S3, &bucket));
        if covered.len() == 4 && members.len() >= 24 {
            break;
        }
    }
    drop(catalog);
    assert_eq!(covered.len(), 4);
    let req = || CreateStackReq {
        name: name.into(),
        members: members.clone(),
        as_of: AsOfPoint::Latest,
        creation_token: None,
    };
    let svc = service(pair.primary(), &clock).with_fault_hook(Arc::new(|point| match point {
        SagaFaultPoint::AnchorShard(_) => SagaFaultAction::SimulateCrash,
        _ => SagaFaultAction::Continue,
    }));
    let error = svc.create(&ctx, req()).unwrap_err();
    let mut ids = plan_extents(pair.primary())?;
    assert!(
        matches!(&error,StackBranchError::Internal(msg) if msg.contains("simulated")),
        "{error:?}"
    );
    let published = svc.registry.get(&ctx, name).unwrap().unwrap();
    assert!(published.cuts_published);

    assert_eq!(published.shard_cuts.len(), 4);
    assert_eq!(published.anchored_count, 0);
    let id = svc.registry.existing_table_id().unwrap().unwrap();
    drop(svc);
    pair.restart(true)?;
    let svc = slow_service(pair.primary(), &clock);
    let promoted = svc.registry.get(&ctx, name).unwrap().unwrap();
    assert_eq!(promoted.row_etag, published.row_etag);
    assert_eq!(promoted.lease_epoch, published.lease_epoch);
    assert_eq!(promoted.stack, published.stack);
    assert_eq!(promoted.shard_cuts, published.shard_cuts);
    clock.advance(STACK_SAGA_LEASE_MS + 1);
    // Die with all anchors durable so the next owner must re-fence all
    // four without any new anchor progress to checkpoint.
    let interrupted =
        service(pair.primary(), &clock).with_fault_hook(Arc::new(|point| match point {
            SagaFaultPoint::CreateMember(0, _) => SagaFaultAction::SimulateCrash,
            _ => SagaFaultAction::Continue,
        }));
    assert!(matches!(
        interrupted.recover(promoted),
        Err(StackBranchError::Internal(_))
    ));
    drop(interrupted);
    let mut stale = svc.registry.get(&ctx, name).unwrap().unwrap();
    assert_eq!(stale.anchored_count, 4);
    let mut owner = stale.clone();
    svc.registry.takeover(&mut owner, clock.now_ms()).unwrap();
    clock.advance(8_000);
    assert!(matches!(
        svc.heartbeat(&mut stale),
        Err(StackBranchError::StackBusy { .. })
    ));
    assert_eq!(
        svc.registry.get(&ctx, name).unwrap().unwrap().row_etag,
        owner.row_etag
    );
    clock.advance(STACK_SAGA_LEASE_MS);
    assert_eq!(svc.reconcile_once().unwrap().resumed_creating, 1);
    let ready = svc.get(&ctx, name).unwrap();
    assert_eq!(ready.state, StackState::Ready, "{ready:?}");
    let completed = svc.registry.get(&ctx, name).unwrap().unwrap();
    let mut expected = published.shard_cuts.clone();
    for cut in &mut expected {
        cut.anchored = true;
    }
    assert_eq!(completed.shard_cuts, expected);
    assert_eq!(ready.members.len(), members.len());
    assert_eq!(ready.stack_id, published.stack.stack_id);
    for (m, original) in ready.members.iter().zip(&published.stack.members) {
        assert_eq!(m.branch_id, original.branch_id);
        assert_eq!(m.shard_id, original.shard_id);
        let store = svc.healthy_shard_by_id(m.shard_id).unwrap().branch_store();
        let stored = store.get_branch(&m.branch_id)?;
        assert_eq!(
            store.resolve_as_of(AsOfPoint::TimestampMs(m.base_timestamp_ms))?,
            m.base_generation
        );
        assert_eq!(stored.base_generation, m.base_generation);
        assert_eq!(
            m.base_generation,
            published
                .shard_cuts
                .iter()
                .find(|cut| cut.shard_id == m.shard_id)
                .unwrap()
                .base_generation
        );
    }
    assert_eq!(plan_extents(pair.follower())?, ids);
    svc.delete(&ctx, contracts::branch_stack::DeleteStackReq::by_name(name))
        .unwrap();
    drop(svc);
    let rows = table::keys::row_prefix(id)?;
    let indexes = table::keys::gsi_table_prefix(id)?;
    let prefixes: &[&[u8]] = &[
        &rows,
        &indexes,
        BRANCH_META_PREFIX,
        BRANCH_HIST_PREFIX,
        contracts::branch_cow::FORK_TS,
        contracts::branch_cow::HIST_GEN,
        BRANCH_OVERLAY_PREFIX,
        contracts::branch_cow::pins::PREFIX,
        contracts::slab::release_intent::RELEASE_INTENT_PREFIX,
    ];
    settle(pair.primary(), id)?;
    for node in [pair.primary(), pair.follower()] {
        assert_clean(node, prefixes, &ids, &[&ready.stack_id])?;
    }

    pair.restart(false)?;
    for node in [pair.primary(), pair.follower()] {
        assert_clean(node, prefixes, &ids, &[&ready.stack_id])?;
    }
    // Start a new incarnation on the same allocating replica as the first.
    pair.restart(true)?;
    let svc = service(pair.primary(), &clock).with_fault_hook(Arc::new(|point| match point {
        SagaFaultPoint::CreateMember(2, _) => SagaFaultAction::Fail("interrupt".into()),
        SagaFaultPoint::CompensateDelete(1, _) => SagaFaultAction::SimulateCrash,
        _ => SagaFaultAction::Continue,
    }));
    assert!(svc.create(&ctx, req()).is_err());
    let pending_ids = plan_extents(pair.primary())?;
    let pending = svc.get(&ctx, name).unwrap();
    assert_eq!(pending.state, StackState::Compensating);
    assert_ne!(pending.stack_id, ready.stack_id);
    drop(svc);
    pair.restart(true)?;
    clock.advance(STACK_SAGA_LEASE_MS + 1);
    let svc = slow_service(pair.primary(), &clock);
    assert_eq!(svc.reconcile_once().unwrap().resumed_compensating, 1);
    let failed = svc.get(&ctx, name).unwrap();
    assert_eq!(failed.stack_id, pending.stack_id);
    assert_eq!(failed.state, StackState::Failed);
    assert_eq!(plan_extents(pair.follower())?, pending_ids);
    ids.extend(pending_ids);
    settle(pair.primary(), id)?;
    k4::assert_zero_residual_kv(pair.primary(), &prefixes[2..])?;
    assert_no_member_state(pair.primary())?;
    svc.delete(&ctx, contracts::branch_stack::DeleteStackReq::by_name(name))
        .unwrap();
    drop(svc);
    settle(pair.primary(), id)?;
    let stacks = [ready.stack_id.as_str(), failed.stack_id.as_str()];
    for node in [pair.primary(), pair.follower()] {
        assert_clean(node, prefixes, &ids, &stacks)?;
    }
    pair.restart(false)?;
    for node in [pair.primary(), pair.follower()] {
        assert_clean(node, prefixes, &ids, &stacks)?;
    }
    pair.failover_restart_follower()?;
    assert_clean(pair.follower(), prefixes, &ids, &stacks)?;
    pair.shutdown()
}

use contracts::branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq};
use pool::branch::AnchorPhase;

fn fork_req(id: &str) -> Result<CreateBranchReq> {
    Ok(CreateBranchReq {
        branch_id: BranchId::parse(id)?,
        parent_branch: None,
        scope: BranchScope::Bucket("protected".into()),
        as_of: None,
        owner: None,
    })
}

#[test]
fn children_survive_member_cleanup_and_takeover() -> Result<()> {
    let mut pair = k4::K4ReplicatedAgentPair::start("stack-child", 93)?;
    let router = |node: &AgentNode| {
        MicroStoreBranchRouter::new(
            node.microstore_router(),
            node.test_catalog(),
            node.table_router().unwrap(),
        )
    };
    let primary = router(pair.primary());
    let mut cases = Vec::new();
    for (i, shard) in pair
        .primary()
        .microstore_router()
        .shards()
        .iter()
        .enumerate()
    {
        let phase = if i % 2 == 0 {
            AnchorPhase::Deleting
        } else {
            AnchorPhase::Compensating
        };
        let stack = format!("parent-{i}");
        let store = shard.branch_store();
        store.anchor_snapshot_cut(&stack, AsOfPoint::Latest, None, 1)?;
        let parent = fork_req(&format!("stk/{stack}/s3/00"))?;
        let id = parent.branch_id.clone();
        let install = || {
            primary.install_local(&parent, shard, Some(&stack), |store, hold| {
                store.install_member(&parent, &stack, 1, None, hold, || Ok(()))
            })
        };
        let created = install()?;
        assert_eq!(install()?, created);
        assert!(matches!(
            store.delete_branch(&DeleteBranchReq {
                branch_id: id.clone()
            }),
            Err(Error::Conflict(_))
        ));
        let absent = fork_req(&format!("stk/{stack}/s3/01"))?;
        assert!(matches!(
            store.create_branch(&absent),
            Err(Error::Conflict(_))
        ));
        let foreign = fork_req(&format!("foreign-{i}"))?;
        store.create_branch(&foreign)?;
        store
            .open_view(&foreign.branch_id, None)?
            .put(b"owned", b"foreign")?;
        assert!(matches!(
            store.fenced_create_branch(&foreign, &stack, 1),
            Err(Error::Conflict(_))
        ));
        store.open_view(&id, None)?.put(b"owned", b"parent")?;
        let delete = DeleteBranchReq {
            branch_id: id.clone(),
        };
        let child = CreateBranchReq {
            parent_branch: Some(id.clone()),
            ..fork_req(&format!("child-{i}"))?
        };
        store.fence_snapshot_anchor(&stack, 2, phase)?;
        store.fenced_delete_branch(
            &DeleteBranchReq {
                branch_id: absent.branch_id,
            },
            &stack,
            2,
            phase,
        )?;
        store.create_branch(&child)?;
        let sibling = CreateBranchReq {
            parent_branch: Some(id.clone()),
            ..fork_req(&format!("sibling-{i}"))?
        };
        let start = Barrier::new(2);
        thread::scope(|threads| -> Result<()> {
            let cleanup = threads.spawn(|| {
                start.wait();
                primary.release_local(&delete, shard, Some(&stack), |store, hold| {
                    store.release_member(&delete, &stack, 2, phase, hold)
                })
            });
            start.wait();
            store.create_branch(&sibling)?;
            assert!(matches!(cleanup.join().unwrap(), Err(Error::Conflict(_))));
            Ok(())
        })?;
        shard.runtime().read_fence()?;
        cases.push((
            stack,
            phase,
            delete,
            [child.branch_id, sibling.branch_id],
            foreign.branch_id,
        ));
    }
    assert_eq!(cases.len(), 4);
    drop(primary);
    pair.restart(true)?;
    let promoted = router(pair.primary());
    for (shard, (stack, phase, delete, children, foreign)) in pair
        .primary()
        .microstore_router()
        .shards()
        .iter()
        .zip(cases)
    {
        let store = shard.branch_store();
        store.fence_snapshot_anchor(&stack, 3, phase)?;
        let other = DeleteBranchReq { branch_id: foreign };
        assert!(matches!(
            store.fenced_delete_branch(&other, &stack, 3, phase),
            Err(Error::Conflict(_))
        ));
        assert_eq!(
            store.open_view(&other.branch_id, None)?.get(b"owned")?,
            Some(b"foreign".to_vec())
        );
        store.delete_branch(&other)?;
        let release = || {
            promoted.release_local(&delete, shard, Some(&stack), |store, hold| {
                store.release_member(&delete, &stack, 3, phase, hold)
            })
        };
        for child in children {
            assert!(matches!(release(), Err(Error::Conflict(_))));
            assert_eq!(
                store.open_view(&child, None)?.get(b"owned")?,
                Some(b"parent".to_vec())
            );
            store.delete_branch(&DeleteBranchReq { branch_id: child })?;
        }
        release()?;
        store.release_snapshot_anchor(&stack, 3)?;
        shard.runtime().read_fence()?;
    }
    drop(promoted);
    for node in [pair.primary(), pair.follower()] {
        k4::assert_zero_residual_storage(
            node,
            &[
                contracts::branch_cow::pins::PREFIX,
                BRANCH_META_PREFIX,
                BRANCH_OVERLAY_PREFIX,
            ],
        )?;
        assert_no_member_state(node)?;
    }
    pair.shutdown()
}
