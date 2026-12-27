use super::super::replicated_pair;
use super::*;
use contracts::{
    slab::acquisition::row,
    table::{DeleteItemReq, TableId},
};

fn payload_put(table_id: TableId, pk: &str, fill: u8) -> PutItemReq {
    PutItemReq {
        table_id,
        item: Item::from([
            ("pk".into(), AttributeValue::S(pk.into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("payload".into(), AttributeValue::B(vec![fill; 310_000])),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    }
}

fn delete_of(table_id: TableId, pk: &str) -> DeleteItemReq {
    DeleteItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        condition: None,
        return_values: ReturnValues::None,
    }
}

fn release_fixture(pair: &K4ReplicatedAgentPair) -> Result<(PutItemReq, DeleteItemReq)> {
    let router = pair.primary().table_router().unwrap();
    let mut spec = replicated_pair::k4_table_spec("release_rows".into());
    spec.lsis.clear();
    let table_id = router.create_table(&spec)?.id;
    let put = payload_put(table_id, "plan", 42);
    let delete = delete_of(table_id, "plan");
    router.put_item(&put)?;
    router
        .engine_for_table(table_id)?
        .pool_runtime()
        .read_fence()?;
    Ok((put, delete))
}

fn row_refs(
    pair: &K4ReplicatedAgentPair,
    req: &DeleteItemReq,
) -> Result<Vec<(Acquisition, ExtentPtr)>> {
    let rt = pair
        .primary()
        .table_router()
        .unwrap()
        .engine_for_table(req.table_id)?;
    let key = table::keys::row_key(req.table_id, &req.key)?;
    let raw = rt.engine().store().snapshot()?.get(&key)?.unwrap();
    row::decode(&raw)
}

fn assert_released(pair: &K4ReplicatedAgentPair, id: TableId) -> Result<()> {
    for node in [pair.primary(), pair.follower()] {
        replicated_pair::assert_zero_residual_storage(
            node,
            &[&table::keys::row_prefix(id)?, row::RELEASE],
        )?;
    }
    Ok(())
}

#[test]
fn delete_while_slab_owner_is_follower() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("row-release", 89)?;
    let (put, delete) = release_fixture(&pair)?;
    let old = row_refs(&pair, &delete)?;
    assert_eq!(old.len(), 2);
    assert_ne!(old[0].0.token(), old[1].0.token());
    let id = delete.table_id;
    for node in [pair.primary(), pair.follower()] {
        for &(_, ptr) in &old {
            node.slab_fabric().pin(&ptr)?;
        }
    }
    pair.restart(true)?;
    let router = pair.primary().table_router().unwrap();
    // An identical replacement gets independent references.
    router.put_item(&put)?;
    let rt = router.engine_for_table(id)?;
    rt.pool_runtime().read_fence()?;
    let next = row_refs(&pair, &delete)?;
    for ((first, ptr), (second, new)) in old.iter().zip(&next) {
        assert_eq!(ptr, new);
        assert_ne!(first.token(), second.token());
        counts(&pair, ptr.content_id, 2, 2);
    }
    router.delete_item(&delete)?;
    rt.pool_runtime().read_fence()?;
    drop((rt, router));
    pair.restart(false)?;
    for node in [pair.primary(), pair.follower()] {
        let fabric = node.slab_fabric();
        let mut missing = next.clone();
        missing[0].0.operation[31] ^= 1;
        assert!(
            fabric
                .release_acquisition(row::release(missing[0].0, missing[0].1))
                .is_err()
        );
        for items in [&old, &next, &next] {
            for &(id, ptr) in items {
                assert_eq!(
                    fabric.release_acquisition(row::release(id, ptr))?,
                    PinSettlement::AlreadyReleased
                );
            }
        }
        for &(_, ptr) in &old {
            assert_eq!(fabric.cas_index().refcount_of(ptr.content_id), Some(1));
            fabric.release(&ptr)?;
        }
    }
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

#[test]
fn pinned_row_retires_only_after_history_pruning() -> Result<()> {
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq};
    let mut pair = K4ReplicatedAgentPair::start("pinned-row", 91)?;
    let (_, delete) = release_fixture(&pair)?;
    let id = delete.table_id;
    let old = row_refs(&pair, &delete)?;
    let rt = pair
        .primary()
        .table_router()
        .unwrap()
        .engine_for_table(id)?;
    let branch_id = BranchId::parse("retain-row")?;
    rt.branch_store().create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Table("release_rows".into()),
        as_of: None,
        owner: None,
    })?;
    rt.pool_runtime().read_fence()?;
    drop(rt);
    pair.restart(true)?;
    let rt = pair
        .primary()
        .table_router()
        .unwrap()
        .engine_for_table(id)?;
    rt.engine().delete_item(&delete)?;
    rt.engine().prune_unpinned_branch_history()?;
    rt.pool_runtime().read_fence()?;
    for &(_, ptr) in &old {
        counts(&pair, ptr.content_id, 1, 1);
    }
    rt.branch_store()
        .delete_branch(&DeleteBranchReq { branch_id })?;
    rt.branch_store().prune_history_through(None)?;
    rt.engine().prune_unpinned_branch_history()?;
    rt.pool_runtime().read_fence()?;
    drop(rt);
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

#[test]
fn replaced_aborted_and_imported_rows_settle_once() -> Result<()> {
    use contracts::{
        slab::acquisition::TableBatch,
        storage::{KvBatchOp as Op, KvDurabilityPort, encode_tkv1_ops},
        table::{TransactWriteAction, TransactWriteReq},
    };
    use transport::TableSplitPort;
    let mut pair = K4ReplicatedAgentPair::start("row-counts", 93)?;
    let (_, plan) = release_fixture(&pair)?;
    let (id, other) = (plan.table_id, delete_of(plan.table_id, "other"));
    let old = row_refs(&pair, &plan)?;

    // A repeated request replaces the row once.
    let router = pair.primary().table_router().unwrap();
    let request = TransactWriteReq {
        client_request_token: Some("replace".into()),
        items: vec![std::sync::Arc::new(TransactWriteAction::Put {
            table_id: id,
            item: payload_put(id, "plan", 43).item,
            condition: None,
        })],
    };
    router.transact_write(&request)?;
    router.transact_write(&request)?;
    let rt = router.engine_for_table(id)?;
    rt.pool_runtime().read_fence()?;
    for (_, ptr) in &old {
        counts(&pair, ptr.content_id, 0, 0);
    }
    for (_, ptr) in row_refs(&pair, &plan)? {
        counts(&pair, ptr.content_id, 1, 1);
    }

    // Staged references that never commit: a lost condition and an abandoned writer.
    let lost = [vec![44; 4096], vec![46; 4096]];
    let row = table::keys::row_key(id, &plan.key)?;
    let ops = encode_tkv1_ops([Op::AssertAbsent(&row), Op::Put(&row, b"lost")], 64)?;
    for (raw, publish) in lost.iter().zip([true, false]) {
        let mut staged = rt.pool_runtime().clone().table_acquisitions()?.unwrap();
        staged.put(raw)?;
        if publish {
            let outcome = staged.publish(id.0, TableBatch::Owner(&ops), None, &[], &mut []);
            assert_eq!(outcome?, None);
        }
    }
    // Opening the next group resolves the earlier one; the last stays held.
    for (raw, held) in lost.iter().zip([0, 1]) {
        counts(&pair, ContentId::from_bytes(raw), held, held);
    }
    drop((rt, router));
    pair.restart(true)?;
    let router = pair.primary().table_router().unwrap();
    router.put_item(&payload_put(id, "other", 45))?;
    router.engine_for_table(id)?.pool_runtime().read_fence()?;
    for raw in &lost {
        counts(&pair, ContentId::from_bytes(raw), 0, 0);
    }

    // One import adopts a reference group for every row, and its replay adds none.
    let snapshot = router.export_range_snapshot(id, &[], None)?;
    for _ in 0..2 {
        assert_eq!(router.import_range_snapshot(&snapshot, 7)?, 2);
    }
    router.engine_for_table(id)?.pool_runtime().read_fence()?;
    let (first, second) = (row_refs(&pair, &plan)?, row_refs(&pair, &other)?);
    assert_ne!(first[0].0.operation, second[0].0.operation);
    for (_, ptr) in first.iter().chain(&second) {
        counts(&pair, ptr.content_id, 1, 1);
    }
    drop(router);
    pair.restart(false)?;
    let router = pair.primary().table_router().unwrap();
    router.delete_item(&plan)?;
    router.delete_item(&other)?;
    router.engine_for_table(id)?.pool_runtime().read_fence()?;
    for (_, ptr) in first.iter().chain(&second) {
        counts(&pair, ptr.content_id, 0, 0);
    }
    drop(router);
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

#[test]
fn single_agent_row_bytes_follow_the_row() -> Result<()> {
    let mut agent = super::super::k4_harness::K4AgentNode::start("row-single")?;
    let live = |node: &gamja_agent::AgentNode| node.slab_fabric().cas_index().live_bytes();
    let router = agent.node().table_router().unwrap();
    let mut spec = replicated_pair::k4_table_spec("release_rows".into());
    spec.lsis.clear();
    let id = router.create_table(&spec)?.id;
    router.put_item(&payload_put(id, "plan", 42))?;
    let one_row = live(agent.node());
    assert!(one_row > 0);
    for fill in [42, 43] {
        router.put_item(&payload_put(id, "plan", fill))?;
        assert_eq!(live(agent.node()), one_row);
    }
    drop(router);
    agent.restart()?;
    assert_eq!(live(agent.node()), one_row);
    let router = agent.node().table_router().unwrap();
    router.delete_item(&delete_of(id, "plan"))?;
    assert_eq!(live(agent.node()), 0);
    drop(router);
    agent.restart()?;
    assert_eq!(live(agent.node()), 0);
    agent.shutdown()
}
