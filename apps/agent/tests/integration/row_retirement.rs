use super::super::replicated_pair;
use super::*;
use contracts::{
    slab::acquisition::row,
    table::{DeleteItemReq, TableId},
};

fn release_fixture(pair: &K4ReplicatedAgentPair) -> Result<(PutItemReq, DeleteItemReq)> {
    let router = pair.primary().table_router().unwrap();
    let mut spec = replicated_pair::k4_table_spec("release_rows".into());
    spec.lsis.clear();
    let table_id = router.create_table(&spec)?.id;
    let put = PutItemReq {
        table_id,
        item: Item::from([
            ("pk".into(), AttributeValue::S("plan".into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("payload".into(), AttributeValue::B(vec![42; 310_000])),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    };
    let delete = DeleteItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String("plan".into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        condition: None,
        return_values: ReturnValues::None,
    };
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
