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
fn lost_row_delete_reply_before_and_after_publication() -> Result<()> {
    for applied in [false, true] {
        let mut pair = K4ReplicatedAgentPair::start("lost-row", 90)?;
        let (_, delete) = release_fixture(&pair)?;
        let id = delete.table_id;
        let old = row_refs(&pair, &delete)?;
        pair.restart(true)?;
        let rt = pair
            .primary()
            .table_router()
            .unwrap()
            .engine_for_table(id)?;
        let engine = table::engine::TableEngine::with_bridge(
            rt.engine().store().clone(),
            Arc::new(LostReply {
                runtime: rt.pool_runtime().clone(),
                applied,
            }),
            rt.engine().slab_port().clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        assert!(matches!(
            engine.delete_item(&delete),
            Err(model::Error::OutcomeUnknown(_))
        ));
        rt.pool_runtime().read_fence()?;
        drop((rt, engine));
        pair.restart(false)?;
        if !applied {
            assert_eq!(row_refs(&pair, &delete)?, old);
            for (_, ptr) in old {
                counts(&pair, ptr.content_id, 1, 1);
            }
            let router = pair.primary().table_router().unwrap();
            router.delete_item(&delete)?;
            router.engine_for_table(id)?.pool_runtime().read_fence()?;
        }
        assert_released(&pair, id)?;
        pair.shutdown()?;
    }
    Ok(())
}

#[test]
fn acquired_row_codec() {
    let ptr = ExtentPtr::zero(10);
    let items = vec![
        (Acquisition::table([1; 32], 7, ptr), ptr),
        (Acquisition::table([1; 32], 8, ptr), ptr),
    ];
    model::binary::contract::assert_codec_contract(&items, |items| row::encode(items), row::decode);
    model::binary::contract::assert_rejects_legacy_json(row::decode);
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
    rt.create_branch(&CreateBranchReq {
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
    rt.delete_branch(&DeleteBranchReq { branch_id })?;
    rt.branch_store().prune_history_through(None)?;
    rt.engine().prune_unpinned_branch_history()?;
    rt.pool_runtime().read_fence()?;
    drop(rt);
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

#[test]
fn process_loss_during_row_retirement() -> Result<()> {
    const CHILD: &str = "ROW_RETIREMENT_CRASH_ROOT";
    const EXIT: i32 = 74;
    if let Some(root) = std::env::var_os(CHILD) {
        let mut pair = K4ReplicatedAgentPair::start_in(root.as_ref(), "row-crash", 92, 1, false)?;
        let (_, delete) = release_fixture(&pair)?;
        pair.restart(true)?;
        if std::env::var_os("ROW_RETIREMENT_BEFORE").is_some() {
            let rt = pair
                .primary()
                .table_router()
                .unwrap()
                .engine_for_table(delete.table_id)?;
            let engine = table::engine::TableEngine::with_bridge(
                rt.engine().store().clone(),
                Arc::new(LostReply {
                    runtime: rt.pool_runtime().clone(),
                    applied: false,
                }),
                rt.engine().slab_port().clone(),
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            );
            assert!(matches!(
                engine.delete_item(&delete),
                Err(model::Error::OutcomeUnknown(_))
            ));
            std::process::exit(EXIT);
        }
        let rt = pair
            .follower()
            .table_router()
            .unwrap()
            .engine_for_table(delete.table_id)?;
        rt.pool_runtime().install_table_kv_project_observer(
            Arc::new(|ops| {
                if ops
                    .iter()
                    .any(|op| matches!(op,volume::KvOp::Put(k,_) if k.starts_with(row::RELEASE)))
                {
                    // The former owner has persisted the delete + obligation but
                    // cannot yet have projected the next (acknowledgement) entry.
                    std::process::exit(EXIT);
                }
            }),
            || {},
        );
        let router = pair.primary().table_router().unwrap();
        router.delete_item(&delete)?;
        router
            .engine_for_table(delete.table_id)?
            .pool_runtime()
            .read_fence()?;
        panic!("follower missed retirement");
    }
    for before in [true, false] {
        let root = tempfile::tempdir()?;
        let mut child = std::process::Command::new(std::env::current_exe()?);
        if before {
            child.env("ROW_RETIREMENT_BEFORE", "1");
        }
        let status = child
            .args([
                "--exact",
                "slab_acquisition::row_retirement::process_loss_during_row_retirement",
            ])
            .env(CHILD, root.path())
            .env("TMPDIR", root.path())
            .env("TMP", root.path())
            .env("TEMP", root.path())
            .status()?;
        assert_eq!(status.code(), Some(EXIT));
        let pair = K4ReplicatedAgentPair::start_in(root.path(), "row-crash", 92, 3, true)?;
        for shard in pair.primary().microstore_router().shards().iter() {
            shard.runtime().before_write(0)?;
            shard.runtime().read_fence()?;
        }
        if before {
            for node in [pair.primary(), pair.follower()] {
                replicated_pair::assert_zero_residual_kv(node, &[row::RELEASE])?;
                assert!(node.slab_fabric().cas_index().live_bytes() > 0);
            }
            let router = pair.primary().table_router().unwrap();
            let mut rows = Vec::new();
            for shard in pair.primary().microstore_router().shards().iter() {
                let snap = shard.snapshot()?;
                let page = snap.scan_prefix(contracts::table::TABLE_KEY_PREFIX, None, 128)?;
                for (k, v) in &page.entries {
                    if let Some(table_id) = table::engine::branch::parse_row_key_table_id(k) {
                        rows.push((
                            table_id,
                            table::keys::decode_row_key(table_id, k)?,
                            row::decode(v)?,
                        ));
                    }
                }
            }
            assert_eq!(rows.len(), 1);
            let (table_id, key, refs) = rows.pop().unwrap();
            for (_, ptr) in refs {
                counts(&pair, ptr.content_id, 1, 1);
            }
            router.delete_item(&DeleteItemReq {
                table_id,
                key,
                condition: None,
                return_values: ReturnValues::None,
            })?;
            router
                .engine_for_table(table_id)?
                .pool_runtime()
                .read_fence()?;
            assert_released(&pair, table_id)?;
        } else {
            for node in [pair.primary(), pair.follower()] {
                replicated_pair::assert_zero_residual_storage(node, &[row::RELEASE])?;
            }
        }
        pair.shutdown()?;
    }
    Ok(())
}

#[test]
fn offline_owner_applies_retirement_on_catchup() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("offline-row", 93)?;
    let (_, delete) = release_fixture(&pair)?;
    let id = delete.table_id;
    pair.restart(true)?;
    let owner = pair.follower_cfg.clone();
    let spare = tempfile::tempdir()?;
    pair.replace_follower(3, spare.path())?;
    let router = pair.primary().table_router().unwrap();
    router.delete_item(&delete)?;
    let rt = router.engine_for_table(id)?;
    rt.pool_runtime().read_fence()?;
    rt.pool_runtime()
        .checkpoint(rt.pool_runtime().checkpoint_batch_limit())?;
    drop((rt, router));
    assert_released(&pair, id)?;
    pair.primary_cfg.replication.as_mut().unwrap().peers[0].replica_id =
        owner.replication.as_ref().unwrap().replica_id;
    pair.follower_cfg = owner;
    pair.restart(false)?;
    pair.primary()
        .table_router()
        .unwrap()
        .engine_for_table(id)?
        .pool_runtime()
        .read_fence()?;
    assert_released(&pair, id)?;
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

fn assert_legacy_delete_rejected_at_prepare(
    pair: &K4ReplicatedAgentPair,
    delete: &DeleteItemReq,
    legacy: &[u8],
    original: &[(Acquisition, ExtentPtr)],
) -> Result<()> {
    use contracts::table::{
        AbortTransactReq, PartitionId, PrepareTransactReq, TransactId, TransactWriteAction,
        TransactWriteReq, decision::*, hash_transact_write_req,
    };
    use table::engine::codec::PreparedTxRecord;

    let node = pair.primary();
    let rt = node
        .table_router()
        .unwrap()
        .engine_for_table(delete.table_id)?;
    let client = node
        .peer_pool()
        .table_client(node.rpc_addr(), std::time::Duration::from_secs(3))?;
    let token = "legacy-delete";
    let id = DecisionId::table(TransactId::from_client_token(token));
    let participant = Participant {
        table: delete.table_id,
        partition: PartitionId(1),
        action: id.action(1, 0),
    };
    let request = TransactWriteReq {
        client_request_token: Some(token.into()),
        items: vec![
            TransactWriteAction::Delete {
                table_id: delete.table_id,
                key: delete.key.clone(),
                condition: None,
            }
            .into(),
        ],
    };
    let DecisionReply::Record(record) =
        client.decision(&DecisionRequest::Reserve(Reservation {
            id,
            digest: hash_transact_write_req(&request)?,
            attempt: 1,
            participants: vec![participant],
            groups: vec![],
            commit_before_ms: None,
        }))?
    else {
        panic!("expected a pending reservation");
    };
    assert_eq!(record.decision, None);
    let result = rt.engine().prepare_transact_item(&PrepareTransactReq {
        decision_id: record.reservation.id,
        tx_id: participant.action,
        partition_id: participant.partition,
        action: request.items[0].clone(),
    });
    assert!(
        matches!(&result, Err(model::Error::Conflict(reason))
        if reason == "unresolved legacy slab row acquisition"),
        "{result:?}"
    );

    rt.pool_runtime().read_fence()?;
    let key = table::keys::row_key(delete.table_id, &delete.key)?;
    let lock = PreparedTxRecord::global_lock_key(&key)?;
    let prepare = PreparedTxRecord::global_record_key(participant.action, participant.partition)?;
    for replica in [node, pair.follower()] {
        replicated_pair::assert_zero_residual_kv(replica, &[&lock, &prepare])?;
        let shard = replica
            .microstore_router()
            .shard_by_id(rt.pool_runtime().shard_id())
            .unwrap();
        assert_eq!(shard.snapshot()?.get(&key)?.as_deref(), Some(legacy));
    }
    for (_, ptr) in original {
        counts(pair, ptr.content_id, 1, 1);
    }
    let decision_id = record.reservation.id;
    client.decision(&DecisionRequest::Decide {
        reservation: record.reservation,
        revision: record.revision,
        outcome: Outcome::Abort,
        votes: vec![],
    })?;
    rt.engine().abort_transact(&AbortTransactReq {
        decision_id,
        table_id: participant.table,
        tx_id: participant.action,
        partition_id: participant.partition,
    })?;
    Ok(())
}

#[test]
fn mixed_publications_and_unproven_legacy_row() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("mixed-release", 94)?;
    let (mut put, delete) = release_fixture(&pair)?;
    let id = delete.table_id;
    let original = row_refs(&pair, &delete)?;
    pair.restart(true)?;
    let router = pair.primary().table_router().unwrap();
    let rt = router.engine_for_table(id)?;
    let lane = rt.pool_runtime();
    let key = table::keys::row_key(id, &delete.key)?;
    let owned = row::encode(&original)?;
    // A matching pointer and local acquisition marker are insufficient
    // evidence when the old row itself did not persist an identity.
    let mut legacy = vec![4, 0, 2];
    for (_, ptr) in &original {
        ptr.encode_into(&mut legacy)?;
    }
    let replace = |before: &[u8], after: &[u8]| -> Result<()> {
        assert!(lane.commit_table_kv_batch_conditional(
            id.get(),
            encode_tkv1_ops([Op::AssertEq(&key, before), Op::Put(&key, after)], 512)?.into()
        )?);
        lane.read_fence()
    };
    replace(&owned, &legacy)?;
    assert_legacy_delete_rejected_at_prepare(&pair, &delete, &legacy, &original)?;
    assert!(matches!(
        rt.engine().delete_item(&delete),
        Err(model::Error::Conflict(_))
    ));
    for (_, ptr) in &original {
        counts(&pair, ptr.content_id, 1, 1);
    }
    replace(&legacy, &owned)?;
    // A stale owner CAS must leave both the row and its reference untouched.
    let intent = row::release_key(original[0].0);
    let batch = encode_tkv1_ops(
        [
            Op::AssertAbsent(&key),
            Op::AssertEq(&key, &owned),
            Op::Delete(&key),
            Op::Put(&intent, &owned),
        ],
        512,
    )?;
    let mut group = lane.clone().table_acquisitions()?.unwrap();
    assert!(
        group
            .publish(id.get(), TableBatch::Owner(&batch), None, &[], &mut [])?
            .is_none()
    );
    drop(group);
    lane.read_fence()?;
    assert_eq!(row_refs(&pair, &delete)?, original);
    for (_, ptr) in &original {
        counts(&pair, ptr.content_id, 1, 1);
    }
    put.item.insert("sk".into(), AttributeValue::N("2".into()));
    router.put_item(&put)?;
    lane.read_fence()?;
    router.delete_table(id)?;
    lane.read_fence()?;
    drop((rt, router));
    pair.restart(false)?;
    assert_released(&pair, id)?;
    for node in [pair.primary(), pair.follower()] {
        replicated_pair::assert_zero_residual_kv(node, &[&table::keys::table_prefix(id)?])?;
    }
    pair.shutdown()
}
