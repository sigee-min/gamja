use super::*;
use crate::{
    test_support::{get, put, simple_schema, temp_engine, tkey},
    workers::TtlReaper,
};
use contracts::table::{
    AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, ConditionExpr, DeleteItemReq,
    Item, KeyScalar, PutItemReq, ReturnValues, TableKey, TablePort, TransactWriteAction, TtlSpec,
    UpdateExpr, UpdateItemReq, hash_transact_write_req,
};
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

fn sample_req(token: Option<&str>, count_val: &str, reverse_insert: bool) -> TransactWriteReq {
    let mut item = Item::new();
    if reverse_insert {
        item.insert("count".into(), AttributeValue::N(count_val.into()));
        item.insert("pk".into(), AttributeValue::S("user-1".into()));
    } else {
        item.insert("pk".into(), AttributeValue::S("user-1".into()));
        item.insert("count".into(), AttributeValue::N(count_val.into()));
    }
    let mut cond_vals = BTreeMap::new();
    cond_vals.insert(":min".into(), AttributeValue::N("0".into()));
    TransactWriteReq {
        client_request_token: token.map(str::to_owned),
        items: vec![
            TransactWriteAction::Put {
                table_id: TableId(7),
                item,
                condition: Some(ConditionExpr {
                    expression: "count >= :min".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: cond_vals,
                }),
            }
            .into(),
            TransactWriteAction::Delete {
                table_id: TableId(7),
                key: TableKey {
                    pk: KeyScalar::String("user-2".into()),
                    sk: None,
                },
                condition: None,
            }
            .into(),
        ],
    }
}

fn clocked_engine(
    filename: &str,
    initial_ms: u64,
    ttl_ms: u64,
) -> Result<(tempfile::TempDir, Arc<AtomicU64>, TableEngine)> {
    let (dir, _store, base) = temp_engine(filename)?;
    let clock = Arc::new(AtomicU64::new(initial_ms));
    let clock_ref = Arc::clone(&clock);
    let engine = base
        .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)))
        .with_2pc_lock_ttl_ms(ttl_ms);
    Ok((dir, clock, engine))
}

fn row(pk: &str, val: &str) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("val".into(), AttributeValue::S(val.into())),
    ])
}

fn set_val_update(val: &str) -> UpdateExpr {
    UpdateExpr {
        expression: "SET val = :v".into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(":v".into(), AttributeValue::S(val.into()))]),
    }
}

fn assert_conflict(res: Result<impl std::fmt::Debug>, expected: TableConflict) {
    match res {
        Err(err) => assert_eq!(
            TableConflict::of(&err),
            Some(expected),
            "expected {expected:?}, got {err:?}"
        ),
        Ok(ok) => panic!("expected Err({expected:?}), got Ok({ok:?})"),
    }
}

#[test]
fn canonical_binary_2pc_request_hash_is_deterministic_and_sensitive() -> Result<()> {
    let req_a = sample_req(Some("tok-1"), "42", false);
    let req_b = sample_req(Some("tok-1"), "42", true);
    let h_a = hash_transact_write_req(&req_a)?;
    let h_b = hash_transact_write_req(&req_b)?;
    assert_eq!(h_a, h_b);

    // Distinct payload, token, or action order must yield a distinct canonical digest.
    let diff_payload = sample_req(Some("tok-1"), "43", false);
    let diff_token = sample_req(Some("tok-2"), "42", false);
    let no_token = sample_req(None, "42", false);
    let mut reordered = sample_req(Some("tok-1"), "42", false);
    reordered.items.reverse();
    assert_ne!(h_a, hash_transact_write_req(&diff_payload)?);
    assert_ne!(h_a, hash_transact_write_req(&diff_token)?);
    assert_ne!(h_a, hash_transact_write_req(&no_token)?);
    assert_ne!(h_a, hash_transact_write_req(&reordered)?);
    Ok(())
}

#[test]
fn prepared_tx_record_and_lock_holder_codec_contracts() -> Result<()> {
    let rec_with_hash = PreparedTxRecord {
        decision_id: contracts::table::decision::DecisionId::table(TransactId([0x42; 16])),
        tx_id: TransactId([0x42; 16]),
        partition_id: PartitionId(7),
        table_id: TableId(99),
        row_key: b"\x82tbl/row-key".to_vec(),
        lock_key: b"\x82tbl/lock-key".to_vec(),
        action: TransactWriteAction::Delete {
            table_id: TableId(99),
            key: tkey("user-1", None),
            condition: None,
        }
        .into(),
        schema_version: 1,
        incarnation: 42,
        max_item_bytes: contracts::table::MAX_ITEM_BYTES,
        update_image: None,
        expected_old_hash: Some([0xCD; 32]),
        expires_at_ms: 1_700_000_030_000,
    };
    model::binary::assert_sealed_codec_contract(
        &rec_with_hash,
        model::binary::Magic::TableLockRecord,
        PreparedTxRecord::encode,
        PreparedTxRecord::decode,
    );

    let rec_without_hash = PreparedTxRecord {
        expected_old_hash: None,
        expires_at_ms: 42_000,
        ..rec_with_hash
    };
    model::binary::assert_sealed_codec_contract(
        &rec_without_hash,
        model::binary::Magic::TableLockRecord,
        PreparedTxRecord::encode,
        PreparedTxRecord::decode,
    );

    let holder_bytes = encode_lock_holder(TransactId([0x11; 16]), PartitionId(5));
    assert_eq!(
        decode_lock_holder(&holder_bytes)?,
        (TransactId([0x11; 16]), PartitionId(5))
    );
    assert!(matches!(
        decode_lock_holder(&holder_bytes[..16]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        decode_lock_holder(&[0u8; 24]),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn active_2pc_lock_blocks_all_row_write_paths_and_preserves_atomicity() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-isolation.img", 10_000, 5_000)?;
    let tid = TableId(11);
    let mut schema = simple_schema(tid, "accounts", "pk", false);
    schema.ttl = Some(TtlSpec {
        attr_name: "ttl_secs".into(),
        enabled: true,
    });
    engine.create_table(&schema)?;

    // Seed k1 (with already-expired TTL to also test TtlReaper fencing) and k3 (unlocked sibling).
    let mut k1_item = row("k1", "v0");
    k1_item.insert("ttl_secs".into(), AttributeValue::N("1".into()));
    put(&engine, tid, k1_item)?;
    put(&engine, tid, row("k3", "unlocked"))?;

    let tx1 = TransactId([1; 16]);
    let tx2 = TransactId([2; 16]);
    let tx_new = TransactId([3; 16]);
    let pid = PartitionId(1);

    let decisions = std::sync::Arc::new(contracts::table::decision::TestDecisions::default());
    engine.attach_decisions(decisions.clone())?;
    for id in [tx1, tx2, tx_new] {
        decisions.reserve(id, tid, pid);
    }
    // Prepare Update on k1 and Put on not-yet-existing k2.
    assert!(
        engine
            .prepare_transact_item(&PrepareTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(tx1),
                tx_id: tx1,
                partition_id: pid,
                action: TransactWriteAction::Update {
                    table_id: tid,
                    key: tkey("k1", None),
                    update: set_val_update("committed-v1"),
                    condition: None,
                }
                .into(),
            })?
            .prepared
    );
    assert!(
        engine
            .prepare_transact_item(&PrepareTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(tx_new),
                tx_id: tx_new,
                partition_id: pid,
                action: TransactWriteAction::Put {
                    table_id: tid,
                    item: row("k2", "prepared-new"),
                    condition: None,
                }
                .into(),
            })?
            .prepared
    );

    // Advance to the last millisecond before lease expiration: all writes must still fail closed.
    clock.store(14_999, Ordering::SeqCst);

    // 1. Single-item PutItem, UpdateItem, DeleteItem on locked k1.
    assert_conflict(
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: row("k1", "rogue-put"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );
    assert_conflict(
        engine.update_item(&UpdateItemReq {
            table_id: tid,
            key: tkey("k1", None),
            update: set_val_update("rogue-update"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );
    assert_conflict(
        engine.delete_item(&DeleteItemReq {
            table_id: tid,
            key: tkey("k1", None),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );

    // 2. PutItem / DeleteItem on not-yet-existing locked k2.
    assert_conflict(
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: row("k2", "rogue-k2"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );
    assert_conflict(
        engine.delete_item(&DeleteItemReq {
            table_id: tid,
            key: tkey("k2", None),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );

    // 3. Single-node TransactWriteItems targeting k3 (unlocked) + k1 (locked) must fail atomically.
    assert_conflict(
        engine.transact_write(&TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::Put {
                    table_id: tid,
                    item: row("k3", "should-rollback"),
                    condition: None,
                }
                .into(),
                TransactWriteAction::Update {
                    table_id: tid,
                    key: tkey("k1", None),
                    update: set_val_update("rogue-tx"),
                    condition: None,
                }
                .into(),
            ],
        }),
        TableConflict::ItemLocked,
    );
    assert_eq!(
        get(&engine, tid, tkey("k3", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("unlocked".into()))
    );

    // 4. BatchWriteItem targeting k3 + k1 must fail atomically without mutating k3.
    assert_conflict(
        engine.batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![
                    BatchWriteOp::Put(row("k3", "batch-rollback")),
                    BatchWriteOp::Delete(tkey("k1", None)),
                ],
            }],
        }),
        TableConflict::ItemLocked,
    );
    assert_eq!(
        get(&engine, tid, tkey("k3", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("unlocked".into()))
    );

    // 5. Competing 2PC Prepare on k1 must fail with ItemLocked.
    assert_conflict(
        engine.prepare_transact_item(&PrepareTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx2),
            tx_id: tx2,
            partition_id: pid,
            action: TransactWriteAction::Delete {
                table_id: tid,
                key: tkey("k1", None),
                condition: None,
            }
            .into(),
        }),
        TableConflict::ItemLocked,
    );

    // 6. Background TTL reaper must not delete an actively 2PC-locked item.
    assert_eq!(TtlReaper::new(&engine).reap_expired_once(tid, 100, 10)?, 0);
    assert!(get(&engine, tid, tkey("k1", None), true)?.is_some());

    // 7. Committing tx1 and tx_new before lease expiry succeeds cleanly and releases locks.
    decisions.finish(tx1, contracts::table::decision::Outcome::Commit);
    engine.commit_transact(&CommitTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx1),
        table_id: tid,
        tx_id: tx1,
        partition_id: pid,
    })?;
    decisions.finish(tx_new, contracts::table::decision::Outcome::Commit);
    engine.commit_transact(&CommitTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_new),
        table_id: tid,
        tx_id: tx_new,
        partition_id: pid,
    })?;
    assert_eq!(
        get(&engine, tid, tkey("k1", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("committed-v1".into()))
    );
    assert_eq!(
        get(&engine, tid, tkey("k2", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("prepared-new".into()))
    );

    // Regular write succeeds immediately once committed.
    put(&engine, tid, row("k1", "post-commit"))?;
    assert_eq!(
        get(&engine, tid, tkey("k1", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("post-commit".into()))
    );
    Ok(())
}

#[test]
fn coordinator_crash_after_prepare_reclaims_expired_lock_and_fences_late_commit() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-crash-reclaim.img", 20_000, 5_000)?;
    let tid = TableId(21);
    engine.create_table(&simple_schema(tid, "orders", "pk", false))?;
    put(&engine, tid, row("r-put", "init"))?;
    put(&engine, tid, row("r-prep", "init"))?;
    put(&engine, tid, row("r-tx", "init"))?;

    let tx_put = TransactId([0x10; 16]);
    let tx_prep_old = TransactId([0x20; 16]);
    let tx_prep_new = TransactId([0x21; 16]);
    let tx_single = TransactId([0x30; 16]);
    let pid = PartitionId(4);

    let decisions = std::sync::Arc::new(contracts::table::decision::TestDecisions::default());
    engine.attach_decisions(decisions.clone())?;
    for id in [tx_put, tx_prep_old, tx_prep_new, tx_single] {
        decisions.reserve(id, tid, pid);
    }
    // Simulate coordinator preparing 3 rows at t=20_000 (expires_at_ms=25_000) and then crashing.
    for (tx_id, pk) in [
        (tx_put, "r-put"),
        (tx_prep_old, "r-prep"),
        (tx_single, "r-tx"),
    ] {
        engine.prepare_transact_item(&PrepareTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx_id),
            tx_id,
            partition_id: pid,
            action: TransactWriteAction::Update {
                table_id: tid,
                key: tkey(pk, None),
                update: set_val_update("crashed-tx"),
                condition: None,
            }
            .into(),
        })?;
    }

    // Still locked before expiry.
    clock.store(24_999, Ordering::SeqCst);
    assert_conflict(
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: row("r-put", "recovered-put"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );

    // Advance clock to exact expiration boundary (now_ms >= expires_at_ms).
    clock.store(25_000, Ordering::SeqCst);

    // The lock remains a fence until authoritative resolution.
    assert_conflict(
        put(&engine, tid, row("r-put", "blocked")),
        TableConflict::ItemLocked,
    );
    assert_eq!(engine.sweep_expired_2pc_state_once(16)?, 2);
    put(&engine, tid, row("r-put", "recovered-put"))?;
    assert_eq!(
        get(&engine, tid, tkey("r-put", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("recovered-put".into()))
    );

    // 2. New 2PC Prepare succeeds after recovery.
    engine.prepare_transact_item(&PrepareTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_prep_new),
        tx_id: tx_prep_new,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("r-prep", None),
            update: set_val_update("winner-tx2"),
            condition: None,
        }
        .into(),
    })?;
    decisions.finish(tx_prep_new, contracts::table::decision::Outcome::Commit);
    engine.commit_transact(&CommitTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_prep_new),
        table_id: tid,
        tx_id: tx_prep_new,
        partition_id: pid,
    })?;
    assert_eq!(
        get(&engine, tid, tkey("r-prep", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("winner-tx2".into()))
    );

    // 3. Single-node TransactWriteItems succeeds after recovery.
    engine.transact_write(&TransactWriteReq {
        client_request_token: None,
        items: vec![
            TransactWriteAction::Delete {
                table_id: tid,
                key: tkey("r-tx", None),
                condition: None,
            }
            .into(),
        ],
    })?;
    assert!(get(&engine, tid, tkey("r-tx", None), true)?.is_none());

    // 4. Late Commits and retried Prepares from the crashed coordinator fail closed with TransactionAborted.
    for (tx_id, pk) in [
        (tx_put, "r-put"),
        (tx_prep_old, "r-prep"),
        (tx_single, "r-tx"),
    ] {
        assert_conflict(
            engine.commit_transact(&CommitTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(tx_id),
                table_id: tid,
                tx_id,
                partition_id: pid,
            }),
            TableConflict::TransactionAborted,
        );
        assert_conflict(
            engine.prepare_transact_item(&PrepareTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(tx_id),
                tx_id,
                partition_id: pid,
                action: TransactWriteAction::Update {
                    table_id: tid,
                    key: tkey(pk, None),
                    update: set_val_update("crashed-tx"),
                    condition: None,
                }
                .into(),
            }),
            TableConflict::TransactionAborted,
        );
        // Late Abort remains idempotent Ok(()).
        engine.abort_transact(&AbortTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx_id),
            table_id: tid,
            tx_id,
            partition_id: pid,
        })?;
    }

    // Reclaimed values remain intact after late commit attempts.
    assert_eq!(
        get(&engine, tid, tkey("r-put", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("recovered-put".into()))
    );
    assert_eq!(
        get(&engine, tid, tkey("r-prep", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("winner-tx2".into()))
    );
    Ok(())
}

#[test]
fn expired_commit_and_retried_prepare_fail_closed_and_durably_clean_up() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-expired-commit.img", 50_000, 1_000)?;
    let tid = TableId(31);
    engine.create_table(&simple_schema(tid, "ledger", "pk", false))?;
    put(&engine, tid, row("acct-1", "before"))?;
    put(&engine, tid, row("acct-2", "before"))?;

    let tx_commit = TransactId([0xA1; 16]);
    let tx_reprep = TransactId([0xA2; 16]);
    let pid = PartitionId(2);

    let decisions = std::sync::Arc::new(contracts::table::decision::TestDecisions::default());
    engine.attach_decisions(decisions.clone())?;
    for id in [tx_commit, tx_reprep] {
        decisions.reserve(id, tid, pid);
    }
    let act1 = TransactWriteAction::Update {
        table_id: tid,
        key: tkey("acct-1", None),
        update: set_val_update("late-commit"),
        condition: None,
    };
    let act2 = Arc::new(TransactWriteAction::Update {
        table_id: tid,
        key: tkey("acct-2", None),
        update: set_val_update("late-reprep"),
        condition: None,
    });
    engine.prepare_transact_item(&PrepareTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_commit),
        tx_id: tx_commit,
        partition_id: pid,
        action: act1.into(),
    })?;
    engine.prepare_transact_item(&PrepareTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_reprep),
        tx_id: tx_reprep,
        partition_id: pid,
        action: act2.clone(),
    })?;

    // Advance past TTL with NO intervening writes on either row.
    clock.store(51_000, Ordering::SeqCst);

    // Direct late Commit must fail closed with TransactionAborted and durably persist 2pc_done=[0, ts].
    assert_conflict(
        engine.commit_transact(&CommitTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx_commit),
            table_id: tid,
            tx_id: tx_commit,
            partition_id: pid,
        }),
        TableConflict::TransactionAborted,
    );
    // Retried Prepare after TTL expiry must also fail closed and durably persist 2pc_done=[0, ts].
    assert_conflict(
        engine.prepare_transact_item(&PrepareTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx_reprep),
            tx_id: tx_reprep,
            partition_id: pid,
            action: act2,
        }),
        TableConflict::TransactionAborted,
    );

    // Even if clock skews backward afterwards, both transactions remain aborted and locks are gone.
    clock.store(50_500, Ordering::SeqCst);
    assert_conflict(
        engine.commit_transact(&CommitTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx_commit),
            table_id: tid,
            tx_id: tx_commit,
            partition_id: pid,
        }),
        TableConflict::TransactionAborted,
    );
    assert_conflict(
        engine.commit_transact(&CommitTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx_reprep),
            table_id: tid,
            tx_id: tx_reprep,
            partition_id: pid,
        }),
        TableConflict::TransactionAborted,
    );
    put(&engine, tid, row("acct-1", "after-cleanup"))?;
    put(&engine, tid, row("acct-2", "after-cleanup"))?;
    assert_eq!(
        get(&engine, tid, tkey("acct-1", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("after-cleanup".into()))
    );
    assert_eq!(
        get(&engine, tid, tkey("acct-2", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("after-cleanup".into()))
    );
    Ok(())
}

#[test]
fn sweep_expired_2pc_locks_reclaims_stale_locks_and_preserves_active_and_committed() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-sweep.img", 10_000, 2_000)?;
    let tid = TableId(41);
    engine.create_table(&simple_schema(tid, "sweep_tbl", "pk", false))?;
    put(&engine, tid, row("k-expired", "v0"))?;
    put(&engine, tid, row("k-active", "v0"))?;
    put(&engine, tid, row("k-committed", "v0"))?;

    let pid = PartitionId(1);
    let tx_exp = TransactId([0xB1; 16]);
    let tx_act = TransactId([0xB2; 16]);
    let tx_com = TransactId([0xB3; 16]);

    let decisions = std::sync::Arc::new(contracts::table::decision::TestDecisions::default());
    engine.attach_decisions(decisions.clone())?;
    for id in [tx_exp, tx_act, tx_com] {
        decisions.reserve(id, tid, pid);
    }
    // Prepare k-expired and k-committed at t=10_000 (expires_at=12_000); commit k-committed.
    engine.prepare_transact_item(&PrepareTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_exp),
        tx_id: tx_exp,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-expired", None),
            update: set_val_update("stale"),
            condition: None,
        }
        .into(),
    })?;
    engine.prepare_transact_item(&PrepareTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_com),
        tx_id: tx_com,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-committed", None),
            update: set_val_update("committed"),
            condition: None,
        }
        .into(),
    })?;
    decisions.finish(tx_com, contracts::table::decision::Outcome::Commit);
    engine.commit_transact(&CommitTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_com),
        table_id: tid,
        tx_id: tx_com,
        partition_id: pid,
    })?;

    // Advance to t=11_500 and prepare k-active (expires_at=13_500).
    clock.store(11_500, Ordering::SeqCst);
    engine.prepare_transact_item(&PrepareTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_act),
        tx_id: tx_act,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-active", None),
            update: set_val_update("active-commit"),
            condition: None,
        }
        .into(),
    })?;

    // At t=12_000, only tx_exp is expired; sweep reclaims tx_exp and leaves tx_act + tx_com intact.
    clock.store(12_000, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(16)?, 1);

    // k-expired is now unlocked for writes, and late commit of tx_exp fails closed.
    assert_conflict(
        engine.commit_transact(&CommitTransactReq {
            decision_id: contracts::table::decision::DecisionId::table(tx_exp),
            table_id: tid,
            tx_id: tx_exp,
            partition_id: pid,
        }),
        TableConflict::TransactionAborted,
    );
    put(&engine, tid, row("k-expired", "unblocked"))?;
    assert_eq!(
        get(&engine, tid, tkey("k-expired", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("unblocked".into()))
    );

    // k-active is still locked and commits cleanly without PreparedItemChanged.
    assert_conflict(
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: row("k-active", "blocked"),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableConflict::ItemLocked,
    );
    decisions.finish(tx_act, contracts::table::decision::Outcome::Commit);
    engine.commit_transact(&CommitTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_act),
        table_id: tid,
        tx_id: tx_act,
        partition_id: pid,
    })?;
    assert_eq!(
        get(&engine, tid, tkey("k-active", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("active-commit".into()))
    );
    assert_eq!(
        get(&engine, tid, tkey("k-committed", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("committed".into()))
    );
    Ok(())
}

fn count_global_prefix(engine: &TableEngine, suffix: &[u8]) -> Result<usize> {
    let prefix = keys::global_meta_key(suffix)?;
    let snap = engine.store().snapshot()?;
    let mut count = 0usize;
    crate::engine::store_io::scan_snapshot_prefix(&snap, &prefix, None, true, |_, _| {
        count += 1;
        Ok(true)
    })?;
    Ok(count)
}

#[test]
fn client_request_token_enforces_ten_minute_window_and_allows_reuse_after_expiry() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-token-window.img", 1_000_000, 5_000)?;
    let tid = TableId(51);
    engine.create_table(&simple_schema(tid, "token_tbl", "pk", false))?;

    let req1 = TransactWriteReq {
        client_request_token: Some("tok-10m".into()),
        items: vec![
            TransactWriteAction::Put {
                table_id: tid,
                item: row("k1", "v1"),
                condition: None,
            }
            .into(),
        ],
    };
    let req2_diff = TransactWriteReq {
        client_request_token: Some("tok-10m".into()),
        items: vec![
            TransactWriteAction::Put {
                table_id: tid,
                item: row("k1", "v2"),
                condition: None,
            }
            .into(),
        ],
    };

    let first = engine.transact_write(&req1)?;
    assert_eq!(first.committed_at_ms, 1_000_000);

    // At 9m59.999s (within 600_000 ms window): same payload is idempotent; different payload fails closed.
    clock.store(1_000_000 + TX_TOKEN_TTL_MS - 1, Ordering::SeqCst);
    let replay = engine.transact_write(&req1)?;
    assert_eq!(replay.committed_at_ms, 1_000_000);
    assert_conflict(
        engine.transact_write(&req2_diff),
        TableConflict::ClientRequestTokenReused,
    );

    // At exact 10m boundary (600_000 ms elapsed): token may be cleanly reused with a new payload,
    // retiring its old GC key so zero orphaned 2pc_gc/ entries remain.
    clock.store(1_000_000 + TX_TOKEN_TTL_MS, Ordering::SeqCst);
    let reused = engine.transact_write(&req2_diff)?;
    assert_eq!(reused.committed_at_ms, 1_000_000 + TX_TOKEN_TTL_MS);
    assert_eq!(
        get(&engine, tid, tkey("k1", None), true)?
            .unwrap()
            .get("val"),
        Some(&AttributeValue::S("v2".into()))
    );
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 1);

    // Advance past the second token's 10m window and sweep: exact 0 residual.
    clock.store(1_000_000 + TX_TOKEN_TTL_MS * 2, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(16)?, 1);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 0);
    Ok(())
}

#[test]
fn sweep_expired_2pc_state_achieves_exact_zero_residual_across_all_2pc_namespaces() -> Result<()> {
    let (_dir, clock, engine) = clocked_engine("2pc-zero-residual.img", 100_000, 5_000)?;
    let tid = TableId(61);
    engine.create_table(&simple_schema(tid, "residual_tbl", "pk", false))?;
    put(&engine, tid, row("k-crashed", "init"))?;
    put(&engine, tid, row("k-committed", "init"))?;
    put(&engine, tid, row("k-aborted", "init"))?;

    let pid = PartitionId(1);
    let tx_crashed = TransactId([0xD1; 16]);
    let tx_committed = TransactId([0xD2; 16]);
    let tx_aborted = TransactId([0xD3; 16]);

    let decisions = std::sync::Arc::new(contracts::table::decision::TestDecisions::default());
    engine.attach_decisions(decisions.clone())?;
    for id in [tx_crashed, tx_committed, tx_aborted] {
        decisions.reserve(id, tid, pid);
    }
    // 1. Crashed prepare (expires at 105_000).
    engine.prepare_transact_item(&PrepareTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_crashed),
        tx_id: tx_crashed,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-crashed", None),
            update: set_val_update("never-committed"),
            condition: None,
        }
        .into(),
    })?;
    // 2. Committed 2PC transaction (decided at 100_000, done expires at 700_000).
    engine.prepare_transact_item(&PrepareTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_committed),
        tx_id: tx_committed,
        partition_id: pid,
        action: TransactWriteAction::Update {
            table_id: tid,
            key: tkey("k-committed", None),
            update: set_val_update("done-committed"),
            condition: None,
        }
        .into(),
    })?;
    decisions.finish(tx_committed, contracts::table::decision::Outcome::Commit);
    engine.commit_transact(&CommitTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_committed),
        table_id: tid,
        tx_id: tx_committed,
        partition_id: pid,
    })?;
    // 3. Explicitly aborted 2PC transaction (decided at 100_000, done expires at 700_000).
    decisions.finish(tx_aborted, contracts::table::decision::Outcome::Abort);
    engine.abort_transact(&AbortTransactReq {
        decision_id: contracts::table::decision::DecisionId::table(tx_aborted),
        table_id: tid,
        tx_id: tx_aborted,
        partition_id: pid,
    })?;
    // 4. Single-node transactional write with token (expires at 700_000).
    engine.transact_write(&TransactWriteReq {
        client_request_token: Some("tok-zero-residual".into()),
        items: vec![
            TransactWriteAction::Put {
                table_id: tid,
                item: row("k-tok", "v1"),
                condition: None,
            }
            .into(),
        ],
    })?;

    assert_eq!(count_global_prefix(&engine, b"2pc/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_lock/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_done/")?, 2);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 4);

    // Sweep at 105_000: only tx_crashed's prepare lock expires (writes aborted 2pc_done expiring at 705_000).
    clock.store(105_000, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(32)?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_lock/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_done/")?, 3);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 4);

    // Sweep at 700_000: tx_committed done + tx_aborted done + tok-zero-residual expire; tx_crashed done (705_000) stays!
    clock.store(700_000, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(32)?, 3);
    assert_eq!(count_global_prefix(&engine, b"2pc_done/")?, 1);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 1);

    // Sweep at 705_000: tx_crashed done expires -> EXACT ZERO RESIDUAL across all 2PC namespaces!
    clock.store(705_000, Ordering::SeqCst);
    assert_eq!(engine.sweep_expired_2pc_state_once(32)?, 1);
    assert_eq!(count_global_prefix(&engine, b"2pc/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_lock/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_done/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"2pc_gc/")?, 0);
    assert_eq!(count_global_prefix(&engine, b"tx_token/")?, 0);
    assert_eq!(engine.sweep_expired_2pc_state_once(32)?, 0);

    // Verify legacy 1-byte done markers are rejected fail-closed as corruption.
    assert!(matches!(
        gc::decode_done_marker(&[0]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        gc::decode_done_marker(&[1]),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        gc::decode_done_marker(&[2, 0, 0, 0, 0, 0, 0, 0, 1]),
        Err(Error::Corruption(_))
    ));
    let encoded_done = gc::encode_done_marker(true, 123_456);
    assert_eq!(gc::decode_done_marker(&encoded_done)?, (true, 123_456));
    Ok(())
}

mod secondary_keys {
    use super::{
        assert_conflict, count_global_prefix, get, row, set_val_update, simple_schema, temp_engine,
        tkey,
    };
    use crate::engine::TableEngine;
    use contracts::table::decision::{DecisionPort, DecisionReply, DecisionRequest};
    use contracts::table::*;
    use model::{Error, Result};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use transport::table_2pc::{
        ResolvedTxAction, Table2pcCoordinator, Tx2pcCancelKind, Tx2pcError, Tx2pcResolver,
    };

    const ID: TableId = TableId(72);

    fn indexed_schema() -> TableSchema {
        let mut schema = simple_schema(ID, "observatory", "pk", false);
        schema.gsis.push(GlobalSecondaryIndex {
            name: "orbit-by-elevation".into(),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "val".into(),
                    kind: AttributeType::Number,
                },
                sort_key: None,
            },
            projection: Projection::KeysOnly,
        });
        schema
    }

    #[test]
    fn settled_reads_fence_unpublished_observations_after_promotion() -> Result<()> {
        let mut cluster = crate::test_support::K4TableCluster::new("settled-reads")?;
        let mut authorities = Vec::new();
        let tx_id = TransactId([61; 16]);
        let decision_id = decision::DecisionId::table(tx_id);
        let partition_id = PartitionId(1);
        let point = GetItemReq {
            table_id: ID,
            key: tkey("nova", None),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        };
        let query = |index: Option<&str>, field: &str, value| QueryReq {
            table_id: ID,
            index_name: index.map(str::to_owned),
            key_condition: KeyCondition {
                expression: format!("{field} = :v"),
                expr_attr_names: Default::default(),
                expr_attr_values: [(":v".into(), value)].into(),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: index.is_none(),
            scan_index_forward: true,
            limit: 1,
            exclusive_start_key: None,
        };
        let primary = query(None, "pk", AttributeValue::S("nova".into()));
        let secondary = query(
            Some("orbit-by-elevation"),
            "val",
            AttributeValue::N("42".into()),
        );
        let blocked = |reader: &dyn TablePort| -> Result<()> {
            assert!(reader.get_item(&point)?.item.is_none());
            assert_conflict(reader.get_settled_item(&point), TableConflict::ItemLocked);
            for req in [&primary, &secondary] {
                assert!(reader.query(req)?.items.is_empty());
                assert_conflict(reader.query_settled(req), TableConflict::ItemLocked);
            }
            Ok(())
        };
        for writer in &cluster.primary_engines {
            writer.create_table(&indexed_schema())?;
            let authority = Arc::new(decision::TestDecisions::default());
            authority.reserve(tx_id, ID, partition_id);
            writer.attach_decisions(authority.clone())?;
            writer.prepare_transact_item(&PrepareTransactReq {
                tx_id,
                decision_id,
                partition_id,
                action: Arc::new(TransactWriteAction::Put {
                    table_id: ID,
                    condition: None,
                    item: Item::from([
                        ("pk".into(), AttributeValue::S("nova".into())),
                        ("val".into(), AttributeValue::N("42".into())),
                    ]),
                }),
            })?;
            blocked(writer)?;
            authorities.push(authority);
        }
        std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
        cluster.restart();
        for (reader, authority) in cluster.primary_engines.iter().zip(authorities) {
            reader.attach_decisions(authority.clone())?;
            authority.finish(tx_id, decision::Outcome::Abort);
            blocked(reader)?;
            reader.abort_transact(&AbortTransactReq {
                decision_id,
                tx_id,
                partition_id,
                table_id: ID,
            })?;
            assert!(reader.get_settled_item(&point)?.item.is_none());
            for req in [&primary, &secondary] {
                assert!(reader.query_settled(req)?.items.is_empty());
            }
            for prefix in [b"2pc/".as_slice(), b"2pc_lock/"] {
                assert_eq!(count_global_prefix(reader, prefix)?, 0);
            }
        }
        Ok(())
    }

    struct Participant {
        engine: TableEngine,
        commits: AtomicUsize,
        scanned: AtomicUsize,
        _dir: Option<tempfile::TempDir>,
    }

    impl contracts::test_support::TestTablePort for Participant {
        fn delegate(&self) -> Option<&dyn contracts::table::TablePort> {
            Some(&self.engine)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            let page = self.engine.query(req)?;
            self.scanned
                .fetch_add(page.scanned_count, Ordering::Relaxed);
            Ok(page)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.commits.fetch_add(1, Ordering::SeqCst);
            self.engine.commit_transact(req)
        }
    }
    contracts::test_support::impl_table_port!(Participant);

    #[derive(Clone)]
    struct Shards(Vec<Arc<Participant>>);
    struct TestAuthority(std::sync::Weak<Participant>);
    impl DecisionPort for TestAuthority {
        fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
            Shards(vec![self.0.upgrade().unwrap()]).decision(request)
        }
    }
    impl Shards {
        fn attach(&self) -> Result<()> {
            for shard in &self.0 {
                shard
                    .engine
                    .attach_decisions(Arc::new(TestAuthority(Arc::downgrade(&self.0[0]))))?;
            }
            Ok(())
        }
    }

    impl DecisionPort for Shards {
        fn decision(&self, request: &DecisionRequest) -> Result<DecisionReply> {
            // The first shard hosts the shared decision table for this fixture.
            let engine = &self.0[0].engine;
            transport::table_2pc::decision::DecisionStore {
                clock: &model::time::SystemClock,
                table: engine,
                directory: engine,
                ensure: engine,
            }
            .decision(request)
        }
    }

    impl Tx2pcResolver for Shards {
        fn resolve_actions(
            &self,
            req: &TransactWriteReq,
        ) -> std::result::Result<Vec<ResolvedTxAction>, Tx2pcError> {
            assert_eq!(self.0.len(), req.items.len());
            Ok(self
                .0
                .iter()
                .enumerate()
                .map(|(index, shard)| {
                    let pid = index as u64 + 1;
                    ResolvedTxAction {
                        group: None,
                        index,
                        table_id: ID,
                        partition_id: PartitionId(pid),
                        participant_key: (ID.get(), pid),
                        port: shard.clone(),
                    }
                })
                .collect())
        }
    }

    fn decision_store(shard: &Participant) -> transport::table_2pc::decision::DecisionStore<'_> {
        transport::table_2pc::decision::DecisionStore {
            clock: &model::time::SystemClock,
            table: shard,
            directory: &shard.engine,
            ensure: &shard.engine,
        }
    }

    fn reservations(bucket: u8, count: usize) -> Vec<decision::Reservation> {
        (1u128..)
            .map(|n| decision::DecisionId::table(TransactId(n.to_be_bytes())))
            .filter(|id| id.bucket() == bucket)
            .take(count)
            .map(|id| decision::Reservation {
                id,
                digest: [7; 32],
                attempt: 1,
                commit_before_ms: None,
                groups: vec![],
                participants: (0..2)
                    .map(|i| decision::Participant {
                        table: ID,
                        partition: PartitionId(i as u64 + 1),
                        action: id.action(1, i),
                    })
                    .collect(),
            })
            .collect()
    }

    fn abort(r: &decision::Reservation) -> DecisionRequest {
        DecisionRequest::Decide {
            reservation: r.clone(),
            revision: 1,
            outcome: decision::Outcome::Abort,
            votes: vec![],
        }
    }

    fn ack(r: &decision::Reservation, index: usize) -> DecisionRequest {
        DecisionRequest::Ack {
            reservation: r.clone(),
            outcome: decision::Outcome::Abort,
            participant: r.participants[index],
        }
    }

    fn pending(store: &dyn DecisionPort, bucket: u8) -> Result<Vec<decision::DecisionId>> {
        let mut cursor = decision::DecisionCursor {
            bucket,
            after: None,
        };
        let mut ids = Vec::new();
        loop {
            let DecisionReply::Page { records, next } =
                store.decision(&DecisionRequest::Unresolved { cursor, limit: 1 })?
            else {
                panic!()
            };
            assert!(records.len() <= 1);
            ids.extend(records.into_iter().map(|r| r.reservation.id));
            let Some(next) = next.filter(|n| n.bucket == bucket) else {
                break;
            };
            assert_ne!(cursor, next);
            cursor = next;
        }
        Ok(ids)
    }

    fn counted(engine: TableEngine) -> Participant {
        Participant {
            engine,
            commits: AtomicUsize::default(),
            scanned: AtomicUsize::default(),
            _dir: None,
        }
    }

    #[test]
    fn sparse_pending_index_backfills_only_unsettled_evidence() -> Result<()> {
        let mut cluster = crate::test_support::K4TableCluster::new("pending-upgrade")?;
        for (i, engine) in cluster.primary_engines.drain(..).enumerate() {
            let shard = counted(engine);
            let mut old = platform_specs::tx_decisions_spec();
            old.lsis.clear();
            let id = shard
                .engine
                .ensure_platform_tables(&EnsurePlatformTablesRequest { tables: vec![old] })?
                .tables[0]
                .table_id;
            let bucket = i as u8;
            let rows = reservations(bucket, 2);
            let pending_row = decision::DecisionRecord::reserved(rows[0].clone(), 100);
            let mut terminal = decision::DecisionRecord::reserved(rows[1].clone(), 100);
            terminal.decision = Some(decision::Outcome::Commit);
            terminal.revision += 1;
            for p in &rows[1].participants {
                terminal.record_ack(*p, 200)?;
            }
            for record in [&pending_row, &terminal] {
                let mut item = record.decision_item(record.encode()?);
                item.remove(platform_specs::TX_PENDING_ID);
                crate::test_support::put(&shard.engine, id, item)?;
            }
            let store = decision_store(&shard);
            assert_eq!(pending(&store, bucket)?, [rows[0].id]);
            assert_eq!(shard.scanned.load(Ordering::Relaxed), 1);
            assert_eq!(
                store.decision(&DecisionRequest::Lookup(rows[1].id))?,
                DecisionReply::Record(terminal)
            );
            assert_eq!(store.decision(&abort(&rows[1]))?, DecisionReply::Rejected);
            assert!(
                platform_specs::tx_decisions_spec()
                    .matches_existing(shard.engine.get_table_schema(id)?.as_ref())
            );
        }
        Ok(())
    }

    #[test]
    fn sparse_pending_index_survives_promotion_and_settlement_races() -> Result<()> {
        use crate::test_support::K4TableCluster;
        const ROOT: &str = "PENDING_DECISION_TEST_ROOT";
        const TAG: &str = "pending";
        if let Some(path) = std::env::var_os(ROOT) {
            let root = std::path::PathBuf::from(path);
            verify_promoted(K4TableCluster::open_at(TAG, Some(&root), true)?)?;
            std::fs::create_dir(root.join("verified"))?;
            return Ok(());
        }
        let mut cluster = K4TableCluster::new(TAG)?;
        for (i, engine) in cluster.primary_engines.drain(..).enumerate() {
            let shard = counted(engine);
            let store = decision_store(&shard);
            let bucket = i as u8;
            let rows = reservations(bucket, 69);
            let expected = [rows[0].id, rows[34].id, rows[68].id];
            for r in [&rows[0], &rows[34], &rows[68]] {
                store.decision(&DecisionRequest::Reserve(r.clone()))?;
            }
            assert_eq!(pending(&store, bucket)?, expected);
            assert_eq!(shard.scanned.swap(0, Ordering::Relaxed), 3);
            for r in rows.iter().filter(|r| !expected.contains(&r.id)) {
                store.decision(&DecisionRequest::Reserve(r.clone()))?;
                store.decision(&abort(r))?;
                store.decision(&ack(r, 0))?;
                assert!(
                    matches!(store.decision(&ack(r, 1))?, DecisionReply::Record(r) if r.settled())
                );
            }
            store.decision(&abort(&rows[0]))?;
            store.decision(&ack(&rows[0], 0))?;
            assert_eq!(pending(&store, bucket)?, expected);
            assert_eq!(shard.scanned.load(Ordering::Relaxed), 3);
        }
        let dir = cluster._owned_dir.take().unwrap();
        drop(cluster);
        let module = module_path!().split_once("::").unwrap().1;
        let status = std::process::Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(format!(
                "{module}::sparse_pending_index_survives_promotion_and_settlement_races"
            ))
            .env(ROOT, dir.path())
            .status()?;
        assert!(status.success() && dir.path().join("verified").is_dir());
        Ok(())
    }

    fn verify_promoted(mut cluster: crate::test_support::K4TableCluster) -> Result<()> {
        use crate::test_support::slab_live_extent_count;
        for (i, engine) in cluster.primary_engines.drain(..).enumerate() {
            let shard = counted(engine);
            let store = decision_store(&shard);
            let bucket = i as u8;
            let rows = reservations(bucket, 69);
            assert!(
                matches!(store.decision(&DecisionRequest::Lookup(rows[1].id))?, DecisionReply::Record(r) if r.settled())
            );
            let first = &rows[0];
            let cursor = decision::DecisionCursor {
                bucket,
                after: None,
            };
            let DecisionReply::Page {
                records,
                next: Some(next),
            } = store.decision(&DecisionRequest::Unresolved { cursor, limit: 1 })?
            else {
                panic!()
            };
            assert_eq!(records[0].acknowledged, [first.participants[0]]);
            assert_eq!(next.after, Some(first.id));
            // Two final deliveries race after the reader took its snapshot.
            let final_ack = ack(first, 1);
            let settled = std::thread::scope(|scope| -> Result<_> {
                let other = scope.spawn(|| store.decision(&final_ack));
                let result = store.decision(&final_ack)?;
                assert_eq!(result, other.join().unwrap()?);
                Ok(result)
            })?;
            assert!(matches!(&settled, DecisionReply::Record(r) if r.settled()));
            assert_eq!(store.decision(&DecisionRequest::Lookup(first.id))?, settled);
            assert_eq!(store.decision(&abort(first))?, settled);
            let DecisionReply::Page { records, .. } =
                store.decision(&DecisionRequest::Unresolved {
                    cursor: next,
                    limit: 2,
                })?
            else {
                panic!()
            };
            assert_eq!(
                records.iter().map(|r| r.reservation.id).collect::<Vec<_>>(),
                [rows[34].id, rows[68].id]
            );
            assert_eq!(shard.scanned.swap(0, Ordering::Relaxed), 3);
            let mut retry = first.clone();
            retry.attempt = 2;
            for (i, p) in retry.participants.iter_mut().enumerate() {
                p.action = retry.id.action(2, i);
            }
            store.decision(&DecisionRequest::Reserve(retry.clone()))?;
            assert_eq!(store.decision(&final_ack)?, DecisionReply::Rejected);
            assert_eq!(
                pending(&store, bucket)?,
                [retry.id, rows[34].id, rows[68].id]
            );
            for r in [&retry, &rows[34], &rows[68]] {
                store.decision(&abort(r))?;
                store.decision(&ack(r, 0))?;
                store.decision(&ack(r, 1))?;
            }
            assert!(pending(&store, bucket)?.is_empty());
            assert_eq!(shard.scanned.load(Ordering::Relaxed), 3);
            let id = shard
                .engine
                .get_table_schema_by_name(&TableName::parse(platform_specs::TX_DECISIONS_TABLE)?)?
                .id;
            let prefix = crate::keys::lsi_table_prefix(id)?;
            for replica in [&shard.engine, &cluster.follower_engines[i]] {
                crate::engine::store_io::scan_snapshot_prefix(
                    &replica.store().snapshot()?,
                    &prefix,
                    None,
                    true,
                    |_, _| panic!("orphan pending entry"),
                )?;
            }
        }
        assert_eq!(slab_live_extent_count(&cluster.slab), 0);
        Ok(())
    }

    #[test]
    fn final_shard_rejects_invalid_put_and_update_before_any_commit() -> Result<()> {
        let mut shards = Shards(Vec::new());
        for _ in 0..4 {
            let (dir, _, engine) = temp_engine("secondary-keys")?;
            engine.create_table(&indexed_schema())?;
            shards.0.push(Arc::new(Participant {
                engine,
                commits: AtomicUsize::new(0),
                scanned: AtomicUsize::new(0),
                _dir: Some(dir),
            }));
        }
        shards.attach()?;
        let keys = ["nova", "luna", "ursa", "vega"];
        let sparse = keys.map(|pk| {
            Arc::new(TransactWriteAction::Put {
                table_id: ID,
                condition: None,
                item: Item::from([("pk".into(), AttributeValue::S(pk.into()))]),
            })
        });
        for invalid in [
            TransactWriteAction::Put {
                table_id: ID,
                item: row("vega", "wrong"),
                condition: None,
            },
            TransactWriteAction::Update {
                table_id: ID,
                key: tkey("vega", None),
                update: set_val_update("wrong"),
                condition: None,
            },
        ] {
            let mut req = TransactWriteReq {
                items: sparse.to_vec(),
                client_request_token: None,
            };
            req.items[3] = invalid.into();
            let Err(Error::InvalidArgument(local)) = shards.0[3].engine.transact_write(&req) else {
                panic!("expected local validation error")
            };
            let Err(Tx2pcError::Canceled { failures, .. }) =
                Table2pcCoordinator::execute(&shards, &req)
            else {
                panic!("expected prepare cancellation")
            };
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].index, 3);
            assert_eq!(failures[0].kind, Tx2pcCancelKind::ValidationError);
            assert_eq!(failures[0].message, local);
            for shard in &shards.0 {
                assert_eq!(shard.commits.load(Ordering::SeqCst), 0);
                for pk in keys {
                    assert_eq!(get(&shard.engine, ID, tkey(pk, None), true)?, None);
                }
                for prefix in [b"2pc/".as_slice(), b"2pc_lock/"] {
                    assert_eq!(count_global_prefix(&shard.engine, prefix)?, 0);
                }
                assert_eq!(
                    count_global_prefix(&shard.engine, b"2pc_gc/")?,
                    count_global_prefix(&shard.engine, b"2pc_done/")?
                );
            }
        }
        Table2pcCoordinator::execute(
            &shards,
            &TransactWriteReq {
                items: sparse.to_vec(),
                client_request_token: None,
            },
        )
        .unwrap();
        for (shard, pk) in shards.0.iter().zip(keys) {
            assert_eq!(shard.commits.load(Ordering::SeqCst), 1);
            assert!(get(&shard.engine, ID, tkey(pk, None), true)?.is_some());
        }
        Ok(())
    }

    #[test]
    fn tight_final_shard_budget_rejects_before_commit_fanout() -> Result<()> {
        let mut shards = Shards(Vec::new());
        let mut items = Vec::new();
        for i in 0..4 {
            let (dir, store, engine) = temp_engine("budget")?;
            engine.create_table(&simple_schema(ID, "aperture", "pk", false))?;
            let engine = if i == 3 {
                drop(engine);
                drop(store);
                // Prepare fits (3 ops), as does projection alone, but a row plus
                // the five operations for the decision cannot fit.
                let group = volume::device::Group::open(&[dir.path().join("budget")])?;
                TableEngine::new_for_test(Arc::new(volume::Store::new(
                    group,
                    volume::Limits {
                        max_write_operations: 5,
                        ..Default::default()
                    },
                )?))
            } else {
                engine
            };
            items.push(TransactWriteAction::Put {
                table_id: ID,
                condition: None,
                item: row(&format!("aperture-{i}"), "x"),
            });
            shards.0.push(Arc::new(Participant {
                engine,
                commits: AtomicUsize::new(0),
                scanned: AtomicUsize::new(0),
                _dir: Some(dir),
            }));
        }
        shards.attach()?;
        let req = TransactWriteReq {
            items: items.into_iter().map(Into::into).collect(),
            client_request_token: None,
        };
        let Err(Tx2pcError::Canceled { failures, .. }) =
            Table2pcCoordinator::execute(&shards, &req)
        else {
            panic!("expected prepare budget rejection");
        };
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].index, 3);
        for shard in &shards.0 {
            assert_eq!(shard.commits.load(Ordering::SeqCst), 0);
            for prefix in [b"2pc/".as_slice(), b"2pc_lock/"] {
                assert_eq!(count_global_prefix(&shard.engine, prefix)?, 0);
            }
        }
        Ok(())
    }

    #[test]
    fn promoted_followers_resolve_slab_updates_once_and_release_all_state() -> Result<()> {
        use crate::test_support::{
            K4TableCluster, assert_zero_residual_storage, put, slab_live_extent_count,
        };
        use contracts::slab::SlabPort;
        let mut cluster = K4TableCluster::new("prepared-update")?;
        let platform = TableId(73);
        let mut schema = simple_schema(platform, "_gamja.s3.quasar_images", "pk", false);
        schema.ownership = TableOwnership::PlatformManaged {
            service: PlatformService::S3,
        };
        let seed = |i: usize| {
            let mut item = row("quasar", "seed");
            // Distinguish chunks across shards and image offsets, including
            // the copies of the old row still live after abort.
            let blob = (0..390 * 1024u32)
                .flat_map(|n| (n + ((i as u32) << 24)).to_le_bytes())
                .take(390 * 1024)
                .collect();
            item.insert("blob".into(), AttributeValue::B(blob));
            item
        };
        let clock = Arc::new(std::sync::atomic::AtomicU64::new(100_000));
        let attach_clock = |engines: &mut Vec<TableEngine>| {
            *engines = engines
                .drain(..)
                .map(|engine| {
                    let clock = clock.clone();
                    engine.with_clock(Arc::new(move || clock.load(Ordering::SeqCst)))
                })
                .collect();
        };
        attach_clock(&mut cluster.primary_engines);
        let decisions: Vec<_> = (0..4)
            .map(|i| {
                let d = Arc::new(contracts::table::decision::TestDecisions::default());
                d.reserve(TransactId([11; 16]), ID, PartitionId(i + 1));
                d.reserve(TransactId([12; 16]), platform, PartitionId(i + 1));
                d
            })
            .collect();
        let added = "z".repeat(20 * 1024);
        let request = |table_id, i: usize, id| {
            let mut update = set_val_update(&added);
            update.expression = "SET extra = :v".into();
            PrepareTransactReq {
                decision_id: contracts::table::decision::DecisionId::table(TransactId([id; 16])),
                tx_id: TransactId([id; 16]),
                partition_id: PartitionId(i as u64 + 1),
                action: TransactWriteAction::Update {
                    table_id,
                    key: tkey("quasar", None),
                    update,
                    condition: None,
                }
                .into(),
            }
        };
        for (i, engine) in cluster.primary_engines.iter().enumerate() {
            engine.attach_decisions(decisions[i].clone())?;
            engine.create_table(&simple_schema(ID, "quasar_user", "pk", false))?;
            engine.create_table(&schema)?;
            put(engine, ID, seed(i))?;
            put(engine, platform, seed(i))?;
            assert!(matches!(
                engine.prepare_transact_item(&request(ID, i, 11)),
                Err(Error::InvalidArgument(_))
            ));
            assert_eq!(count_global_prefix(engine, b"2pc/")?, 0);
            engine.prepare_transact_item(&request(platform, i, 12))?;
            assert_eq!(
                count_global_prefix(&cluster.follower_engines[i], b"2pc_lock/")?,
                1
            );
        }
        assert!(slab_live_extent_count(&cluster.slab) > 0);
        std::mem::swap(&mut cluster.primary_paths, &mut cluster.follower_paths);
        cluster.restart();
        attach_clock(&mut cluster.primary_engines);
        for (i, engine) in cluster.primary_engines.iter().enumerate() {
            engine.attach_decisions(decisions[i].clone())?;
            let req = request(platform, i, 12);
            engine.prepare_transact_item(&req)?;
            let key = super::PreparedTxRecord::global_record_key(req.tx_id, req.partition_id)?;
            let ptrs = engine
                .store()
                .snapshot()?
                .get_with(&key, crate::engine::codec::decode_slab_row_ptrs)?
                .unwrap();
            assert!(!ptrs.is_empty());
            let cas = cluster.slab.cas_index();
            for ptr in &ptrs {
                assert!(cas.lookup_live_ptr(ptr.content_id).is_some());
            }
            let mut revision = (*engine.get_table_schema(platform)?).clone();
            revision.schema_version += 1;
            assert_conflict(
                engine.sync_table_schema_revision(&revision),
                TableConflict::ItemLocked,
            );
            assert_conflict(engine.delete_table(platform), TableConflict::ItemLocked);
            if i == 0 {
                decisions[i].finish(req.tx_id, contracts::table::decision::Outcome::Commit);
                let commit = CommitTransactReq {
                    decision_id: contracts::table::decision::DecisionId::table(req.tx_id),
                    table_id: platform,
                    tx_id: req.tx_id,
                    partition_id: req.partition_id,
                };
                engine.commit_transact(&commit)?;
                let generation = engine.store().generation()?;
                engine.commit_transact(&commit)?;
                assert_eq!(engine.store().generation()?, generation);
            } else if i == 1 {
                decisions[i].finish(req.tx_id, contracts::table::decision::Outcome::Abort);
                engine.abort_transact(&AbortTransactReq {
                    decision_id: contracts::table::decision::DecisionId::table(req.tx_id),
                    table_id: platform,
                    tx_id: req.tx_id,
                    partition_id: req.partition_id,
                })?;
            } else {
                clock.store(200_000, Ordering::SeqCst);
                if i == 2 {
                    assert_conflict(
                        engine.commit_transact(&CommitTransactReq {
                            decision_id: contracts::table::decision::DecisionId::table(req.tx_id),
                            table_id: platform,
                            tx_id: req.tx_id,
                            partition_id: req.partition_id,
                        }),
                        TableConflict::TransactionAborted,
                    );
                } else {
                    assert_eq!(engine.sweep_expired_2pc_state_once(32)?, 1);
                }
                clock.store(100_000, Ordering::SeqCst);
            }
            for ptr in ptrs {
                assert!(
                    cas.lookup_live_ptr(ptr.content_id).is_none(),
                    "leaked prepared extent on shard {i}"
                );
            }
            engine.sync_table_schema_revision(&revision)?;
        }
        cluster.restart();
        for (i, engine) in cluster.primary_engines.iter().enumerate() {
            let mut expected = seed(i);
            if i == 0 {
                expected.insert("extra".into(), AttributeValue::S(added.clone()));
            }
            for replica in [engine, &cluster.follower_engines[i]] {
                assert_eq!(
                    get(replica, platform, tkey("quasar", None), true)?.as_ref(),
                    Some(&expected)
                );
                assert_eq!(count_global_prefix(replica, b"2pc_lock/")?, 0);
                assert_eq!(count_global_prefix(replica, b"2pc/")?, 0);
            }
            engine.delete_table(platform)?;
            engine.delete_table(ID)?;
        }
        for (i, engine) in cluster.primary_engines.drain(..).enumerate() {
            engine.attach_decisions(decisions[i].clone())?;
            let engine = engine.with_clock(Arc::new(|| u64::MAX));
            engine.sweep_expired_2pc_state_once(32)?;
        }
        cluster.restart();
        for engine in cluster
            .primary_engines
            .iter()
            .chain(&cluster.follower_engines)
        {
            for prefix in [b"2pc/".as_slice(), b"2pc_lock/", b"2pc_done/", b"2pc_gc/"] {
                assert_eq!(count_global_prefix(engine, prefix)?, 0);
            }
        }
        cluster.slab.seal_active_slab()?;
        cluster.slab.compact()?;
        for stores in [&cluster.primary_stores, &cluster.follower_stores] {
            assert_zero_residual_storage(stores, &[ID, platform], &cluster.slab)?;
        }
        Ok(())
    }
}

#[test]
fn paused_duplicate_cannot_reinstall_after_marker_gc_or_attempt_change() -> Result<()> {
    use contracts::table::decision::*;
    use std::sync::{Barrier, atomic::AtomicBool};

    struct PausedLookup {
        rows: TestDecisions,
        pause: AtomicBool,
        gate: Barrier,
    }
    impl DecisionPort for PausedLookup {
        fn decision(&self, req: &DecisionRequest) -> Result<DecisionReply> {
            let reply = self.rows.decision(req)?;
            if matches!(req, DecisionRequest::Lookup(_)) && self.pause.swap(false, Ordering::SeqCst)
            {
                self.gate.wait();
                self.gate.wait();
            }
            Ok(reply)
        }
    }
    let cluster = crate::test_support::K4TableCluster::new("prepare-gc")?;
    for (i, base) in cluster.primary_engines.iter().enumerate() {
        let abort = i % 2 == 1;
        let table = TableId(85);
        let partition = PartitionId(i as u64 + 1);
        let id = DecisionId::table(TransactId([i as u8 + 1; 16]));
        let clock = Arc::new(AtomicU64::new(1000));
        let read = clock.clone();
        let engine = base
            .clone()
            .with_clock(Arc::new(move || read.load(Ordering::SeqCst)));
        engine.create_table(&simple_schema(table, "paused", "pk", false))?;
        let authority = Arc::new(PausedLookup {
            rows: TestDecisions::default(),
            pause: AtomicBool::new(false),
            gate: Barrier::new(2),
        });
        engine.attach_decisions(authority.clone())?;
        let prepare = |attempt| -> Result<_> {
            let action = id.action(attempt, 0);
            let reservation = Reservation {
                commit_before_ms: None,
                groups: vec![],
                id,
                digest: [7; 32],
                attempt,
                participants: vec![Participant {
                    table,
                    partition,
                    action,
                }],
            };
            assert!(matches!(
                authority.decision(&DecisionRequest::Reserve(reservation))?,
                DecisionReply::Record(_)
            ));
            let req = PrepareTransactReq {
                decision_id: id,
                tx_id: action,
                partition_id: partition,
                action: TransactWriteAction::Update {
                    table_id: table,
                    key: tkey("k", None),
                    condition: None,
                    update: UpdateExpr {
                        expression: "ADD n :one".into(),
                        expr_attr_names: Default::default(),
                        expr_attr_values: [(":one".into(), AttributeValue::N("1".into()))].into(),
                    },
                }
                .into(),
            };
            engine.prepare_transact_item(&req)?;
            Ok(req)
        };
        let original = prepare(1)?;
        authority.pause.store(true, Ordering::SeqCst);
        std::thread::scope(|scope| -> Result<()> {
            let pending = scope.spawn(|| engine.prepare_transact_item(&original));
            authority.gate.wait();
            let finish = |req: &PrepareTransactReq, outcome| -> Result<()> {
                authority.rows.finish(id.transaction, outcome);
                match outcome {
                    Outcome::Commit => engine.commit_transact(&CommitTransactReq {
                        decision_id: id,
                        tx_id: req.tx_id,
                        table_id: table,
                        partition_id: partition,
                    })?,
                    Outcome::Abort => engine.abort_transact(&AbortTransactReq {
                        decision_id: id,
                        tx_id: req.tx_id,
                        table_id: table,
                        partition_id: partition,
                    })?,
                }
                clock.fetch_add(TX_DONE_TTL_MS, Ordering::SeqCst);
                assert_eq!(engine.sweep_expired_2pc_state_once(8)?, 1);
                Ok(())
            };
            let result = (|| -> Result<()> {
                if abort {
                    finish(&original, Outcome::Abort)?;
                    finish(&prepare(2)?, Outcome::Commit)?;
                } else {
                    finish(&original, Outcome::Commit)?;
                }
                Ok(())
            })();
            authority.gate.wait();
            result?;
            let late = pending.join().unwrap();
            if abort {
                assert!(late.is_err());
            } else {
                assert!(late?.prepared);
            }
            Ok(())
        })?;
        clock.fetch_add(TX_DONE_TTL_MS, Ordering::SeqCst);
        assert_eq!(engine.sweep_expired_2pc_state_once(8)?, 0);
        for replica in [&engine, &cluster.follower_engines[i]] {
            assert_eq!(
                get(replica, table, tkey("k", None), true)?
                    .unwrap()
                    .get("n"),
                Some(&AttributeValue::N("1".into()))
            );
            for prefix in [b"2pc/".as_slice(), b"2pc_lock/", b"2pc_gc/", b"2pc_done/"] {
                assert_eq!(count_global_prefix(replica, prefix)?, 0);
            }
        }
    }
    Ok(())
}

#[test]
fn history_projection_length_boundaries() -> Result<()> {
    use contracts::branch_cow::{encode_live_overlay_value, live_overlay_value_len};
    use volume::tree::MAX_VALUE_BYTES as max;
    for n in [0, max - 1, max] {
        let raw = vec![7; n];
        let len = live_overlay_value_len(n, max);
        let encoded = encode_live_overlay_value(&raw, max);
        assert_eq!(len.is_ok(), n < max);
        assert_eq!(len.ok(), encoded.ok().map(|v| v.len()));
    }
    assert!(live_overlay_value_len(usize::MAX, usize::MAX).is_err());
    let (_dir, store, _) = temp_engine("history-length")?;
    for len in [0, 1, volume::PAGE_BYTES, max - 1, max] {
        let bytes = vec![9; len];
        store.transaction_wait(std::time::Duration::from_secs(5), |tx| {
            tx.put(b"key", &bytes)
        })?;
        let snap = store.snapshot()?;
        let stats =
            allocation_counter::measure(|| assert_eq!(snap.value_len(b"key").unwrap(), Some(len)));
        if len >= max - 1 {
            assert!(stats.bytes_total < len as u64, "{stats:?}");
        }
        assert_eq!(snap.get(b"key")?.as_deref(), Some(bytes.as_slice()));
    }
    store.commit_kv_ops(
        &[volume::KvOp::Put(b"key", b"overlay")],
        std::time::Duration::from_secs(5),
    )?;
    assert_eq!(store.snapshot()?.value_len(b"key")?, Some(7));
    store.commit_kv_ops(
        &[volume::KvOp::Delete(b"key")],
        std::time::Duration::from_secs(5),
    )?;
    assert_eq!(store.snapshot()?.value_len(b"key")?, None);
    Ok(())
}

#[test]
fn history_projection_indexed_vote() -> Result<()> {
    use crate::test_support::{create_branch_meta, make_item};
    use contracts::table::{
        AttributeType, KeyAttribute, LocalSecondaryIndex, Projection, decision::*,
    };
    let table_id = TableId(57);
    let mut schema = simple_schema(table_id, "starlight", "pk", true);
    schema.lsis.push(LocalSecondaryIndex {
        name: "by-time".into(),
        sort_key: KeyAttribute {
            name: "ts".into(),
            kind: AttributeType::Number,
        },
        projection: Projection::All,
    });
    let key = tkey("row", Some(1));
    let row_key = keys::row_key(table_id, &key)?;
    let tx_id = TransactId([55; 16]);
    let partition_id = PartitionId(1);
    let decision_id = DecisionId::table(tx_id);
    let item = make_item("row", 1, 2, "tag", &"y".repeat(3800), None, None);
    let req = PrepareTransactReq {
        tx_id,
        partition_id,
        decision_id,
        action: TransactWriteAction::Put {
            table_id,
            item: item.clone(),
            condition: None,
        }
        .into(),
    };
    // Raw charge of the indexed replacement, including the three prepare
    // records deleted by phase two. One byte less must fail before a vote.
    const EXACT: usize = 17_814;
    let mut narrow = None;
    let mut unpinned = None;
    // History keys escape each zero byte in the GC expiry timestamps.
    // Fix both phases to the same instant so the projected charge is stable.
    const NOW: u64 = 1_800_000_000_000;
    for (pinned, max_write_bytes, width, now, reject) in [
        (false, EXACT - 1, 3800, NOW, false),
        (true, EXACT, 128, NOW, false),
        (true, EXACT, 3800, NOW, false),
        (true, EXACT - 1, 3800, NOW, true),
        // An extra trailing zero in the prepare or done expiry costs one byte.
        (true, EXACT, 3800, NOW + 208, true),
        (true, EXACT, 3800, NOW + 64, true),
    ] {
        let dir = tempfile::tempdir()?;
        let store = Arc::new(volume::Store::new(
            volume::device::Group::create_image(dir.path().join("history"), 32 << 20)?,
            volume::Limits {
                max_write_bytes,
                ..Default::default()
            },
        )?);
        let (_dir, follower) = crate::test_support::temp_store("follower", 32 << 20)?;
        let bridge =
            crate::test_support::ReplicatedTableKvBridge::primary(store.clone(), follower.clone());
        let engine = TableEngine::with_bridge_for_test(store.clone(), bridge)
            .with_clock(Arc::new(move || now));
        engine.create_table(&schema)?;
        put(
            &engine,
            table_id,
            make_item("row", 1, 1, "tag", &"x".repeat(width), None, None),
        )?;
        if pinned {
            for copy in [&store, &follower] {
                create_branch_meta(copy, "prior", None, &schema.name, None, 0);
            }
        }
        let old_row = store.snapshot()?.get(&row_key)?.unwrap().to_vec();
        let index = keys::lsi_table_prefix(table_id)?;
        let old_index = &store.snapshot()?.scan_prefix(&index, None, 2)?.entries;
        assert_eq!(old_index.len(), 1);
        let mut tx = engine.write_tx_from_snapshot(store.snapshot()?);
        let old = load_row_preimage_tx(&tx, &row_key, schema.max_item_bytes())?;
        let plan = PlannedAction {
            action: &req.action,
            update_image: None,
            key: &key,
            old: &old,
        };
        tx.probe_empty_overlay(|probe| {
            plan.project(probe, &schema, partition_id, 1)?;
            let stats = allocation_counter::measure(|| {
                engine
                    .validate_batch_write_bytes(probe, &mut Default::default(), false)
                    .unwrap();
            });
            // Isolate history sizing from action projection, scheduling and
            // encoding at commit. Wider preimages must not increase allocation.
            if !pinned {
                unpinned = Some(stats.bytes_total);
            } else if width == 128 {
                narrow = Some(stats.bytes_total);
            } else {
                assert!(stats.bytes_total > unpinned.unwrap());
                assert!(stats.bytes_total <= narrow.unwrap(), "{stats:?}");
            }
            Ok(())
        })?;
        drop(tx);
        let decisions = Arc::new(TestDecisions::default());
        engine.attach_decisions(decisions.clone())?;
        decisions.reserve(tx_id, table_id, partition_id);
        let vote = engine.prepare_transact_item(&req);
        if reject {
            assert!(vote.is_err_and(|e| TableEngine::is_write_byte_limit_error(&e)));
            for prefix in [b"2pc/".as_slice(), b"2pc_lock/", b"2pc_gc/"] {
                assert_eq!(count_global_prefix(&engine, prefix)?, 0);
            }
            assert_eq!(
                store.snapshot()?.get(&row_key)?.as_deref(),
                Some(old_row.as_slice())
            );
            continue;
        }
        assert!(vote?.prepared);
        decisions.finish(tx_id, Outcome::Commit);
        engine.commit_transact(&CommitTransactReq {
            decision_id,
            table_id,
            partition_id,
            tx_id,
        })?;
        assert_eq!(
            get(&engine, table_id, key.clone(), true)?,
            Some(item.clone())
        );
        let snap = store.snapshot()?;
        let current = &snap.scan_prefix(&index, None, 2)?.entries;
        assert_eq!(current.len(), 1);
        assert_ne!(current[0].0, old_index[0].0);
        for (k, v) in [(&row_key, &old_row), (&old_index[0].0, &old_index[0].1)] {
            let hist = &snap
                .scan_prefix(&branch::keys::branch_hist_prefix(k)?, None, 2)?
                .entries;
            assert_eq!(hist.len(), usize::from(pinned));
            if pinned {
                assert_eq!(hist[0].1, branch::keys::encode_live_value(v)?);
            }
        }
    }
    Ok(())
}
