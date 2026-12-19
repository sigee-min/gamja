use super::k4_harness::{
    DEFAULT_TEST_SHARD_COUNT, K4ReplicatedAgentPair, assert_zero_residual_storage,
};
use contracts::table::{
    AttributeType, AttributeValue, CdcEventKind, DeleteItemReq, GetItemReq, Item, KeyAttribute,
    KeyScalar, KeySchema, MAX_ITEM_BYTES, PartitionId, PollCdcReq, PutItemReq, ReturnValues,
    StreamConsumerPort, StreamSpecification, StreamViewType, TableId, TableKey, TableOwnership,
    TablePort, TableSpec,
};
use contracts::{
    agent::{AgentAdmin, OnlineGcRequest},
    slab::SlabPort,
};
use gamja_agent::AgentNode;
use model::Result;
use std::collections::BTreeSet;

pub(super) fn streamed_tables(node: &AgentNode) -> Result<Vec<TableId>> {
    let router = node.table_router().unwrap();
    let mut shards = BTreeSet::new();
    let mut ids = Vec::new();
    for idx in 0..64 {
        let spec = TableSpec {
            name: format!("cdc_recovery_{idx}"),
            ownership: TableOwnership::user("root"),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: Default::default(),
            created_at_ms: 1,
            incarnation: 0,
            stream_specification: Some(StreamSpecification {
                enabled: true,
                view_type: Some(StreamViewType::NewAndOldImages),
                label_ms: 1,
            }),
        };
        let id = router.create_table(&spec)?.id;
        ids.push(id);
        shards.insert(node.microstore_shard_for_key(&id.0.to_be_bytes()).shard_id);
        if shards.len() == DEFAULT_TEST_SHARD_COUNT {
            return Ok(ids);
        }
    }
    panic!("catalog ids covered only {shards:?}");
}

fn key() -> TableKey {
    TableKey {
        pk: KeyScalar::String("row".into()),
        sk: None,
    }
}

fn image(version: u8) -> Item {
    Item::from([
        ("pk".into(), AttributeValue::S("row".into())),
        (
            "payload".into(),
            AttributeValue::B(vec![version; MAX_ITEM_BYTES - 127]),
        ),
    ])
}

fn check_stream(node: &AgentNode, table_id: TableId, count: usize) -> Result<()> {
    let rt = node.table_router().unwrap().engine_for_table(table_id)?;
    let mut previous = None;
    // Near-limit images can span multiple bounded poll responses.
    for i in 0..count {
        let stream = rt.engine().poll_cdc(&PollCdcReq {
            table_id,
            partition_id: PartitionId(1),
            after_sequence: i as u64,
            limit: 1,
        })?;
        assert_eq!(stream.high_watermark, count as u64);
        let [record] = stream.records.as_slice() else {
            panic!("missing event after {i} for {table_id:?}");
        };
        let kind = [
            CdcEventKind::Insert,
            CdcEventKind::Modify,
            CdcEventKind::Remove,
        ][i % 3];
        let next = (kind != CdcEventKind::Remove).then(|| image(i as u8 + 1));
        assert_eq!(record.table_id, table_id);
        assert_eq!(record.sequence, i as u64 + 1);
        assert_eq!(record.kind, kind);
        assert_eq!(record.key, key());
        assert!(record.old_image == previous);
        assert!(record.new_image == next);
        previous = next;
    }
    let row = rt.engine().get_item(&GetItemReq {
        table_id,
        key: key(),
        consistent_read: false,
        projection_expr: None,
        expr_attr_names: Default::default(),
    })?;
    assert!(row.item == previous);
    Ok(())
}

fn write_transition(node: &AgentNode, table_id: TableId, sequence: usize) -> Result<()> {
    let router = node.table_router().unwrap();
    let shard = node.microstore_shard_for_key(&table_id.0.to_be_bytes());
    let runtime = shard.runtime();
    let before = runtime.last_order();
    if sequence.is_multiple_of(3) {
        router.delete_item(&DeleteItemReq {
            table_id,
            key: key(),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    } else {
        router.put_item(&PutItemReq {
            table_id,
            item: image(sequence as u8),
            condition: None,
            return_values: ReturnValues::None,
        })?;
    }
    assert!(runtime.last_order() > before);
    runtime.read_fence()?;
    check_stream(node, table_id, sequence)
}

#[test]
fn cdc_images_survive_four_shard_restart() -> Result<()> {
    exercise_recovery(&[false])
}

#[test]
fn cdc_images_survive_four_shard_failover() -> Result<()> {
    exercise_recovery(&[true])
}

fn exercise_recovery(swap_on_restart: &[bool]) -> Result<()> {
    const GROUP: u8 = 59;
    let mut pair = K4ReplicatedAgentPair::start("cdc-recovery", GROUP)?;
    let ids = streamed_tables(pair.primary())?;
    for (stage, end) in [2, 4, 6].into_iter().enumerate() {
        for &id in &ids {
            for sequence in end - 1..=end {
                write_transition(pair.primary(), id, sequence)?;
                check_stream(pair.follower(), id, sequence)?;
            }
        }
        if let Some(&swap_roles) = swap_on_restart.get(stage) {
            pair.restart(swap_roles)?;
            for &id in &ids {
                check_stream(pair.primary(), id, end)?;
                check_stream(pair.follower(), id, end)?;
            }
        }
    }

    let node = pair.primary();
    let mut prefixes = Vec::new();
    for id in ids {
        let shard = node.microstore_shard_for_key(&id.0.to_be_bytes());
        node.table_router().unwrap().delete_table(id)?;
        shard.runtime().read_fence()?;
        prefixes.push(table::keys::table_prefix(id)?);
    }
    let refs: Vec<_> = prefixes.iter().map(Vec::as_slice).collect();
    let assert_clean = |pair: &K4ReplicatedAgentPair| {
        assert_zero_residual_storage(pair.primary(), &refs)?;
        assert_zero_residual_storage(pair.follower(), &refs)
    };
    assert_clean(&pair)?;
    for replica in [node, pair.follower()] {
        let slab = replica.slab_fabric();
        super::test_pki()
            .admin(replica.rpc_addr())?
            .trigger_online_gc(OnlineGcRequest::default())?;
        slab.seal_active_slab()?;
        slab.compact()?;
    }
    assert_clean(&pair)?;
    // Reopen both nodes to verify that cleanup survives replay.
    pair.restart(false)?;
    assert_clean(&pair)?;
    // Negative control: once the quorum peer is unavailable, read_fence fails closed within bound.
    let timeout = std::time::Duration::from_millis(
        pair.primary_cfg
            .replication
            .as_ref()
            .unwrap()
            .rpc_timeout_ms,
    );
    pair.follower.take().unwrap().shutdown()?;
    let started = std::time::Instant::now();
    let fenced = pair
        .primary()
        .microstore_router()
        .primary_shard()
        .runtime()
        .read_fence();
    assert!(
        matches!(fenced, Err(model::Error::Conflict(_))),
        "expected unavailable quorum read fence to fail closed with Conflict, got {fenced:?}"
    );
    let elapsed = started.elapsed();
    let bound = timeout.saturating_mul(2);
    assert!(
        elapsed <= bound,
        "unavailable quorum read fence took {elapsed:?} (bound {bound:?})"
    );
    pair.shutdown()
}
