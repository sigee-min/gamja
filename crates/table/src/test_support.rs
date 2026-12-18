use crate::engine::TableEngine;
use branch::{
    codec::encode_branch_ref,
    keys::{HIST_GEN_MARKER, HIST_GEN_MARKER_VALUE, branch_meta_key},
};
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus},
    table::{
        AttributeType, Item, KeyAttribute, KeyScalar, KeySchema, ProvisionedThroughput, PutItemReq,
        ReturnValues, TableBranchContext, TableId, TableKey, TablePort, TableSchema,
        VectorQueryReq,
    },
};
use model::Result;
use std::{sync::Arc, time::Duration};
use volume::{Limits, Store, device::Group};

pub fn temp_store(name: &str, size_bytes: u64) -> Result<(tempfile::TempDir, Arc<Store>)> {
    let dir = tempfile::tempdir()?;
    let group = Group::create_image(dir.path().join(name), size_bytes)?;
    Ok((dir, Arc::new(Store::new(group, Limits::default())?)))
}

pub fn temp_engine(name: &str) -> Result<(tempfile::TempDir, Arc<Store>, TableEngine)> {
    let (dir, store) = temp_store(name, 32 << 20)?;
    let engine = TableEngine::new_for_test(Arc::clone(&store));
    Ok((dir, store, engine))
}

pub fn simple_schema(id: TableId, name: &str, pk_name: &str, with_sk: bool) -> TableSchema {
    TableSchema {
        id,
        name: name.to_owned(),
        ownership: contracts::table::TableOwnership::user("root"),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: pk_name.to_owned(),
                kind: AttributeType::String,
            },
            sort_key: with_sk.then(|| KeyAttribute {
                name: "sk".to_owned(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

pub fn tkey(pk: &str, sk: Option<i64>) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.to_owned()),
        sk: sk.map(|n| KeyScalar::Number(n.to_string())),
    }
}

pub fn put(engine: &TableEngine, table_id: TableId, item: Item) -> Result<()> {
    engine.put_item(&PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    })?;
    Ok(())
}

pub fn vec_req(
    table_id: TableId,
    index_name: &str,
    vector: Vec<f32>,
    top_k: usize,
) -> VectorQueryReq {
    VectorQueryReq {
        table_id,
        index_name: index_name.into(),
        partition_key: None,
        vector,
        top_k,
        nprobe: None,
        oversample: None,
        filter: None,
        consistent_read: false,
        include_vector: false,
        include_item: true,
    }
}

pub fn branch_ctx(branch: &str, as_of_ms: Option<u64>) -> TableBranchContext {
    TableBranchContext {
        branch_name: Some(branch.to_owned()),
        as_of_ms,
    }
}

pub fn create_branch_meta(
    store: &Store,
    name: &str,
    parent: Option<&str>,
    table_name: &str,
    base_gen: Option<u64>,
    now_ms: u64,
) -> BranchId {
    let bid = BranchId::parse(name).expect("valid branch id");
    let parent_branch = parent.map(|p| BranchId::parse(p).expect("valid parent id"));
    let snap = store.snapshot().expect("branch fixture snapshot");
    let stamp_marker = branch::should_stamp_ready_marker(&snap).expect("history readiness");
    let initialize_children = branch::view::initialize_child_index(&snap).expect("child readiness");
    drop(snap);
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            let base_generation = base_gen.unwrap_or_else(|| tx.generation());
            let meta = BranchRef {
                branch_id: bid.clone(),
                parent_branch: parent_branch.clone(),
                scope: BranchScope::Table(table_name.to_owned()),
                base_generation,
                base_timestamp_ms: now_ms,
                created_at_ms: now_ms,
                overlay_key_count: 0,
                status: BranchStatus::Active,
                owner: None,
            };
            tx.put(&branch_meta_key(&bid), &encode_branch_ref(&meta)?)?;
            tx.put(
                &contracts::branch_cow::pins::key(
                    base_generation,
                    contracts::branch_cow::pins::HistoryPinScope::Global,
                    contracts::branch_cow::pins::HistoryPinKind::Branch,
                    &bid,
                ),
                &[],
            )?;
            tx.put(
                &contracts::branch_cow::pins::owner_key(
                    base_generation,
                    contracts::branch_cow::pins::HistoryPinKind::Branch,
                    &bid,
                ),
                &contracts::branch_cow::pins::encode_scopes(true, &[]),
            )?;
            if initialize_children {
                tx.put(branch::view::CHILD_READY, &[])?;
            }
            if let Some(edge) = branch::view::child_edge(&meta)
                && let Some(parent) = &meta.parent_branch
            {
                let parent_state = tx
                    .get(&branch::keys::branch_state_key(parent))?
                    .as_deref()
                    .map(branch::State::decode)
                    .transpose()?
                    .unwrap_or_default();
                let state = branch::State {
                    base_target_overlay_gen: parent_state.last_overlay_gen,
                    ..Default::default()
                };
                tx.put(&branch::keys::branch_state_key(&bid), &state.encode())?;
                tx.put(&edge, &[])?;
            }
            if stamp_marker {
                tx.put(HIST_GEN_MARKER, &HIST_GEN_MARKER_VALUE)?;
            }
            Ok(())
        })
        .expect("create branch meta");
    bid
}
