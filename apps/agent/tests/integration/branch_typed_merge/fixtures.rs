use crate::j;
use contracts::{
    branch::{
        BranchId, BranchScope, CreateBranchReq, DiffBranchReq, MergeBranchReq, MergeStrategy,
    },
    table::{
        AttributeValue, Item, PartitionId, PutItemReq, ReturnValues, StreamSpecification,
        StreamViewType, TableBranchContext, TableId, TableSchema, TableSpec,
    },
};
use gamja_agent::table_runtime::{TableRuntime, TableRuntimeConfig};
use model::Result;
use pool::approval::Owner;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use volume::Limits;

pub(super) fn base_table_schema(id: u64, name: &str, sort_key: bool) -> TableSchema {
    let sk = if sort_key {
        r#"{"name": "sk", "kind": "Number"}"#
    } else {
        "null"
    };
    j::<TableSpec>(&format!(
        r#"{{"name":"{name}","ownership":{{"User":{{"namespace":"root"}}}},"key_schema":{{"partition_key":{{"name":"pk","kind":"String"}},"sort_key":{sk}}},"created_at_ms":1700000000000}}"#
    ))
    .into_schema(TableId(id))
}

pub(super) fn table_schema_with_gsi_and_vec(id: u64, name: &str) -> TableSchema {
    let mut schema = base_table_schema(id, name, true);
    schema.lsis = j(
        r#"[{"name": "lsi_score", "sort_key": {"name": "score", "kind": "Number"}, "projection": "All"}]"#,
    );
    schema.gsis = j(r#"[
            {"name": "gsi_tag", "key_schema": {"partition_key": {"name": "tag", "kind": "String"}, "sort_key": {"name": "sk", "kind": "Number"}}, "projection": "All"},
            {"name": "gsi_cat", "key_schema": {"partition_key": {"name": "cat", "kind": "String"}, "sort_key": {"name": "sk", "kind": "Number"}}, "projection": "All"}
        ]"#);
    schema.vector_indexes = j(
        r#"[{"name": "vec_idx", "vector_attr": "emb", "dimension": 4, "metric": "Cosine", "quantization": "Float32", "nlist": 2}]"#,
    );
    schema
}

pub(super) fn table_spec_with_stream(name: &str) -> TableSpec {
    let mut spec = TableSpec::from(table_schema_with_gsi_and_vec(1, name));
    spec.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewAndOldImages),
        label_ms: 1,
    });
    spec
}

pub(super) fn make_row(pk: &str, sk: i64, tag: &str, cat: &str, emb: [f32; 4]) -> Item {
    BTreeMap::from([
        ("pk".into(), AttributeValue::S(pk.into())),
        ("sk".into(), AttributeValue::N(sk.to_string())),
        ("score".into(), AttributeValue::N((sk * 10).to_string())),
        ("tag".into(), AttributeValue::S(tag.into())),
        ("cat".into(), AttributeValue::S(cat.into())),
        ("emb".into(), AttributeValue::V(emb.to_vec())),
    ])
}

pub(super) fn table_runtime_cfg(gsi_batch_limit: Option<usize>) -> TableRuntimeConfig {
    let mut cfg = TableRuntimeConfig {
        partition_id: PartitionId(1),
        group_id: contracts::replication::ReplicaGroupId([7; 16]),
        auto_rag_poll_interval: Duration::ZERO,
        ..TableRuntimeConfig::default()
    };
    if let Some(limit) = gsi_batch_limit {
        cfg.gsi_batch_limit = limit;
    }
    cfg
}

pub(super) fn open_gsi_table(
    img: &str,
    id: u64,
    name: &str,
) -> Result<(
    tempfile::TempDir,
    gamja_agent::lifecycle::ApprovalWorkers,
    Arc<TableRuntime>,
    TableSchema,
)> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join(img);
    let limits = Limits::default();
    drop(pool::Pool::create_image(&path, 64 << 20, limits.clone())?);
    let owner = Owner::open_for_serving(&[path], limits)?;
    let workers = gamja_agent::lifecycle::ApprovalWorkers::start(&[(&owner, 1)])?;
    let rt = TableRuntime::open(
        owner.raw_store(),
        owner.runtime().clone(),
        table_runtime_cfg(Some(32)),
    )?;
    let schema = table_schema_with_gsi_and_vec(id, name);
    rt.create_table(&schema)?;
    Ok((dir, workers, rt, schema))
}

pub(super) fn branch_context(id: &BranchId) -> TableBranchContext {
    TableBranchContext {
        branch_name: Some(id.as_str().to_owned()),
        as_of_ms: None,
    }
}

pub(super) fn put_req(table_id: TableId, item: Item) -> PutItemReq {
    PutItemReq {
        table_id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    }
}

pub(super) fn test_put(tid: TableId, pk: &str, value: &str) -> PutItemReq {
    put_req(tid, make_row(pk, 1, value, "c", [1.0, 0.0, 0.0, 0.0]))
}

pub(super) fn diff_req(source: &BranchId, limit: usize) -> DiffBranchReq {
    DiffBranchReq {
        source_branch: source.clone(),
        target_branch: BranchId::main(),
        cursor: None,
        limit: Some(limit),
    }
}

pub(super) fn merge_req(id: &BranchId, strategy: MergeStrategy, merge_id: &str) -> MergeBranchReq {
    MergeBranchReq {
        source_branch: id.clone(),
        target_branch: BranchId::main(),
        strategy,
        merge_id: Some(merge_id.into()),
    }
}

pub(super) fn test_merge_req(id: &BranchId, merge_id: &str) -> MergeBranchReq {
    merge_req(id, MergeStrategy::FailOnConflict, merge_id)
}

pub(super) fn branch_req(
    id: &BranchId,
    parent: Option<BranchId>,
    scope: BranchScope,
) -> CreateBranchReq {
    CreateBranchReq {
        branch_id: id.clone(),
        parent_branch: parent,
        scope,
        as_of: None,
        owner: None,
    }
}

pub(super) fn create_table_branch(
    rt: &TableRuntime,
    id: &BranchId,
    name: &str,
    parent: Option<BranchId>,
) -> Result<()> {
    rt.branch_store()
        .create_branch(&branch_req(id, parent, BranchScope::Table(name.into())))?;
    Ok(())
}

pub(super) fn merge_replay_body() -> Vec<u8> {
    let mut body = vec![0; 512 * 1024];
    blake3::Hasher::new()
        .update(b"journal replay")
        .finalize_xof()
        .fill(&mut body[..256 * 1024]);
    body
}
