//! Phase A2 (#1482) deterministic regression tests covering all 6 acceptance criteria:
//! 1. Table branch merge (100 rows) updates every GSI, emits 100 CDC `Insert` records, and makes
//!    merged embeddings immediately visible to `vector_query` on `main` with no rebuild.
//! 2. Bucket branch merge on a K=4 multi-shard `AgentNode` creates new object versions on `main`
//!    through the ordinary ObjectService publication path.
//! 3. Three-way conflict detection (`main_etag != base_etag`): `FailOnConflict` writes nothing;
//!    `PreferBranch` and `PreferMain` resolve deterministically.
//! 4. Killing merge after page 1 and resuming with the same `merge_id` applies each key once
//!    (also covered in `crates/pool/src/branch/tests.rs`).
//! 5. Diff & merge API JSON contains typed keys (decoded attribute maps & object keys) with zero
//!    hex keys (`key_hex` absent).
//! 6. Diff and merge data-read cost scales with `|delta|`, independent of total table size.

#[path = "branch_merge_keys.rs"]
mod branch_merge_keys;

// Re-exported for the sibling `branch_merge_keys` test module.
use self::fixtures::{create_table_branch, test_merge_req, test_put};
use crate::{j, wave16a_multishard::k4_agent_cfg};
use contracts::{
    branch::{BranchId, DiffBranchReq, MergeStrategy},
    table::{CdcEventKind, KeyScalar, TableId, TableKey, TablePort, TableSpec},
};
use gamja_agent::AgentNode;
use model::Result;
use std::net::{Ipv4Addr, SocketAddr};

#[path = "branch_typed_merge/fixtures.rs"]
mod fixtures;
#[path = "branch_typed_merge/observations.rs"]
mod observations;
#[path = "branch_typed_merge/recovery.rs"]
mod recovery;
#[path = "branch_typed_merge/scale.rs"]
mod scale;

#[test]
fn ac1_table_branch_merge_updates_every_gsi_emits_100_cdc_inserts_and_vector_query_finds_merged_embeddings()
-> Result<()> {
    let tid = TableId(501);
    let (_dir, _owner, rt, schema) = fixtures::open_gsi_table("ac1.img", tid.0, "docs_ac1")?;

    let br_id = BranchId::parse("feat/insert-100")?;
    create_table_branch(&rt, &br_id, "docs_ac1", None)?;
    let br_ctx = fixtures::branch_context(&br_id);

    for i in 0..100i64 {
        let emb = if i == 42 {
            [1.0, 0.0, 0.0, 0.0]
        } else {
            [0.0, 1.0, (i as f32) * 0.001, 0.0]
        };
        let item = fixtures::make_row(&format!("doc-{i:03}"), i, "batch-a", "cat-x", emb);
        rt.engine()
            .put_item_branch(&fixtures::put_req(tid, item), Some(&br_ctx))?;
    }

    // Before merge: main CDC has 0 records.
    assert_eq!(observations::cdc_records(&rt, tid, 200)?.len(), 0);
    let bs = rt.branch_store();

    // AC #5: typed diff has 100 decoded Table keys and ZERO hex keys in JSON.
    let diff = bs.diff_branches(&fixtures::diff_req(&br_id, 200))?;
    assert_eq!(diff.entries.len(), 100);
    assert!(diff.next_cursor.is_none());
    let diff_json = serde_json::to_string(&diff).unwrap();
    assert!(!diff_json.contains("key_hex"));
    assert!(matches!(
        &diff.entries[0].key,
        contracts::branch::DiffKey::Table { table, pk }
            if table == "docs_ac1" && pk.contains_key("pk") && pk.contains_key("sk")
    ));

    // Merge through TableMergeApplier -> TablePort::put_item.
    let report = bs.merge_branch(&test_merge_req(&br_id, "ac1-merge-100"))?;
    assert_eq!(report.applied, 100);
    assert!(report.conflicts.is_empty());
    assert!(report.committed_generation.is_some());

    // Verify CDC emitted 100 Insert records.
    let cdc_after = observations::cdc_records(&rt, tid, 200)?;
    assert_eq!(cdc_after.len(), 100);
    assert!(cdc_after.iter().all(|r| r.kind == CdcEventKind::Insert));

    // Drain GSI applier and verify EVERY GSI returns all 100 rows.
    let mut drained = 0usize;
    loop {
        let n = rt.gsi_apply_step()?;
        drained += n;
        if n == 0 {
            break;
        }
    }
    assert_eq!(drained, 100);
    observations::assert_gsi_counts(
        &rt,
        tid,
        &[("gsi_tag", "tag", "batch-a"), ("gsi_cat", "cat", "cat-x")],
        100,
    )?;

    // Verify vector query on `main` finds merged embedding (doc-042) with NO rebuild.
    observations::assert_vector_top_hit(&rt, tid, "vec_idx", vec![1.0, 0.0, 0.0, 0.0], "doc-042")?;
    observations::assert_branch_gsi_merge_contracts(&rt, tid, &schema.name)
}

#[test]
fn ac3_table_three_way_conflict_fail_prefer_main_and_prefer_branch() -> Result<()> {
    let tid = TableId(503);
    let (_dir, _owner, rt, _schema) = fixtures::open_gsi_table("ac3.img", tid.0, "orders_ac3")?;
    let bs = rt.branch_store();
    let tag = |pk| observations::get_row_tag(&rt, tid, pk);

    let put = |pk, tag| {
        fixtures::put_req(
            tid,
            fixtures::make_row(pk, 1, tag, "c", [0.0, 1.0, 0.0, 0.0]),
        )
    };

    // Base state on main: row k1 and row k2.
    for (pk, tag) in [("k1", "base-1"), ("k2", "base-2")] {
        rt.put_item(&put(pk, tag))?;
    }

    let b1 = BranchId::parse("feat/conflict-a")?;
    let b2 = BranchId::parse("feat/conflict-b")?;
    for b in [&b1, &b2] {
        create_table_branch(&rt, b, "orders_ac3", None)?;
    }

    // Concurrent write on main to k1.
    rt.put_item(&put("k1", "main-v2"))?;

    // Branch b1 modifies k1 (conflict) and inserts k3 (clean).
    let ctx1 = fixtures::branch_context(&b1);
    for (pk, tag) in [("k1", "branch-a"), ("k3", "clean-a")] {
        rt.engine().put_item_branch(&put(pk, tag), Some(&ctx1))?;
    }

    let merge = |b, s, id| bs.merge_branch(&fixtures::merge_req(b, s, id));
    // FailOnConflict: reports conflict on k1 and writes NOTHING (k3 must NOT exist on main).
    let fail = merge(&b1, MergeStrategy::FailOnConflict, "ac3-fail")?;
    assert_eq!(fail.conflicts.len(), 1);
    assert_eq!(fail.applied, 0);
    assert!(fail.committed_generation.is_none());
    assert_eq!(tag("k1")?.as_deref(), Some("main-v2"));
    assert_eq!(tag("k3")?, None);

    // PreferMain: skips k1 conflict (keeps main-v2) and applies k3 (clean-a).
    let pref_main = merge(&b1, MergeStrategy::PreferMain, "ac3-prefer-main")?;
    assert_eq!((pref_main.applied, pref_main.skipped), (1, 1));
    assert_eq!(tag("k1")?.as_deref(), Some("main-v2"));
    assert_eq!(tag("k3")?.as_deref(), Some("clean-a"));

    // PreferBranch on b2: overwrites k1 with branch-b.
    let ctx2 = fixtures::branch_context(&b2);
    rt.engine()
        .put_item_branch(&put("k1", "branch-b"), Some(&ctx2))?;
    let pref_branch = merge(&b2, MergeStrategy::PreferBranch, "ac3-prefer-branch")?;
    assert_eq!((pref_branch.applied, pref_branch.skipped), (1, 0));
    assert_eq!(tag("k1")?.as_deref(), Some("branch-b"));
    Ok(())
}

#[test]
fn table_merge_restart_after_mid_page_and_last_effect_keeps_exact_cdc_and_source_fence()
-> Result<()> {
    for (fail_after, page_size) in [(1, 1), (1, 1000), (2, 2)] {
        let dir = tempfile::tempdir()?;
        let cfg = k4_agent_cfg(
            "merge-restart",
            "rack-a",
            &dir.path().join("data"),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            false,
            32,
        );
        let staged = recovery::run_interrupted_table_merge(cfg.clone(), fail_after, page_size)?;
        recovery::verify_restarted_table_merge(cfg, &staged)?;
    }
    Ok(())
}

#[test]
fn table_merge_checkpoint_and_cdc_and_bucket_receipts_survive_primary_loss_and_follower_restart()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let (primary, follower, mut f_cfg) = recovery::start_replicated_pair(&dir)?;
    let (dataset, expected, previous) = recovery::replicate_bucket_prefix(&primary)?;
    recovery::verify_bucket_prefix(&follower.microstore_router(), dataset, &expected, &previous)?;
    let (tid, id, req, shard_id) = recovery::stage_replicated_table_merge(&primary)?;
    recovery::assert_replicated_merge_pending(
        &follower.microstore_router(),
        shard_id,
        &id,
        "replicated-merge-id",
    )?;
    primary.shutdown()?;
    follower.shutdown()?;
    f_cfg.network.rpc_bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let restarted = AgentNode::start(f_cfg)?;
    let stores = restarted.microstore_router();
    recovery::verify_bucket_prefix(&stores, dataset, &expected, &previous)?;
    recovery::assert_replicated_merge_pending(&stores, shard_id, &id, "replicated-merge-id")?;
    let tables = restarted
        .table_router()
        .expect("reopened follower table router");
    let rt = tables.engine_for_table(tid)?;
    assert_eq!(observations::cdc_count(&rt, tid)?, 1);
    assert!(
        rt.branch_store().merge_branch(&req).is_err(),
        "follower may not execute a pending merge"
    );
    drop((rt, tables, stores));
    restarted.shutdown()
}

#[test]
fn branch_table_rpc_isolation_and_routing() -> Result<()> {
    use contracts::{
        branch::BranchScope,
        branch_rpc::BranchRpcReq,
        table::{BranchTableRpcReqRef as Q, BranchTableRpcResp as R, *},
    };
    let k4 = crate::k4_harness::K4AgentNode::start("rpc-min")?;
    let node = k4.node();
    let spec = TableSpec::from(fixtures::table_schema_with_gsi_and_vec(1, "rpc_min"));
    let router = node.table_router().expect("router");
    let tid = router.create_table(&spec)?.id;
    let (ca, cert, key) = crate::test_pki().table_gateway_tls();
    let pool = transport::DirectPeerPool::new_mtls(ca, cert, key)?;
    let t = std::time::Duration::from_secs(5);
    let btc = pool.branch_table_client(node.rpc_addr(), t)?;
    let bid = BranchId::parse("feat/rpc")?;
    let ctx = fixtures::branch_context(&bid);
    let miss = fixtures::branch_context(&BranchId::parse("feat/miss")?);
    let br = fixtures::branch_req(&bid, None, BranchScope::Table("rpc_min".into()));
    pool.branch_client(node.rpc_addr(), t)?
        .call(&BranchRpcReq::CreateBranch(br))?;
    let put = fixtures::test_put(tid, "b1", "v");
    let get: GetItemReq = j(&format!(
        r#"{{"table_id":{},"key":{{"pk":{{"String":"b1"}},"sk":{{"Number":"1"}}}},"consistent_read":true,"expr_attr_names":{{}}}}"#,
        tid.0
    ));
    let vq: VectorQueryReq = j(&format!(
        r#"{{"table_id":{},"index_name":"vec_idx","vector":[1.0,0.0,0.0,0.0],"top_k":2,"nprobe":null,"oversample":null,"partition_key":null,"filter":null,"consistent_read":true,"include_vector":false,"include_item":false}}"#,
        tid.0
    ));
    let (req, c) = (&put, &ctx);
    assert!(matches!(
        btc.call(Q::PutItem { req, ctx: c })?,
        R::PutItem(_)
    ));
    assert!(
        matches!(btc.call(Q::GetItem { req: &get, ctx: c })?, R::GetItem(r) if r.item.is_some())
    );
    assert!(
        matches!(btc.call(Q::GetItem { req: &get, ctx: &miss })?, R::Err(e) if e.kind == "not_found")
    );
    assert!(
        matches!(btc.call(Q::VectorQuery { req: &vq, ctx: c })?, R::VectorQuery(r) if r.hits.len() == 1 && r.hits[0].key.pk == KeyScalar::String("b1".into()))
    );
    let eng = router.engine_for_table(tid)?;
    assert!(eng.get_item(&get)?.item.is_none() && eng.vector_query(&vq)?.hits.is_empty());
    k4.shutdown()
}
