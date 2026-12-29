use super::fixtures::{
    base_table_schema, branch_context, create_table_branch, diff_req, put_req, table_runtime_cfg,
    test_merge_req,
};
use contracts::{
    branch::{BranchId, MergePass},
    table::{AttributeValue, KeyScalar, TableId, TableKey},
};
use gamja_agent::table_runtime::TableRuntime;
use model::Result;
use std::{collections::BTreeMap, sync::Arc, time::Duration};

#[test]
fn ac6_delta_reads() -> Result<()> {
    delta_reads(1000)
}

#[test]
#[ignore = "heavy: million-row branch"]
fn ac6_diff_and_merge_read_cost_scales_with_delta_independent_of_table_size() -> Result<()> {
    delta_reads(1_000_000)
}

fn measure_for_table_size(total_rows: i64, changed_rows: i64) -> Result<(u64, u64)> {
    let dir = tempfile::tempdir()?;
    let disks = vec![pool::DiskSpec {
        disk_id: "scale".into(),
        control_path: dir.path().join("scale"),
        devices: vec![],
        media_class: placement::MediaClass::Nvme,
        shards_override: Some(4),
    }];
    pool::microstore::create_missing_images(&Default::default(), &disks, 4 << 30)?;
    let stores = pool::MicroStoreRouter::open(Default::default(), disks)?;
    assert_eq!(stores.shards().len(), 4);
    let tid = TableId(506);
    let shard = stores.shard_for_key_healthy(&tid.0.to_be_bytes())?;
    let _workers = gamja_agent::lifecycle::ApprovalWorkers::start(&[(&shard.owner, 1)])?;
    let store = shard.raw_store();
    let rt = TableRuntime::open(
        Arc::clone(&store),
        shard.runtime().clone(),
        table_runtime_cfg(None),
    )?;
    let schema = base_table_schema(tid.0, "scale_tbl", false);
    rt.create_table(&schema)?;

    // Populate the real row keyspace with the canonical codec in bounded batches.
    // Fixture preparation is deliberately outside the measured production diff/merge path.
    let row = |i: i64, v: &str| {
        let pk = format!("row-{i:06}");
        let item = BTreeMap::from([
            ("pk".into(), AttributeValue::S(pk.clone())),
            ("v".into(), AttributeValue::S(v.into())),
        ]);
        (pk, item)
    };
    for start in (0..total_rows).step_by(256) {
        let mut tx = table::engine::write_tx::TableWriteTx::new(
            store.snapshot()?,
            Arc::clone(rt.engine().slab_port()),
        );
        for i in start..(start + 256).min(total_rows) {
            let (pk, item) = row(i, "base");
            let key = table::keys::row_key(
                tid,
                &TableKey {
                    pk: KeyScalar::String(pk),
                    sk: None,
                },
            )?;
            let raw = table::engine::codec::encode_row_for_write_tx(&mut tx, &item, None)?;
            tx.put(&key, &raw)?;
        }
        tx.apply_to_store(&store, Duration::from_secs(5))?;
    }
    store.flush_delta_overlay()?;

    let br = BranchId::parse("feat/scale-10")?;
    create_table_branch(&rt, &br, "scale_tbl", None)?;
    let ctx = branch_context(&br);
    for i in 0..changed_rows {
        rt.engine()
            .put_item_branch(&put_req(tid, row(i, "changed").1), Some(&ctx))?;
    }

    // Visibility checks probe the absent DDL drop marker and (since #2036)
    // migration checkpoint on positive Bloom hints. Measure those optional
    // point reads separately from the one required schema read.
    let before = store.logical_key_reads();
    rt.engine().get_table_schema(tid)?;
    let schema_reads = store.logical_key_reads() - before;
    assert!((1..=3).contains(&schema_reads));
    let marker_reads = (schema_reads - 1) * changed_rows as u64;

    let bs = rt.branch_store();
    let (page, diff_stats) = bs.diff_branches_with_stats(&diff_req(&br, 100))?;
    assert_eq!(page.entries.len(), changed_rows as usize);

    let request = test_merge_req(&br, "ac6-merge");
    // Check stops just before lifecycle locks. Apply reaches its first
    // lease check just after revalidation, before writing the source fence.
    // Measure that interval independently of the row and index work below.
    let (_, check) = bs.merge_branch_checked(
        &request,
        100,
        MergePass::Check(&mut |_| panic!("unexpected conflict")),
        |_| Ok(()),
        || Ok(()),
    )?;
    let before = store.logical_key_reads();
    let admitted = std::cell::OnceCell::new();
    let (report, merge_stats) = bs.merge_branch_checked(
        &request,
        100,
        MergePass::Apply,
        |_| Ok(()),
        || {
            admitted.get_or_init(|| store.logical_key_reads() - before);
            Ok(())
        },
    )?;
    // Unlocked preflight can race source replacement (live ref), overlay
    // writes (live and snapshot state), rebinding (live binding) or a
    // changed cursor (live and snapshot progress bytes). These six point
    // reads occur once per admission, independent of table and delta size.
    let admission_reads = admitted.into_inner().unwrap() - check.total_data_reads();
    assert_eq!(admission_reads, 1 + 2 + 1 + 2);
    assert_eq!(report.applied, changed_rows as u64);
    // Each diff row checks visibility once. Merge checks it seven times:
    // preflight, key and payload decoding, merge validation, put preparation,
    // transactional schema lookup and the final lifecycle fence.
    let diff = diff_stats.total_data_reads();
    let merge = merge_stats.total_data_reads();
    assert_eq!(diff, 4 + 4 * changed_rows as u64 + marker_reads);
    // Since #1910, main_history_active confirms the Bloom hint before
    // staging preimages. The source branch stays pinned throughout merge,
    // so each row transaction reads exactly one PIN (scan limit 1) and
    // returns before probing TS, regardless of the base table size.
    // Release tracking must reuse the row preimage and append fresh history
    // without looking up either key again, even with the durability bridge.
    let pin_reads = report.applied;
    assert_eq!(
        merge,
        12 + admission_reads + 26 * changed_rows as u64 + 7 * marker_reads + pin_reads
    );
    Ok((diff, merge))
}

fn delta_reads(rows: i64) -> Result<()> {
    measure_for_table_size(50, 3)?;
    measure_for_table_size(50, 10)?;
    let (diff_large, merge_large) = measure_for_table_size(rows, 10)?;

    assert!(
        diff_large <= 64,
        "expected O(10) diff reads, got {diff_large}"
    );
    assert!(
        merge_large <= 512,
        "expected O(10) merge reads, got {merge_large}"
    );
    Ok(())
}
