//! Paired branch and `AS OF` logical view verification for offline rebuild candidates.

use super::super::{
    CatalogPin, ExitCode, MaintenanceError,
    inspect::{InspectionPlan, ScopeKind, hash_values_bit_exact, parse_branch_id},
};
use crate::{
    expr::prepare_missing_defaults,
    storage::{branch_io::scan_prefix_all, keys::table_row_prefix, tuple::decode_tuple},
};
use contracts::{branch::AsOfPoint, slab::SlabPort};
use std::collections::{BTreeMap, BTreeSet};
use volume::Snapshot;

#[derive(Clone, Copy)]
enum ViewScope<'a> {
    Branch(&'a str),
    AsOf(u64),
}

fn fail(msg: impl Into<String>) -> MaintenanceError {
    MaintenanceError::new(ExitCode::VerificationFailed, msg)
}

fn logical_view_multiset(
    snap: &Snapshot,
    cat: &CatalogPin,
    root_db_id: u32,
    table_oid: u32,
    scope: ViewScope<'_>,
    slab: &dyn SlabPort,
) -> Result<BTreeMap<[u8; 32], usize>, MaintenanceError> {
    let (branch_id, as_of) = match scope {
        ViewScope::Branch(bid) => (Some(bid), None),
        ViewScope::AsOf(cut) => (None, Some(AsOfPoint::Generation(cut))),
    };
    let tbl = cat
        .resolve_table(root_db_id, table_oid, branch_id)
        .ok_or_else(|| fail("missing table in view check"))?;
    let col_types = tbl.column_types();
    let missing = prepare_missing_defaults(tbl);
    let prefix = table_row_prefix(root_db_id, table_oid);
    let entries = scan_prefix_all(snap, branch_id, as_of, &prefix)
        .map_err(|e| fail(format!("scan view: {e}")))?;
    let mut counts = BTreeMap::new();
    for (_, v) in entries {
        let vals = decode_tuple(&v, &col_types, &missing, slab)
            .map_err(|e| fail(format!("decode view row: {e}")))?;
        let mut h = blake3::Hasher::new();
        hash_values_bit_exact(&vals, &mut h);
        *counts.entry(*h.finalize().as_bytes()).or_insert(0) += 1;
    }
    Ok(counts)
}

fn verify_pair(
    src: &Snapshot,
    dst: &Snapshot,
    cat: &CatalogPin,
    slab: &dyn SlabPort,
    root: u32,
    oid: u32,
    scope: ViewScope<'_>,
) -> Result<(), MaintenanceError> {
    let src_counts = logical_view_multiset(src, cat, root, oid, scope, slab)?;
    let dst_counts = logical_view_multiset(dst, cat, root, oid, scope, slab)?;
    if src_counts == dst_counts {
        return Ok(());
    }
    Err(fail(match scope {
        ViewScope::Branch(bid) => {
            format!("branch view mismatch on branch \"{bid}\" table_oid={oid}")
        }
        ViewScope::AsOf(cut) => {
            format!("AS OF generation {cut} view mismatch on (db={root}, oid={oid})")
        }
    }))
}

pub(super) fn verify_branch_views(
    src: &Snapshot,
    dst: &Snapshot,
    plan: &InspectionPlan,
    cat: &CatalogPin,
    slab: &dyn SlabPort,
) -> Result<u64, MaintenanceError> {
    let mut verified = 0u64;
    for bid in &plan.branches {
        let _ = parse_branch_id(bid)?;
        let Some(db) = cat.database_for_branch(bid) else {
            continue;
        };
        let root = db.parent_db_id.unwrap_or(db.db_id);
        let oids: BTreeSet<u32> = plan
            .rows
            .iter()
            .filter(|r| r.root_db_id == root)
            .map(|r| r.table_oid)
            .collect();
        for oid in oids {
            verify_pair(src, dst, cat, slab, root, oid, ViewScope::Branch(bid))?;
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

pub(super) fn verify_as_of_views(
    src: &Snapshot,
    dst: &Snapshot,
    plan: &InspectionPlan,
    cat: &CatalogPin,
    slab: &dyn SlabPort,
) -> Result<u64, MaintenanceError> {
    let mut cuts: BTreeSet<u64> = cat.snapshots.iter().map(|s| s.snapshot_seq).collect();
    for r in &plan.rows {
        if let ScopeKind::MainHist(g) = r.scope {
            if g > 0 {
                cuts.insert(g.saturating_sub(1));
            }
            cuts.insert(g);
        }
    }
    let tables: BTreeSet<(u32, u32)> = plan
        .rows
        .iter()
        .map(|r| (r.root_db_id, r.table_oid))
        .collect();
    let mut verified = 0u64;
    for cut in cuts {
        for &(root, oid) in &tables {
            verify_pair(src, dst, cat, slab, root, oid, ViewScope::AsOf(cut))?;
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::{ColumnDef, TableMeta};
    use crate::storage::{branch_io::RDB_COMMIT_SEQ_KEY, keys::table_row_key, tuple::encode_tuple};
    use volume::{DEFAULT_KV_COMMIT_TIMEOUT as T, KvOp::Put, Limits, Store, device::Group};
    use {
        branch::keys::*, contracts::branch::*, contracts::rdb::RdbColumnType::Text,
        contracts::rdb::RdbValue,
    };

    #[test]
    fn logical_view_preserves_duplicate_multiplicities() {
        let dir = tempfile::tempdir().unwrap();
        let slab = contracts_test_support::MemSlab::default();
        let cat = CatalogPin {
            cluster_id: String::new(),
            schema_epoch: 1,
            databases: vec![],
            schemas: vec![],
            tables: vec![TableMeta {
                table_oid: 1,
                db_id: 1,
                schema_name: "public".into(),
                name: "rd".into(),
                owner: String::new(),
                columns: vec![ColumnDef {
                    name: "t".into(),
                    col_type: Text,
                    nullable: true,
                    default_sql: None,
                    is_serial: false,
                    is_identity: false,
                    is_primary_key: false,
                    is_unique: false,
                }],
                constraints: vec![],
                primary_key_cols: vec![],
                schema_version: 1,
                created_at_ms: 0,
            }],
            indexes: vec![],
            roles: vec![],
            snapshots: vec![],
        };
        let bid = parse_branch_id("rdb/b").unwrap();
        let meta = branch::encode_branch_ref(&BranchRef {
            branch_id: bid.clone(),
            parent_branch: None,
            scope: BranchScope::Table("t".into()),
            base_generation: 2,
            base_timestamp_ms: 0,
            created_at_ms: 0,
            overlay_key_count: 0,
            status: BranchStatus::Active,
            owner: None,
        })
        .unwrap();
        let make = |f: &str, rows: &[(u64, &str)]| {
            let st = Store::new(
                Group::create_image(dir.path().join(f), 16 << 20).unwrap(),
                Limits::default(),
            )
            .unwrap();
            let mut ops = vec![
                (branch_meta_key(&bid), meta.clone()),
                (RDB_COMMIT_SEQ_KEY.to_vec(), 2u64.to_be_bytes().to_vec()),
            ];
            for &(rid, s) in rows {
                let uk = table_row_key(
                    1,
                    1,
                    &[&[0x02][..], &(rid ^ (1 << 63)).to_be_bytes()].concat(),
                );
                let v = encode_live_value(
                    &encode_tuple(1, &[Text], &[RdbValue::Text(s.into())], &slab)
                        .unwrap()
                        .bytes,
                )
                .unwrap();
                ops.extend([
                    (branch_overlay_key(&bid, &uk).unwrap(), v.clone()),
                    (branch_hist_key(&uk, 2).unwrap(), v),
                ]);
            }
            st.commit_kv_ops(&ops.iter().map(|(k, v)| Put(k, v)).collect::<Vec<_>>(), T)
                .unwrap();
            st.snapshot().unwrap()
        };
        let src = make("s", &[(1, "A"), (2, "A"), (3, "B")]);
        let cases = [
            (make("p", &[(10, "B"), (20, "A"), (30, "A")]), true),
            (make("r", &[(1, "A"), (2, "B"), (3, "B")]), false),
            (make("m", &[(1, "A"), (2, "B")]), false),
        ];
        for (sc, want) in [
            (
                ViewScope::Branch("rdb/b"),
                "branch view mismatch on branch \"rdb/b\" table_oid=1",
            ),
            (
                ViewScope::AsOf(1),
                "AS OF generation 1 view mismatch on (db=1, oid=1)",
            ),
        ] {
            for (dst, ok) in &cases {
                let got =
                    verify_pair(&src, dst, &cat, &slab, 1, 1, sc).map_err(|e| (e.code, e.message));
                assert_eq!(
                    got,
                    if *ok {
                        Ok(())
                    } else {
                        Err((ExitCode::VerificationFailed, want.into()))
                    }
                );
            }
        }
    }
}
