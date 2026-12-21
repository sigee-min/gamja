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
use std::collections::BTreeSet;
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
) -> Result<BTreeSet<[u8; 32]>, MaintenanceError> {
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
    let mut set = BTreeSet::new();
    for (_, v) in entries {
        let vals = decode_tuple(&v, &col_types, &missing, slab)
            .map_err(|e| fail(format!("decode view row: {e}")))?;
        let mut h = blake3::Hasher::new();
        hash_values_bit_exact(&vals, &mut h);
        set.insert(*h.finalize().as_bytes());
    }
    Ok(set)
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
    let src_set = logical_view_multiset(src, cat, root, oid, scope, slab)?;
    let dst_set = logical_view_multiset(dst, cat, root, oid, scope, slab)?;
    if src_set == dst_set {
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
