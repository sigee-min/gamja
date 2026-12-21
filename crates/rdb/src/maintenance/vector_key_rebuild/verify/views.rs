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

fn tally(counts: &mut BTreeMap<[u8; 32], usize>, digest: [u8; 32]) {
    *counts.entry(digest).or_insert(0) += 1;
}

fn check_counts(
    src: &BTreeMap<[u8; 32], usize>,
    dst: &BTreeMap<[u8; 32], usize>,
    root: u32,
    oid: u32,
    scope: ViewScope<'_>,
) -> Result<(), MaintenanceError> {
    if src == dst {
        return Ok(());
    }
    Err(fail(match scope {
        ViewScope::Branch(b) => format!("branch view mismatch on branch \"{b}\" table_oid={oid}"),
        ViewScope::AsOf(g) => {
            format!("AS OF generation {g} view mismatch on (db={root}, oid={oid})")
        }
    }))
}

fn logical_view_multiset(
    snap: &Snapshot,
    cat: &CatalogPin,
    root: u32,
    oid: u32,
    scope: ViewScope<'_>,
    slab: &dyn SlabPort,
) -> Result<BTreeMap<[u8; 32], usize>, MaintenanceError> {
    let (bid, as_of) = match scope {
        ViewScope::Branch(b) => (Some(b), None),
        ViewScope::AsOf(g) => (None, Some(AsOfPoint::Generation(g))),
    };
    let tbl = cat
        .resolve_table(root, oid, bid)
        .ok_or_else(|| fail("missing table in view check"))?;
    let (col_types, missing) = (tbl.column_types(), prepare_missing_defaults(tbl));
    let entries = scan_prefix_all(snap, bid, as_of, &table_row_prefix(root, oid))
        .map_err(|e| fail(format!("scan view: {e}")))?;
    let mut counts = BTreeMap::new();
    for (_, v) in entries {
        let vals = decode_tuple(&v, &col_types, &missing, slab)
            .map_err(|e| fail(format!("decode view row: {e}")))?;
        let mut h = blake3::Hasher::new();
        hash_values_bit_exact(&vals, &mut h);
        tally(&mut counts, *h.finalize().as_bytes());
    }
    Ok(counts)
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
            let sc = ViewScope::Branch(bid);
            let f = |s| logical_view_multiset(s, cat, root, oid, sc, slab);
            check_counts(&f(src)?, &f(dst)?, root, oid, sc)?;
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
            let sc = ViewScope::AsOf(cut);
            let f = |s| logical_view_multiset(s, cat, root, oid, sc, slab);
            check_counts(&f(src)?, &f(dst)?, root, oid, sc)?;
        }
        verified = verified.saturating_add(1);
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_view_preserves_duplicate_multiplicities() {
        let count = |xs: &[[u8; 32]]| {
            let mut m = BTreeMap::new();
            xs.iter().for_each(|&d| tally(&mut m, d));
            m
        };
        let [a, b] = [[1; 32], [2; 32]];
        let src = count(&[a, a, b]);
        let cases: [(&[[u8; 32]], bool); 3] =
            [(&[b, a, a], true), (&[a, b, b], false), (&[a, b], false)];
        let scopes = [
            (
                ViewScope::Branch("rdb/b"),
                "branch view mismatch on branch \"rdb/b\" table_oid=1",
            ),
            (
                ViewScope::AsOf(1),
                "AS OF generation 1 view mismatch on (db=1, oid=1)",
            ),
        ];
        for (scope, msg) in scopes {
            for (dst, ok) in cases {
                let got = check_counts(&src, &count(dst), 1, 1, scope);
                let want = (!ok).then(|| (ExitCode::VerificationFailed, msg.to_string()));
                assert_eq!(got.err().map(|e| (e.code, e.message)), want);
            }
        }
    }
}
