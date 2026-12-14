//! `contracts::slab::ExtentRootVisitor` implementation for `crates/rdb`.
//!
//! Traces 100% of live `SlabFabric` [`ExtentPtr`]s owned by RDB across every shard store:
//! - Live primary row TOAST pointers (`\x83rdb/r*`)
//! - COW branch overlay live row TOAST pointers (`\x82br/<id>\0\x83rdb/r*`)
//! - Pinned branch history live row TOAST pointers (`\x82branch_hist/\x83rdb/r*` and `\x82branch_ohist/<id>\0\x83rdb/r*`)
//! - Persisted `pgvector` HNSW/SPFresh centroid directory extents (`\x83rdb/v*m`)

use super::{RdbStoreRouter, keys::is_rdb_row_key, tuple::collect_toast_ptrs_raw};
use branch::keys as bkeys;
use contracts::slab::{
    ExtentPtr, ExtentRootDomain, ExtentRootSink, ExtentRootVisitor, TracedExtentRoot,
};
use model::Result;
use std::sync::Arc;
use volume::{Snapshot, tree::MAX_SCAN};

const RDB_ROW_PREFIX: &[u8] = b"\x83rdb/r";
use contracts::slab::release_intent::RDB_VECTOR_PREFIX as RDB_VEC_PREFIX;

/// Traces all live `SlabFabric` `ExtentPtr` roots owned by `crates/rdb` across its shard router.
pub struct RdbExtentRootVisitor {
    router: Arc<dyn RdbStoreRouter>,
}

impl RdbExtentRootVisitor {
    pub fn new(router: Arc<dyn RdbStoreRouter>) -> Self {
        Self { router }
    }
}

impl ExtentRootVisitor for RdbExtentRootVisitor {
    fn domain(&self) -> ExtentRootDomain {
        ExtentRootDomain::Rdb
    }

    fn visit_extent_roots(
        &self,
        store_id: Option<[u8; 16]>,
        sink: &mut dyn ExtentRootSink,
    ) -> Result<()> {
        for store in self.router.all_stores() {
            if store_id.is_some_and(|wanted| store.id() != wanted) {
                continue;
            }
            let snap = store.snapshot()?;
            visit_rdb_snapshot_extents(&snap, sink)?;
        }
        Ok(())
    }
}

/// Trace all live RDB TOAST and vector-index `ExtentPtr` roots directly from `snap`.
pub fn visit_rdb_snapshot_extents(snap: &Snapshot, sink: &mut dyn ExtentRootSink) -> Result<()> {
    // 1. Live main-trunk RDB primary rows (`\x83rdb/r*`).
    scan_prefix(snap, RDB_ROW_PREFIX, |_, val| {
        for ptr in collect_toast_ptrs_raw(val)? {
            emit_rdb_ptr(sink, ptr)?;
        }
        Ok(())
    })?;

    // 2. Persisted pgvector HNSW/SPFresh manifests (`\x83rdb/v<db_id:4><index_oid:4>m`).
    scan_prefix(snap, RDB_VEC_PREFIX, |key, val| {
        if key.len() == RDB_VEC_PREFIX.len() + 9
            && key.last() == Some(&b'm')
            && let Some(ptr) = crate::vector_idx::directory_pointer(val)?
        {
            emit_rdb_ptr(sink, ptr)?;
        }
        Ok(())
    })?;

    // 3. COW branch overlays (`\x82br/<id>\0\x83rdb/r*`).
    scan_prefix(snap, bkeys::OVERLAY, |key, val| {
        if let Ok((_, uk)) = bkeys::decode_branch_overlay_key(key)
            && is_rdb_row_key(uk)
            && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
        {
            for ptr in collect_toast_ptrs_raw(raw)? {
                emit_rdb_ptr(sink, ptr)?;
            }
        }
        Ok(())
    })?;

    // 4. Pinned COW history pre-images (`\x82branch_hist/\x83rdb/r*` and `\x82branch_ohist/`).
    let mut rdb_hist_row_pfx = Vec::with_capacity(bkeys::HIST.len() + RDB_ROW_PREFIX.len());
    rdb_hist_row_pfx.extend_from_slice(bkeys::HIST);
    rdb_hist_row_pfx.extend_from_slice(RDB_ROW_PREFIX);
    scan_prefix(snap, &rdb_hist_row_pfx, |_, val| {
        if let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)? {
            for ptr in collect_toast_ptrs_raw(raw)? {
                emit_rdb_ptr(sink, ptr)?;
            }
        }
        Ok(())
    })?;

    scan_prefix(snap, bkeys::OHIST, |key, val| {
        if let Ok((_, uk, _)) = bkeys::decode_branch_ohist_key(key)
            && is_rdb_row_key(uk)
            && let bkeys::OverlayHistoryEntry::Live(raw) = bkeys::decode_overlay_history_value(val)?
        {
            for ptr in collect_toast_ptrs_raw(raw)? {
                emit_rdb_ptr(sink, ptr)?;
            }
        }
        Ok(())
    })?;

    Ok(())
}

fn emit_rdb_ptr(sink: &mut dyn ExtentRootSink, ptr: ExtentPtr) -> Result<()> {
    sink.visit_extent(TracedExtentRoot {
        domain: ExtentRootDomain::Rdb,
        ptr,
    })
}

fn scan_prefix(
    snap: &Snapshot,
    prefix: &[u8],
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<()>,
) -> Result<()> {
    if !snap.may_contain_prefix(prefix) {
        return Ok(());
    }
    let mut cursor: Option<Vec<u8>> = None;
    loop {
        let page = snap.scan_prefix(prefix, cursor.as_deref(), MAX_SCAN)?;
        if page.entries.is_empty() {
            break;
        }
        let len = page.entries.len();
        cursor = page.entries.last().map(|(k, _)| k.clone());
        for (k, v) in &page.entries {
            visit(k, v)?;
        }
        if len < MAX_SCAN {
            break;
        }
    }
    Ok(())
}
