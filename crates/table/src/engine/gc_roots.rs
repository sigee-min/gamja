//! `contracts::slab::ExtentRootVisitor` implementation for `crates/table` (Tables, Vector/Sparse
//! cold tiering manifests, Auto-RAG metadata, and COW branch table overlays/history).

use crate::engine::{
    codec::{
        ROW_TAG_SLAB, ROW_TAG_SLAB_MULTI, cold_manifest::visit_nested, decode_slab_row_ptrs,
        row_is_expired,
    },
    store_io::scan_snapshot_prefix,
};
use crate::keys::{ColdManifestKind, is_stored_row};
use branch::keys as bkeys;
use contracts::{
    auto_rag::{AUTO_RAG_DLQ_PREFIX, AUTO_RAG_IDX_PREFIX},
    slab::{
        ExtentPtr, ExtentRootDomain, ExtentRootSink, ExtentRootVisitor, SlabPort, TracedExtentRoot,
    },
    table::TABLE_KEY_PREFIX,
};
use model::Result;
use std::sync::Arc;
use volume::{Snapshot, Store};

/// Unified [`ExtentRootVisitor`] tracing 100% of live `SlabPort` [`ExtentPtr`]s owned by
/// `TableEngine` (base rows, Auto-RAG records, cold vector/sparse manifests, and branch overlays).
pub struct TableExtentRootVisitor {
    store: Arc<Store>,
    slab: Arc<dyn SlabPort>,
}

impl TableExtentRootVisitor {
    pub fn new(store: Arc<Store>, slab: Arc<dyn SlabPort>) -> Self {
        Self { store, slab }
    }
}

impl ExtentRootVisitor for TableExtentRootVisitor {
    fn domain(&self) -> ExtentRootDomain {
        ExtentRootDomain::Table
    }

    fn visit_extent_roots(
        &self,
        store_id: Option<[u8; 16]>,
        sink: &mut dyn ExtentRootSink,
    ) -> Result<()> {
        if store_id.is_some_and(|wanted| self.store.id() != wanted) {
            return Ok(());
        }
        let snap = self.store.snapshot()?;
        visit_table_snapshot_extents(&snap, self.slab.as_ref(), sink)
    }
}

/// Trace all live `TableEngine` & `Auto-RAG` `SlabPort` [`ExtentPtr`]s directly from `snap`.
pub fn visit_table_snapshot_extents(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    branch::require_ordered_history(snap)?;
    // 1. Live `\x82tbl/` entries (spilled rows, vector/sparse blobs, and cold manifests).
    scan_snapshot_prefix(snap, TABLE_KEY_PREFIX, None, true, |key, val| {
        emit_table_value_extents(key, val, slab, sink)?;
        Ok(true)
    })?;

    // 2. Live Auto-RAG slab-spilled index and DLQ entries.
    for prefix in [AUTO_RAG_IDX_PREFIX, AUTO_RAG_DLQ_PREFIX] {
        scan_snapshot_prefix(snap, prefix, None, true, |_, val| {
            emit_tagged_slab_ptrs(val, sink)?;
            Ok(true)
        })?;
    }

    // 3. Branch overlays (`\x82br/`), base history (`\x82branch_hi2/`), and overlay history (`\x82branch_oh2/`).
    scan_snapshot_prefix(snap, bkeys::OVERLAY, None, true, |key, val| {
        let (_, uk) = bkeys::decode_branch_overlay_key(key)?;
        if is_table_or_rag_key(uk)
            && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
        {
            emit_table_value_extents(uk, raw, slab, sink)?;
        }
        Ok(true)
    })?;

    for sub in [TABLE_KEY_PREFIX, AUTO_RAG_IDX_PREFIX, AUTO_RAG_DLQ_PREFIX] {
        let pfx = bkeys::history_namespace(sub);
        scan_snapshot_prefix(snap, &pfx, None, true, |key, val| {
            let (uk, _) = bkeys::decode_branch_hist_key(key)?;
            if is_table_or_rag_key(&uk)
                && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
            {
                emit_table_value_extents(&uk, raw, slab, sink)?;
            }
            Ok(true)
        })?;
    }

    scan_snapshot_prefix(snap, bkeys::OHIST, None, true, |key, val| {
        let (_, uk, _) = bkeys::decode_branch_ohist_key(key)?;
        if is_table_or_rag_key(&uk)
            && let bkeys::OverlayHistoryEntry::Live(raw) = bkeys::decode_overlay_history_value(val)?
        {
            emit_table_value_extents(&uk, raw, slab, sink)?;
        }
        Ok(true)
    })?;

    Ok(())
}

fn is_table_or_rag_key(key: &[u8]) -> bool {
    key.starts_with(TABLE_KEY_PREFIX)
        || key.starts_with(AUTO_RAG_IDX_PREFIX)
        || key.starts_with(AUTO_RAG_DLQ_PREFIX)
}

fn emit_tagged_slab_ptrs(raw: &[u8], sink: &mut dyn ExtentRootSink) -> Result<()> {
    if matches!(
        raw.first().copied(),
        Some(ROW_TAG_SLAB | ROW_TAG_SLAB_MULTI | contracts::slab::acquisition::row::TAG)
    ) && let Ok(ptrs) = decode_slab_row_ptrs(raw)
    {
        for ptr in ptrs {
            emit_table_ptr(sink, ptr)?;
        }
    }
    Ok(())
}

fn emit_table_value_extents(
    user_key: &[u8],
    raw: &[u8],
    slab: &dyn SlabPort,
    sink: &mut dyn ExtentRootSink,
) -> Result<()> {
    if is_stored_row(user_key)
        && (contracts::slab::acquisition::row::owned(raw) || row_is_expired(raw))
    {
        for ptr in decode_slab_row_ptrs(raw)? {
            emit_table_ptr(sink, ptr)?;
        }
        return Ok(());
    }
    let Some(kind) = ColdManifestKind::from_key(user_key) else {
        return emit_tagged_slab_ptrs(raw, sink);
    };
    let source = decode_slab_row_ptrs(raw)?;
    for &ptr in &source {
        emit_table_ptr(sink, ptr)?;
    }
    visit_nested(kind, raw, &source, slab, |ptr| emit_table_ptr(sink, ptr))
}

fn emit_table_ptr(sink: &mut dyn ExtentRootSink, ptr: ExtentPtr) -> Result<()> {
    sink.visit_extent(TracedExtentRoot {
        domain: ExtentRootDomain::Table,
        ptr,
    })
}
