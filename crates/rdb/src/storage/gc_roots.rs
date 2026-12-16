//! `contracts::slab::ExtentRootVisitor` implementation for `crates/rdb`.
//!
//! Traces 100% of live `SlabFabric` [`ExtentPtr`]s owned by RDB across every shard store:
//! - Live primary row TOAST pointers (`\x83rdb/r*`)
//! - COW branch overlay live row TOAST pointers (`\x82br/<id>\0\x83rdb/r*`)
//! - Pinned branch history live row TOAST pointers (`\x82branch_hi2/\x83rdb/r*` and `\x82branch_oh2/<id>\0\x83rdb/r*`)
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
    branch::require_ordered_history(snap)?;
    // 1. Live main-trunk RDB primary rows (`\x83rdb/r*`).
    scan_prefix(snap, RDB_ROW_PREFIX, |_, val| {
        for ptr in collect_toast_ptrs_raw(val)? {
            emit_rdb_ptr(sink, ptr)?;
        }
        Ok(())
    })?;

    // 2. Persisted pgvector HNSW/SPFresh manifests (`\x83rdb/v<db_id:4><index_oid:4>m`).
    scan_prefix(snap, RDB_VEC_PREFIX, |key, val| {
        if key.len() == RDB_VEC_PREFIX.len() + 9 && key.last() == Some(&b'm') {
            emit_rdb_ptr(sink, crate::vector_idx::directory_pointer(val)?)?;
        }
        Ok(())
    })?;

    // 3. COW branch overlays (`\x82br/<id>\0\x83rdb/r*`).
    scan_prefix(snap, bkeys::OVERLAY, |key, val| {
        let (_, uk) = bkeys::decode_branch_overlay_key(key)?;
        if is_rdb_row_key(uk)
            && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
        {
            for ptr in collect_toast_ptrs_raw(raw)? {
                emit_rdb_ptr(sink, ptr)?;
            }
        }
        Ok(())
    })?;

    // 4. Pinned COW history pre-images (`\x82branch_hi2/\x83rdb/r*` and `\x82branch_oh2/`).
    let rdb_hist_row_pfx = bkeys::history_namespace(RDB_ROW_PREFIX);
    scan_prefix(snap, &rdb_hist_row_pfx, |key, val| {
        let (uk, _) = bkeys::decode_branch_hist_key(key)?;
        if is_rdb_row_key(&uk)
            && let bkeys::OverlayEntry::Live(raw) = bkeys::decode_overlay_value(val)?
        {
            for ptr in collect_toast_ptrs_raw(raw)? {
                emit_rdb_ptr(sink, ptr)?;
            }
        }
        Ok(())
    })?;

    scan_prefix(snap, bkeys::OHIST, |key, val| {
        let (_, uk, _) = bkeys::decode_branch_ohist_key(key)?;
        if is_rdb_row_key(&uk)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        SingleStoreRouter,
        keys::{encode_order_key, index_entry_key, table_row_key},
        tuple::{TOAST_THRESHOLD_BYTES, encode_tuple},
    };
    use contracts::{
        BlobPort,
        agent::OnlineGcRequest,
        branch::BranchId,
        rdb::{RdbColumnType, RdbValue},
        slab::SlabPort,
    };
    use model::{DatasetId, Error, ObjectCondition, ObjectReference};
    use pool::{
        Pool,
        gc::{OnlineGcConfig, OnlineGcEngine},
    };
    use std::{collections::BTreeSet, io::Cursor};
    use volume::Limits;

    #[test]
    fn branch_gc_scans_abort_on_malformed_keys_without_partial_sweep() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let pool = Pool::create_image(
            dir.path().join("rdb-branch-gc-corrupt.img"),
            128 << 20,
            Limits::default(),
        )?;
        let store = pool.raw_store_with_cap(volume::RawStoreTestCapability::acquire());
        let blob = pool.blob();
        let slab = blob.slab();

        // Seed a dead native blob object so an actual OnlineGcEngine sweep would retire/prune it.
        let dead_obj = pool
            .offline_user_objects()
            .put_object(
                DatasetId(1),
                "dead-rdb-gc-probe",
                &mut Cursor::new(vec![0xABu8; 64 * 1024]),
                ObjectCondition::Missing,
                &[],
            )?
            .into_info();
        let ObjectReference::Blob(dead_rcpt) = dead_obj.reference else {
            panic!("expected native blob receipt");
        };
        pool.offline_user_objects().delete_object(
            DatasetId(1),
            "dead-rdb-gc-probe",
            ObjectCondition::Any,
        )?;

        let make_toast_row = |fill: u8| -> Result<(Vec<u8>, Vec<ExtentPtr>)> {
            let encoded = encode_tuple(
                1,
                &[RdbColumnType::Int8, RdbColumnType::Bytea],
                &[
                    RdbValue::Int8(i64::from(fill)),
                    RdbValue::Bytea(vec![fill; TOAST_THRESHOLD_BYTES + 512]),
                ],
                slab.as_ref(),
            )?;
            assert!(!encoded.allocated_toast_ptrs.is_empty());
            Ok((encoded.bytes, encoded.allocated_toast_ptrs))
        };

        let ptr_id = |p: ExtentPtr| (p.slab_id.0, p.byte_offset, p.content_id.0);
        let (main_val, main_ptrs) = make_toast_row(1)?;
        let (ov_val, ov_ptrs) = make_toast_row(2)?;
        let (hist_val, hist_ptrs) = make_toast_row(3)?;
        let (ohist_val, ohist_ptrs) = make_toast_row(4)?;
        let all_ptrs: Vec<ExtentPtr> = main_ptrs
            .iter()
            .chain(&ov_ptrs)
            .chain(&hist_ptrs)
            .chain(&ohist_ptrs)
            .copied()
            .collect();
        let expected_roots: BTreeSet<_> = all_ptrs.iter().copied().map(ptr_id).collect();

        let branch = BranchId::parse("feature")?;
        let rk = |id: i64| table_row_key(1, 10, &encode_order_key(&[RdbValue::Int8(id)]));
        let unrelated_idx_key =
            index_entry_key(1, 10, 20, &encode_order_key(&[RdbValue::Int8(99)]), None);

        store.transaction(|tx| {
            tx.put(bkeys::HIST_GEN_MARKER, &bkeys::HIST_GEN_MARKER_VALUE)?;
            tx.put(&rk(1), &main_val)?;
            tx.put(
                &bkeys::branch_overlay_key(&branch, &rk(2))?,
                &bkeys::encode_live_value(&ov_val)?,
            )?;
            tx.put(
                &bkeys::branch_hist_key(&rk(3), 2)?,
                &bkeys::encode_live_value(&hist_val)?,
            )?;
            tx.put(
                &bkeys::branch_ohist_key(&branch, &rk(4), 2)?,
                &bkeys::encode_live_value(&ohist_val)?,
            )?;
            // Valid unrelated keys under every branch prefix must decode cleanly and be ignored.
            tx.put(
                &bkeys::branch_overlay_key(&branch, &unrelated_idx_key)?,
                &bkeys::encode_live_value(b"not-a-tuple")?,
            )?;
            tx.put(
                &bkeys::branch_overlay_key(&branch, b"unrelated/other")?,
                &bkeys::encode_live_value(b"not-a-tuple")?,
            )?;
            tx.put(
                &bkeys::branch_hist_key(&unrelated_idx_key, 2)?,
                &bkeys::encode_live_value(b"not-a-tuple")?,
            )?;
            tx.put(
                &bkeys::branch_ohist_key(&branch, &unrelated_idx_key, 2)?,
                &bkeys::encode_live_value(b"not-a-tuple")?,
            )?;
            tx.put(
                &bkeys::branch_ohist_key(&branch, b"unrelated/other", 2)?,
                &bkeys::encode_live_value(b"not-a-tuple")?,
            )?;
            Ok(())
        })?;

        let router: Arc<dyn RdbStoreRouter> = Arc::new(SingleStoreRouter::new(Arc::clone(&store)));
        let visitor = Arc::new(RdbExtentRootVisitor::new(router));
        let trace_rdb = || -> Result<BTreeSet<(u64, u32, [u8; 32])>> {
            let mut traced = BTreeSet::new();
            visitor.visit_extent_roots(Some(store.id()), &mut |root: TracedExtentRoot| {
                assert_eq!(root.domain, ExtentRootDomain::Rdb);
                traced.insert(ptr_id(root.ptr));
                Ok(())
            })?;
            Ok(traced)
        };
        assert_eq!(trace_rdb()?, expected_roots);

        let rdb_hist_pfx = bkeys::history_namespace(RDB_ROW_PREFIX);
        let malformed_cases: [(&str, Vec<u8>, Vec<u8>); 6] = [
            (
                "overlay missing delimiter",
                [bkeys::OVERLAY, b"no-nul-delim"].concat(),
                bkeys::encode_live_value(&ov_val)?,
            ),
            (
                "overlay invalid branch id",
                [bkeys::OVERLAY, b"\xff\0", RDB_ROW_PREFIX].concat(),
                bkeys::encode_live_value(&ov_val)?,
            ),
            (
                "pinned RDB history missing terminator with live tuple",
                [rdb_hist_pfx.as_slice(), b"corrupt-no-terminator"].concat(),
                bkeys::encode_live_value(&hist_val)?,
            ),
            (
                "pinned RDB history invalid escape with tombstone",
                [
                    rdb_hist_pfx.as_slice(),
                    b"bad\0\x01\0\0",
                    &2u64.to_be_bytes(),
                ]
                .concat(),
                bkeys::encode_tombstone().to_vec(),
            ),
            (
                "overlay history missing branch delimiter",
                [bkeys::OHIST, b"missing-branch-delim"].concat(),
                bkeys::encode_live_value(&ohist_val)?,
            ),
            (
                "overlay history invalid suffix with absent marker",
                [bkeys::OHIST, b"feature\0truncated"].concat(),
                bkeys::encode_absent().to_vec(),
            ),
        ];

        let gc = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
            .with_extent_visitor(Arc::clone(&visitor) as Arc<dyn ExtentRootVisitor>);

        for (label, bad_key, bad_val) in malformed_cases {
            store.transaction(|tx| tx.put(&bad_key, &bad_val))?;

            let snap = store.snapshot()?;
            assert!(
                matches!(
                    visit_rdb_snapshot_extents(&snap, &mut |_| Ok(())),
                    Err(Error::Corruption(_))
                ),
                "{label}: visit_rdb_snapshot_extents must abort with Corruption"
            );
            drop(snap);
            assert!(
                matches!(trace_rdb(), Err(Error::Corruption(_))),
                "{label}: RdbExtentRootVisitor must abort with Corruption"
            );
            assert!(
                matches!(
                    gc.run_once(OnlineGcRequest::default()),
                    Err(Error::Corruption(_))
                ),
                "{label}: OnlineGcEngine must abort with Corruption before sweeping"
            );
            let mut probe = Vec::new();
            blob.read_range(&dead_rcpt, 0, dead_rcpt.logical_bytes, &mut probe)
                .unwrap_or_else(|e| {
                    panic!("{label}: dead blob must not be swept on aborted GC: {e:?}")
                });
            assert_eq!(probe.len() as u64, dead_rcpt.logical_bytes);

            store.transaction(|tx| tx.delete(&bad_key))?;
        }

        // After removing malformed keys, valid roots trace identically and GC sweeps cleanly.
        assert_eq!(trace_rdb()?, expected_roots);
        assert!(gc.run_once(OnlineGcRequest::default())?.ran);
        assert!(
            blob.read_range(&dead_rcpt, 0, dead_rcpt.logical_bytes, &mut Vec::new())
                .is_err(),
            "dead native blob object must be reclaimed once malformed key is removed"
        );
        // All RDB TOAST extents remain intact and readable.
        for ptr in &all_ptrs {
            assert!(slab.get(ptr).is_ok());
        }
        slab.release_batch(&all_ptrs)?;
        Ok(())
    }
}
