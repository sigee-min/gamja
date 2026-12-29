use super::*;
use crate::{Pool, test_support::pattern_bytes};
use contracts::agent::OnlineGcRequest;
use model::{DatasetId, ObjectCondition};
use std::io::Cursor;

fn object_receipt(object: &model::ObjectInfo) -> &model::PreparedReceipt {
    let model::ObjectReference::Blob(receipt) = &object.reference else {
        panic!("native object must have Blob receipt")
    };
    receipt
}

#[test]
fn branch_gc_scans_abort_on_malformed_keys_without_partial_sweep() -> Result<()> {
    use branch::keys as bkeys;
    use contracts::{
        branch::BranchId,
        slab::{ExtentPtr, ExtentRootDomain, ExtentRootVisitor, SlabPort, TracedExtentRoot},
    };
    use std::{collections::BTreeSet, sync::Arc};

    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(
        dir.path().join("branch-malformed.img"),
        128 << 20,
        volume::Limits::default(),
    )?;
    let store = pool.raw_store();
    let blob = pool.blob();
    let slab = blob.slab();
    let fabric = blob.fabric().expect("pool must have embedded SlabFabric");

    // Seed one dead committed native blob object so an actual GC sweep would retire and prune it.
    let dead_obj = pool
        .user_objects()
        .put_object(
            DatasetId(1),
            "dead-before-gc",
            &mut Cursor::new(pattern_bytes(64 * 1024, 41)),
            ObjectCondition::Missing,
            &[],
        )?
        .into_info();
    let dead_rcpt = object_receipt(&dead_obj).clone();
    pool.user_objects()
        .delete_object(DatasetId(1), "dead-before-gc", ObjectCondition::Any)?;

    // Build three valid cold block frame keys and ExtentPtrs for OVERLAY, HIST, and OHIST.
    let cold_frame_key = |idx: u64| {
        let mut key = Vec::with_capacity(contracts::storage::BLOCK_KEY_PREFIX.len() + 28);
        key.extend_from_slice(contracts::storage::BLOCK_KEY_PREFIX);
        key.extend_from_slice(&1u32.to_be_bytes());
        key.extend_from_slice(&[0x42u8; 16]);
        key.extend_from_slice(&((1u64 << 63) | idx).to_be_bytes());
        key
    };
    let encode_ptr = |ptr: &ExtentPtr| -> Result<Vec<u8>> {
        let mut buf = Vec::new();
        ptr.encode_into(&mut buf)?;
        Ok(buf)
    };
    let ptr_id = |p: ExtentPtr| (p.slab_id, p.byte_offset, p.content_id.0);
    let branch_id = BranchId::parse("feature")?;
    let p_overlay = slab.put(b"cold-overlay-frame")?;
    let p_hist = slab.put(b"cold-hist-frame")?;
    let p_ohist = slab.put(b"cold-ohist-frame")?;
    let valid_expected: BTreeSet<_> = [p_overlay, p_hist, p_ohist]
        .into_iter()
        .map(ptr_id)
        .collect();

    let valid_overlay_key = bkeys::branch_overlay_key(&branch_id, &cold_frame_key(1))?;
    let valid_hist_key = bkeys::branch_hist_key(&cold_frame_key(2), 2)?;
    let valid_ohist_key = bkeys::branch_ohist_key(&branch_id, &cold_frame_key(3), 2)?;
    // Valid unrelated keys under every branch prefix must decode cleanly and be ignored.
    let unrelated_overlay_key = bkeys::branch_overlay_key(&branch_id, b"unrelated/overlay")?;
    let unrelated_hist_key = bkeys::branch_hist_key(b"unrelated/hist", 2)?;
    let unrelated_ohist_key = bkeys::branch_ohist_key(&branch_id, b"unrelated/ohist", 2)?;

    store.transaction(|tx| {
        tx.put(bkeys::HIST_GEN_MARKER, &bkeys::HIST_GEN_MARKER_VALUE)?;
        tx.put(
            &valid_overlay_key,
            &bkeys::encode_live_value(&encode_ptr(&p_overlay)?)?,
        )?;
        tx.put(
            &valid_hist_key,
            &bkeys::encode_live_value(&encode_ptr(&p_hist)?)?,
        )?;
        tx.put(
            &valid_ohist_key,
            &bkeys::encode_live_value(&encode_ptr(&p_ohist)?)?,
        )?;
        tx.put(
            &unrelated_overlay_key,
            &bkeys::encode_live_value(b"unrelated-payload")?,
        )?;
        tx.put(
            &unrelated_hist_key,
            &bkeys::encode_live_value(b"unrelated-payload")?,
        )?;
        tx.put(
            &unrelated_ohist_key,
            &bkeys::encode_live_value(b"unrelated-payload")?,
        )?;
        Ok(())
    })?;

    let trace_branch =
        |snap: &Snapshot| -> Result<BTreeSet<(contracts::slab::SlabRef, u32, [u8; 32])>> {
            let visitor = BranchExtentRootVisitor::new(Arc::clone(&store));
            let mut seen = BTreeSet::new();
            visitor.visit_extent_roots(Some(snap.id()), &mut |root: TracedExtentRoot| {
                assert_eq!(root.domain, ExtentRootDomain::Branch);
                seen.insert(ptr_id(root.ptr));
                Ok(())
            })?;
            Ok(seen)
        };

    // Baseline: valid branch roots trace cleanly and valid unrelated keys are skipped.
    assert_eq!(trace_branch(&store.snapshot()?)?, valid_expected);

    let malformed_cases: [(&str, Vec<u8>, Vec<u8>); 5] = [
        (
            "overlay malformed key with live payload",
            [bkeys::OVERLAY, b"missing-delim"].concat(),
            bkeys::encode_live_value(b"raw")?,
        ),
        (
            "overlay malformed key with tombstone",
            [bkeys::OVERLAY, b"missing-delim-tombstone"].concat(),
            bkeys::encode_tombstone().to_vec(),
        ),
        (
            "history malformed key without terminator",
            [bkeys::HIST, b"corrupt-no-terminator"].concat(),
            bkeys::encode_live_value(b"raw")?,
        ),
        (
            "overlay history malformed key missing delimiter",
            [bkeys::OHIST, b"missing-branch-delim"].concat(),
            bkeys::encode_live_value(b"raw")?,
        ),
        (
            "overlay history malformed suffix with absent marker",
            [bkeys::OHIST, b"feature\0bad-suffix"].concat(),
            bkeys::encode_absent().to_vec(),
        ),
    ];

    let live_bytes_before = fabric.cas_index().live_bytes();
    let engine = OnlineGcEngine::for_pool(&pool, OnlineGcConfig::default())?
        .with_extent_visitor(Arc::new(BranchExtentRootVisitor::new(Arc::clone(&store))));

    for (label, bad_key, bad_val) in malformed_cases {
        store.transaction(|tx| tx.put(&bad_key, &bad_val))?;

        let snap = store.snapshot()?;
        assert!(
            matches!(trace_branch(&snap), Err(Error::Corruption(_))),
            "{label}: BranchExtentRootVisitor must abort with Corruption"
        );
        assert!(
            matches!(
                trace_snapshot_extent_roots(&snap, &[], &|| Ok(()), &mut |_| Ok(())),
                Err(Error::Corruption(_))
            ),
            "{label}: trace_snapshot_extent_roots must abort with Corruption"
        );
        drop(snap);

        // OnlineGcEngine must abort in mark phase before retiring/pruning the dead object.
        assert!(
            matches!(
                engine.run_once(OnlineGcRequest::default()),
                Err(Error::Corruption(_))
            ),
            "{label}: OnlineGcEngine must abort with Corruption"
        );
        let check_snap = store.snapshot()?;
        assert!(
            native::retired(&check_snap, dead_rcpt.dataset_id, dead_rcpt.operation_id)?.is_none(),
            "{label}: dead stage must NOT be retired on aborted GC mark"
        );
        assert!(
            !check_snap
                .scan_prefix(
                    &native::manifest_prefix(dead_rcpt.dataset_id, dead_rcpt.operation_id),
                    None,
                    1,
                )?
                .entries
                .is_empty(),
            "{label}: dead manifest blocks must NOT be pruned on aborted GC mark"
        );
        assert_eq!(
            fabric.cas_index().live_bytes(),
            live_bytes_before,
            "{label}: slab extents must NOT be released on aborted GC mark"
        );
        drop(check_snap);

        store.transaction(|tx| tx.delete(&bad_key))?;
    }

    // After removing malformed keys, valid roots trace identically and GC sweeps cleanly.
    assert_eq!(trace_branch(&store.snapshot()?)?, valid_expected);
    assert!(engine.run_once(OnlineGcRequest::default())?.ran);
    let after = store.snapshot()?;
    assert!(native::retired(&after, dead_rcpt.dataset_id, dead_rcpt.operation_id)?.is_some());
    drop(after);
    slab.release_batch(&[p_overlay, p_hist, p_ohist])?;
    Ok(())
}
