use super::*;
use crate::{
    Pool,
    backup::{WORM_PIN_PREFIX, visit_worm_live_receipts},
    branch::visit_branch_live_receipts,
    gc::{OnlineGcConfig, OnlineGcEngine, trace_snapshot_extent_roots},
    roots::visit_live_receipts,
};
use contracts::{
    BlobPort,
    agent::OnlineGcRequest,
    branch::BranchId,
    slab::{ExtentRootDomain, TracedExtentRoot},
};
use model::{Error, ObjectCondition, ObjectReference, PreparedReceipt};
use std::io::Cursor;

struct Fixture {
    _dir: tempfile::TempDir,
    pool: Pool,
    receipt: PreparedReceipt,
    generation: u64,
}

/// Publish and delete one blob object so its committed stage is retained only by pins.
fn fixture() -> Fixture {
    fixture_with_body(180_000)
}

/// [`fixture`] with a `body_len`-byte object body.
fn fixture_with_body(body_len: usize) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let pool = Pool::create_image(
        dir.path().join("pinned.img"),
        256 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let objects = pool.user_objects();
    let ObjectReference::Blob(receipt) = objects
        .put_object(
            DatasetId(1),
            "pinned-base",
            &mut Cursor::new(vec![b'p'; body_len]),
            ObjectCondition::Missing,
            &[],
        )
        .unwrap()
        .into_info()
        .reference
    else {
        panic!("expected a blob-backed object");
    };
    objects
        .delete_object(DatasetId(1), "pinned-base", ObjectCondition::Any)
        .unwrap();
    let snap = pool.raw_store().snapshot().unwrap();
    let stage = snap
        .get_with(
            &blob_keys::stage(receipt.dataset_id, receipt.operation_id),
            blob_format::Stage::decode,
        )
        .unwrap()
        .unwrap();
    assert_eq!(stage.kind, blob_format::StageKind::Committed);
    let generation =
        committed_body_generation(&snap, receipt.dataset_id, receipt.operation_id, &stage)
            .unwrap()
            .unwrap();
    assert!(generation > 1);
    Fixture {
        _dir: dir,
        pool,
        receipt,
        generation,
    }
}

fn pin_both_domains(pool: &Pool, generation: u64) {
    let branch_pin = contracts::branch_cow::pins::key(
        generation,
        contracts::branch_cow::pins::HistoryPinScope::Global,
        contracts::branch_cow::pins::HistoryPinKind::Branch,
        &BranchId::parse("pinned-branch").unwrap(),
    );
    let mut worm_pin = WORM_PIN_PREFIX.to_vec();
    worm_pin.extend_from_slice(&generation.to_be_bytes());
    worm_pin.extend_from_slice(b"/pinned-lock");
    pool.raw_store()
        .transaction(|tx| {
            tx.put(&branch_pin, b"")?;
            tx.put(&worm_pin, b"")
        })
        .unwrap();
}

fn classify(fx: &Fixture, bounds: PinBounds) -> Vec<PinDomains> {
    let snap = fx.pool.raw_store().snapshot().unwrap();
    let mut seen = Vec::new();
    visit_pinned_committed_stages(&snap, bounds, &mut |pinned| {
        if (pinned.dataset, pinned.operation) == (fx.receipt.dataset_id, fx.receipt.operation_id) {
            assert_eq!(
                pinned.stage.receipt(pinned.dataset, pinned.operation)?,
                fx.receipt
            );
            seen.push(pinned.domains);
        }
        Ok(())
    })
    .unwrap();
    seen
}

fn count_receipt(
    receipt: &PreparedReceipt,
    visit: impl FnOnce(&mut dyn FnMut(RootReference) -> Result<()>) -> Result<()>,
) -> usize {
    let mut count = 0;
    visit(&mut |root| {
        if root.receipt == *receipt {
            assert_eq!(root.reason, RootReason::Live);
            count += 1;
        }
        Ok(())
    })
    .unwrap();
    count
}

#[test]
fn classifier_attributes_each_pin_domain_at_its_inclusive_generation_boundary() {
    let fx = fixture();
    let (at, below) = (fx.generation, fx.generation - 1);
    let both = PinDomains {
        branch: true,
        worm: true,
    };
    assert_eq!(classify(&fx, PinBounds::default()), vec![]);
    assert_eq!(
        classify(
            &fx,
            PinBounds {
                branch: Some(below),
                worm: Some(below)
            }
        ),
        vec![]
    );
    assert_eq!(
        classify(
            &fx,
            PinBounds {
                branch: Some(at),
                worm: Some(below)
            }
        ),
        vec![PinDomains {
            branch: true,
            worm: false
        }]
    );
    assert_eq!(
        classify(
            &fx,
            PinBounds {
                branch: None,
                worm: Some(at)
            }
        ),
        vec![PinDomains {
            branch: false,
            worm: true
        }]
    );
    // Both domains retain the stage: one scan visits it exactly once with dual attribution.
    assert_eq!(
        classify(
            &fx,
            PinBounds {
                branch: Some(at),
                worm: Some(u64::MAX)
            }
        ),
        vec![both]
    );
    assert_eq!(
        PinBounds {
            branch: Some(3),
            worm: Some(9)
        }
        .max_generation(),
        Some(9)
    );
    assert_eq!(PinBounds::default().attribute(0), PinDomains::default());
    assert!(
        !PinBounds {
            branch: Some(u64::MAX),
            worm: Some(u64::MAX)
        }
        .attribute(0)
        .any(),
        "generation 0 bodies are never pinned"
    );
}

#[test]
fn dual_pinned_stage_is_rooted_once_while_domain_views_and_extent_audit_keep_attribution() {
    let fx = fixture();
    pin_both_domains(&fx.pool, fx.generation);
    let snap = fx.pool.raw_store().snapshot().unwrap();
    assert_eq!(
        PinBounds::read(&snap).unwrap(),
        PinBounds {
            branch: Some(fx.generation),
            worm: Some(fx.generation)
        }
    );

    // Aggregate GC roots: one committed-stage scan emits the dual-pinned body exactly once.
    assert_eq!(
        count_receipt(&fx.receipt, |emit| visit_live_receipts(&snap, emit)),
        1
    );
    // Per-domain views still each retain the body through the shared classifier.
    assert_eq!(
        count_receipt(&fx.receipt, |emit| visit_branch_live_receipts(&snap, emit)),
        1
    );
    assert_eq!(
        count_receipt(&fx.receipt, |emit| visit_worm_live_receipts(&snap, emit)),
        1
    );

    // Extent audit attributes the same pinned body extents to both Branch and Worm.
    let (mut branch, mut worm) = (Vec::new(), Vec::new());
    trace_snapshot_extent_roots(&snap, &[], &|| Ok(()), &mut |root: TracedExtentRoot| {
        match root.domain {
            ExtentRootDomain::Branch => branch.push(root.ptr),
            ExtentRootDomain::Worm => worm.push(root.ptr),
            _ => {}
        }
        Ok(())
    })
    .unwrap();
    assert!(!branch.is_empty());
    assert_eq!(branch, worm);

    // Online GC marks the pinned body through the shared root scan and keeps it readable.
    let report = OnlineGcEngine::for_pool(&fx.pool, OnlineGcConfig::default())
        .unwrap()
        .run_once(OnlineGcRequest::default())
        .unwrap();
    assert!(report.ran);
    let mut body = Vec::new();
    fx.pool
        .blob()
        .read_range(&fx.receipt, 0, fx.receipt.logical_bytes, &mut body)
        .unwrap();
    assert_eq!(body, vec![b'p'; 180_000]);
}

#[test]
fn pinned_scan_skips_in_flight_stages_and_fails_closed_on_invalid_first_manifest_block() {
    let fx = fixture();
    let in_flight = fx
        .pool
        .blob()
        .prepare(
            DatasetId(1),
            OperationId(77_777),
            &mut Cursor::new(vec![b'i'; 180_000]),
        )
        .unwrap();
    pin_both_domains(&fx.pool, u64::MAX);
    let snap = fx.pool.raw_store().snapshot().unwrap();
    let mut pinned_ops = Vec::new();
    visit_pinned_committed_stages(&snap, PinBounds::read(&snap).unwrap(), &mut |pinned| {
        pinned_ops.push(pinned.operation);
        Ok(())
    })
    .unwrap();
    assert!(pinned_ops.contains(&fx.receipt.operation_id));
    assert!(
        !pinned_ops.contains(&in_flight.operation_id),
        "in-flight stages are retained by the in-flight pass, never by pin classification"
    );

    // Corrupt the first manifest block of the pinned committed body.
    let stage = snap
        .get_with(
            &blob_keys::stage(fx.receipt.dataset_id, fx.receipt.operation_id),
            blob_format::Stage::decode,
        )
        .unwrap()
        .unwrap();
    let first_block = blob_keys::manifest_key(
        fx.receipt.dataset_id,
        stage.manifest_id(fx.receipt.operation_id),
        0,
    );
    fx.pool
        .raw_store()
        .transaction(|tx| tx.put(&first_block, b"\xff"))
        .unwrap();
    let corrupt = fx.pool.raw_store().snapshot().unwrap();
    let is_corruption = |result: Result<()>| matches!(result, Err(Error::Corruption(_)));
    assert!(is_corruption(visit_live_receipts(
        &corrupt,
        &mut |_| Ok(())
    )));
    assert!(is_corruption(visit_branch_live_receipts(
        &corrupt,
        &mut |_| { Ok(()) }
    )));
    assert!(is_corruption(visit_worm_live_receipts(
        &corrupt,
        &mut |_| { Ok(()) }
    )));
    assert!(is_corruption(
        trace_snapshot_extent_roots(&corrupt, &[], &|| Ok(()), &mut |_: TracedExtentRoot| Ok(()))
            .map(drop)
    ));
    assert!(
        OnlineGcEngine::for_pool(&fx.pool, OnlineGcConfig::default())
            .unwrap()
            .run_once(OnlineGcRequest::default())
            .is_err(),
        "online GC must fail closed instead of skipping an undecodable pinned block"
    );
}

/// Committed, non-retired manifest rows of the fixture body, in key order.
fn manifest_rows(fx: &Fixture) -> Vec<Vec<u8>> {
    let snap = fx.pool.raw_store().snapshot().unwrap();
    let stage = snap
        .get_with(
            &blob_keys::stage(fx.receipt.dataset_id, fx.receipt.operation_id),
            blob_format::Stage::decode,
        )
        .unwrap()
        .unwrap();
    let prefix = blob_keys::manifest_prefix(
        fx.receipt.dataset_id,
        stage.manifest_id(fx.receipt.operation_id),
    );
    let mut rows = snap.try_clone().unwrap().export(Some(&prefix)).unwrap();
    let mut keys = Vec::new();
    while let Some(row) = rows.next_row().unwrap() {
        if !row.key().starts_with(&prefix) {
            break;
        }
        keys.push(row.key().to_vec());
    }
    keys
}

#[test]
fn partially_pruned_pinned_body_stays_rooted_by_its_lowest_remaining_manifest_block() {
    let fx = fixture_with_body(8 << 20);
    let blocks = manifest_rows(&fx);
    assert!(
        blocks.len() >= 2,
        "fixture body must span several manifest blocks to model a partial prune batch"
    );

    // Model the intermediate state of an online GC prune split across batches: a manifest prefix
    // (including block 0) is deleted while the retired record is deferred to the final batch.
    fx.pool
        .raw_store()
        .transaction(|tx| tx.delete(&blocks[0]))
        .unwrap();
    let pruned = fx.pool.raw_store().snapshot().unwrap();
    let stage = pruned
        .get_with(
            &blob_keys::stage(fx.receipt.dataset_id, fx.receipt.operation_id),
            blob_format::Stage::decode,
        )
        .unwrap()
        .unwrap();
    let remaining = committed_body_generation(
        &pruned,
        fx.receipt.dataset_id,
        fx.receipt.operation_id,
        &stage,
    )
    .unwrap()
    .expect("a partially pruned body is still classified by its lowest remaining block");
    assert!(remaining >= fx.generation);
    pin_both_domains(&fx.pool, remaining);
    let snap = fx.pool.raw_store().snapshot().unwrap();
    assert!(
        blob_gc::retired(&snap, fx.receipt.dataset_id, fx.receipt.operation_id)
            .unwrap()
            .is_none()
    );

    // The stage is still classified at the remaining blocks' generation for both domains.
    let both = PinDomains {
        branch: true,
        worm: true,
    };
    assert_eq!(classify(&fx, PinBounds::read(&snap).unwrap()), vec![both]);
    assert_eq!(
        classify(
            &fx,
            PinBounds {
                branch: Some(remaining - 1),
                worm: Some(remaining - 1)
            }
        ),
        vec![],
        "the inclusive generation bound still applies to the remaining blocks"
    );
    assert_eq!(
        count_receipt(&fx.receipt, |emit| visit_live_receipts(&snap, emit)),
        1
    );
    assert_eq!(
        count_receipt(&fx.receipt, |emit| visit_branch_live_receipts(&snap, emit)),
        1
    );
    assert_eq!(
        count_receipt(&fx.receipt, |emit| visit_worm_live_receipts(&snap, emit)),
        1
    );

    // Online GC keeps marking the pinned remainder: it is neither retired nor pruned further.
    let report = OnlineGcEngine::for_pool(&fx.pool, OnlineGcConfig::default())
        .unwrap()
        .run_once(OnlineGcRequest::default())
        .unwrap();
    assert!(report.ran);
    assert_eq!(manifest_rows(&fx), blocks[1..].to_vec());
    let after = fx.pool.raw_store().snapshot().unwrap();
    assert!(
        blob_gc::retired(&after, fx.receipt.dataset_id, fx.receipt.operation_id)
            .unwrap()
            .is_none()
    );

    // Once every block is gone the body carries no pinned extents and is no longer classified.
    fx.pool
        .raw_store()
        .transaction(|tx| {
            for key in &blocks[1..] {
                tx.delete(key)?;
            }
            Ok(())
        })
        .unwrap();
    let empty = fx.pool.raw_store().snapshot().unwrap();
    assert_eq!(classify(&fx, PinBounds::read(&empty).unwrap()), vec![]);
}
