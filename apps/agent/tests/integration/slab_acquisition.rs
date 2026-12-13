use super::replicated_pair::K4ReplicatedAgentPair;
use contracts::{
    replication::AuthorityTerm,
    slab::{
        ContentId, SlabPort,
        acquisition::{
            AcquiredExtent, Acquisition, AcquisitionPort, AcquisitionRelease,
            AcquisitionState as State, PinSettlement,
        },
    },
    storage::{KvBatchOp as Op, encode_tkv1_ops},
};
use model::Result;

fn counts(pair: &K4ReplicatedAgentPair, id: ContentId, primary: u64, follower: u64) {
    for (node, want) in [(pair.primary(), primary), (pair.follower(), follower)] {
        assert_eq!(
            node.slab_fabric().cas_index().refcount_of(id).unwrap_or(0),
            want,
            "{}",
            node.node_id()
        );
    }
}

#[test]
fn replicated_slab_acquisition_crash_boundaries() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("slab-receipt", 83)?;
    let key = b"\x82rdb/slab-test";
    let raw = b"identical content before any KV publication";
    let cid = ContentId::from_bytes(raw);
    let operation = Acquisition::operation_id(2, [7; 28]);
    let pending = Acquisition::new(operation, 0, key, raw);
    let prepared = Acquisition {
        ordinal: 1,
        ..pending
    };
    let committed = Acquisition {
        ordinal: 2,
        ..pending
    };
    let first = pair.primary().slab_acquisition_runtime(pending)?;
    let old = first.quorum().unwrap().term();
    assert!(
        pair.follower()
            .slab_acquisition_runtime(pending)?
            .prepare_acquisition(old, pending)
            .is_err()
    );
    assert!(
        first
            .prepare_acquisition(AuthorityTerm(old.0 + 1), pending)
            .is_err()
    );
    let before = first.last_order();
    let seed = pair.primary().slab_fabric().put(raw)?;
    assert_eq!(first.last_order(), before);
    assert_eq!(first.prepare_acquisition(old, prepared)?, State::Prepared);
    let reject_other_lane = |pair: &K4ReplicatedAgentPair| -> Result<()> {
        let other = pair.primary().slab_acquisition_runtime(Acquisition {
            operation: Acquisition::operation_id(3, [7; 28]),
            ..prepared
        })?;
        let term = other.quorum().unwrap().term();
        let before = other.last_order();
        for id in [
            pending,
            prepared,
            Acquisition::new(prepared.operation, 1, b"different", b"different"),
        ] {
            assert!(matches!(
                other.prepare_acquisition(term, id),
                Err(model::Error::Conflict(_))
            ));
        }
        assert_eq!(other.last_order(), before);
        Ok(())
    };
    reject_other_lane(&pair)?;
    // Drop the acquisition replies before publishing anything. Two
    // concurrent deliveries must have the same one durable effect.
    std::thread::scope(|scope| {
        let a = scope.spawn(|| first.acquire_slab(old, pending, raw));
        let b = scope.spawn(|| first.acquire_slab(old, pending, raw));
        assert_eq!(a.join().unwrap().unwrap(), seed);
        assert_eq!(b.join().unwrap().unwrap(), seed);
    });
    assert!(
        first
            .acquire_slab(
                old,
                Acquisition::new(operation, 0, key, b"conflict"),
                b"conflict"
            )
            .is_err()
    );
    assert!(
        first
            .prepare_acquisition(old, Acquisition::new(operation, 0, b"wrong", raw))
            .is_err()
    );
    assert_eq!(first.acquire_slab(old, committed, raw)?, seed);
    let encoded = seed.encode()?;
    let publication = [Op::AssertAbsent(key), Op::Put(key, &encoded)];
    first.publish_acquisition(old, committed, &publication)?;
    assert!(
        first
            .publish_acquisition(old, pending, &publication)
            .is_err()
    );
    assert_eq!(
        first.acquisition_state(old, pending)?,
        Some(State::Acquired(seed))
    );
    drop(first);
    counts(&pair, cid, 3, 2);

    pair.restart(true)?;
    reject_other_lane(&pair)?;
    let promoted = pair.primary().slab_acquisition_runtime(pending)?;
    let term = promoted.quorum().unwrap().term();
    assert!(promoted.abandon_acquisition(old, pending).is_err());
    assert_eq!(
        promoted.acquisition_state(term, prepared)?,
        Some(State::Prepared)
    );
    assert_eq!(
        promoted.acquisition_state(term, pending)?,
        Some(State::Acquired(seed))
    );
    assert_eq!(promoted.acquire_slab(term, pending, raw)?, seed);
    assert_eq!(
        pair.primary()
            .slab_fabric()
            .get_extent_bypass_cache(&seed)?
            .as_ref(),
        raw
    );
    promoted.publish_acquisition(term, committed, &publication)?;
    assert!(promoted.abandon_acquisition(term, committed).is_err());
    counts(&pair, cid, 2, 3);
    promoted.abandon_acquisition(term, prepared)?;
    promoted.abandon_acquisition(term, pending)?;
    assert!(
        promoted
            .publish_acquisition(term, pending, &[Op::Put(key, &encoded)])
            .is_err()
    );
    assert!(promoted.acquire_slab(term, prepared, raw).is_err());
    drop(promoted);
    pair.restart(true)?;
    let runtime = pair.primary().slab_acquisition_runtime(pending)?;
    let term = runtime.quorum().unwrap().term();
    runtime.abandon_acquisition(term, pending)?;
    assert_eq!(
        runtime.acquisition_state(term, prepared)?,
        Some(State::Abandoned(None))
    );
    for node in [pair.primary(), pair.follower()] {
        assert_eq!(
            node.slab_fabric().release_acquisition(AcquisitionRelease {
                extent: AcquiredExtent {
                    id: prepared,
                    ptr: seed
                },
                item: [16; 32]
            })?,
            PinSettlement::ProvenAbsent
        );
        assert!(
            node.slab_fabric()
                .apply_acquisition(prepared.token(), seed)
                .is_err()
        );
    }
    counts(&pair, cid, 2, 1);
    assert_eq!(
        pair.primary()
            .slab_fabric()
            .get_extent_bypass_cache(&seed)?
            .as_ref(),
        raw
    );
    let delete = encode_tkv1_ops([Op::AssertEq(key, &encoded), Op::Delete(key)], 128)?;
    assert!(runtime.commit_table_kv_batch_conditional(0, delete.into())?);
    runtime.read_fence()?;
    drop(runtime);
    for node in [pair.primary(), pair.follower()] {
        node.slab_fabric().release(&seed)?;
    }
    pair.primary().slab_fabric().release(&seed)?;
    counts(&pair, cid, 0, 0);
    pair.shutdown()
}

#[test]
fn fresh_data_is_durable_before_acquisition_and_lost_abort_reply() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("slab-new", 84)?;
    let raw = b"first physical stripe";
    let id = Acquisition::new(Acquisition::operation_id(0, [2; 28]), 0, b"owner", raw);
    let primary = pair.primary().slab_acquisition_runtime(id)?;
    let term = primary.quorum().unwrap().term();
    assert!(primary.abandon_acquisition(term, id).is_err());
    let ptr = primary.acquire_slab(term, id, raw)?;
    drop(primary);
    pair.restart(true)?;
    let promoted = pair.primary().slab_acquisition_runtime(id)?;
    let term = promoted.quorum().unwrap().term();
    assert_eq!(promoted.acquire_slab(term, id, raw)?, ptr);
    assert_eq!(
        pair.primary()
            .slab_fabric()
            .get_extent_bypass_cache(&ptr)?
            .as_ref(),
        raw
    );
    counts(&pair, id.content, 1, 1);
    promoted.abandon_acquisition(term, id)?;
    drop(promoted);
    pair.restart(true)?;
    let primary = pair.primary().slab_acquisition_runtime(id)?;
    primary.abandon_acquisition(primary.quorum().unwrap().term(), id)?;
    drop(primary);
    counts(&pair, id.content, 0, 0);
    pair.shutdown()
}

#[test]
fn process_loss_before_owner_receives_replies() -> Result<()> {
    const CHILD: &str = "SLAB_CRASH_TEST_ROOT";
    const LOST_REPLY: i32 = 73;
    let raw = b"one stripe, four independent references";
    let key = b"\x82rdb/crash";
    let id = |ordinal| Acquisition::new(Acquisition::operation_id(1, [9; 28]), ordinal, key, raw);
    let copy = b"\x82rdb/crash-copy";
    let copy_id = Acquisition::new(id(0).operation, 4, copy, raw);
    let retirement = |ptr| AcquisitionRelease {
        extent: AcquiredExtent { id: copy_id, ptr },
        item: [61; 32],
    };
    if let Some(root) = std::env::var_os(CHILD) {
        let pair = K4ReplicatedAgentPair::start_in(root.as_ref(), "crash", 85, 1, false)?;
        let lane = pair.primary().slab_acquisition_runtime(id(0))?;
        let term = lane.quorum().unwrap().term();
        let ptr = lane.acquire_slab(term, id(0), raw)?;
        lane.publish_acquisition(term, id(0), &[Op::Put(key, &ptr.encode()?)])?;
        lane.acquire_slab(term, id(1), raw)?;
        lane.abandon_acquisition(term, id(1))?;
        lane.prepare_acquisition(term, id(2))?;
        lane.acquire_slab(term, id(3), raw)?;
        let epoch = lane.authority()?.1;
        // An unpublished row and an independent, retired copy share the
        // same bytes. Lose both replies and all in-memory cleanup guards.
        lane.acquire(epoch, id(5), raw)?;
        assert_eq!(lane.pin(epoch, copy_id, ptr)?, ptr);
        let release = retirement(ptr);
        lane.commit_references(
            epoch,
            &[release.extent],
            &[],
            &[Op::Put(copy, &ptr.encode()?)],
        )?;
        lane.commit_references(epoch, &[], &[release], &[Op::Delete(copy)])?;
        // No shutdown, destructors, or result handoff to the owner.
        std::process::exit(LOST_REPLY);
    }
    let root = tempfile::tempdir()?;
    let status = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "slab_acquisition::process_loss_before_owner_receives_replies",
        ])
        .env(CHILD, root.path())
        .env("TMPDIR", root.path())
        .env("TMP", root.path())
        .env("TEMP", root.path())
        .status()?;
    assert_eq!(status.code(), Some(LOST_REPLY));
    let pair = K4ReplicatedAgentPair::start_in(root.path(), "crash", 85, 2, true)?;
    let lane = pair.primary().slab_acquisition_runtime(id(0))?;
    let term = lane.quorum().unwrap().term();
    let Some(State::Committed(ptr, _)) = lane.acquisition_state(term, id(0))? else {
        panic!("lost owner commit");
    };
    let epoch = lane.authority()?.1;
    lane.commit_references(epoch, &[], &[retirement(ptr)], &[Op::Delete(copy)])?;
    assert!(lane.pin(epoch, copy_id, ptr).is_err());
    assert_eq!(
        lane.acquisition_state(term, id(5))?,
        Some(State::Abandoned(Some(ptr)))
    );
    lane.read_fence()?;
    for node in [pair.primary(), pair.follower()] {
        assert!(
            node.slab_acquisition_runtime(copy_id)?
                .pool()
                .raw_store()
                .snapshot()?
                .get(copy)?
                .is_none()
        );
        node.slab_fabric().apply_acquisition(copy_id.token(), ptr)?;
    }
    let bytes = ptr.encode()?;
    assert_eq!(
        pair.primary()
            .slab_fabric()
            .get_extent_bypass_cache(&ptr)?
            .as_ref(),
        raw
    );
    assert_eq!(
        lane.acquisition_state(term, id(1))?,
        Some(State::Abandoned(Some(ptr)))
    );
    assert_eq!(lane.acquisition_state(term, id(2))?, Some(State::Prepared));
    assert_eq!(
        lane.acquisition_state(term, id(3))?,
        Some(State::Acquired(ptr))
    );
    counts(&pair, ptr.content_id, 2, 2);
    lane.publish_acquisition(term, id(0), &[Op::Put(key, &bytes)])?;
    lane.abandon_acquisition(term, id(1))?;
    assert_eq!(lane.acquire_slab(term, id(2), raw)?, ptr);
    assert_eq!(lane.acquire_slab(term, id(3), raw)?, ptr);
    counts(&pair, ptr.content_id, 3, 3);
    for i in [2, 3] {
        lane.abandon_acquisition(term, id(i))?;
    }
    assert!(lane.commit_table_kv_batch_conditional(
        0,
        encode_tkv1_ops([Op::AssertEq(key, &bytes), Op::Delete(key)], 128)?.into()
    )?);
    lane.read_fence()?;
    drop(lane);
    for node in [pair.primary(), pair.follower()] {
        node.slab_fabric().release(&ptr)?;
    }
    counts(&pair, ptr.content_id, 0, 0);
    pair.shutdown()
}

#[test]
fn foreign_pointer_local_projection_depends_on_marker_only() -> Result<()> {
    // Isolate the local WAL projection from approval fan-out. A and B
    // have the same observable pointer and counts in both histories.
    for owner_b in [true, false] {
        let mut pair = K4ReplicatedAgentPair::start("toast-foreign", 89)?;
        let raw = vec![0x47; 8192];
        let id = Acquisition::new(Acquisition::operation_id(2, [31; 28]), 0, b"row", &raw);
        let a = pair.primary().slab_fabric();
        let b = pair.follower().slab_fabric();
        let ptr = if owner_b {
            a.put(&raw)?
        } else {
            a.stage_acquisition(&raw, |p| {
                a.apply_acquisition(id.token(), p)?;
                Ok(p)
            })?
        };
        assert_eq!(b.pin(&ptr)?, ptr);
        if owner_b {
            b.stage_acquisition(&raw, |p| {
                assert_eq!(p, ptr);
                b.apply_acquisition(id.token(), p)
            })?;
        } else {
            assert_eq!(b.pin(&ptr)?, ptr);
        }
        counts(&pair, id.content, 1, 2);
        a.checkpoint_acquisitions_for_test()?;
        b.checkpoint_acquisitions_for_test()?;
        pair.restart(false)?;
        let (owner, other) = if owner_b {
            (pair.follower(), pair.primary())
        } else {
            (pair.primary(), pair.follower())
        };
        let release = AcquisitionRelease {
            extent: AcquiredExtent { id, ptr },
            item: [27; 32],
        };
        assert!(other.slab_fabric().release_acquisition(release).is_err());
        counts(&pair, id.content, 1, 2);
        assert_eq!(
            owner.slab_fabric().release_acquisition(release)?,
            PinSettlement::Released
        );
        pair.restart(false)?;
        let owner = if owner_b {
            pair.follower()
        } else {
            pair.primary()
        };
        assert_eq!(
            owner.slab_fabric().release_acquisition(release)?,
            PinSettlement::AlreadyReleased
        );
        owner.slab_fabric().apply_acquisition(id.token(), ptr)?;
        counts(
            &pair,
            id.content,
            u64::from(owner_b),
            if owner_b { 1 } else { 2 },
        );
        assert_eq!(pair.follower().slab_fabric().get(&ptr)?.as_ref(), &raw);
        if owner_b {
            assert_eq!(pair.primary().slab_fabric().get(&ptr)?.as_ref(), &raw);
            pair.primary().slab_fabric().release(&ptr)?;
        } else {
            pair.follower().slab_fabric().release(&ptr)?;
        }
        pair.follower().slab_fabric().release(&ptr)?;
        counts(&pair, id.content, 0, 0);
        pair.shutdown()?;
    }
    Ok(())
}

#[test]
fn toast_occurrences_move_to_history_and_retire_after_promotion() -> Result<()> {
    use contracts::rdb::{RdbColumnType, RdbValue};
    use rdb::{
        mvcc::{BeginTxParams, TxManager},
        storage::{branch_io, keys::table_row_key, tuple},
        vector_idx::VectorIndexRegistry,
    };
    let mut pair = K4ReplicatedAgentPair::start("toast-history", 90)?;
    let key = table_row_key(9, 5, b"k");
    let raw = vec![23; 8192];
    let cid = ContentId::from_bytes(&raw);
    let route = Acquisition::new(Acquisition::operation_id(2, [3; 28]), 0, &key, &raw);
    let types = [RdbColumnType::Bytea, RdbColumnType::Bytea];
    let values = [RdbValue::Bytea(raw.clone()), RdbValue::Bytea(raw.clone())];
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    let store = lane.pool().raw_store();
    let slab = pair.primary().slab_fabric();
    let tx = TxManager::new();
    let begin = || {
        tx.begin(BeginTxParams {
            database: "db".into(),
            branch: None,
            isolation: Default::default(),
            read_only: false,
            store: store.clone(),
            slab: slab.clone(),
            durability: lane.clone(),
        })
        .unwrap()
    };
    // Without an outbox this is a synchronous storage commit. Drive it on
    // the blocking worker, outside the Tokio reactor used by the agents.
    let commit = |id| {
        let registry = VectorIndexRegistry::new();
        let mut fut = std::pin::pin!(tx.commit(id, slab.as_ref(), None, &registry));
        let std::task::Poll::Ready(result) = fut
            .as_mut()
            .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
        else {
            panic!("unexpected outbox work")
        };
        result.unwrap()
    };
    // A pre-ledger tuple stays readable but cannot authorize deletion.
    let legacy_key = table_row_key(9, 5, b"legacy");
    let legacy = tuple::encode_tuple(1, &types, &values, slab.as_ref())?;
    assert!(tuple::collect_toast_acquisitions(&legacy.bytes).is_err());
    lane.commit_table_kv_batch(
        0,
        encode_tkv1_ops([Op::Put(&legacy_key, &legacy.bytes)], 256)?.into(),
    )?;
    let err = tx
        .commit_ddl_mutations(
            &store,
            lane.as_ref(),
            None,
            None,
            &[branch_io::LogicalMutation::Delete(legacy_key.clone())],
        )
        .unwrap_err();
    assert!(format!("{err:?}").contains("legacy TOAST"));
    assert_eq!(
        store.snapshot()?.get(&legacy_key)?.unwrap().as_ref(),
        legacy.bytes.as_slice()
    );
    counts(&pair, cid, 2, 0);
    // The fixture still owns the allocation evidence.
    lane.commit_table_kv_batch(0, encode_tkv1_ops([Op::Delete(&legacy_key)], 256)?.into())?;
    slab.release_batch(&legacy.allocated_toast_ptrs)?;
    let id = begin();
    tx.stage_row(id, key.clone(), None, 1, &types, &values)
        .unwrap();
    tx.with_tx_mut(id, |tx| {
        tx.create_savepoint("first");
        Ok(())
    })
    .unwrap();
    tx.stage_row(id, key.clone(), None, 1, &types, &values)
        .unwrap();
    tx.rollback_to_savepoint(id, "first").unwrap();
    let seq = commit(id);
    lane.read_fence()?;
    counts(&pair, cid, 2, 2);
    let row = store.snapshot()?.get(&key)?.unwrap();
    let refs = tuple::collect_toast_acquisitions(&row)?;
    assert_eq!(refs.len(), 2);
    assert_ne!(refs[0].id.token(), refs[1].id.token());
    assert_eq!(refs[0].ptr, refs[1].ptr);
    let copy_key = table_row_key(9, 5, b"copy");
    let id = begin();
    tx.stage_row_copy(id, copy_key.clone(), &row).unwrap();
    commit(id);
    lane.read_fence()?;
    let copy = store.snapshot()?.get(&copy_key)?.unwrap();
    let pins = tuple::collect_toast_acquisitions(&copy)?;
    assert_eq!(pins.len(), refs.len());
    for (pin, source) in pins.iter().zip(&refs) {
        assert_ne!(pin.id.token(), source.id.token());
        assert_eq!(pin.ptr, source.ptr);
    }
    assert_eq!(tuple::decode_tuple(&copy, &types, slab.as_ref())?, values);
    counts(&pair, cid, 4, 4);
    let id = begin();
    tx.with_tx_mut(id, |tx| {
        tx.stage_delete(copy_key.clone());
        Ok(())
    })
    .unwrap();
    commit(id);
    lane.read_fence()?;
    counts(&pair, cid, 2, 2);
    branch_io::pin_time_travel_point(&store, lane.as_ref(), "keep", seq)?;
    let id = begin();
    tx.with_tx_mut(id, |tx| {
        tx.stage_delete(key.clone());
        Ok(())
    })
    .unwrap();
    let moved = commit(id);
    lane.read_fence()?;
    counts(&pair, cid, 2, 2);
    let pending = lane.acquire(lane.authority()?.1, route, &raw)?;
    assert_eq!(pending, refs[0].ptr);
    lane.read_fence()?;
    counts(&pair, cid, 3, 3);
    let (hk, gk) = contracts::branch_cow::branch_hist_pair_keys(&key, moved)?;
    drop(store);
    drop(lane);
    pair.restart(true)?;
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    let store = lane.pool().raw_store();
    let history = store.snapshot()?.get(&hk)?.unwrap();
    let original = branch_io::read_key(
        &store,
        &store.snapshot()?,
        None,
        Some(contracts::branch::AsOfPoint::Generation(seq)),
        &key,
    )?
    .unwrap();
    let bytes = original.as_slice();
    assert_eq!(tuple::collect_toast_acquisitions(bytes)?, refs);
    assert_eq!(
        tuple::decode_tuple(bytes, &types, pair.primary().slab_fabric())?,
        values
    );
    use contracts::slab::release_intent::{
        build_acquisition_intent, decode_acquisition_intent, decode_release_intent_items,
    };
    let (intent, value) = build_acquisition_intent(b"history", &hk, [9; 16], &refs)?;
    let releases = decode_acquisition_intent(&intent, &value)?;
    assert!(decode_release_intent_items(&intent, &value).is_err());
    assert_ne!(releases[0].item, releases[0].extent.id.token());
    model::binary::contract::assert_codec_contract(
        &releases,
        |items| {
            Ok(build_acquisition_intent(
                b"history",
                &hk,
                [9; 16],
                &items.iter().map(|r| r.extent).collect::<Vec<_>>(),
            )?
            .1)
        },
        |bytes| decode_acquisition_intent(&intent, bytes),
    );
    let ops = [
        Op::AssertEq(&hk, &history),
        Op::Delete(&hk),
        Op::Delete(&gk),
    ];
    let mut unknown = releases.clone();
    unknown[1].extent.id.ordinal = 99;
    let term = lane.authority()?.1;
    lane.read_fence()?;
    assert_eq!(
        lane.acquisition_state(AuthorityTerm(term), route)?,
        Some(State::Abandoned(Some(pending)))
    );
    assert!(lane.acquire(term, route, &raw).is_err());
    assert!(lane.commit_references(term, &[], &unknown, &ops).is_err());
    assert!(store.snapshot()?.get(&hk)?.is_some());
    counts(&pair, cid, 2, 2);
    lane.commit_references(term, &[], &releases, &ops)?;
    lane.read_fence()?;
    // Exercise both checkpoint restoration and incremental WAL replay.
    pair.primary()
        .slab_fabric()
        .checkpoint_acquisitions_for_test()?;
    drop(store);
    drop(lane);
    pair.restart(true)?;
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    lane.commit_references(lane.authority()?.1, &[], &releases, &ops)?;
    counts(&pair, cid, 0, 0);
    for node in [pair.primary(), pair.follower()] {
        for (original, other) in [(releases[0], releases[1]), (releases[1], releases[0])] {
            assert!(matches!(
                node.slab_fabric().release_acquisition(AcquisitionRelease {
                    item: other.item,
                    ..original
                }),
                Err(model::Error::Conflict(_))
            ));
            assert_eq!(
                node.slab_fabric().release_acquisition(original)?,
                PinSettlement::AlreadyReleased
            );
            counts(&pair, cid, 0, 0);
        }
        let lane = node.slab_acquisition_runtime(route)?;
        let snap = lane.pool().raw_store().snapshot()?;
        for k in [&key, &copy_key, &hk, &gk] {
            assert!(snap.get(k)?.is_none());
        }
    }
    drop(lane);
    pair.shutdown()
}

#[test]
fn acquisition_follows_relocated_cas_after_checkpoint() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("toast-relocate", 91)?;
    let slab = pair.primary().slab_fabric();
    let raw = vec![0x4b; 8192];
    let garbage: Vec<u8> = (0..16384u32).flat_map(u32::to_be_bytes).collect();
    let gear = model::cdc::GearTable::DEFAULT;
    let ptrs = slab.put_batch(&[(&raw, gear.sketch(&raw)), (&garbage, gear.sketch(&garbage))])?;
    let ptr = ptrs[0];
    assert_eq!(ptr.slab_id, ptrs[1].slab_id);
    let id = Acquisition::new(
        Acquisition::operation_id(2, [63; 28]),
        0,
        b"relocated",
        &raw,
    );
    slab.stage_pin_acquisition(ptr, |p| slab.apply_acquisition(id.token(), p))?;
    slab.release(&ptrs[1])?;
    slab.seal_active_slab()?;
    assert_eq!(slab.compact()?.relocated_extents, 1);
    let moved = slab.cas_index().lookup_live_ptr(id.content).unwrap();
    assert_ne!(moved.slab_id, ptr.slab_id);
    slab.checkpoint_acquisitions_for_test()?;
    pair.restart(true)?;
    let slab = pair.follower().slab_fabric();
    counts(&pair, id.content, 0, 2);
    let release = AcquisitionRelease {
        extent: AcquiredExtent { id, ptr },
        item: [28; 32],
    };
    assert_eq!(slab.release_acquisition(release)?, PinSettlement::Released);
    slab.checkpoint_acquisitions_for_test()?;
    pair.restart(true)?;
    let slab = pair.primary().slab_fabric();
    assert_eq!(
        slab.release_acquisition(release)?,
        PinSettlement::AlreadyReleased
    );
    assert!(
        slab.release_acquisition(AcquisitionRelease {
            item: [29; 32],
            ..release
        })
        .is_err()
    );
    slab.apply_acquisition(id.token(), ptr)?;
    counts(&pair, id.content, 1, 0);
    assert_eq!(slab.get_extent_bypass_cache(&ptr)?.as_ref(), raw);
    slab.release(&moved)?;
    counts(&pair, id.content, 0, 0);
    counts(&pair, ptrs[1].content_id, 0, 0);
    pair.shutdown()
}

use contracts::{
    slab::{ExtentPtr, acquisition::TableAcquisitions},
    storage::KvDurabilityPort,
    table::{
        AttributeValue, GetItemReq, Item, KeyScalar, PutItemReq, ReturnValues, TableKey, TablePort,
        platform_specs::function_aliases_spec,
    },
};
use std::sync::Arc;

struct LostReply {
    runtime: Arc<pool::approval::Runtime>,
    applied: bool,
}

impl KvDurabilityPort for LostReply {
    fn before_write(&self, scope: u64) -> Result<()> {
        self.runtime.before_write(scope)
    }
    fn commit_kv_ops(&self, scope: u64, encoded: &[u8]) -> Result<bool> {
        self.runtime.commit_kv_ops(scope, encoded)
    }
    fn table_acquisitions(self: Arc<Self>) -> Result<Option<Box<dyn TableAcquisitions>>> {
        let inner = self.runtime.clone().table_acquisitions()?.unwrap();
        Ok(Some(Box::new(LostPublication(inner, self.applied))))
    }
}

struct LostPublication(Box<dyn TableAcquisitions>, bool);
impl TableAcquisitions for LostPublication {
    fn put(&mut self, raw: &[u8]) -> Result<ExtentPtr> {
        self.0.put(raw)
    }
    fn pin(&mut self, ptr: ExtentPtr) -> Result<()> {
        self.0.pin(ptr)
    }
    fn references(&self) -> &[(Acquisition, ExtentPtr)] {
        self.0.references()
    }
    fn retire(&mut self, items: &[([u8; 32], ExtentPtr)]) -> Result<()> {
        self.0.retire(items)
    }
    fn retire_intent(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        self.0.retire_intent(key, value)
    }
    fn truncate(&mut self, n: usize) {
        self.0.truncate(n)
    }
    fn term(&self) -> AuthorityTerm {
        self.0.term()
    }
    fn mark_published(&mut self) {
        self.0.mark_published()
    }
    fn publish(
        &mut self,
        scope: u64,
        encoded: &[u8],
        deadline: Option<model::KvCommitDeadline>,
        releases: &[ExtentPtr],
        imports: &mut [Box<dyn TableAcquisitions>],
    ) -> Result<Option<u64>> {
        if self.1 {
            assert!(
                self.0
                    .publish(scope, encoded, deadline, releases, imports)?
                    .is_some()
            );
        }
        Err(model::Error::outcome_unknown(
            "lost table publication reply",
        ))
    }
}

#[test]
fn spilled_migration_lost_reply_across_promotion() -> Result<()> {
    for applied in [false, true] {
        let mut pair = K4ReplicatedAgentPair::start("lost-migration", 86)?;
        let router = pair.primary().table_router().unwrap();
        let mut spec = super::replicated_pair::k4_table_spec("migration_fixture".into());
        spec.lsis.clear();
        let id = router.create_table(&spec)?.id;
        router.delete_table(id)?;
        let target = function_aliases_spec();
        let mut source = target.clone();
        source.lsis.clear();
        let schema = source.to_table_schema(id, 1_700_000_000_002)?;
        let rt = router.engine_for_table(id)?;
        rt.engine().create_table(&schema)?;
        let schema = rt.engine().get_table_schema(id)?;
        let payload = serde_json::json!({
            "namespace": "acme",
            "function_name": "orders",
            "name": "live",
            "target": "3",
            "description": "d".repeat(6144),
            "revision_id": "rev",
        })
        .to_string();
        let item = Item::from([
            (
                "function_key".into(),
                AttributeValue::S("acme/orders".into()),
            ),
            ("alias_name".into(), AttributeValue::S("live".into())),
            ("record".into(), AttributeValue::S(payload.clone())),
            ("revision_id".into(), AttributeValue::S("rev".into())),
            ("row_etag".into(), AttributeValue::S("0".repeat(32))),
        ]);
        let cid = ContentId::from_bytes(&table::engine::codec::encode_item_bytes(&item)?);
        rt.engine().put_item(&PutItemReq {
            table_id: id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        rt.pool_runtime().read_fence()?;
        counts(&pair, cid, 1, 1);
        let engine = table::engine::TableEngine::with_bridge(
            rt.engine().store().clone(),
            Arc::new(LostReply {
                runtime: rt.pool_runtime().clone(),
                applied,
            }),
            rt.engine().slab_port().clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let before = rt.pool_runtime().last_order();
        let error = engine
            .ensure_platform_table_migrated(&schema, &target)
            .unwrap_err();
        assert!(
            matches!(error, model::Error::OutcomeUnknown(_)),
            "{error:?}"
        );
        rt.pool_runtime().read_fence()?;
        assert!(rt.pool_runtime().last_order() >= before + 2 + u64::from(applied));
        let prefix = table::keys::mig_prefix(id)?;
        assert_eq!(
            engine.store().scan_prefix(&prefix, None, 2)?.entries.len(),
            usize::from(applied)
        );
        drop((rt, engine, router));
        pair.restart(true)?;
        let rt = pair
            .primary()
            .table_router()
            .unwrap()
            .engine_for_table(id)?;
        rt.engine()
            .ensure_platform_table_migrated(&schema, &target)?;
        rt.pool_runtime().read_fence()?;
        counts(&pair, cid, 0, 0);
        let req = GetItemReq {
            table_id: id,
            key: TableKey {
                pk: KeyScalar::String("acme/orders".into()),
                sk: Some(KeyScalar::String("live".into())),
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        };
        let row = rt.engine().get_item(&req)?.item.unwrap();
        assert_eq!(row["record"], AttributeValue::S(payload));
        let migrated = ContentId::from_bytes(&table::engine::codec::encode_item_bytes(&row)?);
        counts(&pair, migrated, 1, 1);
        drop(rt);
        pair.restart(false)?;
        let rt = pair
            .primary()
            .table_router()
            .unwrap()
            .engine_for_table(id)?;
        assert_eq!(rt.engine().get_item(&req)?.item, Some(row));
        rt.engine().delete_table(id)?;
        rt.pool_runtime().read_fence()?;
        drop(rt);
        counts(&pair, migrated, 0, 0);
        for node in [pair.primary(), pair.follower()] {
            super::replicated_pair::assert_zero_residual_storage(
                node,
                &[&table::keys::table_prefix(id)?],
            )?;
        }
        pair.shutdown()?;
    }
    Ok(())
}

#[test]
fn imported_and_new_duplicate_pins_survive_lost_replies() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("lost-import", 87)?;
    let raw = b"one slab, independent imported and newly staged owners";
    let source = pair.primary().slab_fabric().put(raw)?;
    let mut pending = Vec::new();
    let mut committed = Vec::new();
    let mut keys = Vec::new();
    for shard in 0..4 {
        let route = Acquisition::new(
            Acquisition::operation_id(shard, [1; 28]),
            0,
            b"routing",
            raw,
        );
        let lane = pair.primary().slab_acquisition_runtime(route)?;
        let before = lane.last_order();
        let bridge = Arc::new(LostReply {
            runtime: lane.clone(),
            applied: shard % 2 == 0,
        });
        let mut tx = bridge.table_acquisitions()?.unwrap();
        tx.pin(source)?;
        assert_eq!(tx.put(raw)?, source);
        let ids = tx.references().to_vec();
        assert_ne!(ids[0].0.token(), ids[1].0.token());
        for &(id, ptr) in &ids {
            assert_eq!(
                lane.acquisition_state(tx.term(), id)?,
                Some(State::Acquired(ptr))
            );
        }
        assert!(lane.last_order() >= before + 4);
        let key = [
            b"\x82tbl/".as_slice(),
            &u64::from(shard + 1).to_be_bytes(),
            b"/mig/test",
        ]
        .concat();
        let second = [key.as_slice(), b"2"].concat();
        let encoded = source.encode()?;
        let batch = encode_tkv1_ops(
            [
                Op::AssertAbsent(&key),
                Op::Put(&key, &encoded),
                Op::Put(&second, &encoded),
            ],
            256,
        )?;
        assert!(matches!(
            tx.publish(1, &batch, None, &[], &mut []),
            Err(model::Error::OutcomeUnknown(_))
        ));
        lane.read_fence()?;
        if shard % 2 == 0 {
            committed.extend(ids);
        } else {
            pending.extend(ids);
        }
        keys.push((route, key, second));
    }
    pair.primary().slab_fabric().release(&source)?;
    counts(&pair, source.content_id, 8, 8);
    pair.restart(true)?;
    for (route, _, _) in &keys {
        let lane = pair.primary().slab_acquisition_runtime(*route)?;
        lane.before_write(1)?;
        lane.read_fence()?;
    }
    counts(&pair, source.content_id, 4, 4);
    for (id, ptr) in pending.into_iter().chain(committed) {
        let lane = pair.primary().slab_acquisition_runtime(id)?;
        let term = lane.quorum().unwrap().term();
        let state = lane.acquisition_state(term, id)?;
        if id.owner_shard() % 2 == 0 {
            assert!(matches!(state, Some(State::Committed(p, _)) if p == ptr));
        } else {
            assert_eq!(state, Some(State::Abandoned(Some(ptr))));
            lane.abandon_acquisition(term, id)?;
        }
    }
    for node in [pair.primary(), pair.follower()] {
        assert_eq!(
            node.slab_fabric()
                .get_extent_bypass_cache(&source)?
                .as_ref(),
            raw
        );
    }
    for (route, key, second) in &keys {
        let lane = pair.primary().slab_acquisition_runtime(*route)?;
        let encoded = source.encode()?;
        let batch = encode_tkv1_ops(
            [
                Op::AssertEq(key, &encoded),
                Op::Delete(key),
                Op::Delete(second),
            ],
            256,
        )?;
        let mut cleanup = lane.clone().table_acquisitions()?.unwrap();
        assert_eq!(
            cleanup
                .publish(1, &batch, None, &[source, source], &mut [])?
                .is_some(),
            route.owner_shard() % 2 == 0
        );
        lane.read_fence()?;
    }
    pair.restart(false)?;
    for node in [pair.primary(), pair.follower()] {
        let prefixes: Vec<_> = keys.iter().map(|(_, k, _)| k.as_slice()).collect();
        super::replicated_pair::assert_zero_residual_storage(node, &prefixes)?;
    }
    pair.shutdown()
}

#[test]
fn full_drop_intent_resumes_after_promotion_at_store_limit() -> Result<()> {
    use super::replicated_pair::{assert_zero_residual_storage, k4_table_spec};
    use contracts::slab::release_intent::{
        build_release_intent_entry, decode_release_intent_items,
    };

    let mut pair = K4ReplicatedAgentPair::start("full-drop", 88)?;
    for cfg in [&mut pair.primary_cfg, &mut pair.follower_cfg] {
        cfg.limits.max_write_operations = Some(128);
    }
    pair.restart(false)?;
    let router = pair.primary().table_router().unwrap();
    let schema = router.create_table(&k4_table_spec("full_drop".into()))?;
    let id = schema.id;
    let rt = router.engine_for_table(id)?;
    let ptr = pair
        .primary()
        .slab_fabric()
        .put(b"full manifest repeated extent")?;
    let pointers = [ptr; 128];
    // Keep one independent reference on each replica to detect a double release.
    pair.primary().slab_fabric().pin_batch(&pointers)?;
    pair.follower().slab_fabric().pin_batch(&[ptr; 129])?;
    counts(&pair, ptr.content_id, 129, 129);

    // Persist the armed checkpoint left after the last manifest page was removed.
    let marker =
        table::keys::global_meta_key(&[b"dropping/".as_slice(), &id.get().to_be_bytes()].concat())?;
    let (suffix, value) =
        build_release_intent_entry(b"table-drop", b"manifest", &pointers)?.unwrap();
    let mut key = table::keys::meta_key(id, b"drop_release/")?;
    key.extend_from_slice(&suffix);
    let batch = encode_tkv1_ops(
        [
            Op::Put(&marker, &schema.incarnation.to_be_bytes()),
            Op::Put(&key, &value),
        ],
        value.len(),
    )?;
    assert!(rt.pool_runtime().commit_kv_ops(id.get(), &batch)?);
    rt.pool_runtime().read_fence()?;
    // An interrupted release already consumed the first token on the old primary.
    let items = decode_release_intent_items(&suffix, &value)?;
    pair.primary()
        .slab_fabric()
        .release_idempotent_batch(&items[..1])?;
    drop((rt, router));
    pair.restart(true)?;
    counts(&pair, ptr.content_id, 129, 128);
    for node in [pair.primary(), pair.follower()] {
        let rt = node.table_router().unwrap().engine_for_table(id)?;
        let store = rt.engine().store();
        assert_eq!(store.limits().max_write_operations, 128);
        assert_eq!(
            store.snapshot()?.get(&key)?.as_deref(),
            Some(value.as_slice())
        );
    }
    let rt = pair
        .primary()
        .table_router()
        .unwrap()
        .engine_for_table(id)?;
    rt.engine().delete_table(id)?;
    rt.pool_runtime().read_fence()?;
    drop(rt);
    counts(&pair, ptr.content_id, 1, 1);
    for node in [pair.primary(), pair.follower()] {
        node.slab_fabric().release(&ptr)?;
        assert_zero_residual_storage(
            node,
            &[
                &table::keys::table_prefix(id)?,
                &marker,
                b"\x80repl/slab/table-release/v1/",
            ],
        )?;
    }
    counts(&pair, ptr.content_id, 0, 0);
    pair.shutdown()
}

use contracts::{
    slab::acquisition::row,
    table::{DeleteItemReq, TableId},
};

fn release_fixture(pair: &K4ReplicatedAgentPair) -> Result<(PutItemReq, DeleteItemReq)> {
    let router = pair.primary().table_router().unwrap();
    let mut spec = super::replicated_pair::k4_table_spec("release_rows".into());
    spec.lsis.clear();
    let table_id = router.create_table(&spec)?.id;
    let put = PutItemReq {
        table_id,
        item: Item::from([
            ("pk".into(), AttributeValue::S("plan".into())),
            ("sk".into(), AttributeValue::N("1".into())),
            ("payload".into(), AttributeValue::B(vec![42; 310_000])),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    };
    let delete = DeleteItemReq {
        table_id,
        key: TableKey {
            pk: KeyScalar::String("plan".into()),
            sk: Some(KeyScalar::Number("1".into())),
        },
        condition: None,
        return_values: ReturnValues::None,
    };
    router.put_item(&put)?;
    router
        .engine_for_table(table_id)?
        .pool_runtime()
        .read_fence()?;
    Ok((put, delete))
}

fn row_refs(
    pair: &K4ReplicatedAgentPair,
    req: &DeleteItemReq,
) -> Result<Vec<(Acquisition, ExtentPtr)>> {
    let rt = pair
        .primary()
        .table_router()
        .unwrap()
        .engine_for_table(req.table_id)?;
    let key = table::keys::row_key(req.table_id, &req.key)?;
    let raw = rt.engine().store().snapshot()?.get(&key)?.unwrap();
    row::decode(&raw)
}

fn assert_released(pair: &K4ReplicatedAgentPair, id: TableId) -> Result<()> {
    for node in [pair.primary(), pair.follower()] {
        super::replicated_pair::assert_zero_residual_storage(
            node,
            &[&table::keys::row_prefix(id)?, row::RELEASE],
        )?;
    }
    Ok(())
}

#[test]
fn delete_while_slab_owner_is_follower() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("row-release", 89)?;
    let (put, delete) = release_fixture(&pair)?;
    let old = row_refs(&pair, &delete)?;
    assert_eq!(old.len(), 2);
    assert_ne!(old[0].0.token(), old[1].0.token());
    let id = delete.table_id;
    for node in [pair.primary(), pair.follower()] {
        for &(_, ptr) in &old {
            node.slab_fabric().pin(&ptr)?;
        }
    }
    pair.restart(true)?;
    let router = pair.primary().table_router().unwrap();
    // An identical replacement gets independent references.
    router.put_item(&put)?;
    let rt = router.engine_for_table(id)?;
    rt.pool_runtime().read_fence()?;
    let next = row_refs(&pair, &delete)?;
    for ((first, ptr), (second, new)) in old.iter().zip(&next) {
        assert_eq!(ptr, new);
        assert_ne!(first.token(), second.token());
        counts(&pair, ptr.content_id, 2, 2);
    }
    router.delete_item(&delete)?;
    rt.pool_runtime().read_fence()?;
    drop((rt, router));
    pair.restart(false)?;
    for node in [pair.primary(), pair.follower()] {
        let fabric = node.slab_fabric();
        let mut missing = next.clone();
        missing[0].0.operation[31] ^= 1;
        assert!(fabric.release_acquisition(row::release(missing[0].0, missing[0].1)).is_err());
        for items in [&old, &next, &next] {
            for &(id, ptr) in items {
                assert_eq!(fabric.release_acquisition(row::release(id, ptr))?, PinSettlement::AlreadyReleased);
            }
        }
        for &(_, ptr) in &old {
            assert_eq!(fabric.cas_index().refcount_of(ptr.content_id), Some(1));
            fabric.release(&ptr)?;
        }
    }
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

#[test]
fn lost_row_delete_reply_before_and_after_publication() -> Result<()> {
    for applied in [false, true] {
        let mut pair = K4ReplicatedAgentPair::start("lost-row", 90)?;
        let (_, delete) = release_fixture(&pair)?;
        let id = delete.table_id;
        let old = row_refs(&pair, &delete)?;
        pair.restart(true)?;
        let rt = pair
            .primary()
            .table_router()
            .unwrap()
            .engine_for_table(id)?;
        let engine = table::engine::TableEngine::with_bridge(
            rt.engine().store().clone(),
            Arc::new(LostReply {
                runtime: rt.pool_runtime().clone(),
                applied,
            }),
            rt.engine().slab_port().clone(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        assert!(matches!(
            engine.delete_item(&delete),
            Err(model::Error::OutcomeUnknown(_))
        ));
        rt.pool_runtime().read_fence()?;
        drop((rt, engine));
        pair.restart(false)?;
        if !applied {
            assert_eq!(row_refs(&pair, &delete)?, old);
            for (_, ptr) in old {
                counts(&pair, ptr.content_id, 1, 1);
            }
            let router = pair.primary().table_router().unwrap();
            router.delete_item(&delete)?;
            router.engine_for_table(id)?.pool_runtime().read_fence()?;
        }
        assert_released(&pair, id)?;
        pair.shutdown()?;
    }
    Ok(())
}

#[test]
fn acquired_row_codec() {
    let ptr = ExtentPtr::zero(10);
    let items = vec![
        (Acquisition::table([1; 32], 7, ptr), ptr),
        (Acquisition::table([1; 32], 8, ptr), ptr),
    ];
    model::binary::contract::assert_codec_contract(&items, |items| row::encode(items), row::decode);
    model::binary::contract::assert_rejects_legacy_json(row::decode);
}

#[test]
fn pinned_row_retires_only_after_history_pruning() -> Result<()> {
    use contracts::branch::{BranchId, BranchScope, CreateBranchReq, DeleteBranchReq};
    let mut pair = K4ReplicatedAgentPair::start("pinned-row", 91)?;
    let (_, delete) = release_fixture(&pair)?;
    let id = delete.table_id;
    let old = row_refs(&pair, &delete)?;
    let rt = pair
        .primary()
        .table_router()
        .unwrap()
        .engine_for_table(id)?;
    let branch_id = BranchId::parse("retain-row")?;
    rt.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Table("release_rows".into()),
        as_of: None,
        owner: None,
    })?;
    rt.pool_runtime().read_fence()?;
    drop(rt);
    pair.restart(true)?;
    let rt = pair
        .primary()
        .table_router()
        .unwrap()
        .engine_for_table(id)?;
    rt.engine().delete_item(&delete)?;
    rt.engine().prune_unpinned_branch_history()?;
    rt.pool_runtime().read_fence()?;
    for &(_, ptr) in &old {
        counts(&pair, ptr.content_id, 1, 1);
    }
    rt.delete_branch(&DeleteBranchReq { branch_id })?;
    rt.branch_store().prune_history_through(None)?;
    rt.engine().prune_unpinned_branch_history()?;
    rt.pool_runtime().read_fence()?;
    drop(rt);
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

#[test]
fn process_loss_during_row_retirement() -> Result<()> {
    const CHILD: &str = "ROW_RETIREMENT_CRASH_ROOT";
    const EXIT: i32 = 74;
    if let Some(root) = std::env::var_os(CHILD) {
        let mut pair = K4ReplicatedAgentPair::start_in(root.as_ref(), "row-crash", 92, 1, false)?;
        let (_, delete) = release_fixture(&pair)?;
        pair.restart(true)?;
        if std::env::var_os("ROW_RETIREMENT_BEFORE").is_some() {
            let rt = pair
                .primary()
                .table_router()
                .unwrap()
                .engine_for_table(delete.table_id)?;
            let engine = table::engine::TableEngine::with_bridge(
                rt.engine().store().clone(),
                Arc::new(LostReply {
                    runtime: rt.pool_runtime().clone(),
                    applied: false,
                }),
                rt.engine().slab_port().clone(),
                contracts::branch::BranchFrameFormatSource::new_gjbr02(),
            );
            assert!(matches!(
                engine.delete_item(&delete),
                Err(model::Error::OutcomeUnknown(_))
            ));
            std::process::exit(EXIT);
        }
        let rt = pair
            .follower()
            .table_router()
            .unwrap()
            .engine_for_table(delete.table_id)?;
        rt.pool_runtime().install_table_kv_project_observer(
            Arc::new(|ops| {
                if ops
                    .iter()
                    .any(|op| matches!(op,volume::KvOp::Put(k,_) if k.starts_with(row::RELEASE)))
                {
                    // The former owner has persisted the delete + obligation but
                    // cannot yet have projected the next (acknowledgement) entry.
                    std::process::exit(EXIT);
                }
            }),
            || {},
        );
        let router = pair.primary().table_router().unwrap();
        router.delete_item(&delete)?;
        router
            .engine_for_table(delete.table_id)?
            .pool_runtime()
            .read_fence()?;
        panic!("follower missed retirement");
    }
    for before in [true, false] {
        let root = tempfile::tempdir()?;
        let mut child = std::process::Command::new(std::env::current_exe()?);
        if before {
            child.env("ROW_RETIREMENT_BEFORE", "1");
        }
        let status = child
            .args([
                "--exact",
                "slab_acquisition::process_loss_during_row_retirement",
            ])
            .env(CHILD, root.path())
            .env("TMPDIR", root.path())
            .env("TMP", root.path())
            .env("TEMP", root.path())
            .status()?;
        assert_eq!(status.code(), Some(EXIT));
        let pair = K4ReplicatedAgentPair::start_in(root.path(), "row-crash", 92, 3, true)?;
        for shard in pair.primary().microstore_router().shards().iter() {
            shard.runtime().before_write(0)?;
            shard.runtime().read_fence()?;
        }
        if before {
            for node in [pair.primary(), pair.follower()] {
                super::replicated_pair::assert_zero_residual_kv(node, &[row::RELEASE])?;
                assert!(node.slab_fabric().cas_index().live_bytes() > 0);
            }
            let router = pair.primary().table_router().unwrap();
            let mut rows = Vec::new();
            for shard in pair.primary().microstore_router().shards().iter() {
                let snap = shard.snapshot()?;
                let page = snap.scan_prefix(contracts::table::TABLE_KEY_PREFIX, None, 128)?;
                for (k, v) in &page.entries {
                    if let Some(table_id) = table::engine::branch::parse_row_key_table_id(k) {
                        rows.push((
                            table_id,
                            table::keys::decode_row_key(table_id, k)?,
                            row::decode(v)?,
                        ));
                    }
                }
            }
            assert_eq!(rows.len(), 1);
            let (table_id, key, refs) = rows.pop().unwrap();
            for (_, ptr) in refs {
                counts(&pair, ptr.content_id, 1, 1);
            }
            router.delete_item(&DeleteItemReq {
                table_id,
                key,
                condition: None,
                return_values: ReturnValues::None,
            })?;
            router
                .engine_for_table(table_id)?
                .pool_runtime()
                .read_fence()?;
            assert_released(&pair, table_id)?;
        } else {
            for node in [pair.primary(), pair.follower()] {
                super::replicated_pair::assert_zero_residual_storage(node, &[row::RELEASE])?;
            }
        }
        pair.shutdown()?;
    }
    Ok(())
}

#[test]
fn offline_owner_applies_retirement_on_catchup() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("offline-row", 93)?;
    let (_, delete) = release_fixture(&pair)?;
    let id = delete.table_id;
    pair.restart(true)?;
    let owner = pair.follower_cfg.clone();
    let spare = tempfile::tempdir()?;
    pair.replace_follower(3, spare.path())?;
    let router = pair.primary().table_router().unwrap();
    router.delete_item(&delete)?;
    let rt = router.engine_for_table(id)?;
    rt.pool_runtime().read_fence()?;
    rt.pool_runtime()
        .checkpoint(rt.pool_runtime().checkpoint_batch_limit())?;
    drop((rt, router));
    assert_released(&pair, id)?;
    pair.primary_cfg.replication.as_mut().unwrap().peers[0].replica_id =
        owner.replication.as_ref().unwrap().replica_id;
    pair.follower_cfg = owner;
    pair.restart(false)?;
    pair.primary()
        .table_router()
        .unwrap()
        .engine_for_table(id)?
        .pool_runtime()
        .read_fence()?;
    assert_released(&pair, id)?;
    pair.restart(false)?;
    assert_released(&pair, id)?;
    pair.shutdown()
}

fn assert_legacy_delete_rejected_at_prepare(
    pair: &K4ReplicatedAgentPair,
    delete: &DeleteItemReq,
    legacy: &[u8],
    original: &[(Acquisition, ExtentPtr)],
) -> Result<()> {
    use contracts::table::{
        AbortTransactReq, PartitionId, PrepareTransactReq, TransactId, TransactWriteAction,
        TransactWriteReq, decision::*, hash_transact_write_req,
    };
    use table::engine::codec::PreparedTxRecord;

    let node = pair.primary();
    let rt = node
        .table_router()
        .unwrap()
        .engine_for_table(delete.table_id)?;
    let client = node
        .peer_pool()
        .table_client(node.rpc_addr(), std::time::Duration::from_secs(3))?;
    let token = "legacy-delete";
    let id = DecisionId::table(TransactId::from_client_token(token));
    let participant = Participant {
        table: delete.table_id,
        partition: PartitionId(1),
        action: id.action(1, 0),
    };
    let request = TransactWriteReq {
        client_request_token: Some(token.into()),
        items: vec![
            TransactWriteAction::Delete {
                table_id: delete.table_id,
                key: delete.key.clone(),
                condition: None,
            }
            .into(),
        ],
    };
    let DecisionReply::Record(record) =
        client.decision(&DecisionRequest::Reserve(Reservation {
            id,
            digest: hash_transact_write_req(&request)?,
            attempt: 1,
            participants: vec![participant],
            groups: vec![],
            commit_before_ms: None,
        }))?
    else {
        panic!("expected a pending reservation");
    };
    assert_eq!(record.decision, None);
    let result = rt.engine().prepare_transact_item(&PrepareTransactReq {
        decision_id: record.reservation.id,
        tx_id: participant.action,
        partition_id: participant.partition,
        action: request.items[0].clone(),
    });
    assert!(
        matches!(&result, Err(model::Error::Conflict(reason))
        if reason == "unresolved legacy slab row acquisition"),
        "{result:?}"
    );

    rt.pool_runtime().read_fence()?;
    let key = table::keys::row_key(delete.table_id, &delete.key)?;
    let lock = PreparedTxRecord::global_lock_key(&key)?;
    let prepare = PreparedTxRecord::global_record_key(participant.action, participant.partition)?;
    for replica in [node, pair.follower()] {
        super::replicated_pair::assert_zero_residual_kv(replica, &[&lock, &prepare])?;
        let shard = replica
            .microstore_router()
            .shard_by_id(rt.pool_runtime().shard_id())
            .unwrap();
        assert_eq!(shard.snapshot()?.get(&key)?.as_deref(), Some(legacy));
    }
    for (_, ptr) in original {
        counts(pair, ptr.content_id, 1, 1);
    }
    let decision_id = record.reservation.id;
    client.decision(&DecisionRequest::Decide {
        reservation: record.reservation,
        revision: record.revision,
        outcome: Outcome::Abort,
        votes: vec![],
    })?;
    rt.engine().abort_transact(&AbortTransactReq {
        decision_id,
        table_id: participant.table,
        tx_id: participant.action,
        partition_id: participant.partition,
    })?;
    Ok(())
}

#[test]
fn mixed_publications_and_unproven_legacy_row() -> Result<()> {
    let mut pair = K4ReplicatedAgentPair::start("mixed-release", 94)?;
    let (mut put, delete) = release_fixture(&pair)?;
    let id = delete.table_id;
    let original = row_refs(&pair, &delete)?;
    pair.restart(true)?;
    let router = pair.primary().table_router().unwrap();
    let rt = router.engine_for_table(id)?;
    let lane = rt.pool_runtime();
    let key = table::keys::row_key(id, &delete.key)?;
    let owned = row::encode(&original)?;
    // A matching pointer and local acquisition marker are insufficient
    // evidence when the old row itself did not persist an identity.
    let mut legacy = vec![4, 0, 2];
    for (_, ptr) in &original {
        ptr.encode_into(&mut legacy)?;
    }
    let replace = |before: &[u8], after: &[u8]| -> Result<()> {
        assert!(lane.commit_table_kv_batch_conditional(
            id.get(),
            encode_tkv1_ops([Op::AssertEq(&key, before), Op::Put(&key, after)], 512)?.into()
        )?);
        lane.read_fence()
    };
    replace(&owned, &legacy)?;
    assert_legacy_delete_rejected_at_prepare(&pair, &delete, &legacy, &original)?;
    assert!(matches!(
        rt.engine().delete_item(&delete),
        Err(model::Error::Conflict(_))
    ));
    for (_, ptr) in &original {
        counts(&pair, ptr.content_id, 1, 1);
    }
    replace(&legacy, &owned)?;
    // A stale owner CAS must leave both the row and its reference untouched.
    let intent = row::release_key(original[0].0);
    let batch = encode_tkv1_ops(
        [
            Op::AssertAbsent(&key),
            Op::AssertEq(&key, &owned),
            Op::Delete(&key),
            Op::Put(&intent, &owned),
        ],
        512,
    )?;
    let mut group = lane.clone().table_acquisitions()?.unwrap();
    assert!(
        group
            .publish(id.get(), &batch, None, &[], &mut [])?
            .is_none()
    );
    drop(group);
    lane.read_fence()?;
    assert_eq!(row_refs(&pair, &delete)?, original);
    for (_, ptr) in &original {
        counts(&pair, ptr.content_id, 1, 1);
    }
    put.item.insert("sk".into(), AttributeValue::N("2".into()));
    router.put_item(&put)?;
    lane.read_fence()?;
    router.delete_table(id)?;
    lane.read_fence()?;
    drop((rt, router));
    pair.restart(false)?;
    assert_released(&pair, id)?;
    for node in [pair.primary(), pair.follower()] {
        super::replicated_pair::assert_zero_residual_kv(node, &[&table::keys::table_prefix(id)?])?;
    }
    pair.shutdown()
}
