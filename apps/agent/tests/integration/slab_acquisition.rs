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
    use contracts::slab::acquisition::Receipt;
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
            Receipt(id, State::Prepared).acquire(a.as_ref(), &raw, Ok)?
        };
        assert_eq!(b.pin(&ptr)?, ptr);
        if owner_b {
            assert_eq!(
                Receipt(id, State::Prepared).acquire(b.as_ref(), &raw, Ok)?,
                ptr
            );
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
    slab::{
        ExtentPtr,
        acquisition::{TableAcquisitions, TableBatch},
    },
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
        encoded: TableBatch<'_>,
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
            tx.publish(1, TableBatch::Owner(&batch), None, &[], &mut []),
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
                .publish(
                    1,
                    TableBatch::Owner(&batch),
                    None,
                    &[source, source],
                    &mut []
                )?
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

#[path = "row_retirement.rs"]
mod row_retirement;

mod vector_takeover {
    use super::*;
    use contracts::{
        slab::{
            ExtentPtr,
            acquisition::{Receipt, ledger_key},
            publication::{Decision, Epoch},
            release_intent::RDB_VECTOR_PREFIX,
        },
        storage::{KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
    };
    use rdb::{
        RdbStoreRouter,
        catalog::{IndexMeta, IndexMethod, VectorOpClass},
        vector_idx::VectorIndexRegistry,
    };
    use std::sync::{Arc, OnceLock};

    struct Router {
        store: Arc<volume::Store>,
        lane: Arc<dyn KvDurabilityPort>,
        lose_reply: Option<bool>,
        acquired: OnceLock<ExtentPtr>,
    }

    impl KvDurabilityPort for Router {
        fn acquisition_epoch(&self) -> Result<Epoch> {
            self.lane.acquisition_epoch()
        }
        fn approve_acquisition(&self, d: &Decision<'_>) -> Result<u64> {
            if d.publishing() && self.lose_reply == Some(false) {
                return Err(model::Error::outcome_unknown("before publication"));
            }
            let generation = self.lane.approve_acquisition(d)?;
            if d.publishing() && self.lose_reply == Some(true) {
                return Err(model::Error::outcome_unknown("after publication"));
            }
            for op in decode_tkv1_ops(&d.encoded()?, &Tkv1Limits::default(), |_| true)? {
                if let Op::Put(k, v) = op
                    && ledger_key(k)
                    && let Receipt(_, State::Acquired(ptr)) = Receipt::decode(k, v)?
                {
                    let _ = self.acquired.set(ptr);
                }
            }
            Ok(generation)
        }
        fn before_write(&self, scope: u64) -> Result<()> {
            self.lane.before_write(scope)
        }
        fn commit_kv_ops(&self, scope: u64, bytes: &[u8]) -> Result<bool> {
            self.lane.commit_kv_ops(scope, bytes)
        }
    }

    struct Route(Arc<Router>);
    impl RdbStoreRouter for Route {
        fn store_for_shard(&self, _: &[u8]) -> Result<Arc<volume::Store>> {
            Ok(self.0.store.clone())
        }
        fn durability_for_store(&self, _: &volume::Store) -> Result<Arc<dyn KvDurabilityPort>> {
            Ok(self.0.clone())
        }
    }

    fn registry(
        pair: &K4ReplicatedAgentPair,
        fault: Option<bool>,
    ) -> (VectorIndexRegistry, Arc<Router>) {
        let shard = pair.primary().microstore_router().shard_by_id(2).unwrap();
        let (store, lane) = shard.engine_composition_store();
        let router = Arc::new(Router {
            store,
            lane,
            lose_reply: fault,
            acquired: OnceLock::new(),
        });
        (
            VectorIndexRegistry::with_router(Arc::new(Route(router.clone()))),
            router,
        )
    }

    fn fence(pair: &K4ReplicatedAgentPair) -> Result<()> {
        pair.primary()
            .microstore_router()
            .shard_by_id(2)
            .unwrap()
            .runtime()
            .read_fence()
    }

    #[test]
    fn changed_and_shorter_retries_fence_the_entire_pending_publication() -> Result<()> {
        use contracts::slab::publication::Journal;
        let mut pair = K4ReplicatedAgentPair::start("vector-supersede", 87)?;
        let key = b"\x83rdb/vector-test";
        let raw = b"duplicate";
        let id = ContentId::from_bytes(raw);
        {
            let (_, router) = registry(&pair, None);
            let journal = Journal {
                store: router.store.as_ref(),
                durability: router.as_ref(),
                slab: pair.primary().slab_fabric(),
                scope: 0,
            };
            // Interrupt after a batched acquisition, before publication. A
            // retry must preserve both ordinals for the same physical extent.
            let chunks: [&[u8]; 3] = [raw, b"other", raw];
            let batch = journal.begin(key)?.put_batch_for_owner(&journal, &chunks)?;
            assert_eq!(batch[0], batch[2]);
            assert_ne!(batch[0], batch[1]);
            assert_eq!(
                journal.begin(key)?.put_batch_for_owner(&journal, &chunks)?,
                batch
            );
            fence(&pair)?;
            counts(&pair, id, 2, 2);
            counts(&pair, batch[1].content_id, 1, 1);
            journal.begin(key)?.abandon(&journal)?;
            fence(&pair)?;
            counts(&pair, id, 0, 0);
            counts(&pair, batch[1].content_id, 0, 0);

            let mut first = journal.begin(key)?;
            first.put_for_owner(&journal, raw)?;
            first.put_for_owner(&journal, raw)?;
            fence(&pair)?;
            counts(&pair, id, 2, 2);
            let mut shorter = journal.begin(key)?;
            let ptr = shorter.put_for_owner(&journal, raw)?;
            let encoded = ptr.encode()?;
            let ops = [Op::Put(key, &encoded)];
            assert!(shorter.publish(&journal, &ops).is_err());
            assert!(first.publish(&journal, &ops).is_err());
            fence(&pair)?;
            counts(&pair, id, 0, 0);
            let mut stale = journal.begin(key)?;
            stale.put_for_owner(&journal, raw)?;
            let mut next = journal.begin(key)?;
            next.put_for_owner(&journal, b"replacement")?;
            fence(&pair)?;
            counts(&pair, id, 0, 0);
            assert!(stale.publish(&journal, &ops).is_err());
        }
        pair.restart(true)?;
        {
            let (_, router) = registry(&pair, None);
            let journal = Journal {
                store: router.store.as_ref(),
                durability: router.as_ref(),
                slab: pair.primary().slab_fabric(),
                scope: 0,
            };
            fence(&pair)?;
            counts(&pair, ContentId::from_bytes(b"replacement"), 1, 1);
            journal.begin(key)?.abandon(&journal)?;
        }
        fence(&pair)?;
        for node in [pair.primary(), pair.follower()] {
            super::super::replicated_pair::assert_zero_residual_storage(
                node,
                &[key, b"\x80repl/slab/owner/"],
            )?;
        }
        pair.shutdown()
    }

    fn meta(index_oid: u32) -> IndexMeta {
        IndexMeta {
            index_oid,
            db_id: 1,
            schema_name: "public".into(),
            table_oid: 10,
            table_name: "docs".into(),
            name: format!("emb_{index_oid}"),
            unique: false,
            method: IndexMethod::Spfresh,
            columns: vec!["emb".into()],
            vector_op_class: Some(VectorOpClass::L2),
            created_at_ms: 0,
        }
    }

    #[test]
    fn takeover_replays_applied_delete_before_noop_retry() -> Result<()> {
        let mut pair = K4ReplicatedAgentPair::start("delete-reply", 90)?;
        let (old, new) = {
            let slab = pair.primary().slab_fabric();
            let (reg, router) = registry(&pair, None);
            reg.build_index(
                &meta(1),
                4,
                &[
                    (vec![1], vec![1., 2., 3., 4.]),
                    (vec![2], vec![4., 3., 2., 1.]),
                ],
                None,
                &router.store,
                slab,
            )
            .unwrap();
            let old = router.acquired.get().unwrap().content_id;
            let (fault, router) = registry(&pair, Some(true));
            let err = fault.delete((1, 1), &[1], &router.store, slab).unwrap_err();
            assert!(err.message.contains("after publication"), "{err:?}");
            (old, router.acquired.get().unwrap().content_id)
        };
        assert_ne!(old, new);
        fence(&pair)?;
        counts(&pair, old, 1, 1);
        counts(&pair, new, 1, 1);
        pair.restart(true)?;
        {
            let (reg, router) = registry(&pair, None);
            let slab = pair.primary().slab_fabric();
            reg.delete((1, 1), &[1], &router.store, slab).unwrap();
            fence(&pair)?;
            counts(&pair, old, 0, 0);
            counts(&pair, new, 1, 1);
            reg.drop_index((1, 1), &router.store, slab).unwrap();
        }
        fence(&pair)?;
        for node in [pair.primary(), pair.follower()] {
            super::super::replicated_pair::assert_zero_residual_storage(
                node,
                &[RDB_VECTOR_PREFIX, b"\x80repl/slab/owner/"],
            )?;
        }
        pair.shutdown()
    }

    #[test]
    fn unknown_vector_publication_preserves_multiplicity_on_takeover() -> Result<()> {
        let mut pair = K4ReplicatedAgentPair::start("vector-receipts", 86)?;
        let rows = vec![(vec![1], vec![1., 2., 3., 4.])];
        for applied in [false, true] {
            let ptr = {
                let (reg, router) = registry(&pair, None);
                reg.build_index(
                    &meta(1),
                    4,
                    &rows,
                    None,
                    &router.store,
                    pair.primary().slab_fabric(),
                )
                .unwrap();
                let ptr = *router.acquired.get().unwrap();
                let (fault, router) = registry(&pair, Some(applied));
                let err = fault
                    .build_index(
                        &meta(2),
                        4,
                        &rows,
                        None,
                        &router.store,
                        pair.primary().slab_fabric(),
                    )
                    .unwrap_err();
                assert!(
                    err.message.contains(if applied {
                        "after publication"
                    } else {
                        "before publication"
                    }),
                    "{err:?}"
                );
                assert_eq!(router.acquired.get(), Some(&ptr));
                ptr
            };
            fence(&pair)?;
            counts(&pair, ptr.content_id, 2, 2);
            fence(&pair)?;
            pair.restart(true)?;
            {
                let (reg, router) = registry(&pair, None);
                let slab = pair.primary().slab_fabric();
                assert_eq!(
                    reg.hydrate_index((1, 2), &router.store, slab).unwrap(),
                    applied
                );
                reg.build_index(&meta(2), 4, &rows, None, &router.store, slab)
                    .unwrap();
                fence(&pair)?;
                counts(&pair, ptr.content_id, 2, 2);
                reg.drop_index((1, 2), &router.store, slab).unwrap();
                fence(&pair)?;
                counts(&pair, ptr.content_id, 1, 1);
                assert!(reg.hydrate_index((1, 1), &router.store, slab).unwrap());
                reg.drop_index((1, 1), &router.store, slab).unwrap();
            }
            fence(&pair)?;
            pair.restart(true)?;
            fence(&pair)?;
            counts(&pair, ptr.content_id, 0, 0);
            fence(&pair)?;
            for node in [pair.primary(), pair.follower()] {
                super::super::replicated_pair::assert_zero_residual_storage(
                    node,
                    &[RDB_VECTOR_PREFIX, b"\x80repl/slab/owner/"],
                )?;
            }
        }
        pair.shutdown()
    }
}

#[test]
fn cold_manifest_replacement_and_drop_retire_every_replica() -> Result<()> {
    use contracts::table::{
        AttributeValue as Value, PutItemReq, ReturnValues, SparseIndexSpec, SparseMetric,
        SparseTokenizerMode, TablePort,
    };
    use table::engine::{codec::decode_raw_or_slab, hybrid::codec::ColdSparseManifest};
    let mut pair = K4ReplicatedAgentPair::start("cold-retire", 88)?;
    let mut spec = super::replicated_pair::k4_table_spec("cold-retire".into());
    spec.lsis.clear();
    spec.sparse_indexes.push(SparseIndexSpec {
        name: "terms".into(),
        attribute: "sv".into(),
        metric: SparseMetric::DotProduct,
        tokenizer: SparseTokenizerMode::PreTokenizedSparse,
    });
    let tid = pair
        .primary()
        .table_router()
        .unwrap()
        .create_table(&spec)?
        .id;
    let key = ColdSparseManifest::meta_key(tid, table::keys::deterministic_index_id("terms"))?;
    let seal = |pair: &K4ReplicatedAgentPair, weight: f32| -> Result<_> {
        let node = pair.primary();
        let rt = node.table_router().unwrap().engine_for_table(tid)?;
        let engine = rt.engine();
        engine.put_item(&PutItemReq {
            table_id: tid,
            item: [
                ("pk".into(), Value::S("doc".into())),
                ("sk".into(), Value::N("1".into())),
                ("sv".into(), Value::SparseVector(vec![(1, weight)])),
            ]
            .into(),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        assert_eq!(
            engine
                .seal_cold_sparse_lists(tid, "terms", None)?
                .sealed_lists,
            1
        );
        let shard = node.microstore_shard_for_key(&tid.0.to_be_bytes());
        shard.runtime().read_fence()?;
        let raw = shard.snapshot()?.get(&key)?.unwrap();
        let manifest =
            ColdSparseManifest::decode(&decode_raw_or_slab(node.slab_fabric().as_ref(), &raw)?)?;
        let ptr = *manifest.buckets.values().flatten().next().unwrap();
        counts(pair, ptr.content_id, 1, 1);
        Ok(ptr)
    };
    let first = seal(&pair, 1.)?;
    pair.restart(true)?;
    let second = seal(&pair, 2.)?;
    assert_ne!(first.content_id, second.content_id);
    counts(&pair, first.content_id, 0, 0);
    pair.restart(true)?;
    pair.primary().table_router().unwrap().delete_table(tid)?;
    pair.primary()
        .microstore_shard_for_key(&tid.0.to_be_bytes())
        .runtime()
        .read_fence()?;
    pair.restart(true)?;
    counts(&pair, second.content_id, 0, 0);
    for node in [pair.primary(), pair.follower()] {
        super::replicated_pair::assert_zero_residual_storage(
            node,
            &[&table::keys::table_prefix(tid)?, b"\x80repl/slab/owner/"],
        )?;
    }
    pair.shutdown()
}

fn dense_fixture(pair: &K4ReplicatedAgentPair, dim: usize) -> Result<contracts::table::TableId> {
    use contracts::table::{
        AttributeValue as V, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, TablePort,
    };
    let router = pair.primary().table_router().unwrap();
    let mut spec = super::replicated_pair::k4_table_spec("dense-fixture".into());
    spec.lsis.clear();
    spec.vector_indexes = serde_json::from_value(serde_json::json!([{"name":"dense","vector_attr":"emb","dimension":dim,"metric":"Cosine","quantization":"RaBitQ4","nlist":4}])).unwrap();
    let tid = router.create_table(&spec)?.id;
    let rt = router.engine_for_table(tid)?;
    for start in (0..32).step_by(16) {
        let ops = (start..start + 16)
            .map(|i| {
                let v = (0..dim)
                    .map(|d| {
                        if d == i % 16 {
                            1.0
                        } else {
                            ((i * 7 + d) % 11) as f32 * 0.03
                        }
                    })
                    .collect();
                BatchWriteOp::Put(
                    [
                        ("pk".into(), V::S("p".into())),
                        ("sk".into(), V::N(i.to_string())),
                        ("emb".into(), V::V(v)),
                    ]
                    .into(),
                )
            })
            .collect();
        rt.engine().batch_write(&BatchWriteReq {
            tables: vec![BatchWriteTableOps { table_id: tid, ops }],
        })?;
    }
    table::workers::SpfreshMaintainer::new(rt.engine()).maintain_once(tid, "dense")?;
    Ok(tid)
}

#[test]
fn normal_put_round_trip_and_dense_seal() -> Result<()> {
    // Timings are diagnostic only. Correctness is independent of host load.
    use std::time::Instant;
    let pair = K4ReplicatedAgentPair::start("put-bench", 89)?;
    let slab: &dyn SlabPort = pair.primary().slab_fabric().as_ref();
    let chunks: Vec<_> = (0..264u32)
        .map(|i| {
            let mut raw = vec![0; 4096];
            blake3::Hasher::new()
                .update(&i.to_le_bytes())
                .finalize_xof()
                .fill(&mut raw);
            raw
        })
        .collect();
    let mut ptrs = Vec::with_capacity(chunks.len());
    for raw in &chunks[..8] {
        ptrs.push(slab.put(raw)?);
    }
    let start = Instant::now();
    for raw in &chunks[8..] {
        ptrs.push(slab.put(raw)?);
    }
    let rate = 256.0 / start.elapsed().as_secs_f64();
    for (ptr, raw) in ptrs.iter().zip(&chunks) {
        assert_eq!(slab.get(ptr)?.as_ref(), raw.as_slice());
    }
    for batch in ptrs.chunks(16) {
        slab.release_batch(batch)?;
    }
    let tid = dense_fixture(&pair, 256)?;
    let router = pair.primary().table_router().unwrap();
    let rt = router.engine_for_table(tid)?;
    let start = Instant::now();
    let seal = rt.engine().seal_cold_vector_lists(tid, "dense", None)?;
    let elapsed = start.elapsed();
    assert_eq!(seal.sealed_lists, 1);
    assert!(seal.segment_bytes > 16384);
    eprintln!(
        "normal put {rate:.1} ops/s, {} lists sealed in {elapsed:?}",
        seal.sealed_lists
    );
    router.delete_table(tid)?;
    rt.pool_runtime().read_fence()?;
    drop((rt, router));
    for node in [pair.primary(), pair.follower()] {
        super::replicated_pair::assert_zero_residual_storage(
            node,
            &[&table::keys::table_prefix(tid)?, b"\x80repl/slab/owner/"],
        )?;
    }
    pair.shutdown()
}

// Seed two v1 postings with one raw vector per chunk. The companion
// references alone force every intermediate manifest out of line.
#[test]
fn takeover_replays_spilled_cold_manifest_migration() -> Result<()> {
    use model::binary::{Magic, seal_blake3_frame, verify_blake3_frame};
    use table::{
        engine::{
            codec::{SLAB_SPILL_THRESHOLD_BYTES, decode_raw_or_slab},
            store_io,
            vector_tiering::{ColdListExtent, ColdVectorManifest},
        },
        keys,
    };
    let mut pair = K4ReplicatedAgentPair::start("cold-upgrade", 91)?;
    let tid = dense_fixture(&pair, 16)?;
    let index = keys::deterministic_index_id("dense");
    let key = ColdVectorManifest::meta_key(tid, index)?;
    let obsolete = {
        let node = pair.primary();
        let rt = node.table_router().unwrap().engine_for_table(tid)?;
        let slab = node.slab_fabric().as_ref();
        let snap = rt.engine().store().snapshot()?;
        let mut dir = store_io::load_centroid_directory(&snap, slab, tid, index)?.unwrap();
        assert_eq!(dir.entries.len(), 1);
        let lid = dir.entries[0].list_id;
        let mut list = store_io::load_posting_list(&snap, slab, tid, index, lid)?;
        let mut other = dir.entries[0].clone();
        other.list_id = dir.next_list_id;
        dir.next_list_id += 1;
        dir.entries.push(other);
        let mut cold = ColdVectorManifest {
            manifest_epoch: 1,
            lists: Default::default(),
        };
        let magic = Magic::VectorSpfreshPosting.as_8();
        for entry in &dir.entries {
            list.list_id = entry.list_id;
            let frame = list.encode()?;
            let body = verify_blake3_frame(&frame, &magic, 0)?;
            let mut v1 = body[..body.len() - 4 - 32].to_vec();
            v1[..4].copy_from_slice(&1u32.to_le_bytes());
            v1.extend_from_slice(&list.raw_vecs);
            let posting_ptr = slab.put(&seal_blake3_frame(&magic, &v1))?;
            let raw_ptrs = list
                .raw_vecs
                .chunks_exact(list.raw_vecs.len() / list.len())
                .map(|chunk| slab.put(chunk))
                .collect::<Result<Vec<_>>>()?;
            pair.follower().slab_fabric().pin_batch(&raw_ptrs)?;
            cold.lists.insert(
                entry.list_id,
                ColdListExtent {
                    posting_ptr,
                    raw_ptrs,
                    raw_chunk_vecs: 1,
                },
            );
        }
        let bytes = cold.encode()?;
        assert!(bytes.len() >= SLAB_SPILL_THRESHOLD_BYTES);
        let old = slab.put(&bytes)?;
        let batch = encode_tkv1_ops(
            [
                Op::Delete(&keys::spfresh_dir_format_key(tid, index)?),
                Op::Delete(&keys::vec_list_extent_key(tid, index, lid)?),
                Op::Delete(&keys::vec_raw_extent_key(tid, index, lid)?),
                Op::Put(&keys::spfresh_dir_key(tid, index)?, &dir.encode()?),
                Op::Put(&key, &[&[3u8][..], &old.encode()?].concat()),
            ],
            512,
        )?;
        assert!(rt.pool_runtime().commit_kv_ops(tid.get(), &batch)?);
        rt.engine().activate_vector_directory_format()?;
        rt.pool_runtime().read_fence()?;
        let raw = rt.engine().store().snapshot()?.get(&key)?.unwrap();
        let current = ColdVectorManifest::decode(&decode_raw_or_slab(slab, &raw)?)?;
        assert_eq!(current.manifest_epoch, 3);
        counts(&pair, ContentId::from_bytes(&current.encode()?), 1, 1);
        for extent in current.lists.values() {
            counts(&pair, extent.posting_ptr.content_id, 1, 1);
        }
        let mut obsolete = vec![old.content_id];
        obsolete.extend(cold.lists.values().map(|e| e.posting_ptr.content_id));
        cold.manifest_epoch += 1;
        cold.lists.get_mut(&lid).unwrap().posting_ptr = current.lists[&lid].posting_ptr;
        obsolete.push(ContentId::from_bytes(&cold.encode()?));
        obsolete
    };
    pair.restart(true)?;
    let router = pair.primary().table_router().unwrap();
    let runtime = router.engine_for_table(tid)?;
    runtime.engine().activate_vector_directory_format()?;
    runtime.pool_runtime().read_fence()?;
    for id in obsolete {
        counts(&pair, id, 0, 0);
    }
    router.delete_table(tid)?;
    runtime.pool_runtime().read_fence()?;
    drop((runtime, router));
    pair.restart(true)?;
    for node in [pair.primary(), pair.follower()] {
        super::replicated_pair::assert_zero_residual_storage(
            node,
            &[&keys::table_prefix(tid)?, b"\x80repl/slab/owner/"],
        )?;
    }
    pair.shutdown()
}

mod clustered_ddl {
    use super::*;
    use contracts::{slab::release_intent::RELEASE_INTENT_PREFIX, storage::KvDurabilityPort};
    use gamja_agent::table_runtime::PoolDurabilityBridge;
    use rdb::RdbStoreRouter;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use volume::Store;
    pub(super) struct Cut {
        pub(super) bridge: PoolDurabilityBridge,
        pub(super) interrupt: AtomicBool,
    }
    impl KvDurabilityPort for Cut {
        fn acquisitions(&self) -> Option<&dyn AcquisitionPort> {
            self.bridge.acquisitions()
        }
        fn before_write(&self, scope: u64) -> Result<()> {
            self.bridge.before_write(scope)
        }
        fn read_fence(&self, scope: u64, key: Option<&[u8]>) -> Result<()> {
            self.bridge.read_fence(scope, key)
        }
        fn commit_kv_ops(&self, scope: u64, bytes: &[u8]) -> Result<bool> {
            self.bridge.commit_kv_ops(scope, bytes)
        }
        fn after_commit(&self, scope: u64, generation: u64) -> Result<()> {
            self.bridge.after_commit(scope, generation)?;
            if self.interrupt.load(Ordering::SeqCst)
                && !self
                    .bridge
                    .runtime()
                    .pool()
                    .raw_store()
                    .snapshot()?
                    .scan_prefix(RELEASE_INTENT_PREFIX, None, 1)?
                    .entries
                    .is_empty()
            {
                return Err(model::Error::conflict("interrupted after TOAST retirement"));
            }
            Ok(())
        }
    }
    pub(super) struct Router(pub(super) Arc<Cut>);
    impl RdbStoreRouter for Router {
        fn store_for_shard(&self, _: &[u8]) -> Result<Arc<Store>> {
            Ok(self.0.bridge.runtime().pool().raw_store())
        }
        fn durability_for_store(&self, store: &Store) -> Result<Arc<dyn KvDurabilityPort>> {
            assert_eq!(store.id(), self.store_for_shard(&[])?.id());
            Ok(self.0.clone())
        }
        fn all_stores(&self) -> Vec<Arc<Store>> {
            vec![self.store_for_shard(&[]).unwrap()]
        }
    }
}
#[test]
fn clustered_ddl_replays_toast_intents_after_promotion() -> Result<()> {
    use clustered_ddl::{Cut, Router};
    use contracts::{
        rdb::{RdbPort, RdbSessionContext, RdbValue},
        slab::release_intent::{RELEASE_INTENT_PREFIX, decode_acquisition_intent},
        table::PlatformTableClient,
        test_support::MemTable,
    };
    use gamja_agent::table_runtime::PoolDurabilityBridge;
    use rdb::{RdbConfig, RdbEngine};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let mut pair = K4ReplicatedAgentPair::start("toast-ddl", 99)?;
    let raw = vec![77; 8192];
    let cid = ContentId::from_bytes(&raw);
    let route = Acquisition::new(Acquisition::operation_id(2, [41; 28]), 0, b"ddl", &raw);
    let run = |pair: &K4ReplicatedAgentPair, crash: bool| -> Result<_> {
        let lane = pair.primary().slab_acquisition_runtime(route)?;
        let _hold = lane.pause_background_checkpoint();
        let start = lane.last_order();
        let cut = Arc::new(Cut {
            bridge: PoolDurabilityBridge::new(lane.clone()),
            interrupt: AtomicBool::new(false),
        });
        let catalog = Arc::new(MemTable::new());
        let engine = RdbEngine::open(
            Arc::new(Router(cut.clone())),
            pair.primary().slab_fabric().clone(),
            PlatformTableClient::new(catalog.clone(), catalog),
            None,
            RdbConfig::default(),
            contracts::branch::BranchFrameFormatSource::new_gjbr02(),
        );
        let session = RdbSessionContext::default();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        let execute = |sql: &str, params: &[RdbValue]| {
            tokio::task::block_in_place(|| {
                rt.block_on(engine.execute_statement(&session, sql, params))
            })
        };
        execute(
            "CREATE TABLE docs (id INT PRIMARY KEY, body BYTEA, other BYTEA)",
            &[],
        )
        .unwrap();
        execute(
            "INSERT INTO docs (id,body,other) VALUES (1,$1,$2)",
            &[
                RdbValue::Bytea(raw.clone()),
                RdbValue::Bytea(vec![78; 8192]),
            ],
        )
        .unwrap();
        lane.read_fence()?;
        counts(pair, cid, 1, 1 + u64::from(crash));
        let before_ddl = lane.last_order();
        cut.interrupt.store(crash, Ordering::SeqCst);
        let result = execute("TRUNCATE TABLE docs", &[]);
        if crash {
            let err = result.unwrap_err();
            assert!(
                format!("{err:?}").contains("interrupted after TOAST retirement"),
                "{err:?}"
            );
        } else {
            result.unwrap();
        }
        lane.read_fence()?;
        assert!(cut.bridge.writes_committed_total() > 0);
        let log = lane.read_replicated_log(start, None, 64, 4 << 20, true)?;
        assert_eq!(log.entries.last().unwrap().order, lane.last_order());
        Ok((log.entries, before_ddl))
    };
    let unrelated = pair.follower().slab_fabric().put(&raw)?;
    counts(&pair, cid, 0, 1);
    let (log, before_ddl) = run(&pair, true)?;
    counts(&pair, cid, 1, 2);
    let pending = |node: &gamja_agent::AgentNode| -> Result<_> {
        let lane = node.slab_acquisition_runtime(route)?;
        let snap = lane.pool().raw_store().snapshot()?;
        assert!(snap.scan_prefix(b"\x83rdb/r", None, 1)?.entries.is_empty());
        let page = snap.scan_prefix(RELEASE_INTENT_PREFIX, None, 2)?;
        assert_eq!(page.entries.len(), 1);
        let (key, value) = &page.entries[0];
        let releases = decode_acquisition_intent(key, value)?;
        assert_eq!(releases.len(), 2);
        assert_eq!(releases[0].extent.id.content, cid);
        Ok(releases)
    };
    let original = pending(pair.primary())?;
    assert_ne!(original[0].extent.ptr.slab_id, unrelated.slab_id);
    assert_eq!(pending(pair.follower())?, original);
    // Lose the reply after one local WAL settlement, before intent cleanup.
    assert_eq!(
        pair.primary()
            .slab_fabric()
            .release_acquisition(original[0])?,
        PinSettlement::Released
    );
    counts(&pair, cid, 0, 2);
    pair.restart(true)?;
    counts(&pair, cid, 2, 0);
    replay_foreign_ddl(&log, before_ddl, &original, &raw)?;
    for node in [pair.primary(), pair.follower()] {
        let lane = node.slab_acquisition_runtime(route)?;
        let store = lane.pool().raw_store();
        pool::gc::OnlineGcEngine::for_runtime(lane, Default::default())?
            .run_once(Default::default())?;
        assert_eq!(
            volume::drain_slab_release_intents(&store, node.slab_fabric())?,
            0
        );
        assert!(
            store
                .snapshot()?
                .scan_prefix(RELEASE_INTENT_PREFIX, None, 1)?
                .entries
                .is_empty()
        );
        assert_eq!(
            node.slab_fabric().release_acquisition(original[0])?,
            PinSettlement::AlreadyReleased
        );
    }
    counts(&pair, cid, 1, 0);
    assert_eq!(pair.primary().slab_fabric().get(&unrelated)?.as_ref(), raw);
    pair.restart(false)?;
    counts(&pair, cid, 1, 0);
    assert_eq!(pair.primary().slab_fabric().get(&unrelated)?.as_ref(), raw);
    pair.primary().slab_fabric().release(&unrelated)?;
    counts(&pair, cid, 0, 0);
    counts(&pair, original[1].extent.id.content, 0, 0);
    run(&pair, false)?;
    for node in [pair.primary(), pair.follower()] {
        let store = node.slab_acquisition_runtime(route)?.pool().raw_store();
        volume::drain_slab_release_intents(&store, node.slab_fabric())?;
        assert_eq!(
            volume::drain_slab_release_intents(&store, node.slab_fabric())?,
            0
        );
    }
    counts(&pair, cid, 0, 0);
    counts(&pair, original[1].extent.id.content, 0, 0);
    pair.shutdown()
}

#[test]
fn bound_toast_pages_truncate() -> Result<()> {
    reclaim_pages("TRUNCATE TABLE docs", "postgres")
}
#[test]
fn bound_toast_pages_drop() -> Result<()> {
    reclaim_pages("DROP TABLE docs", "postgres")
}
#[test]
fn bound_toast_pages_history() -> Result<()> {
    reclaim_pages("TRUNCATE TABLE docs", "history")
}
#[test]
fn bound_toast_pages_overlay() -> Result<()> {
    reclaim_pages("DROP DATABASE dev", "dev")
}
#[test]
fn bound_toast_pages_tombstone() -> Result<()> {
    reclaim_pages("TRUNCATE TABLE docs", "dev")
}

fn reclaim_pages(ddl: &str, target: &str) -> Result<()> {
    use clustered_ddl::{Cut, Router};
    use contracts::{
        rdb::{RdbPort, RdbSessionContext, RdbValue},
        slab::release_intent::RELEASE_INTENT_PREFIX,
        table::PlatformTableClient,
        test_support::MemTable,
    };
    use gamja_agent::table_runtime::PoolDurabilityBridge;
    use rdb::{RdbConfig, RdbEngine};
    use std::sync::{Arc, atomic::AtomicBool};

    let pair = K4ReplicatedAgentPair::start("toast-pages", 101)?;
    let raw = vec![38; 8192];
    let other = vec![39; 8192];
    let route = Acquisition::new(Acquisition::operation_id(2, [47; 28]), 0, b"pages", &raw);
    let lane = pair.primary().slab_acquisition_runtime(route)?;
    let slab = pair.primary().slab_fabric();
    let store = lane.pool().raw_store();
    assert_eq!(store.limits().max_write_operations, 512);
    let cut = Arc::new(Cut {
        bridge: PoolDurabilityBridge::new(lane.clone()),
        interrupt: AtomicBool::new(false),
    });
    let catalog = Arc::new(MemTable::new());
    let engine = RdbEngine::open(
        Arc::new(Router(cut)),
        slab.clone(),
        PlatformTableClient::new(catalog.clone(), catalog),
        None,
        RdbConfig::default(),
        contracts::branch::BranchFrameFormatSource::new_gjbr02(),
    );
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let execute = |db: &str, sql: &str, args: &[RdbValue]| {
        let session = RdbSessionContext {
            database: db.into(),
            ..Default::default()
        };
        tokio::task::block_in_place(|| rt.block_on(engine.execute_statement(&session, sql, args)))
            .unwrap_or_else(|err| panic!("{db} {sql}: {err:?}"));
    };
    let fill = |db: &str| {
        for start in (0..128).step_by(16) {
            let values = (start..start + 16)
                .map(|n| {
                    if n == start {
                        format!("({n},$1,$2)")
                    } else {
                        format!("({n},$1,NULL)")
                    }
                })
                .collect::<Vec<_>>()
                .join(",");
            execute(
                db,
                &format!("INSERT INTO docs (id,body,other) VALUES {values}"),
                &[RdbValue::Bytea(raw.clone()), RdbValue::Bytea(other.clone())],
            );
        }
    };
    let check = |want: u64| -> Result<()> {
        lane.read_fence()?;
        for node in [pair.primary(), pair.follower()] {
            let replica = node.slab_acquisition_runtime(route)?.pool().raw_store();
            volume::drain_slab_release_intents(&replica, node.slab_fabric())?;
            assert!(
                replica
                    .snapshot()?
                    .scan_prefix(RELEASE_INTENT_PREFIX, None, 1)?
                    .entries
                    .is_empty()
            );
        }
        counts(&pair, ContentId::from_bytes(&raw), want, want);
        counts(&pair, ContentId::from_bytes(&other), want / 16, want / 16);
        Ok(())
    };
    let create = "CREATE TABLE docs (id INT PRIMARY KEY, body BYTEA, other BYTEA)";
    execute("postgres", create, &[]);

    if target == "dev" {
        execute("postgres", "CREATE DATABASE dev TEMPLATE postgres", &[]);
    }
    fill(if target == "dev" { "dev" } else { "postgres" });
    check(128)?;
    if target == "history" {
        execute("postgres", "CREATE DATABASE dev TEMPLATE postgres", &[]);
    }
    execute(
        if target == "dev" && ddl.starts_with("TRUNCATE") {
            "dev"
        } else {
            "postgres"
        },
        ddl,
        &[],
    );
    if target == "history" {
        check(128)?;
        execute("postgres", "DROP DATABASE dev", &[]);
    }
    check(0)?;
    drop(engine);
    drop(store);
    drop(lane);
    pair.shutdown()
}
// Restore the row by replaying the actual INSERT approvals. Mount each
// historical MetaWal at the pre-DDL cut, then deliver the original TRUNCATE
// with its original guards, payload and projection origin.
fn replay_foreign_ddl(
    log: &[volume::journal::approval::LogEntry],
    before_ddl: u64,
    releases: &[AcquisitionRelease],
    raw: &[u8],
) -> Result<()> {
    use contracts::slab::release_intent::{RELEASE_INTENT_PREFIX, decode_acquisition_intent};
    use pool::approval::{Owner, RoutedShardEntry, Runtime};
    use replication::slab::SlabFabric;
    use volume::{Limits, drain_slab_release_intents};
    let (insert, truncate) = log.split_at(log.partition_point(|e| e.order <= before_ddl));
    // The cut fires on the first approved batch containing the intent.
    // Neither a standalone delete nor a follow-up intent can satisfy both checks.
    let payload = truncate.last().unwrap().payload.as_deref().unwrap();
    let ops = contracts::storage::decode_tkv1_ops(payload, &Default::default(), |_| true)?;
    assert!(
        ops.iter()
            .any(|op| matches!(op, Op::Delete(k) if rdb::storage::keys::is_rdb_row_key(k)))
    );
    assert!(ops.iter().any(|op| matches!(op, Op::Put(k, v)
        if k.starts_with(RELEASE_INTENT_PREFIX) && decode_acquisition_intent(k, v).is_ok_and(|items| items == releases))));

    let replay = |lane: &Runtime, entries: &[volume::journal::approval::LogEntry]| -> Result<()> {
        lane.set_shard_id(releases[0].extent.id.owner_shard());
        for e in entries {
            lane.apply_routed_entry(RoutedShardEntry {
                origin_incarnation: e.origin_incarnation,
                origin_sequence: e.origin_sequence,
                term: e.term,
                epoch: e.epoch,
                mutation: &e.mutation,
                payload: e.payload.as_deref().unwrap(),
            })?;
        }
        Ok(())
    };
    for owner_b in [true, false] {
        for b in [false, true] {
            let dir = tempfile::tempdir()?;
            let paths = [dir.path().join("kv")];
            drop(pool::Pool::create_image(
                &paths[0],
                32 << 20,
                Limits::default(),
            )?);
            let prefix = Owner::open_for_serving(&paths, Limits::default())?;
            replay(prefix.runtime(), insert)?;
            assert_eq!(
                prefix
                    .raw_store()
                    .snapshot()?
                    .scan_prefix(b"\x83rdb/r", None, 2)?
                    .entries
                    .len(),
                1
            );
            assert_eq!(prefix.runtime().checkpoint(insert.len())?, insert.len());
            drop(prefix);
            let open = || -> Result<_> {
                let slab = Arc::new(SlabFabric::open_embedded_image(
                    dir.path().join("slab"),
                    32 << 20,
                    None,
                )?);
                let owner = Owner::open_for_serving_with_fabric(
                    &paths,
                    Limits::default(),
                    Some(slab.clone()),
                )?;
                Ok((owner, slab))
            };
            let (owner, slab) = open()?;
            let local = slab.put(raw)?;
            let first = releases[0].extent;
            assert_ne!(local.slab_id, first.ptr.slab_id);
            let owned = usize::from(b != owner_b);
            let other = releases[1 - owned].extent;
            let pin = releases[owned].extent;
            slab.apply_acquisition(pin.id.token(), pin.ptr)?;
            if !b && owned == 0 {
                slab.release(&local)?;
            }
            if b && owned == 1 {
                slab.pin(&local)?;
            }
            let count = |s: &SlabFabric| s.cas_index().refcount_of(first.id.content).unwrap_or(0);
            assert_eq!(count(&slab), if b { 2 } else { 1 });
            replay(owner.runtime(), truncate)?;
            let store = owner.raw_store();
            let snap = store.snapshot()?;
            assert!(snap.scan_prefix(b"\x83rdb/r", None, 1)?.entries.is_empty());
            let page = snap.scan_prefix(RELEASE_INTENT_PREFIX, None, 2)?;
            assert_eq!(page.entries.len(), 1);
            let (k, v) = &page.entries[0];
            assert_eq!(decode_acquisition_intent(k, v)?, releases);
            drop(snap);
            // Missing evidence must preserve the intent even if the first
            // item already settled. Only a durable negative fence proves absence.
            assert!(drain_slab_release_intents(&store, slab.as_ref()).is_err());
            assert!(store.get(k)?.is_some());
            slab.fence_unacquired(other.id.token())?;
            drop((page, store, owner, slab));
            let expected = if owner_b { 1 } else { 2 * u64::from(b) };
            for pending in [2, 0] {
                let (owner, slab) = open()?;
                replay(owner.runtime(), truncate)?;
                let store = owner.raw_store();
                assert_eq!(drain_slab_release_intents(&store, slab.as_ref())?, pending);
                assert_eq!(drain_slab_release_intents(&store, slab.as_ref())?, 0);
                assert_eq!(count(&slab), expected);
                if expected > 0 {
                    assert_eq!(slab.get(&local)?.as_ref(), raw);
                }
                assert_eq!(
                    slab.cas_index()
                        .refcount_of(releases[1].extent.id.content)
                        .unwrap_or(0),
                    0
                );
            }
        }
    }
    Ok(())
}
