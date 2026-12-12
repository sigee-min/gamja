use super::replicated_pair::K4ReplicatedAgentPair;
use contracts::{
    replication::AuthorityTerm,
    slab::{
        ContentId, SlabPort,
        acquisition::{Acquisition, AcquisitionState as State},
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
