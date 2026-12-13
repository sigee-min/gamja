//! Deterministic interleavings of quorum read fences against planned step-down (#815).

use crate::test_support::{create_store, grp_id, memory_log, rep_id};
use crate::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplState};
use contracts::controller::{VoteReply, VoteRequest};
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply, ReadFenceRequest,
    ReplicaId, ReplicateReply, ReplicatedBatch,
};
use model::{Error, Result};
use parking_lot::{Condvar, Mutex};
use std::{sync::Arc, thread, time::Duration};
use volume::Limits;

/// One-shot latch: `set` wakes every `wait`er.
#[derive(Default)]
struct Latch {
    open: Mutex<bool>,
    changed: Condvar,
}

impl Latch {
    fn set(&self) {
        *self.open.lock() = true;
        self.changed.notify_all();
    }

    fn wait(&self) {
        let mut open = self.open.lock();
        while !*open {
            self.changed.wait(&mut open);
        }
    }
}

/// Peer that parks every read fence RPC until `release` opens.
struct GatedReadFencePeer {
    replica: ReplicaId,
    entered: Arc<Latch>,
    release: Arc<Latch>,
}

impl QuorumReplica for GatedReadFencePeer {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        Ok(ReplicateReply::Accepted {
            term: batch.term,
            durable_order: batch.last_order(),
        })
    }

    fn read_fence(&self, req: ReadFenceRequest) -> Result<ReadFenceReply> {
        self.entered.set();
        self.release.wait();
        Ok(ReadFenceReply::Confirmed {
            term: req.term,
            durable_order: 0,
            durable_term: AuthorityTerm::ZERO,
        })
    }

    fn request_vote(&self, req: VoteRequest) -> Result<VoteReply> {
        Ok(VoteReply {
            term: req.term,
            granted: false,
        })
    }

    fn fetch_log(&self, _: FetchLogRequest) -> Result<FetchLogReply> {
        Err(Error::NotFound)
    }
}

struct Fixture {
    _dir: tempfile::TempDir,
    coord: Arc<QuorumCoordinator>,
    entered: Arc<Latch>,
    release: Arc<Latch>,
}

fn two_replica_primary() -> Result<Fixture> {
    let dir = tempfile::tempdir()?;
    let group = grp_id(9);
    let store = create_store(dir.path(), "read-fence.img", 64 << 20, Limits::default())?;
    let state = Arc::new(ReplState::new(store.clone()));
    let (_journal, log) = memory_log(&dir.path().join("clog"), store, group, rep_id(1))?;
    let entered = Arc::new(Latch::default());
    let release = Arc::new(Latch::default());
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_id(1), AuthorityTerm(1)),
        vec![QuorumPeer {
            replica: rep_id(2),
            node: "n2".into(),
            client: Arc::new(GatedReadFencePeer {
                replica: rep_id(2),
                entered: entered.clone(),
                release: release.clone(),
            }),
        }],
        state,
        log,
    )?;
    Ok(Fixture {
        _dir: dir,
        coord,
        entered,
        release,
    })
}

/// Spin until `planned_step_down` has flipped `draining` (new admissions are refused).
fn wait_until_draining(coord: &QuorumCoordinator) {
    while coord.begin_batch().is_ok() {
        thread::yield_now();
    }
}

#[test]
fn planned_step_down_cannot_complete_before_admitted_read_fence_settles() -> Result<()> {
    let fx = two_replica_primary()?;
    let reader = {
        let coord = fx.coord.clone();
        thread::spawn(move || coord.read_fence(0))
    };
    fx.entered.wait();

    let stepper = {
        let coord = fx.coord.clone();
        thread::spawn(move || coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(30)))
    };
    wait_until_draining(&fx.coord);

    // The admitted fence is still counted: step-down is parked on it and has not
    // fenced local authority, while a fence admitted after draining is refused.
    assert!(!stepper.is_finished());
    assert!(!fx.coord.is_stepped_down());
    assert!(matches!(fx.coord.read_fence(0), Err(Error::Conflict(_))));

    fx.release.set();
    reader.join().expect("reader thread")?;
    assert_eq!(
        stepper.join().expect("step-down thread")?,
        (AuthorityTerm(1), 0)
    );
    assert!(fx.coord.is_stepped_down());
    assert!(matches!(fx.coord.read_fence(0), Err(Error::Conflict(_))));
    fx.coord.shutdown();
    Ok(())
}

#[test]
fn planned_step_down_times_out_while_admitted_read_fence_is_unsettled() -> Result<()> {
    let fx = two_replica_primary()?;
    let reader = {
        let coord = fx.coord.clone();
        thread::spawn(move || coord.read_fence(0))
    };
    fx.entered.wait();

    assert!(matches!(
        fx.coord
            .planned_step_down(AuthorityTerm(1), Duration::from_millis(25)),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(!fx.coord.is_stepped_down());
    assert!(matches!(fx.coord.read_fence(0), Err(Error::Conflict(_))));

    fx.release.set();
    reader.join().expect("reader thread")?;
    assert_eq!(
        fx.coord
            .planned_step_down(AuthorityTerm(1), Duration::from_secs(30))?,
        (AuthorityTerm(1), 0)
    );
    fx.coord.shutdown();
    Ok(())
}

/// An actual failed libtest child must leave the timeout snapshot in captured
/// stderr, even though the stalled RPC finishes before the child exits.
#[test]
fn stalled_read_fence_survives_child_failure() -> Result<()> {
    const CASE: &str = "quorum::read_fence_tests::stalled_read_fence_survives_child_failure";
    const CHILD: &str = "READ_FENCE_DIAGNOSTIC_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let fx = two_replica_primary()?;
        // Keep the existing deadline. The latch cannot open until settlement.
        let result = fx.coord.read_fence(0);
        fx.release.set();
        fx.coord.shutdown();
        return result;
    }

    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", CASE, "--nocapture"])
        .env(CHILD, "1")
        .env(model::env::TEST_FAST_SYNC, "0")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let output = child.wait_with_output()?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains(&format!("test={CASE} pid={pid} reason=Timeout")),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "outstanding ReadFenceRpc round=1 peer={}",
            model::hex::encode(&rep_id(2).0)
        )),
        "{stderr}"
    );
    assert!(stderr.contains("outstanding Quorum round=1"), "{stderr}");
    assert!(
        stderr.contains("completed count=1 max Queue round=1"),
        "{stderr}"
    );
    assert!(stderr.contains("Tier 1 read fence timed out"), "{stderr}");
    assert_eq!(stderr.matches("durability test=").count(), 1);
    assert!(!stderr.contains("read-fence.img"));
    Ok(())
}
