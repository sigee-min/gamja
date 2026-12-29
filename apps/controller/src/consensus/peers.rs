use super::types::ControllerTlsMaterial;
use crate::{config::ControllerPeerConfig, store::ControllerStore};
use arc_swap::ArcSwapOption;
use contracts::{
    controller::{
        ConsensusHeartbeat, ConsensusHeartbeatReply, ReadIndexReply, ReadIndexRequest, VoteReply,
        VoteRequest,
    },
    replication::{AuthorityTerm, ReplicaId, ReplicateReply, ReplicatedBatch},
};
use model::Result;
use parking_lot::Mutex;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use transport::ConsensusPeerClient;

/// Production mTLS consensus RPC transport backed by a lazily initialized, cached keep-alive
/// [`ConsensusPeerClient`], avoiding per-RPC PEM re-parsing and TLS handshakes.
pub(super) struct TlsPeerTransport {
    tls: ControllerTlsMaterial,
    cached: ArcSwapOption<ConsensusPeerClient>,
    init_lock: Mutex<()>,
}

impl TlsPeerTransport {
    pub(super) fn new(tls: ControllerTlsMaterial) -> Self {
        Self {
            tls,
            cached: ArcSwapOption::empty(),
            init_lock: Mutex::new(()),
        }
    }

    pub(super) fn client(&self) -> Result<Arc<ConsensusPeerClient>> {
        if let Some(client) = &*self.cached.load() {
            return Ok(Arc::clone(client));
        }

        let _guard = self.init_lock.lock();
        if let Some(client) = &*self.cached.load() {
            return Ok(Arc::clone(client));
        }

        let client = Arc::new(ConsensusPeerClient::new(
            &self.tls.ca_pem,
            &self.tls.cert_pem,
            &self.tls.key_pem,
        )?);
        self.cached.store(Some(Arc::clone(&client)));
        Ok(client)
    }

    pub(super) fn request_vote(
        &self,
        peer: &ControllerPeerConfig,
        req: &VoteRequest,
        timeout: Duration,
    ) -> Result<VoteReply> {
        self.client()?.request_vote(&peer.addr, req, timeout)
    }

    pub(super) fn heartbeat(
        &self,
        peer: &ControllerPeerConfig,
        hb: &ConsensusHeartbeat,
        timeout: Duration,
    ) -> Result<ConsensusHeartbeatReply> {
        self.client()?.consensus_heartbeat(&peer.addr, hb, timeout)
    }

    pub(super) fn read_index(
        &self,
        peer: &ControllerPeerConfig,
        req: &ReadIndexRequest,
        timeout: Duration,
    ) -> Result<ReadIndexReply> {
        self.client()?.read_index(&peer.addr, req, timeout)
    }

    pub(super) fn replicate_batch(
        &self,
        peer: &ControllerPeerConfig,
        batch: &ReplicatedBatch,
        timeout: Duration,
    ) -> Result<ReplicateReply> {
        self.client()?.replicate_batch(&peer.addr, batch, timeout)
    }
}

pub(super) enum PeerReplicateResult {
    Accepted { durable_order: u64 },
    StaleTerm { current_term: AuthorityTerm },
    Unavailable,
}

/// Leader identity stamped on every batch shipped to a follower. Historical batches keep their
/// creation term (`entry_term`) and `prev_term`; only the RPC envelope is current.
#[derive(Clone, Copy)]
pub(super) struct LeaderEnvelope {
    pub(super) term: AuthorityTerm,
    pub(super) leader: ReplicaId,
    pub(super) leader_commit: u64,
}

impl LeaderEnvelope {
    fn stamp(self, batch: &mut ReplicatedBatch) {
        batch.term = self.term;
        batch.leader = self.leader;
        batch.leader_commit = self.leader_commit;
    }
}

#[derive(Clone, Copy)]
pub(super) struct CatchUpTask {
    pub(super) from_order: u64,
    pub(super) envelope: LeaderEnvelope,
}

const REPL_RPC_TIMEOUT: Duration = Duration::from_millis(600);
/// Bound on how many times one shipment restarts after the follower truncates a divergent tail.
const MAX_LOG_GAP_RESTARTS: usize = 4;
const SHIP_FETCH_ENTRIES: usize = 32;
const SHIP_FETCH_BYTES: usize = 2 * 1024 * 1024;

/// Replicate `batch` to one peer. A `LogGap` reply hands off to [`ship_log`], which repairs the
/// follower from the local catch-up log through `batch.last_order()`.
pub(super) fn replicate_to_single_peer(
    peer: &ControllerPeerConfig,
    transport: &TlsPeerTransport,
    store: &ControllerStore,
    batch: &ReplicatedBatch,
    deadline: Instant,
) -> PeerReplicateResult {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return PeerReplicateResult::Unavailable;
    }
    match transport.replicate_batch(peer, batch, REPL_RPC_TIMEOUT.min(remaining)) {
        Ok(ReplicateReply::Accepted { durable_order, .. }) => {
            PeerReplicateResult::Accepted { durable_order }
        }
        Ok(ReplicateReply::StaleTerm { current_term }) => {
            PeerReplicateResult::StaleTerm { current_term }
        }
        Ok(ReplicateReply::LogGap {
            last_durable_order, ..
        }) => ship_log(
            peer,
            transport,
            store,
            ShipRange {
                from_order: last_durable_order,
                target_order: batch.last_order(),
                envelope: LeaderEnvelope {
                    term: batch.term,
                    leader: batch.leader,
                    leader_commit: batch.leader_commit,
                },
            },
            deadline,
            &|| false,
        ),
        Err(_) => PeerReplicateResult::Unavailable,
    }
}

/// Where the leader resumes shipping to a follower that reported its last durable cursor
/// `(durable_order, durable_term)`, or `None` when the follower needs no repair.
///
/// - Behind and matching the leader log: ship everything after its cursor.
/// - Its entry at `durable_order` disagrees with (or is unknown to) the leader log: reship the
///   leader's own entry at that order so the follower's predecessor check truncates the
///   divergent tail; any further mismatch surfaces as `LogGap` and [`ship_log`] restarts.
/// - Longer than the leader log: the extra tail is unverified and is never committed by a
///   follower (commit requires a term match), and the leader's next entry at those orders
///   replaces it, so nothing is shipped.
pub(super) fn repair_from(
    store: &ControllerStore,
    leader_last_order: u64,
    durable_order: u64,
    durable_term: AuthorityTerm,
) -> Option<u64> {
    if durable_order > leader_last_order {
        return None;
    }
    // An unreadable leader log is treated as a mismatch: reshipping is always safe.
    if store
        .log_matches(durable_order, durable_term)
        .unwrap_or(false)
    {
        (durable_order < leader_last_order).then_some(durable_order)
    } else {
        Some(durable_order.saturating_sub(1))
    }
}

/// Background repair of a lagging or divergent follower up to the leader's current log end.
pub(super) fn catch_up_peer(
    peer: &ControllerPeerConfig,
    transport: &TlsPeerTransport,
    store: &ControllerStore,
    task: &CatchUpTask,
    should_yield: &dyn Fn() -> bool,
) {
    let (target_order, _) = store.last_log_cursor();
    let _ = ship_log(
        peer,
        transport,
        store,
        ShipRange {
            from_order: task.from_order,
            target_order,
            envelope: task.envelope,
        },
        Instant::now() + REPL_RPC_TIMEOUT * 8,
        should_yield,
    );
}

struct ShipRange {
    from_order: u64,
    target_order: u64,
    envelope: LeaderEnvelope,
}

/// Single authority for shipping the local catch-up log to one follower.
///
/// Sends every batch after `from_order` through `target_order` under the active leader
/// envelope. When the follower answers `LogGap` it has truncated a divergent uncommitted tail
/// (or is behind), so shipping restarts from the cursor it reports.
fn ship_log(
    peer: &ControllerPeerConfig,
    transport: &TlsPeerTransport,
    store: &ControllerStore,
    range: ShipRange,
    deadline: Instant,
    should_yield: &dyn Fn() -> bool,
) -> PeerReplicateResult {
    let mut cursor = range.from_order;
    let mut last_ack = None;
    let mut restarts = 0usize;
    while cursor < range.target_order {
        let missing = match store.fetch_batches_after(cursor, SHIP_FETCH_ENTRIES, SHIP_FETCH_BYTES)
        {
            Ok(missing) if !missing.is_empty() => missing,
            _ => return PeerReplicateResult::Unavailable,
        };
        'batches: for mut item in missing {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() || should_yield() {
                return PeerReplicateResult::Unavailable;
            }
            range.envelope.stamp(&mut item);
            match transport.replicate_batch(peer, &item, REPL_RPC_TIMEOUT.min(rem)) {
                Ok(ReplicateReply::Accepted { .. }) => {
                    cursor = item.last_order();
                    last_ack = Some(cursor);
                }
                Ok(ReplicateReply::StaleTerm { current_term }) => {
                    return PeerReplicateResult::StaleTerm { current_term };
                }
                Ok(ReplicateReply::LogGap {
                    last_durable_order, ..
                }) => {
                    restarts += 1;
                    if restarts > MAX_LOG_GAP_RESTARTS {
                        return PeerReplicateResult::Unavailable;
                    }
                    cursor = last_durable_order;
                    break 'batches;
                }
                Err(_) => return PeerReplicateResult::Unavailable,
            }
            if cursor >= range.target_order {
                break;
            }
        }
    }
    // Acknowledged only when this shipment itself was accepted through the target order.
    match last_ack {
        Some(durable_order) if durable_order >= range.target_order => {
            PeerReplicateResult::Accepted { durable_order }
        }
        _ => PeerReplicateResult::Unavailable,
    }
}
