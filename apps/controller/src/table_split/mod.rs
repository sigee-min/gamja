//! Online Partition Split orchestration and placement allocation via `crates/placement`.
//!
//! Hard-cut durable split state machine (B4, B5, B6, P2):
//! 1. Reconcile any prior in-flight `TableSplitOp` for the table.
//! 2. Select an independent live target group for replicated sources (B6: fails closed if no independent
//!    target exists outside the source group).
//! 3. Persist `ControllerCommand::BeginTableSplit` in Raft BEFORE any fencing or target RPCs (B5).
//! 4. Warm-copy `[split_key, end_key)` in `<= 4 MiB` pages through the target primary.
//! 5. Conditionally fence source primary to `[start_key, split_key)` stamped with `op.owner_token`.
//! 6. Stream authoritative post-fence catch-up pages (B4: reconciles deletions on target) and
//!    verify the target group is sealed to `[split_key, end_key)` (B6).
//! 7. Commit atomic `ControllerCommand::FlipPartitionDirectory` transitioning `TableSplitOp` to
//!    `Purging`. On `OutcomeUnknown`, NEVER unfence source — defer to deterministic reconciliation.
//! 8. Drain `purge_fenced_out_split_range` across write-budget continuation cursors until
//!    `complete == true` (P2), clear source `owner_token`, and commit `CompleteTableSplit`.

pub(crate) mod binding;
mod reconcile;
mod stream;
#[cfg(feature = "test-support")]
pub mod test_support;
use stream::stream_range_snapshot;

pub(crate) use reconcile::{InFlightSplitGuard, abort_and_unfence_split, resolve_target_primary};
pub use reconcile::{reconcile_all_table_splits, reconcile_table_split};

use crate::{
    admin_proxy::parse_agent_addr,
    audit::AuditInput,
    consensus::{ConsensusEngine, ProposeError},
    store::{ControllerCommand, ControllerStore, TableSplitOp, TableSplitPhase},
    table_api::authorize_table_schema_peer,
};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, ReplicaGroupRecord},
    replication::{AuthorityTerm, MAX_REPLICAS_PER_GROUP, ReplicaId, ReplicaRole},
    table::{
        PartitionDirectorySnapshot, PartitionRange, SplitSealReq, directory_epoch_mismatch_message,
    },
};
use model::{Error, Result};
use pki::{PeerPrincipal, now_ms};
use placement::replication::{
    AgentTargetOptions, ReplicaTarget, assign_unique_target_pools, plan_quorum_group,
    replica_target_from_agent,
};
use std::{collections::BTreeSet, net::SocketAddr, sync::Arc, time::Duration};
use transport::{SplitPartitionReply, SplitPartitionRequest, TableClient, TableSplitPort};

const SPLIT_RPC_TIMEOUT: Duration = Duration::from_secs(15);
const SPLIT_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// Assign an initial replica group for a new table partition:
/// reuse an active non-erasure Tier 1 quorum group when one exists so initial schema sync
/// always targets the live Primary and failover promotes within that group cleanly;
/// otherwise allocate a new placement group via [`allocate_replica_group`].
pub(crate) fn assign_initial_partition_group(
    store: &ControllerStore,
    now_ms: u64,
) -> Result<(ReplicaGroupRecord, bool)> {
    let groups = store.list_replica_groups_arc()?;
    if let Some(group) = initial_committed_group(groups.iter().map(Arc::as_ref), |id| {
        store.find_agent_by_replica_id(id)
    })? {
        return Ok((group.clone(), false));
    }
    Ok((allocate_replica_group(store, now_ms, &[])?, true))
}

/// Reuse the controller's existing initial placement policy without provisioning voters.
pub(crate) fn initial_committed_group<'a>(
    groups: impl Iterator<Item = &'a ReplicaGroupRecord>,
    mut agent: impl FnMut(ReplicaId) -> Result<Option<Arc<AgentRecord>>>,
) -> Result<Option<&'a ReplicaGroupRecord>> {
    for group in groups {
        if group.erasure.is_some() || group.members.len() < 2 || group.sub_quorum_fail_closed {
            continue;
        }
        if let Some(leader) = agent(group.leader_replica)?
            && leader.node_state == NodeState::Active
            && leader.role == ReplicaRole::Primary
        {
            return Ok(Some(group));
        }
    }
    Ok(None)
}

/// Allocate a deterministic Tier 1 quorum `ReplicaGroupRecord` using `crates/placement`.
pub(crate) fn allocate_replica_group(
    store: &ControllerStore,
    now_ms: u64,
    prefer_exclude: &[ReplicaId],
) -> Result<ReplicaGroupRecord> {
    allocate_replica_group_inner(store, now_ms, prefer_exclude, false)
}

/// Select an independent live target group for replicated sources for a partition split (B6).
///
/// Fails closed with `Error::Conflict` if no healthy replica exists outside `source_members`.
pub(crate) fn allocate_split_target_group(
    store: &ControllerStore,
    now_ms: u64,
    source_members: &[ReplicaId],
) -> Result<ReplicaGroupRecord> {
    allocate_replica_group_inner(store, now_ms, source_members, true)
}

fn allocate_replica_group_inner(
    store: &ControllerStore,
    now_ms: u64,
    exclude: &[ReplicaId],
    require_independent: bool,
) -> Result<ReplicaGroupRecord> {
    let agents: Vec<Arc<AgentRecord>> = store
        .agents_snapshot()
        .iter()
        .filter(|a| {
            if require_independent {
                a.role == ReplicaRole::Standalone
                    && a.last_status
                        .as_ref()
                        .is_none_or(|s| s.role == ReplicaRole::Standalone && s.group_id.is_none())
            } else {
                a.role != ReplicaRole::Follower
            }
        })
        .cloned()
        .collect();
    let all_targets = build_replica_targets(&agents)?;
    let healthy_nodes: BTreeSet<&str> = all_targets
        .iter()
        .filter(|t| !t.draining && !t.unhealthy)
        .map(|t| t.node.as_str())
        .collect();
    if healthy_nodes.is_empty() {
        return Err(Error::ResourceExhausted(
            "no active healthy agents available for table partition placement".into(),
        ));
    }

    let exclude_set: BTreeSet<ReplicaId> = exclude.iter().copied().collect();
    let non_excluded: Vec<ReplicaTarget> = all_targets
        .iter()
        .filter(|t| !exclude_set.contains(&t.replica))
        .cloned()
        .collect();
    let non_excluded_nodes: BTreeSet<&str> = non_excluded
        .iter()
        .filter(|t| !t.draining && !t.unhealthy)
        .map(|t| t.node.as_str())
        .collect();

    if require_independent && non_excluded_nodes.is_empty() {
        return Err(Error::Conflict(
            "partition split requires at least one independent healthy target replica outside the source group".into(),
        ));
    }

    let targets_are_standalone = |targets: &[ReplicaTarget]| -> bool {
        let mut saw_healthy = false;
        for t in targets.iter().filter(|t| !t.draining && !t.unhealthy) {
            saw_healthy = true;
            if agents
                .iter()
                .find(|a| a.replica_id == t.replica)
                .is_some_and(|a| a.role != ReplicaRole::Standalone)
            {
                return false;
            }
        }
        saw_healthy
    };

    let (chosen_targets, replica_count) = if !non_excluded_nodes.is_empty() {
        let count = if !targets_are_standalone(&non_excluded) && non_excluded_nodes.len() >= 3 {
            3.min(MAX_REPLICAS_PER_GROUP)
        } else {
            1
        };
        (non_excluded.as_slice(), count)
    } else {
        let count = if !targets_are_standalone(&all_targets) && healthy_nodes.len() >= 3 {
            3.min(MAX_REPLICAS_PER_GROUP)
        } else {
            1
        };
        (all_targets.as_slice(), count)
    };

    let group_id = store.allocate_replica_group_id()?;
    let plan = plan_quorum_group(group_id, replica_count, 1, chosen_targets)?;
    let mut members: Vec<ReplicaId> = plan.members.iter().map(|m| m.replica).collect();
    members.sort();

    Ok(ReplicaGroupRecord {
        group_id: plan.group,
        leader_replica: plan.primary,
        term: AuthorityTerm(1),
        members,
        erasure: None,
        last_promotion_ms: now_ms,
        sub_quorum_fail_closed: false,
    })
}

/// Execute an online partition split against live source & independent target agents using a
/// durable Raft split state machine and conditional owner-token fencing.
pub(crate) fn execute_split_partition(
    consensus: &ConsensusEngine,
    caller: &PeerPrincipal,
    req: SplitPartitionRequest,
) -> std::result::Result<SplitPartitionReply, ProposeError> {
    req.validate()?;
    let term = consensus.require_leader()?;
    let store = consensus.store();

    let schema = store
        .get_table_by_id(req.table_id)?
        .ok_or(Error::NotFound)?;
    authorize_table_schema_peer(caller.role, &schema, true)?;
    let _in_flight = InFlightSplitGuard::try_acquire(req.table_id)?;

    // Reconcile any prior interrupted/OutcomeUnknown split op for this table before starting.
    if let Some(previous) = store.get_table_split_op(req.table_id) {
        reconcile_table_split(consensus, req.table_id)?;
        // A retry with an implicit median must not split the lower half again.
        if previous.target_group.members.len() > 1 {
            return reconcile::recovered_reply(store, &req, previous).map_err(Into::into);
        }
    }

    let current_dir = store
        .get_partition_directory(req.table_id)?
        .ok_or(Error::NotFound)?;
    if let Some(pub_rec) = store.get_table_schema_publication(req.table_id) {
        return Err(Error::Conflict(
            format!(
                "table {} has pending schema publication at version {}",
                req.table_id, pub_rec.target_schema.schema_version
            )
            .into(),
        )
        .into());
    }
    let schema = store
        .get_table_by_id(req.table_id)?
        .ok_or(Error::NotFound)?;
    if let Some(expected) = req.expected_epoch
        && current_dir.epoch != expected
    {
        return Err(Error::Conflict(
            directory_epoch_mismatch_message(expected, current_dir.epoch).into(),
        )
        .into());
    }

    let part_idx = current_dir
        .partitions
        .iter()
        .position(|p| p.id == req.partition_id)
        .ok_or(Error::NotFound)?;
    let source_range = current_dir.partitions[part_idx].clone();

    let source_group = store
        .find_replica_group(source_range.group_id)?
        .ok_or(Error::NotFound)?;
    let source_agent = store
        .find_agent_by_replica_id(source_group.leader_replica)?
        .ok_or(Error::NotFound)?;
    let source_client = binding::client(consensus, &source_group, &source_agent)?;

    let split_key = match req.split_key {
        Some(key) => key,
        None => source_client
            .find_median_split_key(
                req.table_id,
                &source_range.start_key,
                source_range.end_key.as_deref(),
            )?
            .ok_or_else(|| {
                Error::Conflict("partition contains fewer than 2 distinct keys to split".into())
            })?,
    };
    binding::validate_split_key(&source_range, &split_key)?;

    // A single engine fence cannot isolate two local ranges of this table.
    if current_dir
        .partitions
        .iter()
        .any(|p| p.id != source_range.id && p.group_id == source_group.group_id)
    {
        return Err(Error::conflict("source group owns another table partition").into());
    }
    let now_ms = now_ms();
    let target_group = if binding::standalone(&source_group, &source_agent) {
        let mut occupied = Vec::new();
        for part in &current_dir.partitions {
            let group = store
                .find_replica_group(part.group_id)?
                .ok_or(Error::NotFound)?;
            occupied.extend_from_slice(&group.members);
        }
        allocate_split_target_group(store, now_ms, &occupied)?
    } else {
        binding::select(consensus, &source_group, &current_dir)?
    };
    consensus.require_leader_term(term)?;
    let op_id = store.allocate_split_op_id();
    let new_partition_id = store.allocate_partition_id();
    let split_op = TableSplitOp {
        op_id,
        owner_token: op_id,
        table_id: req.table_id,
        expected_epoch: current_dir.epoch,
        expected_schema_version: schema.schema_version,
        source_partition: source_range.clone(),
        source_group: (*source_group).clone(),
        split_key: split_key.clone(),
        new_partition_id,
        target_group: target_group.clone(),
        phase: TableSplitPhase::Preparing,
        started_at_ms: now_ms,
    };

    // Reject an impossible directory (including partition limits) before any transfer.
    build_split_directory(&current_dir, part_idx, &split_op)?;
    // B5: Persist split op in Raft BEFORE any target import or source fencing RPCs.
    let begin_outcome = consensus.propose(ControllerCommand::BeginTableSplit {
        op: Box::new(split_op.clone()),
    })?;
    begin_outcome.into_result()?;

    drive_split(consensus, term, split_op, Some(caller))
}

fn drive_split(
    consensus: &ConsensusEngine,
    term: AuthorityTerm,
    mut split_op: TableSplitOp,
    caller: Option<&PeerPrincipal>,
) -> std::result::Result<SplitPartitionReply, ProposeError> {
    let store = consensus.store();
    let current_dir = store
        .get_partition_directory(split_op.table_id)?
        .ok_or(Error::NotFound)?;
    let source_range = split_op.source_partition.clone();
    let part_idx = current_dir
        .partitions
        .iter()
        .position(|p| p == &source_range)
        .ok_or(Error::NotFound)?;
    let schema = store
        .get_table_by_id(split_op.table_id)?
        .ok_or(Error::NotFound)?;
    let source_group = store
        .find_replica_group(split_op.source_group.group_id)?
        .ok_or(Error::NotFound)?;
    let source_agent = store
        .find_agent_by_replica_id(source_group.leader_replica)?
        .ok_or(Error::NotFound)?;
    let source_client = binding::client(consensus, &source_group, &source_agent)?;
    let split_key = split_op.split_key.clone();
    let binding = binding::resolve(consensus, term, &split_op, source_group.clone())?;
    let target_group = binding
        .as_ref()
        .map_or(&split_op.target_group, |b| b.target.as_ref())
        .clone();
    let target_client =
        resolve_target_primary(consensus, store, &target_group, source_group.leader_replica)?;
    let now_ms = now_ms();
    let check = |op: &TableSplitOp| binding.as_ref().map_or(Ok(()), |b| b.verify(op));
    // 1. Warm copy: ensure the source matches the fenced schema revision.
    // The snapshot import itself installs or validates that revision on each target.
    let prepare_res = (|| -> std::result::Result<(), ProposeError> {
        check(&split_op)?;
        if split_op.phase == TableSplitPhase::Preparing {
            source_client.sync_table_schema(&schema)?;
            // A recovering controller skips the mutable warm pass. The fenced
            // authoritative stream replaces it and can resume from page receipts.
            if caller.is_some() {
                stream_range_snapshot(
                    &source_client,
                    &target_client,
                    split_op.table_id,
                    split_op.op_id,
                    &split_key,
                    source_range.end_key.as_deref(),
                    || check(&split_op),
                )?;
            }
            check(&split_op)?;
            // 2. Conditionally fence source primary to lower half [start_key, split_key).
            source_client.seal_split_range(
                &SplitSealReq::conditional(
                    split_op.table_id,
                    source_range.start_key.clone(),
                    Some(split_key.clone()),
                    0,
                    split_op.owner_token,
                )
                .with_op_id(split_op.op_id),
            )?;
            // 3. Authoritative post-fence catch-up (B4: reconciles deletions on target) + seal targets (B6).
            stream_range_snapshot(
                &source_client,
                &target_client,
                split_op.table_id,
                split_op.op_id,
                &split_key,
                source_range.end_key.as_deref(),
                || check(&split_op),
            )?;
            if let Some(active) = &binding {
                check(&split_op)?;
                consensus
                    .propose(ControllerCommand::SealTableSplit {
                        table_id: split_op.table_id,
                        op_id: split_op.op_id,
                        groups: Box::new([(*active.source).clone(), (*active.target).clone()]),
                    })?
                    .into_result()?;
                split_op.source_group = (*active.source).clone();
                split_op.target_group = (*active.target).clone();
                split_op.phase = TableSplitPhase::Sealing;
            }
        }
        check(&split_op)?;
        target_client.seal_split_range(&SplitSealReq::target_seal(
            split_op.table_id,
            split_key.clone(),
            source_range.end_key.clone(),
            split_op.op_id,
        ))?;
        Ok(())
    })();

    if let Err(err) = prepare_res {
        // FlipPartitionDirectory was never proposed: abort in Raft and conditionally unfence source.
        if binding.is_none() {
            let _ = abort_and_unfence_split(consensus, &split_op, &source_client);
        }
        return Err(err);
    }

    #[cfg(feature = "test-support")]
    test_support::interrupt(test_support::Stop::Sealed)?;
    // 4. Construct new PartitionDirectorySnapshot at expected_epoch + 1 and propose atomic flip.
    let (new_directory, lower_partition, upper_partition) =
        build_split_directory(&current_dir, part_idx, &split_op)?;

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: caller.map_or_else(|| consensus.config().node_id.clone(), |c| c.node_id.clone()),
        actor_role: caller.map_or(pki::PeerRole::Controller, |c| c.role),
        action: "partition_split".into(),
        target: format!(
            "table={}/partition={}",
            source_range.table_id, source_range.id
        ),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "op_id={} epoch={}->{} upper_partition={} upper_group={}",
            split_op.op_id,
            current_dir.epoch,
            new_directory.epoch,
            upper_partition.id,
            target_group.group_id
        ),
    };

    check(&split_op)?;
    let flip_res = consensus.propose(ControllerCommand::FlipPartitionDirectory {
        table_id: source_range.table_id,
        expected_epoch: current_dir.epoch,
        op_id: std::num::NonZeroU64::new(split_op.op_id),
        directory: Box::new(new_directory.clone()),
        replica_groups: if binding.is_some() {
            vec![(*source_group).clone(), target_group]
        } else {
            vec![target_group]
        }
        .into_boxed_slice(),
        audit: Some(Box::new(audit)),
    });

    match flip_res {
        Ok(outcome) => match outcome.into_result() {
            Ok(_) => {
                // Flip committed atomically in Raft (TableSplitOp -> Purging).
                // Drain paginated purge, clear source owner_token, and complete split op.
                if binding.is_some() {
                    let _ = reconcile_table_split(consensus, split_op.table_id);
                } else {
                    let _ = reconcile::finalize_committed_split(
                        consensus,
                        &split_op,
                        &source_client,
                        None,
                        None,
                    );
                }
                Ok(SplitPartitionReply {
                    table_id: source_range.table_id,
                    epoch: new_directory.epoch,
                    split_key,
                    lower_partition,
                    upper_partition,
                    directory: new_directory,
                })
            }
            Err(err) => {
                // Definite Raft rejection: flip did NOT commit -> abort and conditionally unfence.
                if binding.is_none() {
                    let _ = abort_and_unfence_split(consensus, &split_op, &source_client);
                }
                Err(err.into())
            }
        },
        Err(ProposeError::Other(Error::OutcomeUnknown(msg))) => {
            // B5 CRITICAL: Flip may have committed on quorum! NEVER unfence source here.
            // Deterministic reconciliation (`reconcile_table_split`) will inspect Raft state.
            Err(ProposeError::Other(Error::OutcomeUnknown(msg)))
        }
        Err(err) => {
            // Definite non-commit error (e.g. NotLeader before local append).
            if binding.is_none() {
                let _ = abort_and_unfence_split(consensus, &split_op, &source_client);
            }
            Err(err)
        }
    }
}

pub(crate) fn build_split_directory(
    current_dir: &PartitionDirectorySnapshot,
    part_idx: usize,
    op: &TableSplitOp,
) -> Result<(PartitionDirectorySnapshot, PartitionRange, PartitionRange)> {
    let new_epoch = current_dir.epoch.saturating_add(1);
    let lower_partition = PartitionRange {
        id: op.source_partition.id,
        table_id: op.table_id,
        start_key: op.source_partition.start_key.clone(),
        end_key: Some(op.split_key.clone()),
        group_id: op.source_group.group_id,
        epoch: new_epoch,
    };
    let upper_partition = PartitionRange {
        id: op.new_partition_id,
        table_id: op.table_id,
        start_key: op.split_key.clone(),
        end_key: op.source_partition.end_key.clone(),
        group_id: op.target_group.group_id,
        epoch: new_epoch,
    };

    let mut next_partitions = Vec::with_capacity(current_dir.partitions.len() + 1);
    for (idx, part) in current_dir.partitions.iter().enumerate() {
        if idx == part_idx {
            next_partitions.push(lower_partition.clone());
            next_partitions.push(upper_partition.clone());
        } else {
            next_partitions.push(part.clone());
        }
    }

    let new_directory = PartitionDirectorySnapshot {
        table_id: op.table_id,
        epoch: new_epoch,
        partitions: next_partitions,
    };
    new_directory.validate()?;
    Ok((new_directory, lower_partition, upper_partition))
}

pub(crate) fn build_table_client(
    consensus: &ConsensusEngine,
    rpc_addr: SocketAddr,
) -> Result<TableClient> {
    consensus
        .peer_pool()
        .table_client(rpc_addr, SPLIT_RPC_TIMEOUT)
}

fn build_replica_targets(agents: &[Arc<AgentRecord>]) -> Result<Vec<ReplicaTarget>> {
    let mut out = Vec::with_capacity(agents.len());
    for agent in agents {
        let target = match replica_target_from_agent(agent, AgentTargetOptions::default()) {
            Ok(target) => target,
            Err(err) => {
                model::log::warn(
                    "gamja-controller",
                    "skipping agent record with invalid placement metadata",
                    &[
                        model::log::Field::str("replica_id", &agent.replica_id.to_hex()),
                        model::log::Field::str("node_id", &agent.node_id),
                        model::log::Field::str("error", &err.to_string()),
                    ],
                );
                continue;
            }
        };
        out.push(target);
    }
    assign_unique_target_pools(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_FAILOVER_GRACE_MS,
        DEFAULT_STATE_CAPACITY_BYTES,
    };
    use crate::election_timing::{
        DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS,
    };
    use contracts::replication::ReplicaGroupId;
    use pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use tempfile::tempdir;
    use zeroize::Zeroizing;

    #[test]
    fn build_table_client_reuses_direct_peer_pool_and_rebuilds_on_reload_tls() -> Result<()> {
        let dir = tempdir()?;
        let (gid, rid) = (ReplicaGroupId([12; 16]), ReplicaId([2; 16]));
        let store = Arc::new(ControllerStore::open(dir.path(), gid, rid)?);
        let cfg = ControllerConfig {
            cluster_id: "table-split-pool-test".into(),
            group_id: gid,
            replica_id: rid,
            node_id: "ctrl-1".into(),
            bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 7443)),
            advertise_addr: "https://127.0.0.1:7443".into(),
            metrics_bind: None,
            state_dir: dir.path().to_path_buf(),
            peers: vec![],
            cert_dns_names: vec![],
            cert_ip_addrs: vec![],
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
            election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
            failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
            failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
            state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
            allow_loopback_hooks: false,
        };

        struct TestCertBundle {
            ca: Vec<u8>,
            cert: Vec<u8>,
            key: Zeroizing<Vec<u8>>,
        }

        let issue_ctrl = |cluster: &str, serial: u64| -> Result<TestCertBundle> {
            let now = now_secs();
            let (ca_mat, ca_auth) = CaAuthority::generate(cluster, now)?;
            let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
            let leaf = ca_auth.sign_leaf(&LeafCertSpec {
                serial,
                role: PeerRole::Controller,
                node_id: "ctrl-1",
                dns_names: &["localhost".to_owned()],
                ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            })?;
            Ok(TestCertBundle {
                ca: ca_mat.cert_pem.into_bytes(),
                cert: leaf.cert_pem.into_bytes(),
                key: Zeroizing::new(kp.key_pem.as_bytes().to_vec()),
            })
        };

        let b1 = issue_ctrl("split-pool-1", 2)?;
        let consensus = ConsensusEngine::new(cfg, store, b1.ca, b1.cert, b1.key)?;
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 17_700));

        let c1 = build_table_client(&consensus, addr)?;
        let c2 = build_table_client(&consensus, addr)?;
        assert!(c1.shares_connection(&c2));

        let b2 = issue_ctrl("split-pool-2", 3)?;
        consensus.reload_tls(b2.ca, b2.cert, b2.key)?;
        let c3 = build_table_client(&consensus, addr)?;
        let c4 = build_table_client(&consensus, addr)?;
        assert!(!c1.shares_connection(&c3));
        assert!(c3.shares_connection(&c4));
        Ok(())
    }

    #[test]
    fn build_replica_targets_matches_canonical_placement_translator() -> Result<()> {
        use placement::{
            MediaClass, TierRole, default_primary_affinity,
            replication::UNKNOWN_AGENT_CAPACITY_BYTES,
        };
        use std::collections::BTreeMap;

        let mk_agent =
            |id: u8, node_state: NodeState, media_class: Option<&str>, tier_role: Option<&str>| {
                Arc::new(AgentRecord {
                    replica_id: ReplicaId([id; 16]),
                    pool_id: format!("{id:032x}"),
                    node_id: format!("node-{id}"),
                    rack: if id == 2 {
                        String::new()
                    } else {
                        format!("rack-{id}")
                    },
                    rpc_addr: format!("127.0.0.1:{}", 27000 + u16::from(id)),
                    metrics_addr: None,
                    role: ReplicaRole::Primary,
                    node_state,
                    last_heartbeat_ms: 1_000,
                    last_status: None,
                    zone: (id != 2).then(|| "az-1".into()),
                    media_class: media_class.map(str::to_owned),
                    tier_role: tier_role.map(str::to_owned),
                    labels: BTreeMap::from([("tier".into(), "gold".into())]),
                    primary_affinity: (id != 2).then_some(75),
                })
            };

        let valid = mk_agent(1, NodeState::Active, Some("NVMe"), Some("HoT"));
        let missing = mk_agent(2, NodeState::Cordoned, None, None);
        let degraded = mk_agent(3, NodeState::Degraded, Some("hdd"), Some("COLD"));
        let draining = mk_agent(4, NodeState::Draining, Some("ssd"), Some("hybrid"));
        let invalid_media = mk_agent(5, NodeState::Active, Some("tape"), Some("hot"));
        let invalid_tier = mk_agent(6, NodeState::Active, Some("nvme"), Some("warm"));

        let agents = vec![
            Arc::clone(&valid),
            Arc::clone(&missing),
            Arc::clone(&degraded),
            Arc::clone(&draining),
            invalid_media,
            invalid_tier,
        ];
        let targets = build_replica_targets(&agents)?;
        assert_eq!(targets.len(), 4, "invalid metadata records must be skipped");

        assert_eq!(
            targets[0],
            replica_target_from_agent(&valid, AgentTargetOptions::default())?
        );
        assert_eq!(targets[0].media_class, MediaClass::Nvme);
        assert_eq!(targets[0].tier_role, TierRole::Hot);
        assert_eq!(targets[0].capacity_bytes, UNKNOWN_AGENT_CAPACITY_BYTES);

        assert_eq!(
            targets[1],
            replica_target_from_agent(&missing, AgentTargetOptions::default())?
        );
        assert_eq!(targets[1].media_class, MediaClass::Ssd);
        assert_eq!(targets[1].tier_role, TierRole::Hybrid);
        assert_eq!(targets[1].primary_affinity, default_primary_affinity());
        assert_eq!(targets[1].zone, None);
        assert_eq!(targets[1].rack, None);
        assert!(targets[1].draining);
        assert!(!targets[1].unhealthy);

        assert_eq!(
            targets[2],
            replica_target_from_agent(&degraded, AgentTargetOptions::default())?
        );
        assert_eq!(targets[2].media_class, MediaClass::Hdd);
        assert_eq!(targets[2].tier_role, TierRole::Cold);
        assert!(!targets[2].draining);
        assert!(targets[2].unhealthy);

        assert_eq!(
            targets[3],
            replica_target_from_agent(&draining, AgentTargetOptions::default())?
        );
        assert!(targets[3].draining);
        assert!(!targets[3].unhealthy);

        let mut invalid = (*mk_agent(5, NodeState::Active, Some("tape"), None)).clone();
        invalid.pool_id = valid.pool_id.clone();
        let invalid = Arc::new(invalid);
        for agents in [
            [Arc::clone(&valid), Arc::clone(&invalid)],
            [Arc::clone(&invalid), Arc::clone(&valid)],
        ] {
            assert_eq!(
                build_replica_targets(&agents)?,
                vec![replica_target_from_agent(
                    &valid,
                    AgentTargetOptions::default()
                )?],
            );
        }
        let mut occupying = (*mk_agent(7, NodeState::Active, Some("nvme"), None)).clone();
        occupying.pool_id = invalid.replica_id.to_hex();
        let occupying = Arc::new(occupying);
        let expected = vec![
            replica_target_from_agent(&valid, AgentTargetOptions::default())?,
            replica_target_from_agent(&occupying, AgentTargetOptions::default())?,
        ];
        for agents in [
            [
                Arc::clone(&invalid),
                Arc::clone(&valid),
                Arc::clone(&occupying),
            ],
            [
                Arc::clone(&valid),
                Arc::clone(&occupying),
                Arc::clone(&invalid),
            ],
        ] {
            assert_eq!(build_replica_targets(&agents)?, expected);
        }
        Ok(())
    }
}
