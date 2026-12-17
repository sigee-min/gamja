//! Generation-owner-only HTTP/mTLS handlers for hidden generation table creation,
//! single-CAS active generation swap, and retired generation drop.
//!
//! Strictly restricted to `PeerRole::Agent` and `PeerRole::Controller` (never exposed as a
//! user rename API).

use super::{
    crud::{initial_partition_bounds, is_table_id_contention},
    platform_ids::MAX_ALLOCATION_ATTEMPTS,
    rpc::{drop_schema_on_partition_primaries, sync_schema_to_partition_primaries},
};
use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    store::{ControllerCommand, CreateGenerationTableCmd},
    table_split::assign_initial_partition_group,
};
use contracts::{
    controller::PeerRole,
    table::{PartitionDirectorySnapshot, PartitionId, PartitionRange, TableSchema},
};
use model::Error;
use pki::{PeerPrincipal, now_ms};
use transport::{
    ControllerHttpResponse, CreateGenerationTableRequest, CreateTableReply,
    DropGenerationTableReply, DropGenerationTableRequest, SwapTableGenerationReply,
    SwapTableGenerationRequest,
};

/// Only the generation owner (`Agent` or `Controller`) may create/swap/drop hidden generations.
pub(crate) const GENERATION_OWNER_ROLES: &[PeerRole] = &[PeerRole::Agent, PeerRole::Controller];

pub(crate) fn handle_create_generation_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: CreateGenerationTableRequest,
) -> ControllerHttpResponse {
    create_generation(consensus, peer, req, None)
}

pub(crate) fn create_bound(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::CreateBoundRagGeneration,
) -> ControllerHttpResponse {
    let generation = contracts::table::TableGeneration {
        n: req.generation,
        provider_fingerprint: req.provider_fingerprint,
        activated_at_ms: None,
    };
    create_generation(
        consensus,
        peer,
        CreateGenerationTableRequest {
            spec: req.schema,
            generation,
            initial_partitions: 1,
        },
        Some(req.policy_id),
    )
}

pub(crate) fn drop_bound(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::DropBoundRagGeneration,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "drop_bound_rag_generation".into(),
        target: req.policy_id.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("generation={}", req.generation),
    };
    match consensus.propose(ControllerCommand::DropBoundRagGeneration {
        policy_id: req.policy_id,
        generation: req.generation,
        audit: Box::new(audit),
    }) {
        Err(err) => propose_error_response(err),
        Ok(outcome) => match outcome.into_result() {
            Ok(_) => ok_json(&()),
            Err(err) => error_response(err),
        },
    }
}

fn create_generation(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: CreateGenerationTableRequest,
    policy_id: Option<String>,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let mut spec = req.spec;
    if let Some(id) = &policy_id {
        if spec.is_platform_managed() || contracts::table::is_platform_table_name(&spec.name) {
            return error_response(Error::conflict("reserved table"));
        }
        if let Err(err) = consensus.require_read(crate::consensus::ReadConsistency::Linearizable) {
            return propose_error_response(err);
        }
        if let Some(row) = consensus
            .store()
            .table_catalog()
            .rag_bindings
            .get(id.as_str())
            && let Some(slot) = row.slots().find(|g| g.generation == req.generation.n)
        {
            return bound_reply(consensus, id, &req.generation, &spec, slot.table_id);
        }
    }
    if spec.incarnation == 0 {
        spec.incarnation = contracts::table::allocate_table_incarnation();
    }
    // The policy and backfill live on the requesting primary's replicated
    // shards. Arbitrary initial placement would route queries to a different pool.
    let owner = if policy_id.is_some() && peer.role == PeerRole::Agent {
        let store = consensus.store();
        let agent = match store.find_agent_by_node_id(&peer.node_id) {
            Ok(Some(agent)) => agent,
            Ok(None) => return error_response(Error::Unauthorized),
            Err(err) => return error_response(err),
        };
        let Some(group) = store
            .find_replica_group_by_replica(agent.replica_id)
            .filter(|group| group.is_quorum_group() && group.leader_replica == agent.replica_id)
        else {
            return error_response(Error::conflict("generation owner is not the primary"));
        };
        Some(group)
    } else {
        None
    };
    for _ in 0..MAX_ALLOCATION_ATTEMPTS {
        let allocation = consensus.table_id_allocation.lock();
        let table_id = match consensus.store().allocate_user_table_id() {
            Ok(id) => id,
            Err(err) => return error_response(err),
        };
        let schema = spec.clone().into_schema(table_id);
        if let Err(err) = schema.validate() {
            return error_response(err);
        }
        let store = consensus.store();
        let ts = now_ms();
        let bounds = initial_partition_bounds(req.initial_partitions);
        let base_pid = store.allocate_partition_id().get();
        let mut partitions = Vec::with_capacity(bounds.len());
        let mut replica_groups = Vec::with_capacity(bounds.len());
        for (idx, (start_key, end_key)) in bounds.into_iter().enumerate() {
            let pid = PartitionId(base_pid + idx as u64);
            let placement = match &owner {
                Some(group) => Ok(((**group).clone(), false)),
                None => assign_initial_partition_group(store, ts),
            };
            let (group, newly_created) = match placement {
                Ok(v) => v,
                Err(err) => return error_response(err),
            };
            partitions.push(PartitionRange {
                id: pid,
                table_id: schema.id,
                start_key,
                end_key,
                group_id: group.group_id,
                epoch: 1,
            });
            if newly_created {
                replica_groups.push(group);
            }
        }
        let directory = PartitionDirectorySnapshot {
            table_id: schema.id,
            epoch: 1,
            partitions,
        };
        let audit = AuditInput {
            timestamp_ms: ts,
            actor: peer.node_id.clone(),
            actor_role: peer.role,
            action: "table_generation_create".into(),
            target: schema.name.clone(),
            confirmation_digest: None,
            outcome: "ok".into(),
            detail: format!("table_id={} gen={}", schema.id, req.generation.n),
        };
        let committed = match consensus.propose(ControllerCommand::CreateGenerationTable(Box::new(
            CreateGenerationTableCmd {
                policy_id: policy_id.clone(),
                schema: schema.clone(),
                generation: req.generation.clone(),
                directory: directory.clone(),
                replica_groups,
                audit: Some(audit),
            },
        ))) {
            Ok(outcome) => outcome,
            Err(err) => return propose_error_response(err),
        };
        drop(allocation);
        match committed.into_result() {
            Ok(_) => {
                if let Some(id) = &policy_id {
                    let catalog = consensus.store().table_catalog();
                    let Some(slot) = catalog
                        .rag_bindings
                        .get(id.as_str())
                        .and_then(|r| r.slots().find(|g| g.generation == req.generation.n))
                    else {
                        return error_response(Error::NotFound);
                    };
                    return bound_reply(consensus, id, &req.generation, &spec, slot.table_id);
                }
                if let Err(err) = sync_schema_to_partition_primaries(consensus, &directory, &schema)
                {
                    return error_response(err);
                }
                return ok_json(&CreateTableReply { schema, directory });
            }
            Err(err) if policy_id.is_none() && is_table_id_contention(&err, table_id) => {}
            Err(err) => return error_response(err),
        }
    }
    error_response(Error::ResourceExhausted(
        "generation table id allocation remained contended".into(),
    ))
}

fn bound_reply(
    consensus: &ConsensusEngine,
    id: &str,
    generation: &contracts::table::TableGeneration,
    spec: &contracts::table::TableSpec,
    table_id: contracts::table::TableId,
) -> ControllerHttpResponse {
    match consensus.store().rag_description(table_id) {
        Ok(reply) => {
            let mut expected = spec.clone();
            if expected.incarnation == 0 {
                expected.incarnation = reply.schema.incarnation;
            }
            if expected.into_schema(table_id) != reply.schema
                || !reply.binding.as_ref().is_some_and(|row| {
                    row.policy_id == id
                        && row.slots().any(|slot| {
                            slot.table_id == table_id
                                && slot.generation == generation.n
                                && slot.provider_fingerprint == generation.provider_fingerprint
                        })
                })
            {
                return error_response(Error::conflict("generation request changed"));
            }
            ok_json(&reply)
        }
        Err(err) => error_response(err),
    }
}

pub(crate) fn handle_swap_table_generation(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: SwapTableGenerationRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "table_generation_swap".into(),
        target: req.table_name.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "old_id={} new_id={}",
            req.expected_old_table_id, req.new_table_id
        ),
    };
    let committed = match consensus.propose(ControllerCommand::SwapTableGeneration {
        table_name: req.table_name.clone(),
        expected_old_table_id: req.expected_old_table_id,
        new_table_id: req.new_table_id,
        audit: Some(Box::new(audit)),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    let schema: TableSchema = match consensus.store().get_table_by_name(&req.table_name) {
        Ok(Some(s)) => s,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(d)) => d,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    ok_json(&SwapTableGenerationReply {
        schema,
        directory,
        retired_table_id: req.expected_old_table_id,
    })
}

pub(crate) fn handle_drop_generation_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: DropGenerationTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let dir = match consensus.store().get_partition_directory(req.table_id) {
        Ok(d) => d,
        Err(err) => return error_response(err),
    };
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "table_generation_drop".into(),
        target: req.table_id.to_string(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("table_id={}", req.table_id),
    };
    let committed = match consensus.propose(ControllerCommand::DropGenerationTable {
        table_id: req.table_id,
        audit: Some(Box::new(audit)),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    if let Some(directory) = dir {
        drop_schema_on_partition_primaries(consensus, &directory, req.table_id);
    }
    ok_json(&DropGenerationTableReply {
        table_id: req.table_id,
        dropped: true,
    })
}

