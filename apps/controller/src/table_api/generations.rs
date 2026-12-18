//! Generation-owner-only HTTP/mTLS handlers for hidden generation table creation,
//! single-CAS active generation swap, and retired generation drop.
//!
//! Strictly restricted to `PeerRole::Agent` and `PeerRole::Controller` (never exposed as a
//! user rename API).

use super::{
    HttpResult, InitialPlacement, allocate_and_propose_table, commit_cmd, json_reply,
    load_directory, require_leader, require_linearizable, rpc::drop_schema_on_partition_primaries,
    sync_and_build_create_reply, table_audit,
};
use crate::{
    api::{error_response, ok_json},
    consensus::ConsensusEngine,
    store::{ControllerCommand, CreateGenerationTableCmd},
};
use contracts::{
    controller::PeerRole,
    table::{TableGeneration, TableId, TableSpec, is_platform_table_name},
};
use model::Error;
use pki::{PeerPrincipal, now_ms};
use transport::{
    ControllerHttpResponse, CreateGenerationTableRequest, DropGenerationTableReply,
    DropGenerationTableRequest, SwapTableGenerationReply, SwapTableGenerationRequest,
};

/// Only the generation owner (`Agent` or `Controller`) may create/swap/drop hidden generations.
pub(crate) const GENERATION_OWNER_ROLES: &[PeerRole] = &[PeerRole::Agent, PeerRole::Controller];

pub(crate) fn handle_create_generation_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: CreateGenerationTableRequest,
) -> ControllerHttpResponse {
    create_generation(consensus, &peer, req, None).unwrap_or_else(|resp| resp)
}

pub(crate) fn create_bound(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::CreateBoundRagGeneration,
) -> ControllerHttpResponse {
    create_generation(
        consensus,
        &peer,
        CreateGenerationTableRequest {
            spec: req.schema,
            generation: TableGeneration {
                n: req.generation,
                provider_fingerprint: req.provider_fingerprint,
                activated_at_ms: None,
            },
            initial_partitions: 1,
        },
        Some(req.policy_id),
    )
    .unwrap_or_else(|resp| resp)
}

pub(crate) fn drop_bound(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::DropBoundRagGeneration,
) -> ControllerHttpResponse {
    json_reply((|| {
        require_leader(consensus)?;
        let audit = table_audit(
            &peer,
            now_ms(),
            "drop_bound_rag_generation",
            req.policy_id.clone(),
            format!("generation={}", req.generation),
        );
        commit_cmd(
            consensus,
            ControllerCommand::DropBoundRagGeneration {
                policy_id: req.policy_id,
                generation: req.generation,
                audit: Box::new(audit),
            },
        )
    })())
}

fn create_generation(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    req: CreateGenerationTableRequest,
    policy_id: Option<String>,
) -> HttpResult<ControllerHttpResponse> {
    require_leader(consensus)?;
    req.validate().map_err(error_response)?;
    let spec = req.spec;
    if let Some(id) = &policy_id {
        if spec.is_platform_managed() || is_platform_table_name(&spec.name) {
            return Err(error_response(Error::conflict("reserved table")));
        }
        require_linearizable(consensus)?;
        if let Some(slot) = bound_slot(consensus, id, req.generation.n) {
            return Ok(bound_reply(consensus, id, &req.generation, &spec, slot));
        }
    }
    // The policy and backfill live on the requesting primary's replicated
    // shards. Arbitrary initial placement would route queries to a different pool.
    let placement = if policy_id.is_some() && peer.role == PeerRole::Agent {
        let store = consensus.store();
        let agent = store
            .find_agent_by_node_id(&peer.node_id)
            .map_err(error_response)?
            .ok_or_else(|| error_response(Error::Unauthorized))?;
        let group = store
            .find_replica_group_by_replica(agent.replica_id)
            .filter(|group| group.is_quorum_group() && group.leader_replica == agent.replica_id)
            .ok_or_else(|| {
                error_response(Error::conflict("generation owner is not the primary"))
            })?;
        InitialPlacement::Pinned(group.group_id)
    } else {
        InitialPlacement::Dynamic
    };
    let (schema, directory) = allocate_and_propose_table(
        consensus,
        spec.clone(),
        req.initial_partitions,
        placement,
        policy_id.is_none(),
        |schema, directory, replica_groups, ts| {
            let audit = table_audit(
                peer,
                ts,
                "table_generation_create",
                schema.name.clone(),
                format!("table_id={} gen={}", schema.id, req.generation.n),
            );
            ControllerCommand::CreateGenerationTable(Box::new(CreateGenerationTableCmd {
                policy_id: policy_id.clone(),
                schema: schema.clone(),
                generation: req.generation.clone(),
                directory: directory.clone(),
                replica_groups,
                audit: Some(audit),
            }))
        },
    )?;
    if let Some(id) = &policy_id {
        let table_id = bound_slot(consensus, id, req.generation.n)
            .ok_or_else(|| error_response(Error::NotFound))?;
        return Ok(bound_reply(consensus, id, &req.generation, &spec, table_id));
    }
    Ok(ok_json(&sync_and_build_create_reply(
        consensus, schema, directory,
    )?))
}

fn bound_slot(consensus: &ConsensusEngine, policy_id: &str, generation: u64) -> Option<TableId> {
    consensus
        .store()
        .table_catalog()
        .rag_bindings
        .get(policy_id)
        .and_then(|row| row.slots().find(|g| g.generation == generation))
        .map(|slot| slot.table_id)
}

fn bound_reply(
    consensus: &ConsensusEngine,
    id: &str,
    generation: &TableGeneration,
    spec: &TableSpec,
    table_id: TableId,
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
    json_reply((|| {
        require_leader(consensus)?;
        req.validate().map_err(error_response)?;
        let audit = table_audit(
            &peer,
            now_ms(),
            "table_generation_swap",
            req.table_name.clone(),
            format!(
                "old_id={} new_id={}",
                req.expected_old_table_id, req.new_table_id
            ),
        );
        commit_cmd(
            consensus,
            ControllerCommand::SwapTableGeneration {
                table_name: req.table_name.clone(),
                expected_old_table_id: req.expected_old_table_id,
                new_table_id: req.new_table_id,
                audit: Some(Box::new(audit)),
            },
        )?;
        let schema = consensus
            .store()
            .get_table_by_name(&req.table_name)
            .map_err(error_response)?
            .ok_or_else(|| error_response(Error::NotFound))?;
        let directory = load_directory(consensus, schema.id)?;
        Ok(SwapTableGenerationReply {
            schema,
            directory,
            retired_table_id: req.expected_old_table_id,
        })
    })())
}

pub(crate) fn handle_drop_generation_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: DropGenerationTableRequest,
) -> ControllerHttpResponse {
    json_reply((|| {
        require_leader(consensus)?;
        req.validate().map_err(error_response)?;
        let dir = consensus
            .store()
            .get_partition_directory(req.table_id)
            .map_err(error_response)?;
        let audit = table_audit(
            &peer,
            now_ms(),
            "table_generation_drop",
            req.table_id.to_string(),
            format!("table_id={}", req.table_id),
        );
        commit_cmd(
            consensus,
            ControllerCommand::DropGenerationTable {
                table_id: req.table_id,
                audit: Some(Box::new(audit)),
            },
        )?;
        if let Some(directory) = dir {
            drop_schema_on_partition_primaries(consensus, &directory, req.table_id);
        }
        Ok(DropGenerationTableReply {
            table_id: req.table_id,
            dropped: true,
        })
    })())
}
