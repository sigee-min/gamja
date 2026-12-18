//! HTTP/1.1 JSON-over-mTLS `:7443` handlers for `/v1/ctrl/tables/*`.

pub(crate) mod crud;
pub(crate) mod generations;
#[cfg(test)]
mod peer_scope_tests;
pub(crate) mod platform_ids;
pub(crate) mod publication;
mod rpc;

pub(crate) use platform_ids::table_id_conflicts_total;
pub(crate) use rpc::reconcile_all_table_schema_publications;

use crate::{
    api::{
        error_json, error_response, ok_json, propose_error_response, require_roles, run_blocking,
    },
    audit::AuditInput,
    consensus::{ConsensusEngine, ReadConsistency},
    store::{ControllerCommand, ControllerStore},
    table_split::assign_initial_partition_group,
};
use contracts::{
    controller::{PeerRole, ReplicaGroupRecord},
    replication::ReplicaGroupId,
    table::{
        PartitionDirectorySnapshot, PartitionId, PartitionRange, TableId, TableSchema, TableSpec,
        is_platform_table_name, is_table_id_conflict, table_id_exists_message,
    },
};
use model::{Error, Result};
use pki::{PeerPrincipal, now_ms};
use serde::Serialize;
use std::sync::Arc;
use transport::{
    ControllerHttpRequest, ControllerHttpResponse, CreateTableReply, ListTablesRequest,
    authorize_platform_table_peer, http_json::parse_optional_json_body,
};

pub(super) type HttpResult<T> = std::result::Result<T, ControllerHttpResponse>;

pub(crate) const TABLE_READ_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::Agent,
    PeerRole::IdVault,
    PeerRole::Autopilot,
    PeerRole::GatewayS3,
    PeerRole::GatewayNfs,
    PeerRole::GatewayTable,
    PeerRole::GatewayRegistry,
    PeerRole::GatewayWebdav,
    PeerRole::GatewaySqs,
    PeerRole::GatewayRdb,
    PeerRole::GatewayFunction,
    PeerRole::GatewayKvstore,
    PeerRole::CsiController,
    PeerRole::CsiNode,
];

pub(crate) const TABLE_MUTATE_ROLES: &[PeerRole] = &[
    PeerRole::Controller,
    PeerRole::Console,
    PeerRole::CliAdmin,
    PeerRole::GatewayS3,
    PeerRole::GatewayTable,
];

pub(crate) const TABLE_ADMIN_ROLES: &[PeerRole] = TABLE_MUTATE_ROLES;

/// Authorize `role` for read or write access to `schema`.
///
/// User-owned tables pass through (governed by route-level role checks).
/// Platform-managed tables delegate to [`authorize_platform_table_peer`];
/// any `_gamja.*` table lacking `PlatformManaged` ownership metadata fails closed.
pub(crate) fn authorize_table_schema_peer(
    role: PeerRole,
    schema: &TableSchema,
    is_write: bool,
) -> Result<()> {
    if let Some(service) = schema.platform_service() {
        authorize_platform_table_peer(role, service, &schema.name, is_write)
    } else if schema.is_platform_managed() || is_platform_table_name(&schema.name) {
        Err(Error::Unauthorized)
    } else {
        Ok(())
    }
}

/// HTTP form of [`authorize_table_schema_peer`]: an authenticated peer without the grant gets `403`.
pub(super) fn require_table_schema_peer(
    role: PeerRole,
    schema: &TableSchema,
    is_write: bool,
) -> HttpResult<()> {
    authorize_table_schema_peer(role, schema, is_write).map_err(|err| match err {
        Error::Unauthorized => error_json(403, "SPIFFE peer role not permitted for table"),
        other => error_response(other),
    })
}

pub(super) fn require_leader(consensus: &ConsensusEngine) -> HttpResult<()> {
    consensus
        .require_leader()
        .map(|_| ())
        .map_err(propose_error_response)
}

pub(super) fn require_linearizable(consensus: &ConsensusEngine) -> HttpResult<()> {
    consensus
        .require_read(ReadConsistency::Linearizable)
        .map(|_| ())
        .map_err(propose_error_response)
}

pub(super) fn propose_cmd(
    consensus: &ConsensusEngine,
    cmd: ControllerCommand,
) -> HttpResult<Result<()>> {
    Ok(consensus
        .propose(cmd)
        .map_err(propose_error_response)?
        .into_result()
        .map(|_| ()))
}

pub(super) fn commit_cmd(consensus: &ConsensusEngine, cmd: ControllerCommand) -> HttpResult<()> {
    propose_cmd(consensus, cmd)?.map_err(error_response)
}

pub(super) fn table_audit(
    peer: &PeerPrincipal,
    timestamp_ms: u64,
    action: &str,
    target: String,
    detail: String,
) -> AuditInput {
    AuditInput {
        timestamp_ms,
        actor: peer.node_id.clone(),
        actor_role: peer.role,
        action: action.into(),
        target,
        confirmation_digest: None,
        outcome: "ok".into(),
        detail,
    }
}

pub(super) fn load_directory(
    consensus: &ConsensusEngine,
    table_id: TableId,
) -> HttpResult<PartitionDirectorySnapshot> {
    consensus
        .store()
        .get_partition_directory(table_id)
        .map_err(error_response)?
        .ok_or_else(|| error_response(Error::NotFound))
}

pub(super) fn json_reply<T: Serialize>(result: HttpResult<T>) -> ControllerHttpResponse {
    match result {
        Ok(value) => ok_json(&value),
        Err(resp) => resp,
    }
}

#[derive(Clone, Copy)]
pub(super) enum InitialPlacement {
    Dynamic,
    Pinned(ReplicaGroupId),
}

fn initial_partition_bounds(count: usize) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    if count <= 1 {
        return vec![(Vec::new(), None)];
    }
    let mut out = Vec::with_capacity(count);
    let mut prev = Vec::new();
    for i in 1..count {
        let split_val = ((i as u64 * 65_536) / (count as u64)) as u16;
        let bound = split_val.to_be_bytes().to_vec();
        out.push((prev, Some(bound.clone())));
        prev = bound;
    }
    out.push((prev, None));
    out
}

/// Single deterministic initial partition placement constructor for ordinary tables,
/// hidden/bound generations, and DDL publication plans.
pub(super) fn build_initial_placement(
    store: &ControllerStore,
    table_id: TableId,
    initial_partitions: usize,
    now_ms: u64,
    placement: InitialPlacement,
) -> Result<(PartitionDirectorySnapshot, Vec<ReplicaGroupRecord>)> {
    let bounds = initial_partition_bounds(initial_partitions);
    let base_pid = store.allocate_partition_id().get();
    let mut partitions = Vec::with_capacity(bounds.len());
    let mut replica_groups = Vec::new();
    for (idx, (start_key, end_key)) in bounds.into_iter().enumerate() {
        let group_id = match placement {
            InitialPlacement::Pinned(group_id) => group_id,
            InitialPlacement::Dynamic => {
                let (group, newly_created) = assign_initial_partition_group(store, now_ms)?;
                let group_id = group.group_id;
                if newly_created {
                    replica_groups.push(group);
                }
                group_id
            }
        };
        partitions.push(PartitionRange {
            id: PartitionId(base_pid.saturating_add(idx as u64)),
            table_id,
            start_key,
            end_key,
            group_id,
            epoch: 1,
        });
    }
    let directory = PartitionDirectorySnapshot {
        table_id,
        epoch: 1,
        partitions,
    };
    directory.validate()?;
    Ok((directory, replica_groups))
}

fn is_table_id_contention(err: &Error, id: TableId) -> bool {
    is_table_id_conflict(err)
        || matches!(err, Error::Conflict(msg) if msg.as_ref() == table_id_exists_message(id))
}

/// Allocates a user table ID, plans initial partitions, and proposes the table-creation command,
/// retrying on ID contention when `retry_on_contention` is enabled.
pub(super) fn allocate_and_propose_table(
    consensus: &ConsensusEngine,
    mut spec: TableSpec,
    initial_partitions: usize,
    placement: InitialPlacement,
    retry_on_contention: bool,
    mut build_cmd: impl FnMut(
        &TableSchema,
        &PartitionDirectorySnapshot,
        Vec<ReplicaGroupRecord>,
        u64,
    ) -> ControllerCommand,
) -> HttpResult<(TableSchema, PartitionDirectorySnapshot)> {
    if spec.incarnation == 0 {
        spec.incarnation = contracts::table::allocate_table_incarnation();
    }
    let store = consensus.store();
    for _ in 0..platform_ids::MAX_ALLOCATION_ATTEMPTS {
        let allocation = consensus.table_id_allocation.lock();
        let table_id = store.allocate_user_table_id().map_err(error_response)?;
        let schema = spec.clone().into_schema(table_id);
        schema.validate().map_err(error_response)?;
        let ts = now_ms();
        let (directory, replica_groups) =
            build_initial_placement(store, table_id, initial_partitions, ts, placement)
                .map_err(error_response)?;
        let result = propose_cmd(
            consensus,
            build_cmd(&schema, &directory, replica_groups, ts),
        )?;
        drop(allocation);
        match result {
            Ok(_) => return Ok((schema, directory)),
            Err(err) if retry_on_contention && is_table_id_contention(&err, table_id) => {}
            Err(err) => return Err(error_response(err)),
        }
    }
    Err(error_response(Error::ResourceExhausted(
        "table id allocation remained contended".into(),
    )))
}

pub(super) fn sync_and_build_create_reply(
    consensus: &ConsensusEngine,
    schema: TableSchema,
    directory: PartitionDirectorySnapshot,
) -> HttpResult<CreateTableReply> {
    rpc::sync_schema_to_partition_primaries(consensus, &directory, &schema)
        .map_err(error_response)?;
    Ok(CreateTableReply { schema, directory })
}

pub(crate) async fn handle_list_tables(
    consensus: &Arc<ConsensusEngine>,
    req: ControllerHttpRequest,
) -> ControllerHttpResponse {
    let peer_role = match require_roles(req.peer_principal(), TABLE_READ_ROLES) {
        Ok(peer) => peer.role,
        Err(resp) => return resp,
    };
    let body: ListTablesRequest = match parse_optional_json_body(&req.body) {
        Ok(v) => v,
        Err(err) => return error_response(err),
    };
    let consensus = Arc::clone(consensus);
    run_blocking("table list worker failed", move || {
        crud::handle_list_tables(&consensus, peer_role, body)
    })
    .await
}
