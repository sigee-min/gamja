//! Table lifecycle, directory lookup, and vector compaction endpoint handlers.

use super::{
    platform::{authorize_table_schema_peer, require_table_schema_peer},
    platform_ids::MAX_ALLOCATION_ATTEMPTS,
    rpc::{
        drop_schema_on_partition_primaries, reconcile_table_schema_publication,
        resolve_group_primary_client, resolve_table_schema, sync_schema_to_partition_primaries,
    },
};
use crate::{
    api::{error_response, ok_json, propose_error_response},
    audit::AuditInput,
    consensus::ConsensusEngine,
    store::ControllerCommand,
    table_split::assign_initial_partition_group,
};
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, PartitionDirectorySnapshot, PartitionRange, TableId,
    TableSchema, TableSpec, VectorSearchPort, is_platform_table_name, is_table_id_conflict,
    table_id_exists_message,
};
use model::Error;
use pki::{PeerPrincipal, PeerRole, now_ms};
use serde::Serialize;
use transport::{
    ControllerHttpResponse, CreateTableReply, DeleteTableReply, DescribeTableReply,
    DescribeTableRequest, ListTablesRequest, ListTablesScope, TableDirectoryRequest,
};

type HttpResult<T> = std::result::Result<T, ControllerHttpResponse>;

#[derive(Serialize)]
struct ListTablesReplyRef<'a> {
    tables: &'a [TableSchema],
    #[serde(skip_serializing_if = "Option::is_none")]
    last_evaluated_table_name: Option<&'a str>,
}

/// Creates a user table from an id-less `spec`. The id comes from the single catalog allocator
/// ([`ControllerStore::allocate_user_table_id`](crate::store::ControllerStore)); when a concurrent
/// commit takes it first, the replicated apply rejects the proposal and a fresh id is allocated.
pub(super) fn create_and_sync_table(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    mut spec: TableSpec,
    initial_partitions: usize,
) -> HttpResult<(TableSchema, PartitionDirectorySnapshot)> {
    if spec.incarnation == 0 {
        spec.incarnation = contracts::table::allocate_table_incarnation();
    }
    for _ in 0..MAX_ALLOCATION_ATTEMPTS {
        let table_id = consensus
            .store()
            .allocate_user_table_id()
            .map_err(error_response)?;
        let schema = spec.clone().into_schema(table_id);
        schema.validate().map_err(error_response)?;
        match propose_create_table(consensus, peer, &schema, initial_partitions)? {
            Ok(directory) => {
                sync_schema_to_partition_primaries(consensus, &directory, &schema)
                    .map_err(error_response)?;
                return Ok((schema, directory));
            }
            Err(err) if is_table_id_contention(&err, table_id) => {}
            Err(err) => return Err(error_response(err)),
        }
    }
    Err(error_response(Error::ResourceExhausted(
        "table id allocation remained contended".into(),
    )))
}

/// The allocated `id` was committed by a concurrent create or platform binding.
pub(super) fn is_table_id_contention(err: &Error, id: TableId) -> bool {
    is_table_id_conflict(err)
        || matches!(err, Error::Conflict(msg) if msg.as_ref() == table_id_exists_message(id))
}

fn propose_create_table(
    consensus: &ConsensusEngine,
    peer: &PeerPrincipal,
    schema: &TableSchema,
    initial_partitions: usize,
) -> HttpResult<model::Result<PartitionDirectorySnapshot>> {
    let store = consensus.store();
    let now_ms = now_ms();
    let bounds = initial_partition_bounds(initial_partitions);
    let base_pid = store.allocate_partition_id().get();

    let mut partitions = Vec::with_capacity(bounds.len());
    let mut replica_groups = Vec::with_capacity(bounds.len());
    for (idx, (start_key, end_key)) in bounds.into_iter().enumerate() {
        let pid = contracts::table::PartitionId(base_pid + idx as u64);
        let (group, newly_created) =
            assign_initial_partition_group(store, now_ms).map_err(error_response)?;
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
    directory.validate().map_err(error_response)?;

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: peer.node_id.clone(),
        actor_role: peer.role,
        action: "table_create".into(),
        target: schema.name.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!(
            "table_id={} partitions={}",
            schema.id,
            directory.partitions.len()
        ),
    };

    let committed = consensus
        .propose(ControllerCommand::CreateTable {
            schema: Box::new(schema.clone()),
            directory: Box::new(directory.clone()),
            replica_groups,
            audit: Some(Box::new(audit)),
        })
        .map_err(propose_error_response)?;
    Ok(committed.into_result().map(|_| directory))
}

pub(super) fn handle_create_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::CreateTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if req.spec.is_platform_managed() || is_platform_table_name(&req.spec.name) {
        return error_response(Error::Unauthorized);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }

    match create_and_sync_table(consensus, &peer, req.spec, req.initial_partitions) {
        Ok((schema, directory)) => ok_json(&CreateTableReply { schema, directory }),
        Err(resp) => resp,
    }
}

pub(super) fn handle_update_table_schema(
    consensus: &ConsensusEngine,
    _peer: PeerPrincipal,
    req: transport::control::UpdateTableSchemaRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let schema = match resolve_table_schema(consensus, Some(req.table_id), None) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    if schema.is_platform_managed() {
        return error_response(Error::Unauthorized);
    }
    let committed = match consensus.propose(ControllerCommand::UpdateTableSchema {
        table_id: req.table_id,
        expected_schema_version: req.expected_schema_version,
        update: req.update,
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    if consensus
        .store()
        .get_table_schema_publication(req.table_id)
        .is_some()
        && let Err(err) = reconcile_table_schema_publication(consensus, req.table_id)
    {
        return propose_error_response(err);
    }
    let schema = match resolve_table_schema(consensus, Some(req.table_id), None) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(d)) => d,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    ok_json(&DescribeTableReply { schema, directory })
}

pub(super) fn handle_describe_table(
    consensus: &ConsensusEngine,
    peer_role: PeerRole,
    req: DescribeTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_read(crate::consensus::ReadConsistency::Linearizable) {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    // Only the existing agent install check may observe a committed target
    // during fan-out. A prepared or deleted descriptor never authorizes it.
    if peer_role == PeerRole::Agent
        && req.table_name.is_none()
        && let Some(id) = req.table_id
        && let Some(work) = consensus.store().ddl_work(id)
        && work.committed
    {
        let schema = match work.image.plan.target() {
            Ok(Some(s)) => s,
            Ok(None) => return error_response(Error::NotFound),
            Err(e) => return error_response(e),
        };
        if let Err(resp) = require_table_schema_peer(peer_role, &schema, false) {
            return resp;
        }
        return ok_json(&DescribeTableReply {
            schema,
            directory: work.image.placement.clone(),
        });
    }
    let schema = match resolve_table_schema(consensus, req.table_id, req.table_name.as_deref()) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    if let Err(resp) = require_table_schema_peer(peer_role, &schema, false) {
        return resp;
    }
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(d)) => d,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    ok_json(&DescribeTableReply { schema, directory })
}

pub(super) fn handle_list_tables(
    consensus: &ConsensusEngine,
    peer_role: PeerRole,
    req: ListTablesRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_read(crate::consensus::ReadConsistency::Linearizable) {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let scope = match peer_role {
        PeerRole::GatewayTable => ListTablesScope::UserOnly,
        _ => req.scope,
    };
    let (page, has_more) = match consensus.store().list_tables_page(
        req.exclusive_start_table_name.as_deref(),
        req.limit,
        scope,
        |table| authorize_table_schema_peer(peer_role, table, false).is_ok(),
    ) {
        Ok(p) => p,
        Err(err) => return error_response(err),
    };
    let last_evaluated_table_name = if has_more {
        page.last().map(|t| t.name.as_str())
    } else {
        None
    };
    ok_json(&ListTablesReplyRef {
        tables: &page,
        last_evaluated_table_name,
    })
}

pub(super) fn handle_delete_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::DeleteTableRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let schema = match resolve_table_schema(consensus, req.table_id, req.table_name.as_deref()) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    if schema.is_platform_managed() || is_platform_table_name(&schema.name) {
        return error_response(Error::Unauthorized);
    }
    let directory = match consensus.store().get_partition_directory(schema.id) {
        Ok(d) => d,
        Err(err) => return error_response(err),
    };
    let audit = AuditInput {
        timestamp_ms: now_ms(),
        actor: peer.node_id,
        actor_role: peer.role,
        action: "table_delete".into(),
        target: schema.name.clone(),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("table_id={}", schema.id),
    };
    let committed = match consensus.propose(ControllerCommand::DeleteTable {
        table_name: schema.name.clone(),
        audit: Some(Box::new(audit)),
    }) {
        Ok(o) => o,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }
    if let Some(dir) = directory {
        drop_schema_on_partition_primaries(consensus, &dir, schema.id);
    }
    ok_json(&DeleteTableReply {
        deleted: true,
        table_id: schema.id,
        table_name: schema.name,
    })
}

pub(super) fn handle_table_directory(
    consensus: &ConsensusEngine,
    peer_role: PeerRole,
    req: TableDirectoryRequest,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_read(crate::consensus::ReadConsistency::Linearizable) {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    // Only the existing internal catalog roles may resolve bound IDs. Never expose
    // platform names through the user selector or any describe/list path.
    if let Some(id) = req.table_id
        && let Some(name) = consensus.store().table_id_holder(id)
        && is_platform_table_name(&name)
    {
        if !super::platform_ids::PLATFORM_TABLE_ID_ROLES.contains(&peer_role)
            || req.table_name.is_some()
        {
            return error_response(Error::Unauthorized);
        }
        return match consensus.store().platform_directory(id) {
            Ok(view) => ok_json(&view),
            Err(err) => error_response(err),
        };
    }
    let schema = match resolve_table_schema(consensus, req.table_id, req.table_name.as_deref()) {
        Ok(s) => s,
        Err(err) => return error_response(err),
    };
    if let Err(resp) = require_table_schema_peer(peer_role, &schema, false) {
        return resp;
    }
    match consensus.store().get_partition_directory(schema.id) {
        Ok(Some(dir)) => ok_json(&dir),
        Ok(None) => error_response(Error::NotFound),
        Err(err) => error_response(err),
    }
}

pub(super) fn handle_compact_vectors(
    consensus: &ConsensusEngine,
    peer_role: PeerRole,
    req: CompactVectorsReq,
) -> ControllerHttpResponse {
    if let Err(err) = consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let store = consensus.store();
    let schema = match store.get_table_by_id(req.table_id) {
        Ok(Some(s)) => s,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    if let Err(resp) = require_table_schema_peer(peer_role, &schema, true) {
        return resp;
    }
    if !schema
        .vector_indexes
        .iter()
        .any(|idx| idx.name == req.index_name)
    {
        return error_response(Error::NotFound);
    }
    let dir = match store.get_partition_directory(req.table_id) {
        Ok(Some(d)) => d,
        Ok(None) => return error_response(Error::NotFound),
        Err(err) => return error_response(err),
    };
    let targets: Vec<PartitionRange> = match req.partition_id {
        Some(pid) => match dir.partitions.into_iter().find(|p| p.id == pid) {
            Some(p) => vec![p],
            None => return error_response(Error::NotFound),
        },
        None => dir.partitions,
    };

    let mut part_req = CompactVectorsReq {
        table_id: req.table_id,
        index_name: req.index_name,
        partition_id: None,
    };
    let mut total_vectors = 0u64;
    let mut total_bytes = 0u64;
    for part in targets {
        let (_leader, client) = match resolve_group_primary_client(consensus, part.group_id) {
            Ok(c) => c,
            Err(err) => return error_response(err),
        };
        part_req.partition_id = Some(part.id);
        match client.compact_vectors(&part_req) {
            Ok(resp) => {
                total_vectors = total_vectors.saturating_add(resp.compacted_vectors);
                total_bytes = total_bytes.saturating_add(resp.segment_bytes);
            }
            Err(err) => return error_response(err),
        }
    }

    ok_json(&CompactVectorsResp {
        compacted_vectors: total_vectors,
        segment_bytes: total_bytes,
    })
}

pub(crate) fn initial_partition_bounds(count: usize) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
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
