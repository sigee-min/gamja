//! Table lifecycle, directory lookup, and vector compaction endpoint handlers.

use super::{
    HttpResult, InitialPlacement, allocate_and_propose_table, authorize_table_schema_peer,
    commit_cmd, json_reply, load_directory, require_leader, require_linearizable,
    require_table_schema_peer,
    rpc::{
        drop_schema_on_partition_primaries, reconcile_table_schema_publication,
        resolve_group_primary_client, resolve_table_schema,
    },
    sync_and_build_create_reply, table_audit,
};
use crate::{
    api::{error_response, ok_json, propose_error_response},
    consensus::ConsensusEngine,
    store::ControllerCommand,
};
use contracts::table::{
    CompactVectorsReq, CompactVectorsResp, PartitionRange, TableSchema, VectorSearchPort,
    is_platform_table_name,
};
use model::Error;
use pki::{PeerPrincipal, PeerRole, now_ms};
use serde::Serialize;
use transport::{
    ControllerHttpResponse, DeleteTableReply, DescribeTableReply, DescribeTableRequest,
    ListTablesRequest, ListTablesScope, TableDirectoryRequest,
};

#[derive(Serialize)]
struct ListTablesReplyRef<'a> {
    tables: &'a [TableSchema],
    #[serde(skip_serializing_if = "Option::is_none")]
    last_evaluated_table_name: Option<&'a str>,
}

pub(crate) fn handle_create_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::CreateTableRequest,
) -> ControllerHttpResponse {
    json_reply((|| {
        require_leader(consensus)?;
        if req.spec.is_platform_managed() || is_platform_table_name(&req.spec.name) {
            return Err(error_response(Error::Unauthorized));
        }
        // Only the Agent registry can attest a user-supplied provider row.
        if req.spec.embeddings().next().is_some() {
            return Err(error_response(Error::FeatureNotActive));
        }
        req.validate().map_err(error_response)?;
        let (schema, directory) = allocate_and_propose_table(
            consensus,
            req.spec,
            req.initial_partitions,
            InitialPlacement::Dynamic,
            true,
            |schema, directory, replica_groups, ts| {
                let audit = table_audit(
                    &peer,
                    ts,
                    "table_create",
                    schema.name.clone(),
                    format!(
                        "table_id={} partitions={}",
                        schema.id,
                        directory.partitions.len()
                    ),
                );
                ControllerCommand::CreateTable {
                    schema: Box::new(schema.clone()),
                    directory: Box::new(directory.clone()),
                    replica_groups,
                    audit: Some(Box::new(audit)),
                }
            },
        )?;
        sync_and_build_create_reply(consensus, schema, directory)
    })())
}

pub(crate) fn handle_update_table_schema(
    consensus: &ConsensusEngine,
    _peer: PeerPrincipal,
    req: transport::control::UpdateTableSchemaRequest,
) -> ControllerHttpResponse {
    json_reply((|| {
        require_leader(consensus)?;
        req.validate().map_err(error_response)?;
        let schema =
            resolve_table_schema(consensus, Some(req.table_id), None).map_err(error_response)?;
        if schema.is_platform_managed() {
            return Err(error_response(Error::Unauthorized));
        }
        commit_cmd(
            consensus,
            ControllerCommand::UpdateTableSchema {
                table_id: req.table_id,
                expected_schema_version: req.expected_schema_version,
                update: req.update,
            },
        )?;
        if consensus
            .store()
            .get_table_schema_publication(req.table_id)
            .is_some()
        {
            reconcile_table_schema_publication(consensus, req.table_id)
                .map_err(propose_error_response)?;
        }
        let schema =
            resolve_table_schema(consensus, Some(req.table_id), None).map_err(error_response)?;
        let directory = load_directory(consensus, schema.id)?;
        Ok(DescribeTableReply { schema, directory })
    })())
}

pub(crate) fn handle_describe_table(
    consensus: &ConsensusEngine,
    peer_role: PeerRole,
    req: DescribeTableRequest,
) -> ControllerHttpResponse {
    (|| -> HttpResult<ControllerHttpResponse> {
        require_linearizable(consensus)?;
        req.validate().map_err(error_response)?;
        let schema = resolve_table_schema(consensus, req.table_id, req.table_name.as_deref())
            .map_err(error_response)?;
        require_table_schema_peer(peer_role, &schema, false)?;
        let directory = load_directory(consensus, schema.id)?;
        if matches!(peer_role, PeerRole::Agent | PeerRole::Controller) {
            let reply = consensus
                .store()
                .rag_description(schema.id)
                .map_err(error_response)?;
            if req.table_id.is_none()
                && reply
                    .binding
                    .as_ref()
                    .is_some_and(|r| r.active.table_id != schema.id)
            {
                return Err(error_response(Error::conflict(
                    "generation changed during describe",
                )));
            }
            return Ok(ok_json(&reply));
        }
        Ok(ok_json(&DescribeTableReply { schema, directory }))
    })()
    .unwrap_or_else(|resp| resp)
}

pub(crate) fn handle_list_tables(
    consensus: &ConsensusEngine,
    peer_role: PeerRole,
    req: ListTablesRequest,
) -> ControllerHttpResponse {
    (|| -> HttpResult<ControllerHttpResponse> {
        require_linearizable(consensus)?;
        req.validate().map_err(error_response)?;
        let scope = match peer_role {
            PeerRole::GatewayTable => ListTablesScope::UserOnly,
            _ => req.scope,
        };
        let (page, has_more) = consensus
            .store()
            .list_tables_page(
                req.exclusive_start_table_name.as_deref(),
                req.limit,
                scope,
                |table| authorize_table_schema_peer(peer_role, table, false).is_ok(),
            )
            .map_err(error_response)?;
        Ok(ok_json(&ListTablesReplyRef {
            tables: &page,
            last_evaluated_table_name: has_more
                .then(|| page.last().map(|t| t.name.as_str()))
                .flatten(),
        }))
    })()
    .unwrap_or_else(|resp| resp)
}

pub(crate) fn handle_delete_table(
    consensus: &ConsensusEngine,
    peer: PeerPrincipal,
    req: transport::DeleteTableRequest,
) -> ControllerHttpResponse {
    json_reply((|| {
        require_leader(consensus)?;
        req.validate().map_err(error_response)?;
        let schema = resolve_table_schema(consensus, req.table_id, req.table_name.as_deref())
            .map_err(error_response)?;
        if schema.is_platform_managed() || is_platform_table_name(&schema.name) {
            return Err(error_response(Error::Unauthorized));
        }
        let directory = consensus
            .store()
            .get_partition_directory(schema.id)
            .map_err(error_response)?;
        let audit = table_audit(
            &peer,
            now_ms(),
            "table_delete",
            schema.name.clone(),
            format!("table_id={}", schema.id),
        );
        commit_cmd(
            consensus,
            ControllerCommand::DeleteTable {
                table_name: schema.name.clone(),
                audit: Some(Box::new(audit)),
            },
        )?;
        if let Some(dir) = directory {
            drop_schema_on_partition_primaries(consensus, &dir, schema.id);
        }
        Ok(DeleteTableReply {
            deleted: true,
            table_id: schema.id,
            table_name: schema.name,
        })
    })())
}

pub(crate) fn handle_table_directory(
    consensus: &ConsensusEngine,
    peer_role: PeerRole,
    req: TableDirectoryRequest,
) -> ControllerHttpResponse {
    (|| -> HttpResult<ControllerHttpResponse> {
        require_linearizable(consensus)?;
        req.validate().map_err(error_response)?;
        // Only the existing internal catalog roles may resolve bound IDs. Never expose
        // platform names through the user selector or any describe/list path.
        if let Some(id) = req.table_id
            && let Some(name) = consensus.store().table_id_holder(id)
            && is_platform_table_name(&name)
        {
            if !super::platform_ids::PLATFORM_TABLE_ID_ROLES.contains(&peer_role)
                || req.table_name.is_some()
            {
                return Err(error_response(Error::Unauthorized));
            }
            let view = consensus
                .store()
                .platform_directory(id)
                .map_err(error_response)?;
            return Ok(ok_json(&view));
        }
        let schema = resolve_table_schema(consensus, req.table_id, req.table_name.as_deref())
            .map_err(error_response)?;
        require_table_schema_peer(peer_role, &schema, false)?;
        Ok(ok_json(&load_directory(consensus, schema.id)?))
    })()
    .unwrap_or_else(|resp| resp)
}

pub(crate) fn handle_compact_vectors(
    consensus: &ConsensusEngine,
    peer_role: PeerRole,
    req: CompactVectorsReq,
) -> ControllerHttpResponse {
    json_reply((|| {
        require_leader(consensus)?;
        req.validate().map_err(error_response)?;
        let schema =
            resolve_table_schema(consensus, Some(req.table_id), None).map_err(error_response)?;
        require_table_schema_peer(peer_role, &schema, true)?;
        if !schema
            .vector_indexes
            .iter()
            .any(|idx| idx.name == req.index_name)
        {
            return Err(error_response(Error::NotFound));
        }
        let dir = load_directory(consensus, req.table_id)?;
        let targets: Vec<PartitionRange> = match req.partition_id {
            Some(pid) => vec![
                dir.partitions
                    .into_iter()
                    .find(|p| p.id == pid)
                    .ok_or_else(|| error_response(Error::NotFound))?,
            ],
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
            let (_leader, client) =
                resolve_group_primary_client(consensus, part.group_id).map_err(error_response)?;
            part_req.partition_id = Some(part.id);
            let resp = client.compact_vectors(&part_req).map_err(error_response)?;
            total_vectors = total_vectors.saturating_add(resp.compacted_vectors);
            total_bytes = total_bytes.saturating_add(resp.segment_bytes);
        }

        Ok(CompactVectorsResp {
            compacted_vectors: total_vectors,
            segment_bytes: total_bytes,
        })
    })())
}
