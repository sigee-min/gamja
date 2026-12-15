//! Multi-`ReplicaGroup` sharded binary RPC clients for Projection and Auto-RAG.

use super::{
    PATH_AUTORAG_ADMIN, PATH_AUTORAG_EVENT, PATH_AUTORAG_READ, RpcTarget, binary_call_keyed,
    binary_call_on, fanout_binary_call, keyed_bytes, unexpected_rpc_reply,
};
use crate::client::Connection;
use contracts::{
    auto_rag::{
        AutoRagDlqPage, AutoRagStatusReply, DLQ_PAGE_SIZE,
        rpc::{
            AutoRagDlqReplayReport, AutoRagQueueStats, AutoRagRpcReq, AutoRagRpcResp,
            MAX_AUTORAG_STATUS_BATCH, decode_autorag_rpc_resp, encode_autorag_rpc_req,
        },
        validate_policy_id,
    },
    projection_rpc::{
        PATH_PROJECTION_READ, PATH_PROJECTION_WRITE, ProjectionRpcReq, ProjectionRpcResp,
        decode_projection_rpc_resp, encode_projection_rpc_req,
    },
};
use model::Result;
use std::collections::BTreeMap;

/// Keep-alive binary RPC client for `/v1/projection/{read,write}`.
#[derive(Clone)]
pub struct ProjectionClient {
    target: RpcTarget,
}

impl ProjectionClient {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
        }
    }

    // Old agents ignore the opt-in header and return an ordinary Get.
    // Probe the very connections used for discovery, before sending any
    // new variant. Never infer support from GJBR02 or downgrade on errors.
    fn qualified_connections(&self) -> Result<Option<Vec<Connection>>> {
        let connections = self.target.all_connections()?;
        let probe = encode_projection_rpc_req(&ProjectionRpcReq::Get(
            contracts::projection::ProjectionId::parse("projection-feature-probe")?,
        ))?;
        let mut active = None;
        for conn in &connections {
            let enabled = match binary_call_on(
                &conn.projection_probe(),
                PATH_PROJECTION_READ,
                probe.clone(),
                decode_projection_rpc_resp,
            )? {
                ProjectionRpcResp::QualifiedOwners(enabled) => enabled,
                ProjectionRpcResp::Get(_) => false,
                _ => return Err(unexpected_rpc_reply("projection features")),
            };
            if active
                .replace(enabled)
                .is_some_and(|prior| prior != enabled)
            {
                return Err(model::Error::FeatureNotActive);
            }
        }
        Ok(active.ok_or(model::Error::NotFound)?.then_some(connections))
    }

    /// The ready set is a transport optimization only. A positive reply
    /// requires durable placement at the receiver. Never send a mutation
    /// while searching for the unique endpoint.
    fn locate(
        connections: Vec<Connection>,
        request: &ProjectionRpcReq,
    ) -> Result<(Connection, ProjectionRpcResp)> {
        let bytes = encode_projection_rpc_req(request)?;
        let mut result = None;
        for conn in connections {
            let response = binary_call_on(
                &conn,
                PATH_PROJECTION_READ,
                bytes.clone(),
                decode_projection_rpc_resp,
            )?;
            match (request, &response) {
                (ProjectionRpcReq::Origin(_), ProjectionRpcResp::Origin(None))
                | (ProjectionRpcReq::Inspect(_), ProjectionRpcResp::Inspect(None))
                | (ProjectionRpcReq::Get(_), ProjectionRpcResp::Get(None)) => continue,
                (ProjectionRpcReq::Origin(id), ProjectionRpcResp::Origin(Some(o)))
                    if &o.branch.branch_id == id => {}
                (ProjectionRpcReq::Get(id), ProjectionRpcResp::Get(Some(p)))
                    if &p.projection_id == id => {}
                (ProjectionRpcReq::Inspect(id), ProjectionRpcResp::Inspect(Some(p)))
                    if &p.projection.projection_id == id => {}
                _ => return Err(unexpected_rpc_reply("projection owner")),
            }
            if result.replace((conn, response)).is_some() {
                return Err(model::Error::conflict("ambiguous projection owner"));
            }
        }
        result.ok_or(model::Error::NotFound)
    }

    pub fn call(&self, req: &ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        let connections = match req {
            ProjectionRpcReq::Get(_) if matches!(&self.target,RpcTarget::Pooled(p) if p.is_multi_group()) => {
                self.qualified_connections()?
            }
            ProjectionRpcReq::Origin(_)
            | ProjectionRpcReq::CreateOverlay(..)
            | ProjectionRpcReq::Inspect(_)
            | ProjectionRpcReq::DeleteBound(..) => self.qualified_connections()?,
            _ => None,
        };
        let active = connections.is_some();
        let qualified = || connections.ok_or(model::Error::FeatureNotActive);
        match req {
            ProjectionRpcReq::List => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_PROJECTION_READ,
                    req,
                    encode_projection_rpc_req,
                    decode_projection_rpc_resp,
                )?;
                let mut by_id = BTreeMap::new();
                for page in pages {
                    match page {
                        ProjectionRpcResp::List(items) => {
                            for item in items {
                                if by_id.insert(item.projection_id.clone(), item).is_some() {
                                    return Err(model::Error::conflict(
                                        "multiple projection owners",
                                    ));
                                }
                            }
                        }
                        _ => return Err(unexpected_rpc_reply("ProjectionList")),
                    }
                }
                Ok(ProjectionRpcResp::List(by_id.into_values().collect()))
            }
            ProjectionRpcReq::Inspect(id) if !active => {
                let ProjectionRpcResp::Get(projection) = binary_call_keyed(
                    &self.target,
                    &keyed_bytes(b"projection\0", id.as_bytes()),
                    PATH_PROJECTION_READ,
                    &ProjectionRpcReq::Get(id.clone()),
                    encode_projection_rpc_req,
                    decode_projection_rpc_resp,
                )?
                else {
                    return Err(unexpected_rpc_reply("legacy projection"));
                };
                let projection = projection.ok_or(model::Error::NotFound)?;
                if projection.projection_id != *id {
                    return Err(unexpected_rpc_reply("legacy projection ID"));
                }
                Ok(ProjectionRpcResp::Inspect(Some(Box::new(
                    contracts::projection_rpc::MountedProjection {
                        projection,
                        incarnation: 0,
                    },
                ))))
            }
            ProjectionRpcReq::DeleteBound(delete, 0) if !active => {
                self.call(&ProjectionRpcReq::Delete(delete.clone()))
            }
            ProjectionRpcReq::Origin(_) | ProjectionRpcReq::Inspect(_) => {
                Self::locate(qualified()?, req).map(|(_, v)| v)
            }
            ProjectionRpcReq::Get(_) if active => match Self::locate(qualified()?, req) {
                Ok((_, v)) => Ok(v),
                Err(model::Error::NotFound) => Ok(ProjectionRpcResp::Get(None)),
                Err(e) => Err(e),
            },
            ProjectionRpcReq::CreateOverlay(_, proof) => {
                let (conn, observed) = Self::locate(
                    qualified()?,
                    &ProjectionRpcReq::Origin(proof.branch.branch_id.clone()),
                )?;
                if observed != ProjectionRpcResp::Origin(Some(proof.clone())) {
                    return Err(model::Error::conflict("projection origin changed"));
                }
                binary_call_on(
                    &conn,
                    PATH_PROJECTION_WRITE,
                    encode_projection_rpc_req(req)?,
                    decode_projection_rpc_resp,
                )
            }
            ProjectionRpcReq::DeleteBound(delete, expected) => {
                let (conn, observed) = Self::locate(
                    qualified()?,
                    &ProjectionRpcReq::Inspect(delete.projection_id.clone()),
                )?;
                if !matches!(observed,ProjectionRpcResp::Inspect(Some(mount)) if mount.incarnation==*expected)
                {
                    return Err(model::Error::conflict("projection replaced"));
                }
                binary_call_on(
                    &conn,
                    PATH_PROJECTION_WRITE,
                    encode_projection_rpc_req(req)?,
                    decode_projection_rpc_resp,
                )
            }
            ProjectionRpcReq::Get(id) => binary_call_keyed(
                &self.target,
                &keyed_bytes(b"projection\0", id.as_str().as_bytes()),
                PATH_PROJECTION_READ,
                req,
                encode_projection_rpc_req,
                decode_projection_rpc_resp,
            ),
            ProjectionRpcReq::Create(r) => binary_call_keyed(
                &self.target,
                &keyed_bytes(b"projection\0", r.spec.projection_id.as_str().as_bytes()),
                PATH_PROJECTION_WRITE,
                req,
                encode_projection_rpc_req,
                decode_projection_rpc_resp,
            ),
            ProjectionRpcReq::Delete(r) => binary_call_keyed(
                &self.target,
                &keyed_bytes(b"projection\0", r.projection_id.as_str().as_bytes()),
                PATH_PROJECTION_WRITE,
                req,
                encode_projection_rpc_req,
                decode_projection_rpc_resp,
            ),
        }
    }
}

/// Keep-alive binary RPC client for `/v1/autorag/{read,event,admin}`.
#[derive(Clone)]
pub struct AutoRagClient {
    target: RpcTarget,
}

impl AutoRagClient {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
        }
    }

    pub fn call(&self, req: &AutoRagRpcReq) -> Result<AutoRagRpcResp> {
        match req {
            AutoRagRpcReq::ListPolicies => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_READ,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let mut by_id = BTreeMap::new();
                for page in pages {
                    match page {
                        AutoRagRpcResp::Policies(items) => {
                            for item in items {
                                match by_id.entry(item.policy_id.clone()) {
                                    std::collections::btree_map::Entry::Vacant(slot) => {
                                        slot.insert(item);
                                    }
                                    std::collections::btree_map::Entry::Occupied(slot)
                                        if slot.get() != &item =>
                                    {
                                        return Err(model::Error::conflict(
                                            "conflicting Auto-RAG policy authorities",
                                        ));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        _ => return Err(unexpected_rpc_reply("Policies")),
                    }
                }
                Ok(AutoRagRpcResp::Policies(by_id.into_values().collect()))
            }
            AutoRagRpcReq::GetStatuses { policy_ids } => {
                self.get_statuses(policy_ids).map(AutoRagRpcResp::Statuses)
            }
            AutoRagRpcReq::ListAllDlq { limit, .. } => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_READ,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let limit = limit.unwrap_or(DLQ_PAGE_SIZE);
                let mut by_cursor = BTreeMap::new();
                let mut has_more = false;
                for page in pages {
                    let AutoRagRpcResp::Dlq(page) = page else {
                        return Err(unexpected_rpc_reply("Dlq"));
                    };
                    has_more |= page.next_cursor.is_some();
                    for item in page.entries {
                        by_cursor.entry(item.cursor()).or_insert(item);
                        if by_cursor.len() > limit {
                            by_cursor.pop_last();
                            has_more = true;
                        }
                    }
                }
                // Every group resumes after the last entry emitted by the merged page.
                let next_cursor = by_cursor
                    .last_key_value()
                    .filter(|_| has_more)
                    .map(|(key, _)| key.clone());
                Ok(AutoRagRpcResp::Dlq(AutoRagDlqPage {
                    entries: by_cursor.into_values().collect(),
                    next_cursor,
                }))
            }
            AutoRagRpcReq::QueueStats => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_READ,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let mut total = AutoRagQueueStats::default();
                for page in pages {
                    match page {
                        AutoRagRpcResp::QueueStats(s) => {
                            total.enqueued_total =
                                total.enqueued_total.saturating_add(s.enqueued_total);
                            total.dropped_full_total = total
                                .dropped_full_total
                                .saturating_add(s.dropped_full_total);
                            total.processed_events_total = total
                                .processed_events_total
                                .saturating_add(s.processed_events_total);
                            total.failed_events_total = total
                                .failed_events_total
                                .saturating_add(s.failed_events_total);
                            total.queue_len = total.queue_len.saturating_add(s.queue_len);
                        }
                        _ => return Err(unexpected_rpc_reply("QueueStats")),
                    }
                }
                Ok(AutoRagRpcResp::QueueStats(total))
            }
            AutoRagRpcReq::DrainNow => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_ADMIN,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let mut drained = 0usize;
                for page in pages {
                    match page {
                        AutoRagRpcResp::Drained(n) => drained = drained.saturating_add(n),
                        _ => return Err(unexpected_rpc_reply("Drained")),
                    }
                }
                Ok(AutoRagRpcResp::Drained(drained))
            }
            AutoRagRpcReq::ReplayDlq {
                policy_id: None, ..
            } => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_AUTORAG_ADMIN,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )?;
                let mut report = AutoRagDlqReplayReport::default();
                for page in pages {
                    match page {
                        AutoRagRpcResp::ReplayReport(r) => {
                            report.attempted = report.attempted.saturating_add(r.attempted);
                            report.recovered = report.recovered.saturating_add(r.recovered);
                            report.still_failing =
                                report.still_failing.saturating_add(r.still_failing);
                            report.replayed_ids.extend(r.replayed_ids);
                        }
                        _ => return Err(unexpected_rpc_reply("ReplayReport")),
                    }
                }
                Ok(AutoRagRpcResp::ReplayReport(report))
            }
            other => {
                let (path, key) = autorag_route(other);
                binary_call_keyed(
                    &self.target,
                    &key,
                    path,
                    req,
                    encode_autorag_rpc_req,
                    decode_autorag_rpc_resp,
                )
            }
        }
    }

    fn get_statuses(&self, policy_ids: &[String]) -> Result<Vec<Option<Box<AutoRagStatusReply>>>> {
        for id in policy_ids {
            validate_policy_id(id)?;
        }
        let mut statuses = vec![None; policy_ids.len()];
        match &self.target {
            RpcTarget::Direct(connection) => {
                let reads: Vec<_> = policy_ids.iter().map(String::as_str).enumerate().collect();
                read_statuses_on(connection, &reads, &mut statuses)?;
            }
            RpcTarget::Pooled(pool) => {
                let mut by_address = BTreeMap::new();
                for (index, id) in policy_ids.iter().enumerate() {
                    let (address, connection) =
                        pool.connection_and_addr_for_key(&autorag_policy_key(id))?;
                    let (_, reads) = by_address
                        .entry(address)
                        .or_insert_with(|| (connection, Vec::new()));
                    reads.push((index, id.as_str()));
                }
                for (connection, reads) in by_address.into_values() {
                    read_statuses_on(&connection, &reads, &mut statuses)?;
                }
            }
        }
        Ok(statuses)
    }
}

fn read_statuses_on(
    connection: &Connection,
    mut reads: &[(usize, &str)],
    statuses: &mut [Option<Box<AutoRagStatusReply>>],
) -> Result<()> {
    while !reads.is_empty() {
        let batch = &reads[..reads.len().min(MAX_AUTORAG_STATUS_BATCH)];
        let req = AutoRagRpcReq::GetStatuses {
            policy_ids: batch.iter().map(|(_, id)| (*id).to_owned()).collect(),
        };
        let reply = binary_call_on(
            connection,
            PATH_AUTORAG_READ,
            encode_autorag_rpc_req(&req)?,
            decode_autorag_rpc_resp,
        )?;
        let page = match reply {
            AutoRagRpcResp::Statuses(page) if !page.is_empty() && page.len() <= batch.len() => page,
            AutoRagRpcResp::Status(Some(status)) => vec![Some(status)],
            _ => return Err(unexpected_rpc_reply("AutoRag status batch")),
        };
        let processed = page.len();
        for (&(index, id), status) in batch.iter().zip(page) {
            if status
                .as_ref()
                .is_some_and(|reply| reply.policy.policy_id != id)
            {
                return Err(unexpected_rpc_reply("status for requested AutoRag policy"));
            }
            statuses[index] = status;
        }
        reads = &reads[processed..];
    }
    Ok(())
}

fn autorag_policy_key(policy_id: &str) -> Vec<u8> {
    keyed_bytes(b"autorag\0", policy_id.as_bytes())
}

fn autorag_route(req: &AutoRagRpcReq) -> (&'static str, Vec<u8>) {
    match req {
        AutoRagRpcReq::GetStatus { policy_id } | AutoRagRpcReq::ListPolicyDlq { policy_id, .. } => {
            (PATH_AUTORAG_READ, autorag_policy_key(policy_id))
        }
        AutoRagRpcReq::Provider { account, .. } => {
            (PATH_AUTORAG_ADMIN, autorag_policy_key(account))
        }
        AutoRagRpcReq::UpsertPolicy(p) => (PATH_AUTORAG_ADMIN, autorag_policy_key(&p.policy_id)),
        AutoRagRpcReq::EnsureTableAndUpsertPolicy { policy, .. } => {
            (PATH_AUTORAG_ADMIN, autorag_policy_key(&policy.policy_id))
        }
        AutoRagRpcReq::Mutate { policy_id, .. }
        | AutoRagRpcReq::DeletePolicy { policy_id }
        | AutoRagRpcReq::ReplayDlq {
            policy_id: Some(policy_id),
            ..
        } => (PATH_AUTORAG_ADMIN, autorag_policy_key(policy_id)),
        AutoRagRpcReq::EnqueueEvent {
            event,
            dataset_hint_id,
        } => {
            let key = match dataset_hint_id {
                Some(ds) => ds.to_be_bytes().to_vec(),
                None => keyed_bytes(
                    b"autorag-event\0",
                    if event.subject.is_empty() {
                        event.source.as_bytes()
                    } else {
                        event.subject.as_bytes()
                    },
                ),
            };
            (PATH_AUTORAG_EVENT, key)
        }
        AutoRagRpcReq::ListPolicies
        | AutoRagRpcReq::GetStatuses { .. }
        | AutoRagRpcReq::ListAllDlq { .. }
        | AutoRagRpcReq::QueueStats => (PATH_AUTORAG_READ, Vec::new()),
        AutoRagRpcReq::ReplayDlq {
            policy_id: None, ..
        }
        | AutoRagRpcReq::DrainNow => (PATH_AUTORAG_ADMIN, Vec::new()),
        AutoRagRpcReq::GetBucketAutoIndex { bucket } => (
            PATH_AUTORAG_READ,
            autorag_policy_key(&format!(
                "{}{bucket}",
                contracts::auto_rag::BUCKET_AUTO_INDEX_POLICY_PREFIX
            )),
        ),
        AutoRagRpcReq::PutBucketAutoIndex(req) => (
            PATH_AUTORAG_ADMIN,
            autorag_policy_key(&format!(
                "{}{}",
                contracts::auto_rag::BUCKET_AUTO_INDEX_POLICY_PREFIX,
                req.bucket
            )),
        ),
        AutoRagRpcReq::ReconcileBucketAutoIndex { bucket }
        | AutoRagRpcReq::DeleteBucketAutoIndex { bucket } => (
            PATH_AUTORAG_ADMIN,
            autorag_policy_key(&format!(
                "{}{bucket}",
                contracts::auto_rag::BUCKET_AUTO_INDEX_POLICY_PREFIX
            )),
        ),
    }
}
