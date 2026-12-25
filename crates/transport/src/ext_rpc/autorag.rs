//! Auto-RAG routing, fanout merging, and status batching over the shared extension RPC transport.

use super::{ExtRpcBinding, ExtRpcClient, unexpected_rpc_reply};
use crate::client::{Connection, shard_key};
use contracts::auto_rag::{
    AutoRagDlqPage, AutoRagStatusReply, BUCKET_AUTO_INDEX_POLICY_PREFIX, DLQ_PAGE_SIZE,
    rpc::{
        AutoRagDlqReplayReport, AutoRagQueueStats, AutoRagRpcReq, AutoRagRpcResp, EmbedError,
        EmbedQuery, EmbedReply, MAX_AUTORAG_STATUS_BATCH, PolicyMutation, decode_autorag_rpc_req,
        decode_autorag_rpc_resp, encode_autorag_rpc_req, encode_autorag_rpc_resp,
    },
    validate_policy_id,
};
use model::{Error, Result};
use std::collections::{BTreeMap, btree_map::Entry};

ext_rpc_service!(
    AutoRagClient,
    AutoRagService,
    AutoRagRpcReq,
    AutoRagRpcResp,
    encode_autorag_rpc_req,
    decode_autorag_rpc_req,
    encode_autorag_rpc_resp,
    decode_autorag_rpc_resp
);

impl AutoRagClient {
    /// Single cancellable call. The absolute deadline includes time in both queues.
    pub async fn embed_query(&self, query: EmbedQuery) -> EmbedReply {
        query.validate()?;
        let remaining = query.remaining()?;
        use contracts::auto_rag::rpc::{QueryEmbedding, QueryInput};
        let revalidate = matches!(query.input, QueryInput::Revalidate);
        let expected = query.expected.clone();
        let limit =
            crate::ext_rpc::MAX_EXT_RPC_WIRE_BYTES.min(4096 + usize::from(expected.dimension) * 24);
        let request = AutoRagRpcReq::EmbedQuery(Box::new(query));
        let call = async {
            let conn = self.target.for_key(&autorag_shard_key(&request))?;
            conn.call_raw_binary_async(
                request.rpc_path(),
                encode_autorag_rpc_req(&request)?,
                limit,
                decode_autorag_rpc_resp,
            )
            .await
        };
        let response = tokio::time::timeout(remaining, call)
            .await
            .map_err(|_| EmbedError::ProviderTimeout)?
            .map_err(|e| {
                if matches!(e, Error::Unauthorized) {
                    EmbedError::Denied
                } else {
                    EmbedError::InvalidResult
                }
            })?;
        let AutoRagRpcResp::Embedded(reply) = response else {
            return Err(EmbedError::InvalidResult);
        };
        let (version, vector) = (*reply)?;
        if version != expected {
            return Err(EmbedError::StaleBinding);
        }
        match &vector {
            QueryEmbedding::Current if revalidate => {}
            QueryEmbedding::Vector(values) if !revalidate => version.check_vector(values)?,
            _ => return Err(EmbedError::InvalidResult),
        }
        Ok((version, vector))
    }

    pub fn call(&self, req: &AutoRagRpcReq) -> Result<AutoRagRpcResp> {
        match req {
            AutoRagRpcReq::EmbedQuery(_) => Err(Error::Unauthorized),
            AutoRagRpcReq::ListPolicies => {
                let mut by_id = BTreeMap::new();
                for items in fanout_pages!(covered self, req, AutoRagRpcResp::Policies, "Policies")
                {
                    for item in items? {
                        match by_id.entry(item.policy_id.clone()) {
                            Entry::Vacant(slot) => {
                                slot.insert(item);
                            }
                            Entry::Occupied(slot) if slot.get() != &item => {
                                return Err(Error::conflict(
                                    "conflicting Auto-RAG policy authorities",
                                ));
                            }
                            _ => {}
                        }
                    }
                }
                Ok(AutoRagRpcResp::Policies(by_id.into_values().collect()))
            }
            AutoRagRpcReq::GetStatuses { policy_ids } => {
                self.get_statuses(policy_ids).map(AutoRagRpcResp::Statuses)
            }
            AutoRagRpcReq::ListAllDlq { limit, .. } => {
                let limit = limit.unwrap_or(DLQ_PAGE_SIZE);
                let mut by_cursor = BTreeMap::new();
                let mut has_more = false;
                for page in fanout_pages!(covered self, req, AutoRagRpcResp::Dlq, "Dlq") {
                    let page = page?;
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
                let mut total = AutoRagQueueStats::default();
                for s in fanout_pages!(covered self, req, AutoRagRpcResp::QueueStats, "QueueStats")
                {
                    let s = s?;
                    total.enqueued_total = total.enqueued_total.saturating_add(s.enqueued_total);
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
                Ok(AutoRagRpcResp::QueueStats(total))
            }
            AutoRagRpcReq::DrainNow => {
                fanout_pages!(covered self, req, AutoRagRpcResp::Drained, "Drained")
                    .try_fold(0usize, |acc, n| Ok(acc.saturating_add(n?)))
                    .map(AutoRagRpcResp::Drained)
            }
            AutoRagRpcReq::ReplayDlq {
                policy_id,
                entry_id,
                limit,
            } => {
                if *limit == 0 {
                    return Err(Error::InvalidArgument(
                        "replay_dlq limit must be >= 1".into(),
                    ));
                }
                if let Some(pid) = policy_id.as_deref() {
                    validate_policy_id(pid)?;
                }
                if let Some(eid) = entry_id.as_deref() {
                    if policy_id.is_none() {
                        return Err(Error::InvalidArgument(
                            "replay_dlq entry_id requires policy_id".into(),
                        ));
                    }
                    validate_policy_id(eid)?;
                }
                match policy_id {
                    Some(_) => validate_replay_reply(
                        req,
                        AutoRagService::call_keyed(&self.target, &autorag_shard_key(req), req)?,
                    ),
                    None => self.replay_all_dlq(*limit),
                }
            }
            other => validate_replay_reply(
                other,
                AutoRagService::call_keyed(&self.target, &autorag_shard_key(other), req)?,
            ),
        }
    }

    fn replay_all_dlq(&self, limit: usize) -> Result<AutoRagRpcResp> {
        let mut report = AutoRagDlqReplayReport::default();
        for conn in self.target.covered_group_leaders()? {
            let remaining = limit - report.attempted;
            if remaining == 0 {
                break;
            }
            let req = AutoRagRpcReq::ReplayDlq {
                policy_id: None,
                entry_id: None,
                limit: remaining,
            };
            let AutoRagRpcResp::ReplayReport(part) =
                validate_replay_reply(&req, AutoRagService::call_on(&conn, &req)?)?
            else {
                return Err(unexpected_rpc_reply("ReplayReport"));
            };
            report.attempted += part.attempted;
            report.recovered += part.recovered;
            report.still_failing += part.still_failing;
            report.replayed_ids.extend(part.replayed_ids);
        }
        Ok(AutoRagRpcResp::ReplayReport(report))
    }

    fn get_statuses(&self, policy_ids: &[String]) -> Result<Vec<Option<Box<AutoRagStatusReply>>>> {
        for id in policy_ids {
            validate_policy_id(id)?;
        }
        let mut statuses = vec![None; policy_ids.len()];
        let mut by_addr = BTreeMap::new();
        for (index, id) in policy_ids.iter().enumerate() {
            let (addr, conn) = self.target.for_key_with_addr(&autorag_policy_key(id))?;
            by_addr
                .entry(addr)
                .or_insert_with(|| (conn, Vec::new()))
                .1
                .push((index, id.as_str()));
        }
        for (connection, reads) in by_addr.into_values() {
            read_statuses_on(&connection, &reads, &mut statuses)?;
        }
        Ok(statuses)
    }
}

fn validate_replay_reply(req: &AutoRagRpcReq, resp: AutoRagRpcResp) -> Result<AutoRagRpcResp> {
    let (budget, entry_id, policy) = match req {
        AutoRagRpcReq::ReplayDlq {
            entry_id, limit, ..
        } => (*limit, entry_id.as_deref(), None),
        AutoRagRpcReq::Mutate {
            policy_id,
            change:
                PolicyMutation::Replay {
                    expected,
                    entry_id,
                    limit,
                },
        } => (
            *limit,
            entry_id.as_deref(),
            Some((policy_id.as_str(), expected)),
        ),
        _ => return Ok(resp),
    };
    let report = match (policy, &resp) {
        (None, AutoRagRpcResp::ReplayReport(report)) => report,
        (Some((policy_id, expected)), AutoRagRpcResp::Replayed(report, status))
            if status.policy.policy_id == policy_id =>
        {
            expected.check(&status.policy)?;
            report
        }
        (None, _) => return Err(unexpected_rpc_reply("ReplayReport")),
        (Some(_), _) => return Err(unexpected_rpc_reply("Auto-RAG replay and committed status")),
    };
    let max_attempts = if entry_id.is_some() {
        budget.min(1)
    } else {
        budget
    };
    if report.attempted > max_attempts
        || report.recovered.checked_add(report.still_failing) != Some(report.attempted)
        || report.replayed_ids.len() != report.recovered
        || report
            .replayed_ids
            .iter()
            .any(|id| id.is_empty() || entry_id.is_some_and(|want| id != want))
    {
        return Err(Error::corruption("inconsistent Auto-RAG DLQ replay report"));
    }
    Ok(resp)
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
        let reply = AutoRagService::call_on(connection, &req)?;
        let page = match reply {
            AutoRagRpcResp::Statuses(page) if !page.is_empty() && page.len() <= batch.len() => page,
            AutoRagRpcResp::Status(Some(status)) => vec![Some(status)],
            _ => return Err(unexpected_rpc_reply("AutoRag status batch")),
        };
        let processed = page.len();
        for (&(index, id), status) in batch.iter().zip(page) {
            if status.as_ref().is_some_and(|r| r.policy.policy_id != id) {
                return Err(unexpected_rpc_reply("status for requested AutoRag policy"));
            }
            statuses[index] = status;
        }
        reads = &reads[processed..];
    }
    Ok(())
}

fn autorag_policy_key(policy_id: &str) -> Vec<u8> {
    shard_key(&[b"autorag", policy_id.as_bytes()])
}

fn autorag_bucket_key(bucket: &str) -> Vec<u8> {
    autorag_policy_key(&format!("{BUCKET_AUTO_INDEX_POLICY_PREFIX}{bucket}"))
}

fn autorag_shard_key(req: &AutoRagRpcReq) -> Vec<u8> {
    match req {
        AutoRagRpcReq::GetStatus { policy_id }
        | AutoRagRpcReq::ListPolicyDlq { policy_id, .. }
        | AutoRagRpcReq::Mutate { policy_id, .. }
        | AutoRagRpcReq::DeletePolicy { policy_id }
        | AutoRagRpcReq::ReplayDlq {
            policy_id: Some(policy_id),
            ..
        } => autorag_policy_key(policy_id),
        AutoRagRpcReq::EmbedQuery(q) => autorag_policy_key(
            q.expected
                .binding
                .source
                .as_ref()
                .map(|s| s.policy_id.as_str())
                .unwrap_or(&q.account),
        ),
        AutoRagRpcReq::Provider { account, .. } => autorag_policy_key(account),
        AutoRagRpcReq::UpsertPolicy(p) => autorag_policy_key(&p.policy_id),
        AutoRagRpcReq::EnsureTableAndUpsertPolicy { policy, .. } => {
            autorag_policy_key(&policy.policy_id)
        }
        AutoRagRpcReq::EnqueueEvent {
            event,
            dataset_hint_id,
        } => match dataset_hint_id {
            Some(ds) => ds.to_be_bytes().to_vec(),
            None => shard_key(&[
                b"autorag-event",
                if event.subject.is_empty() {
                    event.source.as_bytes()
                } else {
                    event.subject.as_bytes()
                },
            ]),
        },
        AutoRagRpcReq::GetBucketAutoIndex { bucket }
        | AutoRagRpcReq::ReconcileBucketAutoIndex { bucket }
        | AutoRagRpcReq::DeleteBucketAutoIndex { bucket } => autorag_bucket_key(bucket),
        AutoRagRpcReq::PutBucketAutoIndex(req) => autorag_bucket_key(&req.bucket),
        AutoRagRpcReq::ListPolicies
        | AutoRagRpcReq::GetStatuses { .. }
        | AutoRagRpcReq::ListAllDlq { .. }
        | AutoRagRpcReq::QueueStats
        | AutoRagRpcReq::ReplayDlq {
            policy_id: None, ..
        }
        | AutoRagRpcReq::DrainNow => Vec::new(),
    }
}
