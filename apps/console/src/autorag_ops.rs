#![forbid(unsafe_code)]
//! Admin & tenant-scoped Auto-RAG policy catalog, stats, and DLQ service for `gamja-console`.
//!
//! Forwards all Auto-RAG operations directly to `gamja-agent`'s live `AutoRagRuntime`
//! over typed binary `:7000` `/v1/autorag/*` RPCs, or fails closed
//! via [`UnavailableAutoRagBackend`] when no agent client is configured.

use crate::shared::{controller_unavailable, now_ms};
#[cfg(feature = "admin")]
use contracts::auto_rag::AutoRagDlqPage;
use contracts::auto_rag::{
    AutoRagPolicy, AutoRagPolicyDlqPage, AutoRagStatusReply, CreateAutoRagPolicyReq, PolicyBinding,
    rpc::{AutoRagRpcReq, AutoRagRpcResp, PolicyMutation},
    validate_policy_id,
};
use contracts::embedding::{EmbeddingProviderSpec, ProviderRequest};
use model::{Error, Result};
use serde::Serialize;
use std::sync::Arc;
use transport::{AutoRagClient, unexpected_rpc_reply};

const MAX_AUTORAG_POLICIES: usize = 1024;
const DEFAULT_REPLAY_LIMIT: usize = 64;

#[derive(Clone, Debug, Serialize)]
pub struct AutoRagReplayReply {
    pub policy_id: String,
    pub attempted: usize,
    pub recovered: usize,
    pub still_failing: usize,
    pub replayed_ids: Vec<String>,
    pub status: AutoRagStatusReply,
}

pub(crate) fn parse_upsert_autorag_payload(body_bytes: &[u8]) -> Result<CreateAutoRagPolicyReq> {
    let req: CreateAutoRagPolicyReq = serde_json::from_slice(body_bytes)
        .map_err(|_| Error::InvalidArgument("invalid Auto-RAG policy JSON payload".into()))?;
    req.validate()?;
    Ok(req)
}

/// Persistence port for [`AutoRagCatalogService`].
pub(crate) trait AutoRagBackend: Send + Sync {
    fn providers(
        &self,
        _account: &str,
        _request: ProviderRequest,
    ) -> Result<Vec<EmbeddingProviderSpec>> {
        Err(Error::FeatureNotActive)
    }
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>>;
    fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply>;
    fn get_statuses(&self, policy_ids: Vec<String>) -> Result<Vec<AutoRagStatusReply>>;
    #[cfg(feature = "admin")]
    fn list_dlq(&self, limit: Option<usize>, after: Option<&str>) -> Result<AutoRagDlqPage>;
    fn list_policy_dlq(
        &self,
        policy_id: &str,
        limit: Option<usize>,
        after: Option<&str>,
    ) -> Result<AutoRagPolicyDlqPage>;
    fn mutate(&self, policy_id: &str, change: PolicyMutation) -> Result<AutoRagRpcResp>;
}

/// Typed `:7000` `/v1/autorag/*` RPC backend forwarding to `gamja-agent`.
pub(crate) struct RpcAutoRagBackend {
    client: AutoRagClient,
}

impl RpcAutoRagBackend {
    pub(crate) fn new(client: AutoRagClient) -> Self {
        Self { client }
    }
}

impl AutoRagBackend for RpcAutoRagBackend {
    fn providers(
        &self,
        account: &str,
        request: ProviderRequest,
    ) -> Result<Vec<EmbeddingProviderSpec>> {
        match self.client.call(&AutoRagRpcReq::Provider {
            account: account.into(),
            request,
        })? {
            AutoRagRpcResp::Providers(rows) => Ok(rows),
            _ => Err(unexpected_rpc_reply("embedding providers")),
        }
    }
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        match self.client.call(&AutoRagRpcReq::ListPolicies)? {
            AutoRagRpcResp::Policies(policies) => Ok(policies),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Policies")),
        }
    }

    fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        validate_policy_id(policy_id)?;
        match self.client.call(&AutoRagRpcReq::GetStatus {
            policy_id: policy_id.to_owned(),
        })? {
            AutoRagRpcResp::Status(Some(status)) if status.policy.policy_id == policy_id => {
                Ok(*status)
            }
            AutoRagRpcResp::Status(None) => Err(Error::NotFound),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Status")),
        }
    }

    fn get_statuses(&self, policy_ids: Vec<String>) -> Result<Vec<AutoRagStatusReply>> {
        match self
            .client
            .call(&AutoRagRpcReq::GetStatuses { policy_ids })?
        {
            AutoRagRpcResp::Statuses(statuses) => Ok(statuses
                .into_iter()
                .flatten()
                .map(|status| *status)
                .collect()),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Statuses")),
        }
    }

    #[cfg(feature = "admin")]
    fn list_dlq(&self, limit: Option<usize>, after: Option<&str>) -> Result<AutoRagDlqPage> {
        match self.client.call(&AutoRagRpcReq::ListAllDlq {
            limit,
            after: after.map(str::to_owned),
        })? {
            AutoRagRpcResp::Dlq(page) => Ok(page),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Dlq")),
        }
    }

    fn list_policy_dlq(
        &self,
        policy_id: &str,
        limit: Option<usize>,
        after: Option<&str>,
    ) -> Result<AutoRagPolicyDlqPage> {
        validate_policy_id(policy_id)?;
        match self.client.call(&AutoRagRpcReq::ListPolicyDlq {
            policy_id: policy_id.to_owned(),
            limit,
            after: after.map(str::to_owned),
        })? {
            AutoRagRpcResp::PolicyDlq(reply) if reply.policy.policy_id == policy_id => Ok(reply),
            _ => Err(unexpected_rpc_reply(
                "AutoRagRpcResp::PolicyDlq for the requested policy",
            )),
        }
    }

    fn mutate(&self, policy_id: &str, change: PolicyMutation) -> Result<AutoRagRpcResp> {
        self.client.call(&AutoRagRpcReq::Mutate {
            policy_id: policy_id.into(),
            change,
        })
    }
}

/// Fail-closed Auto-RAG backend used when no agent RPC client is configured.
#[derive(Default)]
pub(crate) struct UnavailableAutoRagBackend;

impl AutoRagBackend for UnavailableAutoRagBackend {
    fn list_policies(&self) -> Result<Vec<AutoRagPolicy>> {
        Err(controller_unavailable())
    }

    fn get_status(&self, _policy_id: &str) -> Result<AutoRagStatusReply> {
        Err(controller_unavailable())
    }

    fn get_statuses(&self, _policy_ids: Vec<String>) -> Result<Vec<AutoRagStatusReply>> {
        Err(controller_unavailable())
    }

    #[cfg(feature = "admin")]
    fn list_dlq(&self, _limit: Option<usize>, _after: Option<&str>) -> Result<AutoRagDlqPage> {
        Err(controller_unavailable())
    }

    fn list_policy_dlq(
        &self,
        _policy_id: &str,
        _limit: Option<usize>,
        _after: Option<&str>,
    ) -> Result<AutoRagPolicyDlqPage> {
        Err(controller_unavailable())
    }

    fn mutate(&self, _: &str, _: PolicyMutation) -> Result<AutoRagRpcResp> {
        Err(controller_unavailable())
    }
}

pub struct AutoRagCatalogService {
    backend: Arc<dyn AutoRagBackend>,
}

impl AutoRagCatalogService {
    pub fn new(client: Option<AutoRagClient>) -> Self {
        let backend: Arc<dyn AutoRagBackend> = match client {
            Some(c) => Arc::new(RpcAutoRagBackend::new(c)),
            None => Arc::new(UnavailableAutoRagBackend),
        };
        Self { backend }
    }

    pub fn list_statuses(
        &self,
        bucket: Option<&str>,
        policy_id: Option<&str>,
    ) -> Result<Vec<AutoRagStatusReply>> {
        if let Some(pid) = policy_id {
            validate_policy_id(pid)?;
            return match self.backend.get_status(pid) {
                Ok(status) => {
                    if bucket.is_none_or(|b| status.policy.source_bucket == b) {
                        Ok(vec![status])
                    } else {
                        Ok(Vec::new())
                    }
                }
                Err(Error::NotFound) => Ok(Vec::new()),
                Err(err) => Err(err),
            };
        }
        let policy_ids = self
            .backend
            .list_policies()?
            .into_iter()
            .filter(|policy| bucket.is_none_or(|b| policy.source_bucket == b))
            .map(|policy| policy.policy_id)
            .collect();
        self.backend.get_statuses(policy_ids)
    }

    pub fn get_status(&self, policy_id: &str) -> Result<AutoRagStatusReply> {
        self.backend.get_status(policy_id)
    }

    #[cfg(feature = "admin")]
    pub fn list_dlq(
        &self,
        policy_id: Option<&str>,
        limit: Option<usize>,
        after: Option<&str>,
    ) -> Result<AutoRagDlqPage> {
        match policy_id {
            Some(id) => Ok(self.list_policy_dlq(id, limit, after)?.page),
            None => self.backend.list_dlq(limit, after),
        }
    }

    pub(crate) fn list_policy_dlq(
        &self,
        policy_id: &str,
        limit: Option<usize>,
        after: Option<&str>,
    ) -> Result<AutoRagPolicyDlqPage> {
        self.backend.list_policy_dlq(policy_id, limit, after)
    }

    #[cfg(feature = "admin")]
    pub(crate) fn current(&self, id: &str) -> Result<Option<PolicyBinding>> {
        match self.get_status(id) {
            Ok(status) => Ok(Some(status.policy.binding.ok_or(Error::Unauthorized)?)),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub(crate) async fn authorized_upsert(
        &self,
        authority: &auth::Authority,
        caller: &crate::shared::auth_gate::ConsoleHttpAuth,
        req: &CreateAutoRagPolicyReq,
        expected: Option<PolicyBinding>,
    ) -> Result<AutoRagStatusReply> {
        req.validate()?;
        let source = crate::shared::auth_gate::authorize_reference(
            authority,
            caller,
            req.source_bucket.clone(),
            None,
        )
        .await?;
        let etag = if let Some(id) = &req.provider_id {
            let mut rows = self.backend.providers(
                &source.account_id,
                ProviderRequest::GetEmbeddingProvider {
                    provider_id: id.clone(),
                },
            )?;
            let spec = rows
                .pop()
                .filter(|s| s.provider_id == *id)
                .ok_or(Error::Unauthorized)?;
            if let Some(reference) = spec.credentials() {
                crate::shared::auth_gate::authorize_provider_secret(
                    authority,
                    caller,
                    &source.account_id,
                    reference,
                )
                .await?;
            }
            Some(spec.row_etag)
        } else {
            None
        };
        self.publish(req, &caller.principal, expected, Some(source), etag)
    }

    #[cfg(feature = "user")]
    pub(crate) fn providers(
        &self,
        account: &str,
        request: ProviderRequest,
    ) -> Result<Vec<EmbeddingProviderSpec>> {
        let mut rows = self.backend.providers(account, request)?;
        for row in &mut rows {
            if let contracts::embedding::EmbeddingProviderKind::OpenAiCompatible {
                credentials: reference,
                ..
            } = &mut row.kind
            {
                reference.role_arn.clear();
            }
        }
        Ok(rows)
    }

    fn publish(
        &self,
        req: &CreateAutoRagPolicyReq,
        principal: &str,
        expected: Option<PolicyBinding>,
        source: Option<contracts::auto_rag::SourceOwner>,
        provider_etag: Option<String>,
    ) -> Result<AutoRagStatusReply> {
        let mut policy = req.clone().into_policy(now_ms())?;
        policy.source_owner = source;
        if expected.is_none() && self.backend.list_policies()?.len() >= MAX_AUTORAG_POLICIES {
            return Err(Error::ResourceExhausted(
                "Auto-RAG policy catalog limit reached".into(),
            ));
        }
        let committed = expected
            .as_ref()
            .map(PolicyBinding::next_revision)
            .transpose()?;
        match self.backend.mutate(
            &req.policy_id,
            PolicyMutation::Upsert {
                provider_etag,
                policy: Box::new(policy),
                principal: principal.into(),
                expected,
            },
        )? {
            AutoRagRpcResp::Status(Some(status)) if status.policy.policy_id == req.policy_id => {
                let b = status.policy.binding.as_ref().ok_or(Error::Unauthorized)?;
                b.validate()?;
                match committed {
                    Some(binding) => binding.check(&status.policy)?,
                    None if b.revision == 1
                        && matches!(&b.owner,contracts::auto_rag::PolicyOwner::User(name) if name==principal) =>
                        {}
                    None => return Err(Error::Unauthorized),
                }
                Ok(*status)
            }
            _ => Err(unexpected_rpc_reply("committed Auto-RAG status")),
        }
    }

    pub fn delete_policy(&self, policy: AutoRagPolicy) -> Result<()> {
        let expected = policy.binding.ok_or(Error::Unauthorized)?;
        match self
            .backend
            .mutate(&policy.policy_id, PolicyMutation::Delete { expected })?
        {
            AutoRagRpcResp::Unit => Ok(()),
            _ => Err(unexpected_rpc_reply("AutoRagRpcResp::Unit")),
        }
    }

    pub fn replay_dlq(
        &self,
        policy: AutoRagPolicy,
        entry_id: Option<&str>,
    ) -> Result<AutoRagReplayReply> {
        if let Some(id) = entry_id {
            validate_policy_id(id)?;
        }
        let expected = policy.binding.ok_or(Error::Unauthorized)?;
        match self.backend.mutate(
            &policy.policy_id,
            PolicyMutation::Replay {
                expected: expected.clone(),
                entry_id: entry_id.map(str::to_owned),
                limit: DEFAULT_REPLAY_LIMIT,
            },
        )? {
            AutoRagRpcResp::Replayed(report, status)
                if status.policy.policy_id == policy.policy_id =>
            {
                expected.check(&status.policy)?;
                Ok(AutoRagReplayReply {
                    policy_id: policy.policy_id,
                    attempted: report.attempted,
                    recovered: report.recovered,
                    still_failing: report.still_failing,
                    replayed_ids: report.replayed_ids,
                    status: *status,
                })
            }
            _ => Err(unexpected_rpc_reply("Auto-RAG replay and committed status")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::error_mapper::ConsoleErrorMapper;
    use contracts::auto_rag::rpc::MAX_AUTORAG_STATUS_BATCH;
    use http::StatusCode;
    use parking_lot::Mutex;
    use std::{
        net::{Ipv4Addr, SocketAddr},
        sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    };
    use transport::{
        AgentEndpoint, AgentPool, AutoRagRpcExtension, AutoRagRpcHandler, MultiplexServices,
    };

    struct CatalogRpcFixture {
        policies: Vec<AutoRagPolicy>,
        deleted_id: String,
        batch_sizes: Mutex<Vec<usize>>,
        point_reads: AtomicUsize,
        fail_final_batch: AtomicBool,
    }

    impl AutoRagRpcHandler for CatalogRpcFixture {
        fn handle(&self, req: AutoRagRpcReq) -> Result<AutoRagRpcResp> {
            match req {
                AutoRagRpcReq::ListPolicies => Ok(AutoRagRpcResp::Policies(self.policies.clone())),
                AutoRagRpcReq::GetStatus { .. } => {
                    self.point_reads.fetch_add(1, Ordering::Relaxed);
                    Err(Error::InvalidArgument("unexpected point read".into()))
                }
                AutoRagRpcReq::GetStatuses { policy_ids } => {
                    self.batch_sizes.lock().push(policy_ids.len());
                    if self.fail_final_batch.load(Ordering::Relaxed)
                        && policy_ids.last() == self.policies.last().map(|p| &p.policy_id)
                    {
                        return Err(Error::InvalidArgument("final status batch failed".into()));
                    }
                    let mut statuses = Vec::with_capacity(policy_ids.len());
                    for id in policy_ids {
                        if id == self.deleted_id {
                            statuses.push(None);
                            continue;
                        }
                        let index = self
                            .policies
                            .binary_search_by(|p| p.policy_id.cmp(&id))
                            .map_err(|_| Error::NotFound)?;
                        statuses.push(Some(Box::new(AutoRagStatusReply {
                            policy: self.policies[index].clone(),
                            stats: Default::default(),
                            dlq_entries: Vec::new(),
                            dlq_next_cursor: None,
                        })));
                    }
                    Ok(AutoRagRpcResp::Statuses(statuses))
                }
                _ => Err(Error::InvalidArgument(
                    "unsupported catalog operation".into(),
                )),
            }
        }
    }

    #[test]
    fn rpc_autorag_catalog_batches_statuses_and_propagates_a_late_error() -> Result<()> {
        let req: CreateAutoRagPolicyReq = serde_json::from_str(
            r#"{"policy_id":"rag-0","source_bucket":"bucket-a","target_table":"docs_tbl","provider_id":"offline"}"#,
        )
        .unwrap();
        let template = req.into_policy(1)?;
        let fixture = Arc::new(CatalogRpcFixture {
            policies: (0..MAX_AUTORAG_POLICIES)
                .map(|index| AutoRagPolicy {
                    policy_id: format!("rag-{index:04}"),
                    ..template.clone()
                })
                .collect(),
            deleted_id: format!("rag-{:04}", MAX_AUTORAG_POLICIES / 2),
            batch_sizes: Mutex::default(),
            point_reads: AtomicUsize::new(0),
            fail_final_batch: AtomicBool::new(false),
        });
        let mtls = crate::test_mtls::get();
        let extension = AutoRagRpcExtension::new(fixture.clone());
        let server = mtls.serve(MultiplexServices::default().with_extension(&extension)?)?;
        let pool = AgentPool::direct(AgentEndpoint::direct(server.address()), mtls.pool_cfg())?;
        let catalog = AutoRagCatalogService::new(Some(pool.autorag_client()?));

        let listed = catalog.list_statuses(None, None)?;
        assert!(
            listed
                .iter()
                .map(|status| &status.policy.policy_id)
                .eq(fixture
                    .policies
                    .iter()
                    .map(|policy| &policy.policy_id)
                    .filter(|id| **id != fixture.deleted_id),)
        );
        assert!(
            listed
                .iter()
                .all(|status| status.policy.provider_id.as_deref() == Some("offline"))
        );
        let batch_sizes = std::mem::take(&mut *fixture.batch_sizes.lock());
        assert_eq!(batch_sizes.iter().sum::<usize>(), MAX_AUTORAG_POLICIES);
        assert!(
            batch_sizes
                .iter()
                .all(|size| (1..=MAX_AUTORAG_STATUS_BATCH).contains(size))
        );
        assert!(batch_sizes.len() <= MAX_AUTORAG_POLICIES.div_ceil(MAX_AUTORAG_STATUS_BATCH));

        fixture.fail_final_batch.store(true, Ordering::Relaxed);
        assert!(matches!(catalog.list_statuses(None, None),
            Err(Error::InvalidArgument(message)) if message.as_ref() == "final status batch failed"));
        assert_eq!(*fixture.batch_sizes.lock(), batch_sizes);
        assert_eq!(fixture.point_reads.load(Ordering::Relaxed), 0);
        server.shutdown()?;
        Ok(())
    }

    #[test]
    fn autorag_catalog_fails_closed_without_agent() -> Result<()> {
        let dead = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
        let pool = AgentPool::direct(
            AgentEndpoint::direct(dead),
            crate::test_mtls::get().pool_cfg(),
        )?;
        let failing = AutoRagCatalogService::new(pool.autorag_client().ok());
        assert!(failing.list_statuses(None, None).is_err());
        assert!(
            failing
                .get_status("rag-fail-1")
                .and_then(|s| failing.delete_policy(s.policy))
                .is_err()
        );

        let create_req: CreateAutoRagPolicyReq = serde_json::from_str(
            r#"{"policy_id":"rag-1","source_bucket":"bucket-a","target_table":"docs_tbl","provider_id":"offline"}"#,
        )
        .unwrap();
        let mut policy = create_req.clone().into_policy(1)?;
        policy.binding = Some(PolicyBinding::new(contracts::auto_rag::PolicyOwner::User(
            "alice".into(),
        ))?);

        let unavail = AutoRagCatalogService::new(None);
        let is_503 = |e: Error| {
            ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE
        };
        assert!(is_503(unavail.list_statuses(None, None).unwrap_err()));
        assert!(is_503(
            unavail
                .publish(&create_req, "alice", None, None, None)
                .unwrap_err()
        ));
        assert!(is_503(unavail.delete_policy(policy.clone()).unwrap_err()));
        assert!(is_503(unavail.replay_dlq(policy, None).unwrap_err()));
        Ok(())
    }
}
