//! The serving schema is the only source of provider identity. A policy may
//! already describe the *next* provider while backfill is still in progress.
use super::AgentAutoRagRpc;
use crate::table_runtime::auto_rag::AutoRagRuntime;
use EmbedError::*;
use contracts::{
    auto_rag::{
        AutoRagPolicy, is_bucket_auto_index_policy_id,
        rpc::{EmbedError, EmbedQuery, EmbedReply, IndexVersion, QueryEmbedding, QueryInput},
    },
    branch::{BranchScope, BranchStatus},
    table::TableName,
};

impl AgentAutoRagRpc {
    pub(super) fn embed_query(&self, q: EmbedQuery) -> EmbedReply {
        q.validate()?;
        let authority = self.authority_engine().map_err(|_| StaleBinding)?;
        let rt = authority.auto_rag();
        let _gate = rt
            .policy_gate
            .try_read_for(q.remaining()?)
            .ok_or(ProviderTimeout)?;
        let policy = rt.query_policy(&q)?;
        let v = &q.expected;
        let spec = rt
            .bound_provider(&q.account, &v.binding, v.dimension)
            .map_err(|_| StaleBinding)?;
        q.remaining()?;
        let QueryInput::Text(text) = &q.input else {
            return Ok((q.expected, QueryEmbedding::Current));
        };
        if table::auto_rag::approx_token_count(text) > spec.max_input_tokens {
            return Err(InvalidInput);
        }
        let embedder = rt
            .resolve_embedder(spec, policy.as_ref(), Some(q.deadline_ms))
            .map_err(|_| Denied)?;
        q.remaining()?;
        let result = embedder.embed(&[text]);
        q.remaining()?;
        let [vector]: [Vec<f32>; 1] = result
            .map_err(|_| InvalidResult)?
            .try_into()
            .map_err(|_| InvalidResult)?;
        v.check_vector(&vector)?;
        rt.query_policy(&q)?;
        q.remaining()?;
        Ok((q.expected, QueryEmbedding::Vector(vector)))
    }
}

impl AutoRagRuntime {
    fn query_policy(&self, q: &EmbedQuery) -> Result<Option<AutoRagPolicy>, EmbedError> {
        let v = &q.expected;
        let b = &v.binding;
        let name = TableName::parse(&v.table).map_err(|_| StaleBinding)?;
        let catalog = self.catalog_port();
        let (schema, active) = if self.enrolled
            && let Some(id) = b
                .source
                .as_ref()
                .map(|s| s.policy_id.as_str())
                .filter(|id| is_bucket_auto_index_policy_id(id))
        {
            let reply = catalog.read_bound(id, &name).map_err(|_| StaleBinding)?;
            let row = reply.binding.ok_or(StaleBinding)?;
            if row.policy_id != id || row.table_name != v.table || row.active.table_id != v.table_id
            {
                return Err(StaleBinding);
            }
            (reply.schema, Some(row.active.metadata()))
        } else {
            (
                catalog.get_table_by_name(&name).map_err(|_| StaleBinding)?,
                None,
            )
        };
        if schema.user_namespace() != Some(q.account.as_str()) {
            return Err(Denied);
        }
        if IndexVersion::resolve(&schema, &v.index).map_err(|_| StaleBinding)? != *v {
            return Err(StaleBinding);
        }
        if let Some((id, base, at)) = &q.branch {
            let reader = self
                .branch_reader
                .load_full()
                .and_then(|r| r.upgrade())
                .ok_or(StaleBinding)?;
            let branch = reader
                .list_branches()
                .map_err(|_| StaleBinding)?
                .into_iter()
                .find(|r| &r.branch_id == id)
                .ok_or(StaleBinding)?;
            if id.is_main()
                || branch.status != BranchStatus::Active
                || branch.base_generation != *base
                || branch.base_timestamp_ms != *at
                || !matches!(&branch.scope, BranchScope::Table(t) if t == &v.table)
                || branch
                    .owner
                    .as_ref()
                    .is_none_or(|o| o.account_id() != q.account)
                || reader
                    .pinned_table(id, &v.table)
                    .map_err(|_| StaleBinding)?
                    != v.table_id
            {
                return Err(StaleBinding);
            }
        }
        let Some(source) = &b.source else {
            return Ok(None);
        };
        let id = &source.policy_id;
        let p = self
            .get_policy(id)
            .map_err(|_| StaleBinding)?
            .ok_or(StaleBinding)?;
        if !p.enabled
            || p.binding
                .as_ref()
                .is_none_or(|binding| binding.validate().is_err())
            || p.target_table != v.table
            || &contracts::table::EmbeddingSource::from_policy(&p).map_err(|_| StaleBinding)?
                != source
            || p.effective_vector_index_name() != v.index
            || p.source_owner.as_ref().map(|o| &o.account_id) != Some(&q.account)
        {
            return Err(Denied);
        }
        self.check_binding(&p).map_err(|_| Denied)?;
        if is_bucket_auto_index_policy_id(id) {
            let job = self
                .bucket_job_for_policy(&p)
                .map_err(|_| StaleBinding)?
                .ok_or(StaleBinding)?;
            let meta = if let Some(active) = active {
                active
            } else {
                // A swap can be durable before the router publishes the new name.
                if let Some(pending) = &job.pending_generation
                    && !matches!(
                        catalog.read_generation_activation(pending.table_id),
                        super::super::catalog_port::GenerationActivation::NotActivated
                    )
                {
                    return Err(StaleBinding);
                }
                catalog
                    .get_table_generation(v.table_id)
                    .map_err(|_| StaleBinding)?
                    .ok_or(StaleBinding)?
            };
            Self::serving_policy(&p, &job, &schema).map_err(|_| StaleBinding)?;
            if !job.owned
                || meta.n != b.generation
                || meta.activated_at_ms != Some(job.activated_at)
                || meta.provider_fingerprint != job.active_provider_fingerprint
            {
                return Err(StaleBinding);
            }
        } else if b.generation != 0
            || p.provider_id.as_ref() != Some(&b.provider_id)
            || p.provider_dims != Some(usize::from(v.dimension))
        {
            return Err(StaleBinding);
        }
        Ok(Some(p))
    }
}
