//! Build and validate the policy for a bucket auto-index toggle.

use contracts::auto_rag::{
    AutoRagPolicy, DEFAULT_CHUNK_TOKENS, DEFAULT_MAX_BYTES, DEFAULT_OVERLAP, DEFAULT_SPARSE_IDX,
    DEFAULT_VECTOR_IDX, EmbedEndpointConfig, PolicyBinding, PolicyOwner, PutBucketAutoIndexReq,
};
use model::{Error, Result};
use std::collections::BTreeMap;

/// Compiled object-key filter for an enabled Auto-RAG policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyKeyFilter {
    pub(super) prefix_filter: String,
    pub(super) include_prefixes: Vec<String>,
    pub(super) include_suffixes: Vec<String>,
}

impl PolicyKeyFilter {
    pub(super) fn from_policy(policy: &AutoRagPolicy) -> Self {
        Self {
            prefix_filter: policy.prefix_filter.clone(),
            include_prefixes: policy.include_prefixes.clone(),
            include_suffixes: policy.include_suffixes.clone(),
        }
    }

    #[inline]
    pub fn matches(&self, object_key: &str) -> bool {
        if !object_key.starts_with(&self.prefix_filter) {
            return false;
        }
        if !self.include_prefixes.is_empty()
            && !self
                .include_prefixes
                .iter()
                .any(|p| object_key.starts_with(p))
        {
            return false;
        }
        if !self.include_suffixes.is_empty()
            && !self
                .include_suffixes
                .iter()
                .any(|s| object_key.ends_with(s))
        {
            return false;
        }
        true
    }
}

pub(super) fn build_toggle_policy(
    policy_id: &str,
    target_table: &str,
    req: &PutBucketAutoIndexReq,
    prev: Option<&AutoRagPolicy>,
    observed: Option<&AutoRagPolicy>,
    providers: &BTreeMap<String, EmbedEndpointConfig>,
    now: u64,
) -> Result<AutoRagPolicy> {
    let sparse_bm25 = req
        .sparse_bm25
        .or_else(|| prev.map(|p| p.sparse_bm25))
        .unwrap_or(true);
    let provider_id = req
        .provider_id
        .clone()
        .or_else(|| prev.and_then(|p| p.provider_id.clone()));
    let retaining = !req.enabled && req.provider_id.is_none();
    let endpoint = if retaining {
        prev.and_then(|p| p.dense_embed.as_ref())
    } else {
        provider_id.as_ref().and_then(|id| providers.get(id))
    };
    // Only a provider-free disable may carry an existing credential forward.
    match (
        observed.and_then(AutoRagPolicy::credentials),
        endpoint.and_then(|e| e.credentials.as_ref()),
    ) {
        (None, None) => {}
        (Some(old), Some(next)) if retaining && old == next => {}
        _ => return Err(Error::Unauthorized),
    }
    if !retaining && provider_id.is_some() && endpoint.is_none() {
        return Err(Error::InvalidArgument(
            "unknown bucket auto-index provider".into(),
        ));
    }
    let dense_embed = endpoint.cloned();
    let include_prefixes = match &req.include_prefixes {
        Some(v) => v.clone(),
        None => prev.map(|p| p.include_prefixes.clone()).unwrap_or_default(),
    };
    let include_suffixes = match &req.include_suffixes {
        Some(v) => v.clone(),
        None => prev.map(|p| p.include_suffixes.clone()).unwrap_or_default(),
    };
    let max_object_bytes = req
        .max_object_bytes
        .or_else(|| prev.map(|p| p.max_object_bytes))
        .unwrap_or(DEFAULT_MAX_BYTES);
    let sparse_index_name = if sparse_bm25 {
        prev.and_then(|p| p.sparse_index_name.clone())
            .or_else(|| Some(DEFAULT_SPARSE_IDX.to_owned()))
    } else {
        None
    };
    let vector_index_name = if dense_embed.is_some() {
        prev.and_then(|p| p.vector_index_name.clone())
            .or_else(|| Some(DEFAULT_VECTOR_IDX.to_owned()))
    } else {
        None
    };
    let policy = AutoRagPolicy {
        source_owner: prev.and_then(|p| p.source_owner.clone()),
        binding: Some(match prev {
            None => PolicyBinding::new(PolicyOwner::Operator)?,
            Some(old) => match &old.binding {
                Some(binding) => binding.next_revision()?,
                // An unbound legacy policy is exposed as revision one.
                None => PolicyBinding::new(PolicyOwner::Operator)?.next_revision()?,
            },
        }),
        policy_id: policy_id.to_owned(),
        source_bucket: req.bucket.clone(),
        prefix_filter: prev.map(|p| p.prefix_filter.clone()).unwrap_or_default(),
        target_table: target_table.to_owned(),
        vector_index_name,
        sparse_index_name,
        chunk_tokens: prev.map(|p| p.chunk_tokens).unwrap_or(DEFAULT_CHUNK_TOKENS),
        chunk_overlap: prev.map(|p| p.chunk_overlap).unwrap_or(DEFAULT_OVERLAP),
        sparse_bm25,
        dense_embed,
        provider_id,
        include_prefixes,
        include_suffixes,
        max_object_bytes,
        enabled: req.enabled,
        created_at_ms: prev.map(|p| p.created_at_ms).unwrap_or(now),
        updated_at_ms: now,
    };
    policy.validate()?;
    Ok(policy)
}
