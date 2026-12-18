#![forbid(unsafe_code)]

use super::{
    AUTO_RAG_WIRE_CONFIG, ENDIAN, MAX_BUCKET_BYTES, MAX_TABLE_OR_INDEX_BYTES, check_len,
    check_lens, encode_sealed,
};
use crate::{
    auto_rag::{
        AutoRagPolicy, MAX_AUTO_RAG_FILTER_RULES, MAX_AUTO_RAG_ID_BYTES,
        MAX_AUTO_RAG_PROVIDER_ID_BYTES, PolicyBinding, PolicyOwner, SourceOwner,
    },
    binary_serde::{WireInput, decode_exact},
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{
    Error, Result,
    binary::{BinaryReader, Magic, verify_blake3_frame},
};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;

pub const AUTO_RAG_POLICY_MAGIC: &[u8; 8] = &Magic::AutoRagPolicy.as_8();
const PROVIDER_POLICY: u16 = 5;

#[derive(Serialize, Deserialize)]
struct PolicyWire<'a> {
    policy_id: Cow<'a, str>,
    source_bucket: Cow<'a, str>,
    prefix_filter: Cow<'a, str>,
    target_table: Cow<'a, str>,
    vector_index_name: Option<Cow<'a, str>>,
    sparse_index_name: Option<Cow<'a, str>>,
    #[serde(with = "crate::binary_serde::usize_u32")]
    chunk_tokens: usize,
    #[serde(with = "crate::binary_serde::usize_u32")]
    chunk_overlap: usize,
    sparse_bm25: bool,
    #[serde(with = "crate::binary_serde::usize_u32")]
    provider_dims: usize,
    max_object_bytes: u64,
    enabled: bool,
    created_at_ms: u64,
    updated_at_ms: u64,
    provider_id: Option<Cow<'a, str>>,
    include_prefixes: Cow<'a, [String]>,
    include_suffixes: Cow<'a, [String]>,
    source_owner: Option<Cow<'a, SourceOwner>>,
    has_binding: bool,
    has_staged_owner: bool,
    binding_owner: Option<Cow<'a, str>>,
    binding_incarnation: Cow<'a, str>,
    binding_revision: u64,
}

fn check_policy_bounds(p: &AutoRagPolicy, decode: bool) -> Result<()> {
    check_lens(
        decode,
        &[
            (p.policy_id.len(), MAX_AUTO_RAG_ID_BYTES, "policy_id"),
            (p.source_bucket.len(), MAX_BUCKET_BYTES, "source_bucket"),
            (p.prefix_filter.len(), MAX_OBJECT_KEY_BYTES, "prefix_filter"),
            (
                p.target_table.len(),
                MAX_TABLE_OR_INDEX_BYTES,
                "target_table",
            ),
            (
                p.vector_index_name.as_deref().map_or(0, str::len),
                MAX_TABLE_OR_INDEX_BYTES,
                "vector_index_name",
            ),
            (
                p.sparse_index_name.as_deref().map_or(0, str::len),
                MAX_TABLE_OR_INDEX_BYTES,
                "sparse_index_name",
            ),
            (
                p.provider_id.as_deref().map_or(0, str::len),
                MAX_AUTO_RAG_PROVIDER_ID_BYTES,
                "provider_id",
            ),
            (
                p.include_prefixes.len(),
                MAX_AUTO_RAG_FILTER_RULES,
                "include_prefixes",
            ),
            (
                p.include_suffixes.len(),
                MAX_AUTO_RAG_FILTER_RULES,
                "include_suffixes",
            ),
            (
                p.source_owner.as_ref().map_or(0, |o| o.account_id.len()),
                63,
                "account_id",
            ),
        ],
    )?;
    for s in p.include_prefixes.iter().chain(&p.include_suffixes) {
        check_len(s.len(), MAX_OBJECT_KEY_BYTES, "filter_rule", decode)?;
    }
    Ok(())
}

pub fn encode_policy(p: &AutoRagPolicy) -> Result<Vec<u8>> {
    if let Some(owner) = &p.source_owner {
        p.check_source(owner)?;
    }
    let binding = p.binding.as_ref().ok_or(Error::Unauthorized)?;
    binding.validate()?;
    check_policy_bounds(p, false)?;
    let owner = match &binding.owner {
        PolicyOwner::User(name) => Some(Cow::Borrowed(name.as_str())),
        PolicyOwner::Operator => None,
    };
    let wire = PolicyWire {
        policy_id: Cow::Borrowed(&p.policy_id),
        source_bucket: Cow::Borrowed(&p.source_bucket),
        prefix_filter: Cow::Borrowed(&p.prefix_filter),
        target_table: Cow::Borrowed(&p.target_table),
        vector_index_name: p.vector_index_name.as_deref().map(Cow::Borrowed),
        sparse_index_name: p.sparse_index_name.as_deref().map(Cow::Borrowed),
        chunk_tokens: p.chunk_tokens,
        chunk_overlap: p.chunk_overlap,
        sparse_bm25: p.sparse_bm25,
        provider_dims: p.provider_dims.unwrap_or_default(),
        max_object_bytes: p.max_object_bytes,
        enabled: p.enabled,
        created_at_ms: p.created_at_ms,
        updated_at_ms: p.updated_at_ms,
        provider_id: p.provider_id.as_deref().map(Cow::Borrowed),
        include_prefixes: Cow::Borrowed(&p.include_prefixes),
        include_suffixes: Cow::Borrowed(&p.include_suffixes),
        source_owner: p.source_owner.as_ref().map(Cow::Borrowed),
        has_binding: true,
        has_staged_owner: false,
        binding_owner: owner,
        binding_incarnation: Cow::Owned(binding.incarnation.to_string()),
        binding_revision: binding.revision,
    };
    encode_sealed(AUTO_RAG_POLICY_MAGIC, PROVIDER_POLICY, 256, &wire)
}

pub fn decode_policy(bytes: &[u8]) -> Result<AutoRagPolicy> {
    let payload = verify_blake3_frame(bytes, AUTO_RAG_POLICY_MAGIC, 2)?;
    let mut r = BinaryReader::new(payload, "auto_rag policy");
    let version = r.read_u16(ENDIAN)?;
    if version != PROVIDER_POLICY {
        return Err(Error::Corruption(
            format!("corrupt auto_rag policy: unsupported version {version}, expected provider policy v{PROVIDER_POLICY}").into(),
        ));
    }
    let w: PolicyWire<'_> =
        decode_exact(WireInput::from_slice(r.remaining()), AUTO_RAG_WIRE_CONFIG)?;
    if !w.has_binding {
        return Err(Error::corruption("missing Auto-RAG policy binding"));
    }
    if w.has_staged_owner {
        return Err(Error::corruption("unsupported staged Auto-RAG owner"));
    }
    check_lens(
        true,
        &[
            (
                w.binding_owner.as_deref().map_or(0, str::len),
                PolicyBinding::MAX_OWNER_BYTES,
                "owner",
            ),
            (
                w.binding_incarnation.len(),
                crate::ULID_STR_LEN,
                "incarnation",
            ),
        ],
    )?;
    let binding = PolicyBinding {
        owner: match w.binding_owner {
            Some(name) => PolicyOwner::User(name.into_owned()),
            None => PolicyOwner::Operator,
        },
        incarnation: crate::Ulid::parse_strict(&w.binding_incarnation)
            .map_err(|_| Error::corruption("invalid Auto-RAG incarnation"))?,
        revision: w.binding_revision,
    };
    binding
        .validate()
        .map_err(|_| Error::corruption("invalid Auto-RAG policy binding"))?;
    let policy = AutoRagPolicy {
        source_owner: w.source_owner.map(Cow::into_owned),
        binding: Some(binding),
        policy_id: w.policy_id.into_owned(),
        source_bucket: w.source_bucket.into_owned(),
        prefix_filter: w.prefix_filter.into_owned(),
        target_table: w.target_table.into_owned(),
        vector_index_name: w.vector_index_name.map(Cow::into_owned),
        sparse_index_name: w.sparse_index_name.map(Cow::into_owned),
        chunk_tokens: w.chunk_tokens,
        chunk_overlap: w.chunk_overlap,
        sparse_bm25: w.sparse_bm25,
        provider_dims: (w.provider_dims != 0).then_some(w.provider_dims),
        provider_id: w.provider_id.map(Cow::into_owned),
        include_prefixes: w.include_prefixes.into_owned(),
        include_suffixes: w.include_suffixes.into_owned(),
        max_object_bytes: w.max_object_bytes,
        enabled: w.enabled,
        created_at_ms: w.created_at_ms,
        updated_at_ms: w.updated_at_ms,
    };
    check_policy_bounds(&policy, true)?;
    if let Some(owner) = &policy.source_owner {
        policy.check_source(owner)?;
    }
    Ok(policy)
}
