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
struct PolicyWire<'a>(
    Cow<'a, str>,
    Cow<'a, str>,
    Cow<'a, str>,
    Cow<'a, str>,
    Option<Cow<'a, str>>,
    Option<Cow<'a, str>>,
    #[serde(with = "crate::binary_serde::usize_u32")] usize,
    #[serde(with = "crate::binary_serde::usize_u32")] usize,
    bool,
    #[serde(with = "crate::binary_serde::usize_u32")] usize,
    u64,
    bool,
    u64,
    u64,
    Option<Cow<'a, str>>,
    Cow<'a, [String]>,
    Cow<'a, [String]>,
    Option<Cow<'a, SourceOwner>>,
    bool,
    bool,
    Option<Cow<'a, str>>,
    Cow<'a, str>,
    u64,
);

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
    let wire = PolicyWire(
        Cow::Borrowed(&p.policy_id),
        Cow::Borrowed(&p.source_bucket),
        Cow::Borrowed(&p.prefix_filter),
        Cow::Borrowed(&p.target_table),
        p.vector_index_name.as_deref().map(Cow::Borrowed),
        p.sparse_index_name.as_deref().map(Cow::Borrowed),
        p.chunk_tokens,
        p.chunk_overlap,
        p.sparse_bm25,
        p.provider_dims.unwrap_or_default(),
        p.max_object_bytes,
        p.enabled,
        p.created_at_ms,
        p.updated_at_ms,
        p.provider_id.as_deref().map(Cow::Borrowed),
        Cow::Borrowed(&p.include_prefixes),
        Cow::Borrowed(&p.include_suffixes),
        p.source_owner.as_ref().map(Cow::Borrowed),
        true,
        false,
        owner,
        Cow::Owned(binding.incarnation.to_string()),
        binding.revision,
    );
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
    if !w.18 {
        return Err(Error::corruption("missing Auto-RAG policy binding"));
    }
    if w.19 {
        return Err(Error::corruption("unsupported staged Auto-RAG owner"));
    }
    check_lens(
        true,
        &[
            (
                w.20.as_deref().map_or(0, str::len),
                PolicyBinding::MAX_OWNER_BYTES,
                "owner",
            ),
            (w.21.len(), crate::ULID_STR_LEN, "incarnation"),
        ],
    )?;
    let binding = PolicyBinding {
        owner: match w.20 {
            Some(name) => PolicyOwner::User(name.into_owned()),
            None => PolicyOwner::Operator,
        },
        incarnation: crate::Ulid::parse_strict(&w.21)
            .map_err(|_| Error::corruption("invalid Auto-RAG incarnation"))?,
        revision: w.22,
    };
    binding
        .validate()
        .map_err(|_| Error::corruption("invalid Auto-RAG policy binding"))?;
    let policy = AutoRagPolicy {
        source_owner: w.17.map(Cow::into_owned),
        binding: Some(binding),
        policy_id: w.0.into_owned(),
        source_bucket: w.1.into_owned(),
        prefix_filter: w.2.into_owned(),
        target_table: w.3.into_owned(),
        vector_index_name: w.4.map(Cow::into_owned),
        sparse_index_name: w.5.map(Cow::into_owned),
        chunk_tokens: w.6,
        chunk_overlap: w.7,
        sparse_bm25: w.8,
        provider_dims: (w.9 != 0).then_some(w.9),
        provider_id: w.14.map(Cow::into_owned),
        include_prefixes: w.15.into_owned(),
        include_suffixes: w.16.into_owned(),
        max_object_bytes: w.10,
        enabled: w.11,
        created_at_ms: w.12,
        updated_at_ms: w.13,
    };
    check_policy_bounds(&policy, true)?;
    if let Some(owner) = &policy.source_owner {
        policy.check_source(owner)?;
    }
    Ok(policy)
}
