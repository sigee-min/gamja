#![forbid(unsafe_code)]

use super::{ENDIAN, MAX_BUCKET_BYTES, MAX_TABLE_OR_INDEX_BYTES, read_usize_u32};
use crate::{
    auto_rag::{
        AutoRagPolicy, MAX_AUTO_RAG_FILTER_RULES, MAX_AUTO_RAG_ID_BYTES,
        MAX_AUTO_RAG_PROVIDER_ID_BYTES, PolicyBinding, PolicyOwner, SourceOwner,
    },
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{
    Error, Result,
    binary::{BinaryReader, Magic, checked_u32_len, seal_versioned_frame, verify_blake3_frame},
};

/// Sealed frame magic for [`AutoRagPolicy`] records under `\x82rag_policy/`.
pub const AUTO_RAG_POLICY_MAGIC: &[u8; 8] = &Magic::AutoRagPolicy.as_8();
const PROVIDER_POLICY: u16 = 5;

/// Encode [`AutoRagPolicy`] into a compact BLAKE3-sealed binary frame.
pub fn encode_policy(policy: &AutoRagPolicy) -> Result<Vec<u8>> {
    if let Some(owner) = &policy.source_owner {
        policy.check_source(owner)?;
    }
    seal_versioned_frame(AUTO_RAG_POLICY_MAGIC, PROVIDER_POLICY, ENDIAN, 256, |w| {
        w.write_str_u16(
            &policy.policy_id,
            MAX_AUTO_RAG_ID_BYTES,
            "policy_id",
            ENDIAN,
        )?;
        w.write_str_u16(
            &policy.source_bucket,
            MAX_BUCKET_BYTES,
            "source_bucket",
            ENDIAN,
        )?;
        w.write_str_u16(
            &policy.prefix_filter,
            MAX_OBJECT_KEY_BYTES,
            "prefix_filter",
            ENDIAN,
        )?;
        w.write_str_u16(
            &policy.target_table,
            MAX_TABLE_OR_INDEX_BYTES,
            "target_table",
            ENDIAN,
        )?;
        w.write_opt_str_u16(
            policy.vector_index_name.as_deref(),
            MAX_TABLE_OR_INDEX_BYTES,
            "vector_index_name",
            ENDIAN,
        )?;
        w.write_opt_str_u16(
            policy.sparse_index_name.as_deref(),
            MAX_TABLE_OR_INDEX_BYTES,
            "sparse_index_name",
            ENDIAN,
        )?;
        w.write_u32(
            checked_u32_len(policy.chunk_tokens, "chunk_tokens")?,
            ENDIAN,
        );
        w.write_u32(
            checked_u32_len(policy.chunk_overlap, "chunk_overlap")?,
            ENDIAN,
        );
        w.write_bool(policy.sparse_bm25);
        w.write_u32(
            checked_u32_len(policy.provider_dims.unwrap_or_default(), "provider_dims")?,
            ENDIAN,
        );
        w.write_u64(policy.max_object_bytes, ENDIAN);
        w.write_bool(policy.enabled);
        w.write_u64(policy.created_at_ms, ENDIAN);
        w.write_u64(policy.updated_at_ms, ENDIAN);
        w.write_opt_str_u16(
            policy.provider_id.as_deref(),
            MAX_AUTO_RAG_PROVIDER_ID_BYTES,
            "provider_id",
            ENDIAN,
        )?;
        w.write_len_u32(
            policy.include_prefixes.len(),
            MAX_AUTO_RAG_FILTER_RULES,
            "include_prefixes",
            ENDIAN,
        )?;
        for pfx in &policy.include_prefixes {
            w.write_str_u16(pfx, MAX_OBJECT_KEY_BYTES, "include_prefix", ENDIAN)?;
        }
        w.write_len_u32(
            policy.include_suffixes.len(),
            MAX_AUTO_RAG_FILTER_RULES,
            "include_suffixes",
            ENDIAN,
        )?;
        for sfx in &policy.include_suffixes {
            w.write_str_u16(sfx, MAX_OBJECT_KEY_BYTES, "include_suffix", ENDIAN)?;
        }
        w.write_bool(policy.source_owner.is_some());
        if let Some(owner) = &policy.source_owner {
            w.write_str_u16(&owner.account_id, 63, "account_id", ENDIAN)?;
            w.write_u64(owner.dataset, ENDIAN);
            w.write_u64(owner.revision, ENDIAN);
            w.write_u64(owner.owner_generation, ENDIAN);
        }
        w.write_bool(policy.binding.is_some());
        if let Some(binding) = &policy.binding {
            binding.validate()?;
            w.write_bool(false); // Reserved v5 owner flag.
            w.write_opt_str_u16(
                match &binding.owner {
                    PolicyOwner::User(name) => Some(name.as_str()),
                    PolicyOwner::Operator => None,
                },
                PolicyBinding::MAX_OWNER_BYTES,
                "owner",
                ENDIAN,
            )?;
            w.write_str_u16(
                &binding.incarnation.to_string(),
                crate::ULID_STR_LEN,
                "incarnation",
                ENDIAN,
            )?;
            w.write_u64(binding.revision, ENDIAN);
        }
        Ok(())
    })
}

/// Decode a BLAKE3-sealed binary [`AutoRagPolicy`] frame. Rejects legacy JSON fail-closed.
pub fn decode_policy(bytes: &[u8]) -> Result<AutoRagPolicy> {
    let payload = verify_blake3_frame(bytes, AUTO_RAG_POLICY_MAGIC, 2)?;
    let mut r = BinaryReader::new(payload, "auto_rag policy");
    let version = r.read_u16(ENDIAN)?;
    if version != PROVIDER_POLICY {
        return Err(Error::Corruption(
            format!("corrupt auto_rag policy: unsupported version {version}, expected provider policy v{PROVIDER_POLICY}").into(),
        ));
    }
    let policy_id = r
        .read_str_u16(MAX_AUTO_RAG_ID_BYTES, "policy_id", ENDIAN)?
        .to_owned();
    let source_bucket = r
        .read_str_u16(MAX_BUCKET_BYTES, "source_bucket", ENDIAN)?
        .to_owned();
    let prefix_filter = r
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "prefix_filter", ENDIAN)?
        .to_owned();
    let target_table = r
        .read_str_u16(MAX_TABLE_OR_INDEX_BYTES, "target_table", ENDIAN)?
        .to_owned();
    let vector_index_name = r
        .read_opt_str_u16(MAX_TABLE_OR_INDEX_BYTES, "vector_index_name", ENDIAN)?
        .map(str::to_owned);
    let sparse_index_name = r
        .read_opt_str_u16(MAX_TABLE_OR_INDEX_BYTES, "sparse_index_name", ENDIAN)?
        .map(str::to_owned);
    let chunk_tokens = read_usize_u32(&mut r, "chunk_tokens")?;
    let chunk_overlap = read_usize_u32(&mut r, "chunk_overlap")?;
    let sparse_bm25 = r.read_bool()?;
    let dims = read_usize_u32(&mut r, "provider_dims")?;
    let max_object_bytes = r.read_u64(ENDIAN)?;
    let enabled = r.read_bool()?;
    let created_at_ms = r.read_u64(ENDIAN)?;
    let updated_at_ms = r.read_u64(ENDIAN)?;
    let provider_id = r
        .read_opt_str_u16(MAX_AUTO_RAG_PROVIDER_ID_BYTES, "provider_id", ENDIAN)?
        .map(str::to_owned);
    let pfx_len = r.read_len_u32(MAX_AUTO_RAG_FILTER_RULES, "include_prefixes", ENDIAN)?;
    let mut include_prefixes = Vec::with_capacity(pfx_len);
    for _ in 0..pfx_len {
        include_prefixes.push(
            r.read_str_u16(MAX_OBJECT_KEY_BYTES, "include_prefix", ENDIAN)?
                .to_owned(),
        );
    }
    let sfx_len = r.read_len_u32(MAX_AUTO_RAG_FILTER_RULES, "include_suffixes", ENDIAN)?;
    let mut include_suffixes = Vec::with_capacity(sfx_len);
    for _ in 0..sfx_len {
        include_suffixes.push(
            r.read_str_u16(MAX_OBJECT_KEY_BYTES, "include_suffix", ENDIAN)?
                .to_owned(),
        );
    }
    let source_owner = if r.read_bool()? {
        Some(SourceOwner {
            account_id: r.read_str_u16(63, "account_id", ENDIAN)?.into(),
            dataset: r.read_u64(ENDIAN)?,
            revision: r.read_u64(ENDIAN)?,
            owner_generation: r.read_u64(ENDIAN)?,
        })
    } else {
        None
    };
    let binding = if r.read_bool()? {
        if r.read_bool()? {
            return Err(Error::corruption("unsupported staged Auto-RAG owner"));
        }
        let owner = match r.read_opt_str_u16(PolicyBinding::MAX_OWNER_BYTES, "owner", ENDIAN)? {
            Some(name) => PolicyOwner::User(name.into()),
            None => PolicyOwner::Operator,
        };
        let incarnation = crate::Ulid::parse_strict(r.read_str_u16(
            crate::ULID_STR_LEN,
            "incarnation",
            ENDIAN,
        )?)
        .map_err(|_| Error::corruption("invalid Auto-RAG incarnation"))?;
        let b = PolicyBinding {
            owner,
            incarnation,
            revision: r.read_u64(ENDIAN)?,
        };
        b.validate()?;
        Some(b)
    } else {
        None
    };
    r.finish()?;
    let policy = AutoRagPolicy {
        source_owner,
        binding,
        policy_id,
        source_bucket,
        prefix_filter,
        target_table,
        vector_index_name,
        sparse_index_name,
        chunk_tokens,
        chunk_overlap,
        sparse_bm25,
        provider_dims: (dims != 0).then_some(dims),
        provider_id,
        include_prefixes,
        include_suffixes,
        max_object_bytes,
        enabled,
        created_at_ms,
        updated_at_ms,
    };
    if let Some(owner) = &policy.source_owner {
        policy.check_source(owner)?;
    }
    Ok(policy)
}
