#![forbid(unsafe_code)]

use super::{
    CODEC_VERSION, ENDIAN, MAX_BUCKET_BYTES, MAX_MODEL_OR_TYPE_BYTES, MAX_TABLE_OR_INDEX_BYTES,
    read_usize_u32,
};
use crate::{
    auto_rag::{
        AutoRagPolicy, EmbedEndpointConfig, MAX_AUTO_RAG_FILTER_RULES, MAX_AUTO_RAG_ID_BYTES,
        MAX_AUTO_RAG_PROVIDER_ID_BYTES, PolicyBinding, PolicyOwner,
    },
    validation::MAX_OBJECT_KEY_BYTES,
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Magic, checked_u32_len, seal_versioned_frame,
        verify_blake3_frame,
    },
};

/// Sealed frame magic for [`AutoRagPolicy`] records under `\x82rag_policy/`.
pub const AUTO_RAG_POLICY_MAGIC: &[u8; 8] = &Magic::AutoRagPolicy.as_8();
const OWNED_POLICY: u16 = 3;
const POLICY_CODEC_V2: u16 = 2;

fn write_embed_config(writer: &mut BinaryWriter, cfg: &EmbedEndpointConfig) -> Result<()> {
    writer.write_str_u16(
        &cfg.endpoint_url,
        MAX_OBJECT_KEY_BYTES,
        "embed_endpoint_url",
        ENDIAN,
    )?;
    writer.write_str_u16(&cfg.model, MAX_MODEL_OR_TYPE_BYTES, "embed_model", ENDIAN)?;
    writer.write_opt_str_u16(
        cfg.api_key.as_ref().map(crate::SecretString::expose_secret),
        MAX_OBJECT_KEY_BYTES,
        "embed_api_key",
        ENDIAN,
    )?;
    let dims = checked_u32_len(cfg.dimensions, "embed_dimensions")?;
    writer.write_u32(dims, ENDIAN);
    writer.write_bool(cfg.allow_local_loopback);
    Ok(())
}

fn read_embed_config(reader: &mut BinaryReader<'_>) -> Result<EmbedEndpointConfig> {
    let endpoint_url = reader
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "embed_endpoint_url", ENDIAN)?
        .to_owned();
    let model = reader
        .read_str_u16(MAX_MODEL_OR_TYPE_BYTES, "embed_model", ENDIAN)?
        .to_owned();
    let api_key = reader
        .read_opt_str_u16(MAX_OBJECT_KEY_BYTES, "embed_api_key", ENDIAN)?
        .map(crate::SecretString::from);
    let dimensions = read_usize_u32(reader, "embed_dimensions")?;
    let allow_local_loopback = reader.read_bool()?;
    Ok(EmbedEndpointConfig {
        endpoint_url,
        model,
        api_key,
        dimensions,
        allow_local_loopback,
    })
}

/// Encode [`AutoRagPolicy`] into a compact BLAKE3-sealed binary frame.
pub fn encode_policy(policy: &AutoRagPolicy) -> Result<Vec<u8>> {
    let version = if policy.binding.is_some() {
        OWNED_POLICY
    } else {
        POLICY_CODEC_V2
    };
    seal_versioned_frame(AUTO_RAG_POLICY_MAGIC, version, ENDIAN, 256, |w| {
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
        match &policy.dense_embed {
            None => w.write_u8(0),
            Some(cfg) => {
                w.write_u8(1);
                write_embed_config(w, cfg)?;
            }
        }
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
        if let Some(binding) = &policy.binding {
            binding.validate()?;
            w.write_bool(matches!(binding.owner, PolicyOwner::Staged(_)));
            w.write_opt_str_u16(
                match &binding.owner {
                    PolicyOwner::Staged(name) | PolicyOwner::User(name) => Some(name.as_str()),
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
    if version != CODEC_VERSION && version != POLICY_CODEC_V2 && version != OWNED_POLICY {
        return Err(Error::Corruption(
            format!("corrupt auto_rag policy: unsupported version {version}").into(),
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
    let dense_embed = match r.read_u8()? {
        0 => None,
        1 => Some(read_embed_config(&mut r)?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt auto_rag policy: invalid dense_embed tag {other}").into(),
            ));
        }
    };
    let max_object_bytes = r.read_u64(ENDIAN)?;
    let enabled = r.read_bool()?;
    let created_at_ms = r.read_u64(ENDIAN)?;
    let updated_at_ms = r.read_u64(ENDIAN)?;
    let (provider_id, include_prefixes, include_suffixes) = if version >= POLICY_CODEC_V2 {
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
        (provider_id, include_prefixes, include_suffixes)
    } else {
        (None, Vec::new(), Vec::new())
    };
    let binding = if version == OWNED_POLICY {
        let staged = r.read_bool()?;
        let owner = match (
            staged,
            r.read_opt_str_u16(PolicyBinding::MAX_OWNER_BYTES, "owner", ENDIAN)?,
        ) {
            (true, Some(name)) => PolicyOwner::Staged(name.into()),
            (false, Some(name)) => PolicyOwner::User(name.into()),
            (false, None) => PolicyOwner::Operator,
            (true, None) => return Err(Error::corruption("missing staged owner")),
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
    Ok(AutoRagPolicy {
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
        dense_embed,
        provider_id,
        include_prefixes,
        include_suffixes,
        max_object_bytes,
        enabled,
        created_at_ms,
        updated_at_ms,
    })
}
