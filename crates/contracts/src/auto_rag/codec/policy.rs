#![forbid(unsafe_code)]

use super::{
    CODEC_VERSION, ENDIAN, MAX_BUCKET_BYTES, MAX_MODEL_OR_TYPE_BYTES, MAX_TABLE_OR_INDEX_BYTES,
    read_usize_u32,
};
use crate::{
    auto_rag::{
        AutoRagPolicy, EmbedEndpointConfig, MAX_AUTO_RAG_FILTER_RULES, MAX_AUTO_RAG_ID_BYTES,
        MAX_AUTO_RAG_PROVIDER_ID_BYTES, PolicyBinding, PolicyOwner, SecretRef, SourceOwner,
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
const REFERENCED_POLICY: u16 = 4;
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
    if let Some(reference) = &cfg.credentials {
        writer.write_u8(1);
        writer.write_str_u16(
            &reference.secret_arn,
            MAX_OBJECT_KEY_BYTES,
            "secret_arn",
            ENDIAN,
        )?;
        writer.write_str_u16(
            &reference.role_arn,
            MAX_OBJECT_KEY_BYTES,
            "role_arn",
            ENDIAN,
        )?;
    } else {
        writer.write_u8(0);
    }
    let dims = checked_u32_len(cfg.dimensions, "embed_dimensions")?;
    writer.write_u32(dims, ENDIAN);
    writer.write_bool(cfg.allow_local_loopback);
    Ok(())
}

fn read_embed_config(
    version: u16,
    reader: &mut BinaryReader<'_>,
) -> Result<(EmbedEndpointConfig, bool)> {
    let endpoint_url = reader
        .read_str_u16(MAX_OBJECT_KEY_BYTES, "embed_endpoint_url", ENDIAN)?
        .to_owned();
    let model = reader
        .read_str_u16(MAX_MODEL_OR_TYPE_BYTES, "embed_model", ENDIAN)?
        .to_owned();
    // Inspect the borrowed slice only. No secret is materialized in the policy.
    let credentials = if version == REFERENCED_POLICY && reader.read_bool()? {
        let reference = SecretRef {
            secret_arn: reader
                .read_str_u16(MAX_OBJECT_KEY_BYTES, "secret_arn", ENDIAN)?
                .into(),
            role_arn: reader
                .read_str_u16(MAX_OBJECT_KEY_BYTES, "role_arn", ENDIAN)?
                .into(),
        };
        reference.namespace()?;
        Some(reference)
    } else {
        None
    };
    let inline = version != REFERENCED_POLICY
        && reader
            .read_opt_str_u16(MAX_OBJECT_KEY_BYTES, "legacy credential", ENDIAN)?
            .is_some();
    let dimensions = read_usize_u32(reader, "embed_dimensions")?;
    let allow_local_loopback = reader.read_bool()?;
    Ok((
        EmbedEndpointConfig {
            endpoint_url,
            model,
            credentials,
            dimensions,
            allow_local_loopback,
        },
        inline,
    ))
}

/// Encode [`AutoRagPolicy`] into a compact BLAKE3-sealed binary frame.
pub fn encode_policy(policy: &AutoRagPolicy) -> Result<Vec<u8>> {
    let version = if let Some(owner) = &policy.source_owner {
        policy.check_source(owner)?;
        REFERENCED_POLICY
    } else if policy.credentials().is_some() {
        return Err(Error::Unauthorized);
    } else if policy.binding.is_some() {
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
        if let Some(owner) = &policy.source_owner {
            w.write_str_u16(&owner.account_id, 63, "account_id", ENDIAN)?;
            w.write_u64(owner.dataset, ENDIAN);
            w.write_u64(owner.revision, ENDIAN);
            w.write_u64(owner.owner_generation, ENDIAN);
            w.write_bool(policy.binding.is_some());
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
    let (policy, inline) = parse_policy(bytes)?;
    if inline {
        return Err(Error::corruption("CredentialMigrationRequired"));
    }
    Ok(policy)
}

/// Only the review metadata can leave the authority. The exact frame digest
/// remains private, since it could otherwise serve as a credential verifier.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RecoveryRecord {
    pub policy_id: String,
    pub source_bucket: String,
    pub target_table: String,
    pub prefix_filter: String,
    pub binding: Option<PolicyBinding>,
    pub reason: RecoveryReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RecoveryReason {
    CredentialMigrationRequired,
    SourceBindingRequired,
}

/// Return only safe metadata for unbound policies, including keyless records.
pub fn inspect_policy_credentials(bytes: &[u8]) -> Result<Option<RecoveryRecord>> {
    let (policy, inline) = parse_policy(bytes)?;
    policy.validate()?;
    Ok(policy.source_owner.is_none().then_some(RecoveryRecord {
        policy_id: policy.policy_id,
        source_bucket: policy.source_bucket,
        target_table: policy.target_table,
        prefix_filter: policy.prefix_filter,
        binding: policy.binding,
        reason: if inline {
            RecoveryReason::CredentialMigrationRequired
        } else {
            RecoveryReason::SourceBindingRequired
        },
    }))
}

/// Preserve every field unrelated to the newly approved source, target and credential.
pub fn rebind_policy(
    bytes: &[u8],
    source: SourceOwner,
    reference: Option<SecretRef>,
    binding: Option<PolicyBinding>,
    target: String,
) -> Result<AutoRagPolicy> {
    let (mut policy, inline) = parse_policy(bytes)?;
    if policy.source_owner.is_some()
        || policy.target_table == target
        || inline != reference.is_some()
    {
        return Err(Error::conflict(
            "expected an isolated target and matching migration type",
        ));
    }
    let reserved = super::super::is_bucket_auto_index_policy_id(&policy.policy_id);
    match (&policy.binding, &binding) {
        (Some(old), Some(next)) if old.next_revision()? == *next => {}
        (None, Some(next))
            if !reserved && next.revision == 1 && matches!(next.owner, PolicyOwner::Staged(_)) =>
        {
            next.validate()?
        }
        (None, None) if reserved => {}
        _ => return Err(Error::conflict("policy binding changed")),
    }
    if let Some(reference) = reference {
        reference.verify_owner(&source.account_id)?;
        policy
            .dense_embed
            .as_mut()
            .ok_or(Error::Unauthorized)?
            .credentials = Some(reference);
    }
    policy.target_table = target;
    policy.binding = binding;
    policy.source_owner = Some(source);
    policy.validate()?;
    Ok(policy)
}

fn parse_policy(bytes: &[u8]) -> Result<(AutoRagPolicy, bool)> {
    let payload = verify_blake3_frame(bytes, AUTO_RAG_POLICY_MAGIC, 2)?;
    let mut r = BinaryReader::new(payload, "auto_rag policy");
    let version = r.read_u16(ENDIAN)?;
    if version != CODEC_VERSION
        && version != POLICY_CODEC_V2
        && version != OWNED_POLICY
        && version != REFERENCED_POLICY
    {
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
    let (dense_embed, inline) = match r.read_u8()? {
        0 => (None, false),
        1 => {
            let (cfg, present) = read_embed_config(version, &mut r)?;
            (Some(cfg), present)
        }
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
    let source_owner = if version == REFERENCED_POLICY {
        Some(SourceOwner {
            account_id: r.read_str_u16(63, "account_id", ENDIAN)?.into(),
            dataset: r.read_u64(ENDIAN)?,
            revision: r.read_u64(ENDIAN)?,
            owner_generation: r.read_u64(ENDIAN)?,
        })
    } else {
        None
    };
    let binding = if version == OWNED_POLICY || (source_owner.is_some() && r.read_bool()?) {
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
        dense_embed,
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
    Ok((policy, inline))
}
