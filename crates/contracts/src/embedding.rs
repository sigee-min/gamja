//! Account-scoped, immutable Auto-RAG embedding providers.
use crate::{
    auto_rag::{MAX_AUTO_RAG_PROVIDER_ID_BYTES, SecretRef, validate_embed_url},
    table::MAX_VECTOR_DIMENSION,
    validation::{non_empty_text, validate_identifier},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeterministicVersion {
    V1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum EmbeddingProviderKind {
    OpenAiCompatible {
        endpoint_url: String,
        model: String,
        credentials: SecretRef,
    },
    Deterministic {
        version: DeterministicVersion,
        seed: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbeddingProviderSpec {
    pub provider_id: String,
    pub kind: EmbeddingProviderKind,
    pub dims: usize,
    pub max_input_tokens: usize,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub row_etag: String,
}

pub fn validate_provider_id(id: &str) -> Result<()> {
    validate_identifier(
        id,
        MAX_AUTO_RAG_PROVIDER_ID_BYTES,
        "invalid embedding provider ID",
    )
}

impl EmbeddingProviderSpec {
    pub fn deterministic(id: &str, dims: usize, seed: u64) -> Self {
        Self {
            provider_id: id.into(),
            kind: EmbeddingProviderKind::Deterministic {
                version: DeterministicVersion::V1,
                seed,
            },
            dims,
            max_input_tokens: 8192,
            created_at_ms: 0,
            row_etag: String::new(),
        }
    }

    pub fn credentials(&self) -> Option<&SecretRef> {
        match &self.kind {
            EmbeddingProviderKind::OpenAiCompatible { credentials, .. } => Some(credentials),
            _ => None,
        }
    }

    pub fn validate(&self, account: &str) -> Result<()> {
        self.validate_endpoint(account, false)
    }

    pub fn validate_endpoint(&self, account: &str, allow_loopback: bool) -> Result<()> {
        crate::authz::validate_namespace(account)?;
        validate_provider_id(&self.provider_id)?;
        if !(1..=MAX_VECTOR_DIMENSION as usize).contains(&self.dims) || self.max_input_tokens == 0 {
            return Err(Error::InvalidArgument(
                "invalid embedding provider limits".into(),
            ));
        }
        if let EmbeddingProviderKind::OpenAiCompatible {
            endpoint_url,
            model,
            credentials,
        } = &self.kind
        {
            validate_embed_url(endpoint_url, allow_loopback)?;
            non_empty_text(model, 256, "invalid embed model name")?;
            credentials.verify_owner(account)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ProviderRequest {
    CreateEmbeddingProvider(EmbeddingProviderSpec),
    GetEmbeddingProvider { provider_id: String },
    ListEmbeddingProviders,
    DeleteEmbeddingProvider { provider_id: String },
}

