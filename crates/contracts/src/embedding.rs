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
        /// Required on creation. Only converted keyless endpoints lack a reference.
        credentials: Option<SecretRef>,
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
            EmbeddingProviderKind::OpenAiCompatible { credentials, .. } => credentials.as_ref(),
            _ => None,
        }
    }

    pub fn validate(&self, account: &str) -> Result<()> {
        // Only previously keyless endpoints may be migrated without credentials.
        if matches!(
            self.kind,
            EmbeddingProviderKind::OpenAiCompatible {
                credentials: None,
                ..
            }
        ) {
            return Err(Error::Unauthorized);
        }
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
            if let Some(reference) = credentials {
                reference.verify_owner(account)?;
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_iam_and_validation_are_account_bound() {
        use crate::iam_actions::{self, rag};
        assert_eq!(
            crate::authz::Arn::rag_provider("us-east-1", "team-a", "offline").to_gamja_arn(),
            "arn:gamja:rag:us-east-1:team-a:provider/offline"
        );
        for action in [rag::CREATE, rag::GET, rag::LIST, rag::DELETE] {
            assert!(iam_actions::is_valid_action_pattern(action));
            assert_eq!(
                iam_actions::is_read_only_action(action),
                matches!(action, rag::GET | rag::LIST)
            );
        }
        assert!(iam_actions::is_valid_action_pattern("rag:*Provider"));
        assert!(
            EmbeddingProviderSpec::deterministic("../bad", 384, 0)
                .validate("team-a")
                .is_err()
        );
        let spec = EmbeddingProviderSpec {
            kind: EmbeddingProviderKind::OpenAiCompatible {
                endpoint_url: "https://example.com/embed".into(),
                model: "text".into(),
                credentials: Some(SecretRef {
                    role_arn: "arn:gamja:iam::team-a:role/embed".into(),
                    secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:embedding".into(),
                }),
            },
            ..EmbeddingProviderSpec::deterministic("remote", 4, 0)
        };
        assert!(spec.validate("team-a").is_ok());
        assert!(spec.validate("team-b").is_err());
        let mut value = serde_json::to_value(&spec).unwrap();
        value["kind"]["OpenAiCompatible"]["credentials"] = serde_json::Value::Null;
        let keyless = serde_json::from_value::<EmbeddingProviderSpec>(value.clone()).unwrap();
        assert!(keyless.validate("team-a").is_err());
        value["kind"]["OpenAiCompatible"]["api_key"] = "inline".into();
        assert!(serde_json::from_value::<EmbeddingProviderSpec>(value).is_err());
    }
}
