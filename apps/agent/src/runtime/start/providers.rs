use model::{Error, Result};

pub(super) fn load_auto_rag_providers()
-> Result<std::collections::BTreeMap<String, contracts::auto_rag::EmbedEndpointConfig>> {
    let Some(path) = std::env::var_os(model::env::AGENT_AUTO_RAG_PROVIDERS_FILE) else {
        return Ok(std::collections::BTreeMap::new());
    };
    let raw = model::fs::read_bounded(
        std::path::Path::new(&path),
        contracts::validation::MAX_CONFIG_BYTES,
    )?;
    let providers: std::collections::BTreeMap<String, contracts::auto_rag::EmbedEndpointConfig> =
        serde_json::from_slice(&raw)
            .map_err(|_| Error::InvalidArgument("invalid agent Auto-RAG providers file".into()))?;
    for (id, endpoint) in &providers {
        contracts::validation::validate_identifier(
            id,
            contracts::auto_rag::MAX_AUTO_RAG_PROVIDER_ID_BYTES,
            "invalid Auto-RAG provider ID in agent configuration",
        )?;
        endpoint.validate()?;
    }
    Ok(providers)
}
