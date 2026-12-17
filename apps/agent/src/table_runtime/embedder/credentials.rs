//! Resolve credentials per batch. No long-lived HTTP client retains a bearer token.
use super::*;
use contracts::auto_rag::{SecretRef, SourceOwner};
use parking_lot::Mutex;
use std::{collections::HashMap, time::Instant};
use transport::id_vault_rpc::{ResolveServiceSecretRequest, ResolvedServiceSecret, Service};

const TTL: Duration = Duration::from_secs(300);
const CAPACITY: usize = 256;
type Token = Arc<Zeroizing<String>>;
type Fetch = dyn Fn(ResolveServiceSecretRequest) -> Result<ResolvedServiceSecret> + Send + Sync;
type Verify = dyn Fn(&str, &SourceOwner) -> Result<()> + Send + Sync;

pub(crate) struct EmbeddingSecrets {
    cache: Mutex<HashMap<SecretRef, (Instant, Token)>>,
    fetch: Box<Fetch>,
    verify: Box<Verify>,
}

fn denied() -> Error {
    Error::backend_message("CredentialError")
}

fn parse(value: ResolvedServiceSecret) -> Result<Token> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Payload {
        #[serde(rename = "api_key", deserialize_with = "read_key")]
        key: Zeroizing<String>,
    }
    fn read_key<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> std::result::Result<Zeroizing<String>, D::Error> {
        String::deserialize(d).map(Zeroizing::new)
    }
    let p: Payload = serde_json::from_slice(&value.value).map_err(|_| denied())?;
    if p.key.is_empty() || p.key.len() > 4096 || !p.key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(denied());
    }
    Ok(Arc::new(p.key))
}

impl EmbeddingSecrets {
    pub(crate) fn new(
        client: gateway_kit::http::IdVaultStsClient,
        handle: tokio::runtime::Handle,
        verify: impl Fn(&str, &SourceOwner) -> Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self {
            cache: Mutex::default(),
            verify: Box::new(verify),
            fetch: Box::new(move |request| {
                let resolve = || handle.block_on(client.resolve_service_secret(&request));
                match tokio::runtime::Handle::try_current() {
                    Err(_) => resolve(),
                    Ok(rt) if rt.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                        tokio::task::block_in_place(resolve)
                    }
                    Ok(_) => Err(denied()),
                }
            }),
        }
    }

    pub(super) fn token(
        &self,
        bucket: &str,
        source: &SourceOwner,
        reference: &SecretRef,
    ) -> Result<Token> {
        reference
            .verify_owner(&source.account_id)
            .map_err(|_| denied())?;
        (self.verify)(bucket, source).map_err(|_| denied())?;
        {
            let mut cache = self.cache.lock();
            cache.retain(|_, (start, _)| start.elapsed() < TTL);
            if let Some((_, token)) = cache.get(reference) {
                return Ok(token.clone());
            }
        }
        let start = Instant::now();
        let value = (self.fetch)(ResolveServiceSecretRequest {
            account_id: source.account_id.clone(),
            secret_arn: reference.secret_arn.clone(),
            role_arn: reference.role_arn.clone(),
            service: Service::AutoRag,
        })
        .map_err(|_| denied())?;
        let token = parse(value)?;
        (self.verify)(bucket, source).map_err(|_| denied())?;
        let mut cache = self.cache.lock();
        if start.elapsed() >= TTL {
            return Err(denied());
        }
        if cache.len() < CAPACITY {
            cache.insert(reference.clone(), (start, token.clone()));
        }
        Ok(token)
    }

}

