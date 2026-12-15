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

    fn token(&self, bucket: &str, source: &SourceOwner, reference: &SecretRef) -> Result<Token> {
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

    #[cfg(test)]
    pub(crate) fn fixture(
        fetch: impl Fn(ResolveServiceSecretRequest) -> Result<ResolvedServiceSecret>
        + Send
        + Sync
        + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            cache: Mutex::default(),
            fetch: Box::new(fetch),
            verify: Box::new(|_, _| Ok(())),
        })
    }
}

#[derive(Clone)]
pub(super) struct Credential {
    pub reference: SecretRef,
    pub scope: Option<(Arc<EmbeddingSecrets>, String, SourceOwner)>,
}
impl Credential {
    pub fn resolve(&self) -> Result<Token> {
        let (client, bucket, source) = self.scope.as_ref().ok_or_else(denied)?;
        client.token(bucket, source, &self.reference)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    fn value(s: &str) -> ResolvedServiceSecret {
        ResolvedServiceSecret {
            value: Zeroizing::new(s.as_bytes().to_vec()),
        }
    }
    #[test]
    fn revocation_and_invalid_payloads_fail_closed() -> Result<()> {
        for malformed in [
            r#"{"api_key":"secret","extra":1}"#,
            r#"{"api_key":""}"#,
            r#"{"api_key":"secret","api_key":"secret"}"#,
            "secret",
        ] {
            let err = parse(value(malformed)).unwrap_err().to_string();
            assert!(err.contains("CredentialError") && !err.contains("secret"));
        }
        let count = Arc::new(AtomicUsize::new(0));
        let calls = count.clone();
        let client = EmbeddingSecrets::fixture(move |req| {
            assert_eq!(req.service, Service::AutoRag);
            if calls.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(value(r#"{"api_key":"secret"}"#))
            } else {
                Err(Error::backend_message("secret"))
            }
        });
        let source = SourceOwner {
            account_id: "team-a".into(),
            dataset: 1,
            revision: 1,
            owner_generation: 1,
        };
        let reference = SecretRef {
            secret_arn: "arn:gamja:secretsmanager:us-east-1:team-a:secret:embed".into(),
            role_arn: "arn:gamja:iam::team-a:role/embed".into(),
        };
        for _ in 0..2 {
            assert_eq!(
                client.token("bucket", &source, &reference)?.as_str(),
                "secret"
            );
        }
        assert_eq!(count.load(Ordering::Relaxed), 1);
        let mut other = reference.clone();
        other.role_arn.push('b');
        assert!(client.token("bucket", &source, &other).is_err());
        client.cache.lock().get_mut(&reference).unwrap().0 -= TTL;
        let err = client
            .token("bucket", &source, &reference)
            .unwrap_err()
            .to_string();
        assert!(err.contains("CredentialError") && !err.contains("secret"));
        assert_eq!(count.load(Ordering::Relaxed), 3);
        Ok(())
    }
}
