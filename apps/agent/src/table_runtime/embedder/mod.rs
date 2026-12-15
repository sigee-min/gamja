#![forbid(unsafe_code)]
//! Mode 2 OpenAI-compatible `/v1/embeddings` HTTP/HTTPS client with SSRF guards,
//! custom DNS pinning, HTTP keep-alive connection pooling, and `Zeroizing` credential redaction.

use contracts::{
    auto_rag::validate_embed_url,
    embedding::{EmbeddingProviderKind, EmbeddingProviderSpec},
};

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, sync::Arc, time::Duration};
use table::auto_rag::Embedder;
use transport::http_client::{
    Bytes, HttpClient, HttpClientConfig, HttpClientError, HttpRequest, SsrfSafeResolver, TlsMode,
};
use zeroize::Zeroizing;
mod credentials;
use credentials::Credential;
pub(crate) use credentials::EmbeddingSecrets;

const MAX_EMBED_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_EMBED_TIMEOUT: Duration = Duration::from_secs(15);
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const POOL_MAX_IDLE_PER_HOST: usize = 8;

#[derive(Serialize)]
struct OpenAiEmbedRequest<'a> {
    model: &'a str,
    input: &'a [&'a str],
    dimensions: usize,
}

#[derive(Deserialize)]
struct OpenAiEmbedResponse {
    data: Vec<OpenAiEmbedItem>,
}

#[derive(Deserialize)]
struct OpenAiEmbedItem {
    #[serde(default)]
    index: Option<usize>,
    embedding: Vec<f32>,
}

fn build_http_client(
    resolver: Arc<SsrfSafeResolver>,
    allow_local_loopback: bool,
    timeout: Duration,
) -> Result<HttpClient> {
    HttpClient::new(HttpClientConfig {
        tls: TlsMode::WebPki,
        https_only: !allow_local_loopback,
        connect_timeout: timeout,
        request_timeout: timeout,
        pool_idle_timeout: POOL_IDLE_TIMEOUT,
        pool_max_idle_per_host: POOL_MAX_IDLE_PER_HOST,
        max_response_bytes: MAX_EMBED_RESPONSE_BYTES,
        resolver: Some(resolver),
        ..HttpClientConfig::default()
    })
}

/// SSRF-guarded OpenAI-compatible `/v1/embeddings` client implementing [`Embedder`].
#[derive(Clone)]
pub struct OpenAiCompatible {
    spec: EmbeddingProviderSpec,
    endpoint_url: String,
    model: String,
    credential: Option<Credential>,
    dimensions: usize,
    allow_local_loopback: bool,
    timeout: Duration,
    runtime: tokio::runtime::Handle,
    client: HttpClient,
}

impl OpenAiCompatible {
    pub(super) fn from_spec(
        spec: EmbeddingProviderSpec,
        runtime: tokio::runtime::Handle,
    ) -> Result<Self> {
        let EmbeddingProviderKind::OpenAiCompatible {
            endpoint_url,
            model,
            credentials,
        } = &spec.kind
        else {
            return Err(Error::InvalidArgument("expected OpenAI provider".into()));
        };
        let allow_local_loopback = cfg!(test);
        validate_embed_url(endpoint_url, allow_local_loopback)?;
        let resolver = Arc::new(SsrfSafeResolver::new(allow_local_loopback));
        let client = build_http_client(resolver, allow_local_loopback, DEFAULT_EMBED_TIMEOUT)?;
        Ok(Self {
            endpoint_url: endpoint_url.clone(),
            model: model.clone(),
            credential: credentials.clone().map(|reference| Credential {
                reference,
                scope: None,
            }),
            dimensions: spec.dims,
            allow_local_loopback,
            spec,
            timeout: DEFAULT_EMBED_TIMEOUT,
            runtime,
            client,
        })
    }

    #[cfg(test)]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(50));
        let resolver = Arc::new(SsrfSafeResolver::new(self.allow_local_loopback));
        if let Ok(client) = build_http_client(resolver, self.allow_local_loopback, self.timeout) {
            self.client = client;
        }
        self
    }

    #[cfg(test)]
    fn with_dns_override(mut self, addrs: Vec<std::net::SocketAddr>) -> Result<Self> {
        let resolver = Arc::new(SsrfSafeResolver::with_static_addrs(
            self.allow_local_loopback,
            addrs,
        ));
        self.client = build_http_client(resolver, self.allow_local_loopback, self.timeout)?;
        Ok(self)
    }

    pub(crate) fn with_credentials(
        mut self,
        client: Arc<EmbeddingSecrets>,
        bucket: &str,
        source: contracts::auto_rag::SourceOwner,
    ) -> Self {
        if let Some(credential) = &mut self.credential {
            credential.scope = Some((client, bucket.into(), source));
        }
        self
    }

    fn post_json(&self, body: Vec<u8>) -> Result<Bytes> {
        let mut req = HttpRequest::post(&self.endpoint_url)
            .header("Content-Type", "application/json")
            .map_err(|e| Error::Backend(e.to_string().into()))?
            .header("Accept", "application/json")
            .map_err(|e| Error::Backend(e.to_string().into()))?
            .body(Bytes::from(body))
            .timeout(self.timeout)
            .max_response_bytes(MAX_EMBED_RESPONSE_BYTES);
        if let Some(credential) = &self.credential {
            let token = credential.resolve()?;
            req = req
                .bearer_auth(token.as_str())
                .map_err(|_| Error::backend_message("CredentialError"))?;
        }

        let resp = self
            .client
            .send_on(&self.runtime, req)
            .map_err(|err| match err {
                // Embedding is a side-effect-free read, so a timeout is a plain
                // retryable backend failure rather than transport's ambiguous
                // `OutcomeUnknown` write outcome.
                HttpClientError::Timeout => Error::backend_message("embed request timed out"),
                // The size limit carries no caller text, so transport's mapping is exact.
                HttpClientError::BodyTooLarge(_) => Error::from(err),
                _ => Error::backend_message("embed request failed"),
            })?;

        if !resp.status.is_success() {
            return Err(Error::Backend(
                format!("embed endpoint returned HTTP {}", resp.status.as_u16()).into(),
            ));
        }
        Ok(resp.body)
    }
}

impl fmt::Debug for OpenAiCompatible {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenAiCompatible")
            .field("endpoint_url", &self.endpoint_url)
            .field("model", &self.model)
            .field(
                "credential",
                &self.credential.as_ref().map(|_| "[REDACTED]"),
            )
            .field("dimensions", &self.dimensions)
            .field("allow_local_loopback", &self.allow_local_loopback)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Embedder for OpenAiCompatible {
    fn spec(&self) -> &EmbeddingProviderSpec {
        &self.spec
    }
    fn embed(&self, texts: &[&str]) -> Result<Vec<Vec<f32>>> {
        if texts
            .iter()
            .any(|s| table::auto_rag::approx_token_count(s) > self.spec.max_input_tokens)
        {
            return Err(Error::InvalidArgument(
                "embedding input exceeds provider token limit".into(),
            ));
        }
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        validate_embed_url(&self.endpoint_url, self.allow_local_loopback)?;
        let req_bytes = serde_json::to_vec(&OpenAiEmbedRequest {
            model: &self.model,
            input: texts,
            dimensions: self.dimensions,
        })
        .map_err(Error::backend)?;

        let resp_bytes = self.post_json(req_bytes)?;
        let decoded: OpenAiEmbedResponse = serde_json::from_slice(&resp_bytes)
            .map_err(|_| Error::backend_message("invalid embed JSON"))?;
        if decoded.data.len() != texts.len() {
            return Err(Error::backend_message(
                "embedding server returned mismatched vector count",
            ));
        }

        let mut ordered: Vec<Option<Vec<f32>>> = vec![None; texts.len()];
        for (pos, item) in decoded.data.into_iter().enumerate() {
            let slot = item.index.unwrap_or(pos);
            if slot >= texts.len() || ordered[slot].is_some() {
                return Err(Error::InvalidArgument(
                    "embedding response returned invalid or duplicate index".into(),
                ));
            }
            if item.embedding.len() != self.dimensions
                || item.embedding.iter().any(|v| !v.is_finite())
            {
                return Err(Error::InvalidArgument(
                    "embedding vector dimension or finiteness mismatch".into(),
                ));
            }
            ordered[slot] = Some(item.embedding);
        }

        ordered
            .into_iter()
            .map(|opt| {
                opt.ok_or(Error::InvalidArgument(
                    "embedding response missing expected index".into(),
                ))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod runtime_hygiene_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn injected_handle_does_not_starve_multithread_tokio_workers() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let srv = std::thread::spawn(move || {
            for _ in 0..8 {
                let (mut st, _) = listener.accept().unwrap();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let _ = st.read(&mut buf);
                    let body = r#"{"data":[{"index":0,"embedding":[1.0,2.0]}]}"#;
                    let _ = write!(
                        st,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });

        let mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let emb = OpenAiCompatible::from_spec(
            tests::ecfg(format!("http://{addr}/v1/embeddings"), None, 2),
            mt.handle().clone(),
        )?;
        mt.block_on(async {
            let mut set = tokio::task::JoinSet::new();
            for i in 0..8usize {
                let emb = emb.clone();
                set.spawn(async move {
                    let out = emb.embed(&["hi"])?;
                    assert_eq!(out, vec![vec![1.0, 2.0]]);
                    Ok::<_, Error>(i + 1)
                });
            }
            let mut out = Vec::new();
            while let Some(res) = set.join_next().await {
                out.push(res.unwrap().unwrap());
            }
            out.sort_unstable();
            assert_eq!(out, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        });
        srv.join().unwrap();
        Ok(())
    }
}
