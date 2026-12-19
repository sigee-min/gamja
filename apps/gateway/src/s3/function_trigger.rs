//! HTTP adapter for [`s3::notification::FunctionEventDispatcher`] targeting `gw-function`
//! exclusively for `PutBucketNotificationConfiguration` destination validation (`DryRun`).
//!
//! Runtime S3 -> Function event delivery is owned by `gamja-agent`'s durable commit-time
//! outbox dispatcher (`\x82s3evt/`).

use async_trait::async_trait;
use auth::{
    Authority,
    authz::{ServiceInvocationClaims, sign_service_invocation_headers},
};
use bytes::Bytes;
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    header::{CONTENT_TYPE, HOST},
};
use model::{Error, Result, encoding::uri_encode, time::now_secs};
use s3::notification::FunctionEventDispatcher;
use std::{sync::Arc, time::Duration};
use transport::http_client::{HttpRequest, ParsedUrl, parse_http_url};

const S3_SERVICE_PRINCIPAL: &str = "s3.amazonaws.com";
const X_AMZ_INVOCATION_TYPE: &str = "x-amz-invocation-type";
const DEFAULT_VALIDATE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

struct ValidateClient {
    endpoint: ParsedUrl,
    client: ClusterHttpClient,
    authority: Arc<Authority>,
    validate_timeout: Duration,
}

/// Validation-only HTTP adapter calling `gw-function` with `X-Amz-Invocation-Type: DryRun`
/// signed as service principal `s3.amazonaws.com` on `PutBucketNotificationConfiguration`.
#[derive(Clone)]
pub struct HttpFunctionEventDispatcher {
    inner: Arc<ValidateClient>,
}

impl HttpFunctionEventDispatcher {
    pub fn new(
        endpoint_url: &str,
        authority: Arc<Authority>,
        tls: Option<ClusterTlsSlot>,
    ) -> Result<Self> {
        let trimmed = endpoint_url.trim().trim_end_matches('/');
        let endpoint = parse_http_url(trimmed).map_err(|e| {
            Error::InvalidArgument(format!("invalid function_endpoint: {e}").into())
        })?;
        let client = ClusterHttpClient::new(tls, ClusterHttpClientConfig::default());
        let probe: http::Uri = format!("{}/", endpoint.origin)
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid function_endpoint".into()))?;
        client.check_endpoint(&probe)?;
        Ok(Self {
            inner: Arc::new(ValidateClient {
                endpoint,
                client,
                authority,
                validate_timeout: DEFAULT_VALIDATE_TIMEOUT,
            }),
        })
    }
}

#[async_trait]
impl FunctionEventDispatcher for HttpFunctionEventDispatcher {
    async fn validate_s3_trigger(
        &self,
        function_arn: &str,
        source_bucket_arn: &str,
        source_namespace: &str,
    ) -> Result<()> {
        const INVOCATION_TYPE: &str = "DryRun";
        let encoded_arn = uri_encode(function_arn.as_bytes());
        let path = format!("/2015-03-31/functions/{encoded_arn}/invocations");
        let url = format!("{}{}", self.inner.endpoint.origin, path);
        let body = Bytes::from_static(b"{}");
        let claims = ServiceInvocationClaims {
            service_principal: S3_SERVICE_PRINCIPAL.to_owned(),
            source_arn: source_bucket_arn.to_owned(),
            source_account: source_namespace.to_owned(),
        };
        let signed = sign_service_invocation_headers(
            &self.inner.authority,
            "POST",
            &path,
            INVOCATION_TYPE,
            &claims,
            &body,
            now_secs(),
        )?;
        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_str(&self.inner.endpoint.authority).map_err(Error::backend)?,
        );
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static(X_AMZ_INVOCATION_TYPE),
            HeaderValue::from_static(INVOCATION_TYPE),
        );
        for (name, val) in signed {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_str(&val).map_err(Error::backend)?,
            );
        }
        let req = HttpRequest {
            method: Method::POST,
            url,
            headers,
            body,
            timeout: Some(self.inner.validate_timeout),
            max_response_bytes: Some(MAX_RESPONSE_BYTES),
        };
        let resp = self
            .inner
            .client
            .send_signed(req)
            .await
            .map_err(|err| match err {
                Error::ResourceExhausted(_) | Error::InvalidArgument(_) => err,
                _ => Error::outcome_unknown("gw-function validation unavailable"),
            })?;
        match resp.status {
            s if s.is_success() => Ok(()),
            StatusCode::TOO_MANY_REQUESTS => Err(Error::resource_exhausted(
                "gw-function validation throttled",
            )),
            s if s.is_server_error() => {
                Err(Error::outcome_unknown("gw-function validation unavailable"))
            }
            _ => Err(Error::invalid_input(
                "notification",
                "destination validation failed",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::ErrorKind;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    async fn serve_once(
        status: Option<StatusCode>,
        body: &'static str,
    ) -> Result<(
        String,
        Arc<AtomicUsize>,
        tokio::sync::oneshot::Receiver<String>,
        tokio::task::JoinHandle<()>,
    )> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_task = Arc::clone(&hits);
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let mut tx = Some(tx);
            loop {
                let (mut sock, _) = streaming::net::accept_resilient(&listener).await;
                hits_task.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                if let Ok(n) = sock.read(&mut buf).await
                    && let Some(tx) = tx.take()
                {
                    let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
                }
                if let Some(code) = status {
                    let resp = format!(
                        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        code.as_u16(),
                        code.canonical_reason().unwrap_or("Error"),
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.shutdown().await;
                } else {
                    std::future::pending::<()>().await;
                }
            }
        });
        Ok((format!("http://{addr}"), hits, rx, task))
    }

    async fn dispatcher_for(url: &str, timeout: Duration) -> Result<HttpFunctionEventDispatcher> {
        let table = Arc::new(contracts_test_support::MemTable::new());
        let client = contracts::table::PlatformTableClient::from_unified(table);
        let mut cfg = auth::Config::new("http://127.0.0.1:8087")?;
        cfg.network.allow_insecure_loopback = true;
        let authority = auth::Authority::new(client, cfg).await?;
        let mut dispatcher = HttpFunctionEventDispatcher::new(url, authority, None)?;
        dispatcher.inner = Arc::new(ValidateClient {
            endpoint: dispatcher.inner.endpoint.clone(),
            client: dispatcher.inner.client.clone(),
            authority: Arc::clone(&dispatcher.inner.authority),
            validate_timeout: timeout,
        });
        Ok(dispatcher)
    }

    #[tokio::test]
    async fn dry_run_classifies_http_outcomes_without_retries_or_body_disclosure() -> Result<()> {
        let cases = [
            (Some(StatusCode::NO_CONTENT), "", None),
            (
                Some(StatusCode::FORBIDDEN),
                "SECRET-DENIED-BODY",
                Some(ErrorKind::InvalidArgument),
            ),
            (
                Some(StatusCode::BAD_REQUEST),
                "SECRET-BAD-REQUEST-BODY",
                Some(ErrorKind::InvalidArgument),
            ),
            (
                Some(StatusCode::TOO_MANY_REQUESTS),
                "SECRET-THROTTLED-BODY",
                Some(ErrorKind::ResourceExhausted),
            ),
            (
                Some(StatusCode::SERVICE_UNAVAILABLE),
                "SECRET-UNAVAILABLE-BODY",
                Some(ErrorKind::OutcomeUnknown),
            ),
            (
                Some(StatusCode::INTERNAL_SERVER_ERROR),
                "SECRET-INTERNAL-BODY",
                Some(ErrorKind::OutcomeUnknown),
            ),
            (None, "", Some(ErrorKind::OutcomeUnknown)),
        ];

        for (status, body, expected) in cases {
            let (url, hits, rx, task) = serve_once(status, body).await?;
            let dispatcher = dispatcher_for(&url, Duration::from_millis(80)).await?;
            let got = dispatcher
                .validate_s3_trigger(
                    "arn:gamja:function:us-east-1:team-a:function:thumb",
                    "arn:gamja:s3:::my-bucket",
                    "team-a",
                )
                .await;
            let raw = rx.await.map_err(Error::backend)?.to_ascii_lowercase();
            assert_eq!(hits.load(Ordering::SeqCst), 1, "status={status:?}");
            assert!(raw.starts_with("post /2015-03-31/functions/"));
            assert!(raw.contains("x-amz-invocation-type: dryrun\r\n"));
            assert!(raw.contains("x-gamja-service-principal: s3.amazonaws.com\r\n"));
            assert!(raw.contains("x-gamja-source-arn: arn:gamja:s3:::my-bucket\r\n"));
            assert!(raw.contains("x-gamja-source-account: team-a\r\n"));
            assert!(raw.ends_with("\r\n\r\n{}"));
            match (got, expected) {
                (Ok(()), None) => {}
                (Err(err), Some(kind)) => {
                    assert_eq!(err.kind(), kind, "status={status:?}");
                    if !body.is_empty() {
                        assert!(
                            !err.to_string().contains(body),
                            "leaked body for {status:?}"
                        );
                    }
                }
                (other, want) => panic!("status={status:?}: got {other:?}, want {want:?}"),
            }
            task.abort();
        }
        Ok(())
    }
}
