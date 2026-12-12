//! Streaming HTTP `S3CodeFetcher` adapter targeting `gw-s3` (`internal_gateways.s3_endpoint`).

use crate::gateway::BODY_PERMIT_BYTES;
use async_trait::async_trait;
use auth::{
    authz::AuthzStore,
    sigv4::{SigV4Credentials, sha256_hex, sign_v4},
};
use bytes::Bytes;
use contracts::{SecretString, headers::amz};
use function::{
    FunctionError, FunctionResult, ports::S3CodeFetcher, runtime::parse_internal_endpoint,
};
use gateway_kit::sigv4::VerifiedSigV4Session;
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, StatusCode,
    header::{AUTHORIZATION, HOST},
};
use model::{Error, Result, encoding::uri_encode};
use parking_lot::Mutex;
use std::{sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use transport::http_client::{
    HttpClient, HttpClientConfig, HttpClientError, HttpRequest, ParsedUrl,
};

/// Shared `gw-s3` HTTP client factory bound to `internal_gateways.s3_endpoint` and the gateway's
/// shared in-flight body memory budget.
#[derive(Clone)]
pub(crate) struct S3CodeClient {
    region: String,
    endpoint: Option<ParsedUrl>,
    client: HttpClient,
    timeout: Duration,
    body_budget: Arc<Semaphore>,
}

impl S3CodeClient {
    pub(crate) fn new(
        region: String,
        s3_endpoint: Option<&str>,
        timeout: Duration,
        body_budget: Arc<Semaphore>,
    ) -> Result<Self> {
        let endpoint = s3_endpoint
            .map(|url| {
                parse_internal_endpoint(url)
                    .map_err(|e| Error::InvalidArgument(e.detail().to_owned().into()))
            })
            .transpose()?;
        let client = HttpClient::new(HttpClientConfig::default())?;
        Ok(Self {
            region,
            endpoint,
            client,
            timeout,
            body_budget,
        })
    }

    /// Bind a per-request fetcher signed with the verified caller's SigV4 credentials.
    pub(crate) fn for_session(
        &self,
        session: &VerifiedSigV4Session,
    ) -> Option<Arc<dyn S3CodeFetcher>> {
        let endpoint = self.endpoint.clone()?;
        Some(Arc::new(GatewayS3CodeFetcher {
            region: self.region.clone(),
            endpoint,
            client: self.client.clone(),
            timeout: self.timeout,
            body_budget: Arc::clone(&self.body_budget),
            authz_store: session.authz_store(),
            caller_namespace: session.namespace().to_owned(),
            access_key: session.access_key.clone(),
            secret_key: session.session.credential.secret_key.clone(),
            session_token: session.session.credential.session_token.clone(),
            held_permit: Mutex::new(None),
        }))
    }
}

struct GatewayS3CodeFetcher {
    region: String,
    endpoint: ParsedUrl,
    client: HttpClient,
    timeout: Duration,
    body_budget: Arc<Semaphore>,
    authz_store: Arc<AuthzStore>,
    caller_namespace: String,
    access_key: String,
    secret_key: SecretString,
    session_token: Option<String>,
    /// Retained until this per-request fetcher drops after the downloaded bundle is persisted or
    /// discarded, keeping buffered bundle bytes accounted for in the shared gateway body budget.
    held_permit: Mutex<Option<OwnedSemaphorePermit>>,
}

#[async_trait]
impl S3CodeFetcher for GatewayS3CodeFetcher {
    async fn fetch_zip(
        &self,
        namespace: &str,
        bucket: &str,
        key: &str,
        max_bytes: usize,
    ) -> FunctionResult<Bytes> {
        self.verify_bucket_namespace(namespace, bucket).await?;
        let reserved_permits = permits_for_bytes(max_bytes);
        let mut permit = Arc::clone(&self.body_budget)
            .try_acquire_many_owned(reserved_permits)
            .map_err(|_| {
                FunctionError::TooManyRequests("Gateway in-flight body budget exhausted".into())
            })?;

        let path = encode_s3_path(bucket, key);
        let url = format!("{}{}", self.endpoint.origin, path);
        let headers = self.signed_get_headers(&path)?;
        let response = self
            .client
            .send(HttpRequest {
                method: Method::GET,
                url,
                headers,
                body: Bytes::new(),
                timeout: Some(self.timeout),
                max_response_bytes: Some(max_bytes),
            })
            .await
            .map_err(|err| map_http_error(err, max_bytes))?;

        match response.status {
            StatusCode::OK => {
                // Release unused reservation immediately and retain permits for the buffered
                // payload until the request completes and drops this fetcher.
                let actual_permits = permits_for_bytes(response.body.len());
                let retained = if actual_permits == 0 {
                    None
                } else {
                    permit.split(actual_permits as usize)
                };
                *self.held_permit.lock() = retained;
                Ok(response.body)
            }
            StatusCode::NOT_FOUND => Err(FunctionError::invalid(format!(
                "Error occurred while GetObject. S3 Error Code: NoSuchKey. Object s3://{bucket}/{key} was not found"
            ))),
            StatusCode::FORBIDDEN | StatusCode::UNAUTHORIZED => Err(FunctionError::AccessDenied(
                format!("Access denied reading function code from s3://{bucket}/{key}"),
            )),
            status => Err(FunctionError::Service(format!(
                "S3 gateway returned status {} while fetching s3://{bucket}/{key}",
                status.as_u16()
            ))),
        }
    }
}

impl GatewayS3CodeFetcher {
    async fn verify_bucket_namespace(&self, namespace: &str, bucket: &str) -> FunctionResult<()> {
        if namespace != self.caller_namespace {
            return Err(FunctionError::AccessDenied(
                "cross-namespace S3 bucket access is not allowed".into(),
            ));
        }
        let owner_namespace =
            gateway_kit::sigv4::bucket_owner_namespace(Arc::clone(&self.authz_store), bucket)
                .await?;
        if owner_namespace.as_deref() != Some(namespace) {
            return Err(FunctionError::AccessDenied(
                "cross-namespace S3 bucket access is not allowed".into(),
            ));
        }
        Ok(())
    }

    fn signed_get_headers(&self, path: &str) -> FunctionResult<HeaderMap> {
        let date = model::time::format_amz_date(model::time::now_secs());
        let payload_hash = sha256_hex(&[]);
        let mut signed = vec![
            (HOST.as_str(), self.endpoint.authority.as_str()),
            (amz::DATE, date.as_str()),
            (amz::CONTENT_SHA256, payload_hash.as_str()),
        ];
        if let Some(token) = self.session_token.as_deref() {
            signed.push((amz::SECURITY_TOKEN, token));
        }
        let signature = sign_v4(
            SigV4Credentials {
                access_key: &self.access_key,
                secret_key: self.secret_key.expose_secret(),
                region: &self.region,
                service: "s3",
            },
            Method::GET.as_str(),
            path,
            "",
            &signed,
            &date,
            &payload_hash,
        );
        let mut headers = HeaderMap::new();
        for (name, value) in signed
            .into_iter()
            .chain([(AUTHORIZATION.as_str(), signature.as_str())])
        {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_str(value)
                    .map_err(|_| FunctionError::Service("invalid S3 signing header".into()))?,
            );
        }
        Ok(headers)
    }
}

fn permits_for_bytes(bytes: usize) -> u32 {
    bytes.div_ceil(BODY_PERMIT_BYTES) as u32
}

fn encode_s3_path(bucket: &str, key: &str) -> String {
    let mut path = String::with_capacity(bucket.len() + key.len() + 2);
    path.push('/');
    path.push_str(bucket);
    path.push('/');
    for (idx, segment) in key.split('/').enumerate() {
        if idx > 0 {
            path.push('/');
        }
        path.push_str(&uri_encode(segment.as_bytes()));
    }
    path
}

fn map_http_error(err: HttpClientError, max_bytes: usize) -> FunctionError {
    match err {
        HttpClientError::BodyTooLarge(_) => FunctionError::RequestTooLarge(format!(
            "Zipped size must be smaller than {max_bytes} bytes"
        )),
        other => FunctionError::Service(format!("failed to fetch function code from S3: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{table::PlatformTableClient, test_support::MemTable};
    use gateway_kit::http::{Http1ServerConfig, serve_http1};
    use http::Response;
    use http_body_util::Full;
    use tokio::{net::TcpListener, sync::watch};

    #[test]
    fn encodes_s3_key_segments_preserving_slashes() {
        assert_eq!(
            encode_s3_path("my-bucket", "releases/v1/my fn+1.zip"),
            "/my-bucket/releases/v1/my%20fn%2B1.zip"
        );
    }

    #[tokio::test]
    async fn retains_actual_download_permits_until_fetcher_drops() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopping) = watch::channel(false);
        let payload = vec![b'P'; 2 * BODY_PERMIT_BYTES];
        let payload_bytes = Bytes::from(payload);
        let server_payload = payload_bytes.clone();
        let server = tokio::spawn(serve_http1(
            listener,
            Http1ServerConfig {
                max_connections: 4,
                header_timeout: Duration::from_secs(5),
                drain_timeout: Duration::from_secs(5),
            },
            stopping,
            move |_req, _| {
                let body = server_payload.clone();
                async move { Response::new(Full::new(body)) }
            },
        ));

        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let authz_store = Arc::new(AuthzStore::new(tables, Default::default()).unwrap());
        authz_store
            .record_bucket_owner("deploy-bucket", "root", "bkt-unit-1")
            .unwrap();
        let budget = Arc::new(Semaphore::new(16));
        let fetcher = GatewayS3CodeFetcher {
            region: "us-east-1".into(),
            endpoint: parse_internal_endpoint(&format!("http://{addr}")).unwrap(),
            client: HttpClient::new(HttpClientConfig::default()).unwrap(),
            timeout: Duration::from_secs(5),
            body_budget: Arc::clone(&budget),
            authz_store: Arc::clone(&authz_store),
            caller_namespace: "root".into(),
            access_key: "AKIAUNITTEST".into(),
            secret_key: "secret".to_owned().into(),
            session_token: None,
            held_permit: Mutex::new(None),
        };

        // The signing check cannot authorize a later GET after an ownership change.
        let owner =
            gateway_kit::sigv4::bucket_owner_namespace(Arc::clone(&authz_store), "deploy-bucket")
                .await
                .unwrap();
        assert_eq!(owner.as_deref(), Some("root"));
        authz_store
            .record_bucket_owner("deploy-bucket", "other", "bkt-unit-2")
            .unwrap();
        for bucket in ["deploy-bucket", "missing-bucket"] {
            assert!(matches!(
                fetcher
                    .fetch_zip("root", bucket, "fn.zip", BODY_PERMIT_BYTES)
                    .await,
                Err(FunctionError::AccessDenied(_))
            ));
        }
        assert!(matches!(
            fetcher
                .fetch_zip("root", "INVALID", "fn.zip", BODY_PERMIT_BYTES)
                .await,
            Err(FunctionError::InvalidParameterValue(_))
        ));
        assert_eq!(budget.available_permits(), 16);
        authz_store
            .record_bucket_owner("deploy-bucket", "root", "bkt-unit-3")
            .unwrap();

        // Reserve up to 8 permits (512 KiB) during download, shrink to 2 permits (128 KiB) on 200 OK.
        let fetched = fetcher
            .fetch_zip("root", "deploy-bucket", "fn.zip", 8 * BODY_PERMIT_BYTES)
            .await
            .unwrap();
        assert_eq!(fetched.len(), payload_bytes.len());
        assert_eq!(
            budget.available_permits(),
            14,
            "actual downloaded bytes must remain accounted for until fetcher drops"
        );

        drop(fetcher);
        assert_eq!(
            budget.available_permits(),
            16,
            "all permits must be released on drop"
        );

        let _ = stop.send(true);
        server.abort();
    }
}
