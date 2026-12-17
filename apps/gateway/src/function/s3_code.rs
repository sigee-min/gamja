//! Streaming HTTP `S3CodeFetcher` adapter targeting `gw-s3` (`internal_gateways.s3_endpoint`).

use crate::function::gateway::BODY_PERMIT_BYTES;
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
