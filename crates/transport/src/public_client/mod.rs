//! Caller-principal public API client. Signing is injected by auth to keep the
//! transport layer independent of the authentication implementation.

pub mod credentials;
mod errors;
pub mod profile;

pub use contracts::public_api::ServiceId;
pub use errors::{AwsErrorCode, PublicApiError, TransportFailure};

use crate::http_client::{
    HttpClient, HttpClientConfig, HttpRequest, HttpResponse, TlsMode, method_is_idempotent,
    parse_http_url,
};
use bytes::Bytes;
use contracts::{headers::amz, public_api::STS_PATH};
use credentials::{CredentialProvider, Credentials};
use http::{HeaderValue, Request, header::HOST};
use model::time::{Clock, SystemClock};
use std::sync::Arc;

/// Narrow dependency-inverted port; auth provides the canonical SigV4 implementation.
pub trait RequestSigner: Send + Sync {
    fn sign(
        &self,
        request: &mut Request<Bytes>,
        credentials: &Credentials,
        region: &str,
        service: &str,
        now_secs: u64,
    ) -> Result<(), PublicApiError>;
}

pub struct PublicClient {
    endpoint: String,
    authority: HeaderValue,
    region: String,
    provider: Arc<dyn CredentialProvider>,
    signer: Arc<dyn RequestSigner>,
    client: HttpClient,
    clock: Arc<dyn Clock>,
}

/// Validate and normalize the origin accepted by the public client and STS provider.
pub fn endpoint_origin(endpoint: &str) -> Result<String, PublicApiError> {
    let parsed = parse_http_url(endpoint)
        .map_err(|_| PublicApiError::InvalidRequest("invalid edge endpoint"))?;
    if !parsed.is_https
        && !parsed
            .host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    {
        return Err(PublicApiError::InvalidRequest(
            "edge endpoint requires HTTPS outside loopback",
        ));
    }
    if parsed.path_and_query != "/" {
        return Err(PublicApiError::InvalidRequest(
            "edge endpoint must be an origin",
        ));
    }
    Ok(parsed.origin)
}

/// Build the canonical [`HttpClient`] for a public Gamja origin.
///
/// Uses Mozilla WebPKI roots by default. When `ca_file` is provided, reads and
/// validates the PEM CA bundle up front and adds it on top of WebPKI roots
/// strictly for `endpoint`'s HTTPS origin (host and port). Unreadable, empty, or
/// invalid CA files fail immediately before any request is attempted.
pub fn public_http_client(
    endpoint: &str,
    ca_file: Option<&std::path::Path>,
) -> model::Result<HttpClient> {
    let origin = endpoint_origin(endpoint)
        .map_err(|err| model::Error::InvalidArgument(err.to_string().into()))?;
    let tls = match ca_file {
        Some(path) => {
            if path.as_os_str().is_empty() {
                return Err(model::Error::InvalidArgument(
                    "CA file path must not be empty".into(),
                ));
            }
            let pem = model::fs::read_bounded(path, contracts::validation::MAX_PEM_BYTES)?;
            let config = pki::client_tls_webpki_with_extra_ca(&pem)?;
            let parsed = parse_http_url(&origin)?;
            if parsed.is_https {
                TlsMode::WebPkiWithOriginCa {
                    origin,
                    tls: config,
                }
            } else {
                TlsMode::WebPki
            }
        }
        None => TlsMode::WebPki,
    };
    HttpClient::new(HttpClientConfig {
        tls,
        ..HttpClientConfig::default()
    })
}

impl PublicClient {
    pub fn new(
        endpoint: &str,
        region: impl Into<String>,
        provider: Arc<dyn CredentialProvider>,
        signer: Arc<dyn RequestSigner>,
        client: HttpClient,
    ) -> Result<Self, PublicApiError> {
        let endpoint = endpoint_origin(endpoint)?;
        let parsed = parse_http_url(&endpoint)
            .map_err(|_| PublicApiError::InvalidRequest("invalid edge endpoint"))?;
        let authority = HeaderValue::from_str(&parsed.authority)
            .map_err(|_| PublicApiError::InvalidRequest("invalid edge host"))?;
        let region = region.into();
        if region.is_empty() {
            return Err(PublicApiError::InvalidRequest("region is required"));
        }
        Ok(Self {
            endpoint,
            authority,
            region,
            provider,
            signer,
            client,
            clock: Arc::new(SystemClock),
        })
    }

    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub fn origin(&self) -> &str {
        &self.endpoint
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    /// Send an origin-form request through the configured edge origin. The
    /// service scope and optional target must agree. No redirects are followed.
    /// Only HTTP-idempotent methods receive up to three attempts; every attempt
    /// resolves credentials and signs anew.
    pub async fn call(
        &self,
        service: ServiceId,
        request: Request<Bytes>,
    ) -> Result<HttpResponse, PublicApiError> {
        self.send(service, request, false).await
    }

    /// Install the same intent before signing each attempt, including retries.
    pub async fn stack_resource(
        &self,
        context: &contracts::stack_rpc::mutation::MutationContext,
        mut request: Request<Bytes>,
    ) -> Result<HttpResponse, PublicApiError> {
        use contracts::headers::STACK_MUTATION;
        let invalid = PublicApiError::InvalidRequest("invalid stack mutation");
        if request.headers().contains_key(STACK_MUTATION) {
            return Err(invalid);
        }
        let mut value = context
            .encode(request.body())
            .ok()
            .and_then(|v| HeaderValue::from_str(&v).ok())
            .ok_or(invalid)?;
        value.set_sensitive(true);
        request.headers_mut().insert(STACK_MUTATION, value);
        self.call(context.service(), request).await
    }

    /// Registry replies include typed StackError frames on non-success statuses.
    pub async fn stack_call(&self, body: Bytes) -> Result<HttpResponse, PublicApiError> {
        let nonce = contracts::request_id::Ulid::try_new().map_err(|_| PublicApiError::Signing)?;
        let request = Request::post(format!("{}/{nonce}", contracts::public_api::STACK_PATH))
            .header(http::header::CONTENT_TYPE, "application/octet-stream")
            .body(body)
            .map_err(|_| PublicApiError::InvalidRequest("invalid stack request"))?;
        self.send(ServiceId::Stack, request, true).await
    }

    /// Keep the typed merge conflict response for the branch client.
    pub async fn branch_call(&self, body: Bytes) -> Result<HttpResponse, PublicApiError> {
        let nonce = contracts::request_id::Ulid::try_new().map_err(|_| PublicApiError::Signing)?;
        let request = Request::post(format!("{}/{nonce}", contracts::public_api::BRANCH_PATH))
            .header(http::header::CONTENT_TYPE, "application/json")
            .body(body)
            .map_err(|_| PublicApiError::InvalidRequest("invalid branch request"))?;
        let response = self.send(ServiceId::Branch, request, true).await?;
        if response.status.is_success() || response.status == http::StatusCode::CONFLICT {
            Ok(response)
        } else {
            Err(PublicApiError::from_response(ServiceId::Branch, &response))
        }
    }

    async fn send(
        &self,
        service: ServiceId,
        request: Request<Bytes>,
        preserve_status: bool,
    ) -> Result<HttpResponse, PublicApiError> {
        let path = request
            .uri()
            .path_and_query()
            .map(http::uri::PathAndQuery::as_str)
            .filter(|path| path.starts_with('/'))
            .ok_or(PublicApiError::InvalidRequest(
                "origin-form path is required",
            ))?;
        if request.uri().scheme().is_some() || request.uri().authority().is_some() {
            return Err(PublicApiError::InvalidRequest(
                "absolute request URI is not allowed",
            ));
        }
        if service == ServiceId::Sts && request.uri().path() != STS_PATH {
            return Err(PublicApiError::InvalidRequest("invalid STS path"));
        }
        let mut targets = request.headers().get_all(amz::TARGET).iter();
        if let Some(target) = targets.next()
            && (targets.next().is_some()
                || target.to_str().ok().and_then(ServiceId::from_amz_target) != Some(service))
        {
            return Err(PublicApiError::InvalidRequest(
                "target and service disagree",
            ));
        }
        let mut hosts = request.headers().get_all(HOST).iter();
        if let Some(host) = hosts.next()
            && (hosts.next().is_some() || host != self.authority)
        {
            return Err(PublicApiError::InvalidRequest(
                "Host does not match the edge origin",
            ));
        }
        let max_attempts = if method_is_idempotent(request.method()) {
            3
        } else {
            1
        };
        let mut backoff = model::ExponentialBackoff::from_millis(100, 1_000);
        let url = format!("{}{path}", self.endpoint);
        for attempt in 1..=max_attempts {
            let credentials = self
                .provider
                .credentials()
                .await
                .map_err(|error| PublicApiError::Credentials(Box::new(error)))?;
            let now = self.clock.now_secs();
            credentials
                .validate(now)
                .map_err(|error| PublicApiError::Credentials(Box::new(error)))?;
            let mut signed = Request::new(request.body().clone());
            *signed.method_mut() = request.method().clone();
            *signed.uri_mut() = request.uri().clone();
            *signed.headers_mut() = request.headers().clone();
            signed.headers_mut().insert(HOST, self.authority.clone());
            self.signer.sign(
                &mut signed,
                &credentials,
                &self.region,
                service.sigv4_name(),
                now,
            )?;
            model::log::debug(
                "public-client",
                "sending signed public API request",
                &[
                    model::log::Field::str("service", service.sigv4_name()),
                    model::log::Field::display("method", signed.method()),
                    model::log::Field::usize("attempt", attempt),
                ],
            );
            let (parts, body) = signed.into_parts();
            let mut outgoing = HttpRequest::new(parts.method, &url).body(body);
            outgoing.headers = parts.headers;
            let error = match self.client.send(outgoing).await {
                Ok(response) if preserve_status || response.status.is_success() => {
                    return Ok(response);
                }
                Ok(response) => PublicApiError::from_response(service, &response),
                Err(error) => PublicApiError::from_transport(&error),
            };
            model::log::warn(
                "public-client",
                "public API request failed",
                &[
                    model::log::Field::str("service", service.sigv4_name()),
                    model::log::Field::usize("attempt", attempt),
                    model::log::Field::bool("retryable", error.retryable()),
                    model::log::Field::display("error", &error),
                ],
            );
            if attempt == max_attempts || !error.retryable() {
                return Err(error);
            }
            let delay =
                model::jitter::JitterSchedule::new_default(backoff.next_delay()).next_interval();
            tokio::time::sleep(delay).await;
        }
        Err(PublicApiError::InvalidRequest("no request attempts"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::HttpClientConfig;
    use credentials::{CredentialError, CredentialProvider};
    use http::{Method, Response, StatusCode};
    use http_body_util::Full;
    use hyper::{body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::{
        convert::Infallible,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct Provider;
    #[async_trait::async_trait]
    impl CredentialProvider for Provider {
        async fn credentials(&self) -> Result<Credentials, CredentialError> {
            Ok(Credentials {
                access_key_id: "AKIDEXAMPLE".to_owned(),
                secret_access_key: contracts::SecretString::new("test-key"),
                session_token: Some(contracts::SecretString::new("test-token")),
                expires_at: None,
            })
        }
    }

    struct CountingSigner(AtomicUsize);
    impl RequestSigner for CountingSigner {
        fn sign(
            &self,
            request: &mut Request<Bytes>,
            _: &Credentials,
            region: &str,
            service: &str,
            _: u64,
        ) -> Result<(), PublicApiError> {
            assert_eq!(region, "us-east-1");
            assert_eq!(service, ServiceId::DynamoDb.sigv4_name());
            assert!(request.headers().contains_key(HOST));
            if let Some(header) = request.headers().get(contracts::headers::STACK_MUTATION) {
                assert!(header.is_sensitive());
                assert!(!format!("{:?}", request.headers()).contains(header.to_str().unwrap()));
            }
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[tokio::test]
    async fn idempotent_retries_and_typed_errors() {
        let log_capture = model::log::LogCapture::new(model::log::LogLevel::Debug);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(AtomicUsize::new(0));
        let server_calls = calls.clone();
        let server = tokio::spawn(async move {
            let (socket, _) = streaming::net::accept_resilient(&listener).await;
            let service = service_fn(move |request: Request<Incoming>| {
                let call = server_calls.fetch_add(1, Ordering::SeqCst);
                if call >= 5 {
                    let header = request.headers()[contracts::headers::STACK_MUTATION]
                        .to_str()
                        .unwrap();
                    let c = contracts::stack_rpc::mutation::MutationContext::decode(header, b"")
                        .unwrap();
                    assert_eq!(c.lease.token, "private-attempt");
                    assert_eq!(c.operation_id, "ab".repeat(32));
                }
                async move {
                    let (status, body) = match call {
                        0 => (StatusCode::BAD_GATEWAY, ""),
                        1 => (
                            StatusCode::BAD_REQUEST,
                            r#"{"__type":"aws#ThrottlingException","message":"test-token"}"#,
                        ),
                        2 | 6 => (StatusCode::OK, "{}"),
                        5 => (StatusCode::BAD_GATEWAY, ""),
                        3 => (StatusCode::SERVICE_UNAVAILABLE, ""),
                        _ => (
                            StatusCode::CONFLICT,
                            r#"{"__type":"ConflictException","message":"test-key"}"#,
                        ),
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from_static(body.as_bytes())))
                            .unwrap(),
                    )
                }
            });
            let _ = crate::http_server::hardened_http1_builder()
                .keep_alive(true)
                .serve_connection(TokioIo::new(socket), service)
                .await;
        });
        let signer = Arc::new(CountingSigner(AtomicUsize::new(0)));
        let client = PublicClient::new(
            &endpoint,
            "us-east-1",
            Arc::new(Provider),
            signer.clone(),
            HttpClient::new(HttpClientConfig::default()).unwrap(),
        )
        .unwrap();
        let request = |method| {
            Request::builder()
                .method(method)
                .uri("/")
                .header(
                    amz::TARGET,
                    ServiceId::DynamoDb.amz_target("ListTables").unwrap(),
                )
                .body(Bytes::new())
                .unwrap()
        };
        let result = client
            .call(ServiceId::DynamoDb, request(Method::GET))
            .await
            .unwrap();
        assert_eq!(result.status, StatusCode::OK);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(signer.0.load(Ordering::SeqCst), 3);
        let err = client
            .call(ServiceId::DynamoDb, request(Method::POST))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            PublicApiError::Response {
                status: StatusCode::SERVICE_UNAVAILABLE,
                ..
            }
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        let err = client
            .call(ServiceId::DynamoDb, request(Method::GET))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            PublicApiError::Response {
                status: StatusCode::CONFLICT,
                code: AwsErrorCode::ConflictException
            }
        );
        assert!(!format!("{err:?} {err}").contains("test-key"));
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        assert!(matches!(
            client.call(ServiceId::Sqs, request(Method::GET)).await,
            Err(PublicApiError::InvalidRequest(_))
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        use contracts::stack_rpc::{
            Lease, StackTarget,
            mutation::{Action, Kind, MutationContext},
        };
        let c = MutationContext {
            target: StackTarget::new("root", "app", "main"),
            lease: Lease {
                holder: "worker".into(),
                token: "private-attempt".into(),
                expires_at_ms: u64::MAX,
            },
            name: "orders".into(),
            logical: "orders".into(),
            action: Action::Recover,
            kind: Kind::Table,
            expected_revision: None,
            operation_id: "ab".repeat(32),
            dependencies: Default::default(),
            payload: [7; 32],
        };
        let mut read = request(Method::GET);
        read.headers_mut().insert(
            amz::TARGET,
            ServiceId::DynamoDb
                .amz_target("DescribeTable")
                .unwrap()
                .parse()
                .unwrap(),
        );
        assert_eq!(
            client.stack_resource(&c, read).await.unwrap().status,
            StatusCode::OK
        );
        assert_eq!(calls.load(Ordering::SeqCst), 7);
        assert_eq!(signer.0.load(Ordering::SeqCst), 7);
        let logs = log_capture.snapshot();
        assert!(!logs.contains("private-attempt"));
        assert!(!logs.contains(&c.encode(b"").unwrap()));
        assert!(logs.contains("sending signed public API request"), "{logs}");
        assert!(logs.contains("public API request failed"), "{logs}");
        assert!(!logs.contains("test-key"), "secret key leaked in logs");
        assert!(!logs.contains("test-token"), "session token leaked in logs");
        drop(client);
        server.abort();
        let _ = server.await;
    }

    #[test]
    fn error_codes_and_origin_boundaries() {
        assert_eq!(
            AwsErrorCode::from_wire("com.amazonaws.kms#ResourceNotFoundException"),
            AwsErrorCode::ResourceNotFoundException
        );
        assert_eq!(
            AwsErrorCode::from_wire("ConflictException:detail"),
            AwsErrorCode::ConflictException
        );
        assert!(AwsErrorCode::from_wire("Unknown test-token").eq(&AwsErrorCode::Unknown));
        assert!(endpoint_origin("http://example.com").is_err());
        assert!(endpoint_origin("https://example.com/other").is_err());
        assert!(endpoint_origin("https://example.com/?query=1").is_err());
        assert!(endpoint_origin("http://127.0.0.1:1234").is_ok());
    }
}
