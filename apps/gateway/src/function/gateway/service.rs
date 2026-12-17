use async_trait::async_trait;
use contracts::{
    ObjectService,
    events::{NoopTraceEventPublisher, TraceEventPublisher},
};
use function::{
    FunctionError, FunctionResult, FunctionService,
    ports::{AsyncInvocationQueue, InternalCallResponse},
    runtime::{
        HttpInternalPlatformBridge, InternalGatewayEndpoint, InternalGatewayTransport, RoleAssumer,
        SandboxWorkerSpec, V8FunctionRuntime,
    },
    store::{ObjectCodeBundleStore, PlatformFunctionMetadataStore},
};
use gateway_kit::http::{ClusterHttpClient, ClusterHttpClientConfig, ClusterTlsSlot};
use model::{DatasetId, Error, Result};
use std::{sync::Arc, time::Duration};
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest};

use crate::function::FunctionGatewayConfig;

pub type GatewayService =
    FunctionService<PlatformFunctionMetadataStore, ObjectCodeBundleStore, V8FunctionRuntime>;

/// Optional runtime extensions attached when constructing [`GatewayService`].
pub struct GatewayServiceExtras {
    pub cluster_tls: Option<ClusterTlsSlot>,
    pub event_publisher: Arc<dyn TraceEventPublisher>,
}

pub fn build_service(
    config: &FunctionGatewayConfig,
    metadata: PlatformFunctionMetadataStore,
    objects: Arc<dyn ObjectService>,
    assumer: Arc<dyn RoleAssumer>,
    worker: SandboxWorkerSpec,
    async_queue: Arc<dyn AsyncInvocationQueue>,
    cluster_tls: Option<ClusterTlsSlot>,
) -> Result<Arc<GatewayService>> {
    build_service_with_events(
        config,
        metadata,
        objects,
        assumer,
        worker,
        async_queue,
        GatewayServiceExtras {
            cluster_tls,
            event_publisher: Arc::new(NoopTraceEventPublisher),
        },
    )
}

pub fn build_service_with_events(
    config: &FunctionGatewayConfig,
    metadata: PlatformFunctionMetadataStore,
    objects: Arc<dyn ObjectService>,
    assumer: Arc<dyn RoleAssumer>,
    worker: SandboxWorkerSpec,
    async_queue: Arc<dyn AsyncInvocationQueue>,
    extras: GatewayServiceExtras,
) -> Result<Arc<GatewayService>> {
    let GatewayServiceExtras {
        cluster_tls,
        event_publisher,
    } = extras;
    let policy = config.runtime_policy();
    let bundles = ObjectCodeBundleStore::new(objects, DatasetId::SYSTEM, policy.code_cache_bytes);
    let endpoints = &config.internal_gateways;
    // gw-s3 keeps its in-cluster HTTP listener until #647; gw-sqs/gw-table serve cluster mTLS.
    let s3: Arc<dyn InternalGatewayTransport> =
        Arc::new(HttpClient::new(HttpClientConfig::default())?);
    let cluster_client = ClusterHttpClient::new(
        cluster_tls,
        ClusterHttpClientConfig {
            request_timeout: Duration::from_secs(config.request_timeout_seconds),
            max_response_bytes: config.max_payload_bytes,
            ..ClusterHttpClientConfig::default()
        },
    );
    endpoints.validate(Some(cluster_client.is_mtls()))?;
    let cluster: Arc<dyn InternalGatewayTransport> =
        Arc::new(ClusterGatewayTransport(cluster_client));
    let mtls_endpoint = |url: &Option<String>| {
        url.as_ref()
            .map(|url| InternalGatewayEndpoint::new(url.clone(), Arc::clone(&cluster)))
    };
    let bridge = HttpInternalPlatformBridge::new(
        config.region.clone(),
        endpoints
            .s3_endpoint
            .clone()
            .map(|url| InternalGatewayEndpoint::new(url, s3)),
        mtls_endpoint(&endpoints.sqs_endpoint),
        mtls_endpoint(&endpoints.table_endpoint),
        config.max_payload_bytes,
    )
    .map_err(startup_error)?;
    let runtime = V8FunctionRuntime::with_egress_policy(
        config.region.clone(),
        policy.clone(),
        assumer,
        Arc::new(bridge),
        worker,
        config.egress.policy(),
    )
    .map_err(startup_error)?;
    let service = FunctionService::new(
        &config.region,
        policy,
        metadata,
        bundles,
        runtime,
        async_queue,
    )?
    .with_invocation_record_ttl_secs(config.runtime.invocation_record_ttl_secs)
    .with_event_publisher(event_publisher);
    Ok(Arc::new(service))
}

/// `gw-sqs` / `gw-table` internal calls over the shared cluster mTLS HTTP/2 peer client.
struct ClusterGatewayTransport(ClusterHttpClient);

#[async_trait]
impl InternalGatewayTransport for ClusterGatewayTransport {
    async fn send(&self, req: HttpRequest) -> FunctionResult<InternalCallResponse> {
        let response =
            self.0.send_signed(req).await.map_err(|e| {
                FunctionError::Service(format!("internal gateway request failed: {e}"))
            })?;
        Ok(InternalCallResponse {
            status: response.status,
            headers: response.headers,
            body: response.body,
        })
    }
}

pub(super) fn startup_error(error: FunctionError) -> Error {
    Error::backend(error)
}

pub(super) fn spawn_cleanup(
    service: std::sync::Arc<GatewayService>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while !*stop.borrow() {
            if let Err(error) = service.reconcile_pending_cleanups().await {
                model::log::warn(
                    "gamja-gw-function",
                    "background code cleanup failed",
                    &[model::log::Field::str("error", error.detail())],
                );
            }
            tokio::select! {
                biased;
                _ = stop.changed() => break,
                () = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            }
        }
    })
}
