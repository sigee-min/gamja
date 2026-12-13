use super::{
    credentials::{ExecutionCredentialCache, RoleAssumer},
    protocol::{ExecutionError, Invocation},
    sandbox::{self, SandboxWorkerSpec},
    services::HostServices,
};
use crate::{
    FunctionError, FunctionResult,
    aws::types::LogType,
    ports::{
        FunctionErrorKind, FunctionRuntime, InternalPlatformBridge, InvocationOutcome,
        InvocationRequest, RuntimePolicyConfig,
    },
};
use async_trait::async_trait;
use auth::TemporaryCredentials;
use bytes::Bytes;
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    runtime::Handle,
    sync::{OwnedSemaphorePermit, Semaphore},
};
use transport::http_client::{EgressPolicy, SafeEgressClient};

const CREDENTIAL_CACHE_CAPACITY: usize = 1024;

pub struct V8FunctionRuntime {
    region: String,
    policy: RuntimePolicyConfig,
    permits: Arc<Semaphore>,
    credentials: ExecutionCredentialCache,
    bridge: Arc<dyn InternalPlatformBridge>,
    egress: Option<SafeEgressClient>,
    sandbox_worker: Arc<SandboxWorkerSpec>,
}

pub struct V8ExecutionSlot(OwnedSemaphorePermit);

impl V8FunctionRuntime {
    pub fn new(
        region: String,
        policy: RuntimePolicyConfig,
        assumer: Arc<dyn RoleAssumer>,
        bridge: Arc<dyn InternalPlatformBridge>,
        sandbox_worker: SandboxWorkerSpec,
    ) -> FunctionResult<Self> {
        let egress = EgressPolicy {
            max_response_bytes: policy.max_payload_bytes,
            ..EgressPolicy::default()
        };
        Self::with_egress_policy(region, policy, assumer, bridge, sandbox_worker, egress)
    }

    pub fn with_egress_policy(
        region: String,
        policy: RuntimePolicyConfig,
        assumer: Arc<dyn RoleAssumer>,
        bridge: Arc<dyn InternalPlatformBridge>,
        sandbox_worker: SandboxWorkerSpec,
        egress: EgressPolicy,
    ) -> FunctionResult<Self> {
        policy.validate().map_err(FunctionError::from)?;
        let egress = policy
            .egress_enabled
            .then(|| SafeEgressClient::new(egress))
            .transpose()
            .map_err(FunctionError::from)?;
        Ok(Self {
            region,
            permits: Arc::new(Semaphore::new(policy.max_isolates)),
            credentials: ExecutionCredentialCache::new(assumer, CREDENTIAL_CACHE_CAPACITY),
            policy,
            bridge,
            egress,
            sandbox_worker: Arc::new(sandbox_worker),
        })
    }

    pub async fn invalidate_credentials(&self, namespace: &str, function_name: &str) {
        self.credentials.invalidate(namespace, function_name).await;
    }

    /// Assume (or return cached) STS execution credentials for `function_name`.
    /// Shared by V8 invocations and async destination dispatch so invalidation is atomic.
    pub async fn assume_execution_credentials(
        &self,
        namespace: &str,
        function_name: &str,
        role_arn: &str,
        timeout_secs: u32,
    ) -> FunctionResult<Arc<TemporaryCredentials>> {
        let session_name = format!("function-{}", model::text::truncate_utf8(function_name, 55));
        self.credentials
            .get(
                namespace,
                function_name,
                role_arn,
                &session_name,
                timeout_secs,
            )
            .await
    }

    pub fn internal_bridge(&self) -> &Arc<dyn InternalPlatformBridge> {
        &self.bridge
    }
}

#[async_trait]
impl FunctionRuntime for V8FunctionRuntime {
    type Slot = V8ExecutionSlot;

    async fn invalidate_credentials(&self, namespace: &str, function_name: &str) {
        self.credentials.invalidate(namespace, function_name).await;
    }

    fn acquire_slot(&self) -> FunctionResult<Self::Slot> {
        self.permits
            .clone()
            .try_acquire_owned()
            .map(V8ExecutionSlot)
            .map_err(|_| FunctionError::TooManyRequests("No function isolate is available".into()))
    }

    async fn invoke_with_slot(
        &self,
        permit: Self::Slot,
        mut req: InvocationRequest,
    ) -> FunctionResult<InvocationOutcome> {
        if !Arc::ptr_eq(permit.0.semaphore(), &self.permits) {
            return Err(FunctionError::Service(
                "execution slot belongs to another runtime".into(),
            ));
        }
        if req.memory_mb == 0 || req.memory_mb > self.policy.max_memory_mb {
            return Err(FunctionError::invalid(
                "invocation memory exceeds runtime bounds",
            ));
        }
        if req.payload.len() > self.policy.max_payload_bytes {
            return Err(FunctionError::RequestTooLarge(
                "invocation payload exceeds runtime bounds".into(),
            ));
        }
        req.deadline = req
            .deadline
            .min(Instant::now() + Duration::from_secs(self.policy.max_timeout_seconds));
        let session_name = format!(
            "function-{}",
            model::text::truncate_utf8(&req.function_name, 55)
        );
        let assumption = self.credentials.get(
            &req.namespace,
            &req.function_name,
            &req.role_arn,
            &session_name,
            req.timeout_secs,
        );
        // The invocation deadline is the only bound on credential acquisition: the handler never
        // started, so running out of time here is the same retriable failure as an unavailable
        // credential source, never a completed invocation with a function timeout.
        let credentials = match tokio::time::timeout_at(req.deadline.into(), assumption).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(FunctionError::TooManyRequests(
                    "execution-role credentials were not acquired before the invocation deadline"
                        .into(),
                ));
            }
        };
        let invocation = Invocation {
            request_id: req.request_id.clone(),
            function_arn: req.function_arn.clone(),
            function_name: req.function_name.clone(),
            executed_version: req.executed_version.clone(),
            handler: req.handler.clone(),
            memory_mb: req.memory_mb,
            env: process_env(&req, &self.region, &credentials),
            egress_enabled: self.egress.is_some(),
            max_body_bytes: self.policy.max_body_bytes,
            max_response_bytes: self.policy.max_payload_bytes,
        };
        let services = HostServices {
            bridge: self.bridge.clone(),
            credentials,
            egress: self.egress.clone(),
            executor: Handle::current(),
            deadline: req.deadline,
            max_body_bytes: self.policy.max_body_bytes,
            max_response_bytes: self.policy.max_payload_bytes,
        };
        let worker = self.sandbox_worker.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let capture_logs = req.log_type == LogType::Tail;
            let execution = sandbox::run(&worker, &invocation, &req, services, capture_logs);
            let (result, logs) = execution.map_err(|error| {
                // Only setup and readiness errors escape run. Launcher stderr is
                // capped before any tenant code or credentials reach the worker.
                // Async traces intentionally expose only the failure category.
                model::log::warn(
                    "function",
                    "sandbox worker startup failed",
                    &[
                        model::log::Field::str("request_id", &req.request_id),
                        model::log::Field::display("error", &error),
                    ],
                );
                FunctionError::Service(format!("sandbox worker failed: {error}"))
            })?;
            Ok(finish(req, result, Some(logs)))
        })
        .await
        .map_err(|e| FunctionError::Service(format!("V8 invocation task failed: {e}")))?
    }
}

fn process_env(
    req: &InvocationRequest,
    region: &str,
    credentials: &TemporaryCredentials,
) -> BTreeMap<String, String> {
    let mut env = req.environment.clone();
    let secret = credentials.secret_access_key.expose_secret();
    for (name, value) in [
        ("AWS_ACCESS_KEY_ID", credentials.access_key_id.as_str()),
        ("AWS_SECRET_ACCESS_KEY", secret),
        ("AWS_SESSION_TOKEN", &credentials.session_token),
        ("AWS_REGION", region),
        ("AWS_LAMBDA_FUNCTION_NAME", &req.function_name),
        ("AWS_LAMBDA_FUNCTION_VERSION", &req.executed_version),
        (
            "AWS_LAMBDA_FUNCTION_MEMORY_SIZE",
            &req.memory_mb.to_string(),
        ),
        ("_HANDLER", &req.handler),
    ] {
        env.insert(name.to_owned(), value.to_owned());
    }
    env
}

fn finish(
    req: InvocationRequest,
    result: Result<Bytes, ExecutionError>,
    logs: Option<String>,
) -> InvocationOutcome {
    let (payload, function_error) = match result {
        Ok(payload) => (payload, None),
        Err(error) => (
            Bytes::from(
                json!({"errorType": error.kind, "errorMessage": error.message}).to_string(),
            ),
            Some(FunctionErrorKind::Unhandled),
        ),
    };
    InvocationOutcome {
        payload,
        function_error,
        log_tail: (req.log_type == LogType::Tail).then(|| logs.unwrap_or_default()),
        executed_version: req.executed_version,
    }
}
