use async_trait::async_trait;
use auth::{
    Authority, Config, PlatformTableClient, TemporaryCredentials,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    sts::assume::AssumedRoleCredentials,
};
use bytes::Bytes;
use contracts::authz::LAMBDA_SERVICE_PRINCIPAL;
use contracts_test_support::MemTable;
use function::{
    FunctionResult,
    aws::types::{LogType, SupportedRuntime},
    ports::{
        InternalCallRequest, InternalCallResponse, InternalPlatformBridge, InvocationOutcome,
        InvocationRequest, RuntimePolicyConfig,
    },
    runtime::{EXECUTION_SESSION_SECONDS, RoleAssumer, SandboxWorkerSpec, V8FunctionRuntime},
};
use http::{HeaderMap, HeaderValue, StatusCode};
use parking_lot::Mutex;
use rawzip::ZipArchiveWriter;
use serde_json::{Value, json};
use std::{
    io::Write,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Notify;
use transport::id_vault_rpc::{AssumeRoleAsServiceRequest, ServiceStsCredentials};

pub const GOOD_ROLE: &str = "arn:gamja:iam::root:role/lambda-exec";
pub const DENIED_ROLE: &str = "arn:gamja:iam::root:role/ec2-exec";
pub const TEST_TOKEN: &str = "runtime-session-token";
pub const TEST_SECRET: &str = "runtime-signing-key";

pub fn credentials() -> TemporaryCredentials {
    TemporaryCredentials {
        access_key_id: "ASIA0000000000000001".into(),
        secret_access_key: TEST_SECRET.into(),
        session_token: TEST_TOKEN.into(),
        expiration: model::time::now_secs() + 3600,
        principal: "runtime-test".into(),
    }
}

pub struct TestAssumer;

#[async_trait]
impl RoleAssumer for TestAssumer {
    async fn assume_execution_role(
        &self,
        _: &str,
        _: &str,
    ) -> FunctionResult<AssumedRoleCredentials> {
        Ok(AssumedRoleCredentials {
            credentials: credentials(),
            assumed_role_id: "runtime-test".into(),
            assumed_role_arn: GOOD_ROLE.into(),
        })
    }
}

/// In-process stand-in for the id-vault STS peer RPC: it serves `gw-function`'s execution-role
/// sessions through the same wire DTO conversions and `Authority` service-session calls as
/// `gamja-id`, so the runtime never holds an `Authority` write path of its own.
pub struct IdVaultSessions(pub Arc<Authority>);

#[async_trait]
impl RoleAssumer for IdVaultSessions {
    async fn assume_execution_role(
        &self,
        role_arn: &str,
        session_name: &str,
    ) -> FunctionResult<AssumedRoleCredentials> {
        let request = AssumeRoleAsServiceRequest {
            role_arn: role_arn.into(),
            role_session_name: session_name.into(),
            duration_seconds: EXECUTION_SESSION_SECONDS,
            policy: None,
            tags: Vec::new(),
        };
        let minted: ServiceStsCredentials = self
            .0
            .assume_role_as_service(LAMBDA_SERVICE_PRINCIPAL, (&request).into())
            .await?
            .into();
        Ok(minted.into())
    }

    async fn revoke_credentials(&self, access_key_id: &str) {
        self.0
            .revoke_service_sts_credential(LAMBDA_SERVICE_PRINCIPAL, access_key_id)
            .await
            .unwrap();
    }
}

#[derive(Default)]
pub struct MockBridge {
    pub calls: Mutex<Vec<InternalCallRequest>>,
    pub received: Notify,
    pub gate: Option<Notify>,
}

#[async_trait]
impl InternalPlatformBridge for MockBridge {
    async fn call(&self, req: InternalCallRequest) -> FunctionResult<InternalCallResponse> {
        self.calls.lock().push(req);
        self.received.notify_one();
        if let Some(gate) = &self.gate {
            gate.notified().await;
        }
        let mut headers = HeaderMap::new();
        headers.insert("x-test", HeaderValue::from_static("mock"));
        Ok(InternalCallResponse {
            status: StatusCode::CREATED,
            headers,
            body: Bytes::from_static(r#"{"data":"✓"}"#.as_bytes()),
        })
    }
}

pub fn runtime(
    policy: RuntimePolicyConfig,
    bridge: Arc<dyn InternalPlatformBridge>,
) -> V8FunctionRuntime {
    runtime_with_worker(policy, bridge, sandbox_worker())
}

pub fn default_runtime() -> V8FunctionRuntime {
    runtime(
        RuntimePolicyConfig::default(),
        Arc::new(MockBridge::default()),
    )
}

pub fn runtime_with_bridge(egress_enabled: bool) -> (V8FunctionRuntime, Arc<MockBridge>) {
    let bridge = Arc::new(MockBridge::default());
    let policy = RuntimePolicyConfig {
        egress_enabled,
        ..RuntimePolicyConfig::default()
    };
    (runtime(policy, bridge.clone()), bridge)
}

pub fn runtime_with_assumer(assumer: Arc<dyn RoleAssumer>) -> (V8FunctionRuntime, Arc<MockBridge>) {
    let bridge = Arc::new(MockBridge::default());
    let rt = V8FunctionRuntime::new(
        "us-east-1".into(),
        RuntimePolicyConfig::default(),
        assumer,
        bridge.clone(),
        sandbox_worker(),
        None,
    )
    .unwrap();
    (rt, bridge)
}

pub fn runtime_for_worker(
    max_isolates: Option<usize>,
    worker: SandboxWorkerSpec,
) -> V8FunctionRuntime {
    let mut policy = RuntimePolicyConfig::default();
    if let Some(max) = max_isolates {
        policy.max_isolates = max;
    }
    runtime_with_worker(policy, Arc::new(MockBridge::default()), worker)
}

pub fn runtime_with_worker(
    policy: RuntimePolicyConfig,
    bridge: Arc<dyn InternalPlatformBridge>,
    worker: SandboxWorkerSpec,
) -> V8FunctionRuntime {
    V8FunctionRuntime::new(
        "us-east-1".into(),
        policy,
        Arc::new(TestAssumer),
        bridge,
        worker,
        None,
    )
    .unwrap()
}

pub const SANDBOX_WORKER_ENV: &str = "GAMJA_SANDBOX_WORKER";

/// This test binary, re-executed as a sandbox worker.
pub fn sandbox_worker() -> SandboxWorkerSpec {
    SandboxWorkerSpec {
        program: std::env::current_exe().unwrap(),
        args: ["--exact", "__sandbox_worker_entry", "--nocapture"]
            .map(String::from)
            .into(),
        denied_read_paths: Vec::new(),
        extra_env: vec![(SANDBOX_WORKER_ENV.into(), "1".into())],
    }
}

/// Runs each invocation in its own process. A single permit, so a leaked one fails the next call.
pub fn sandboxed(egress_enabled: bool, bridge: Arc<MockBridge>) -> V8FunctionRuntime {
    let policy = RuntimePolicyConfig {
        max_isolates: 1,
        egress_enabled,
        ..RuntimePolicyConfig::default()
    };
    runtime(policy, bridge)
}

pub fn sandboxed_default() -> V8FunctionRuntime {
    sandboxed(false, Arc::default())
}

pub fn bundle(files: &[(&str, &str)]) -> Bytes {
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for (name, source) in files {
        let (mut entry, config) = archive.new_file(*name).start().unwrap();
        let mut writer = config.wrap(&mut entry);
        writer.write_all(source.as_bytes()).unwrap();
        let (_, descriptor) = writer.finish().unwrap();
        entry.finish(descriptor).unwrap();
    }
    Bytes::from(archive.finish().unwrap())
}

pub fn request(source: &str) -> InvocationRequest {
    InvocationRequest {
        request_id: "request-id".into(),
        namespace: "root".into(),
        function_arn: "arn:aws:lambda:us-east-1:000000000000:function:my-function:2".into(),
        function_name: "my-function".into(),
        executed_version: "2".into(),
        role_arn: GOOD_ROLE.into(),
        handler: "index.handler".into(),
        runtime: SupportedRuntime::V8,
        memory_mb: 128,
        timeout_secs: 5,
        environment: [
            ("CUSTOM".into(), "configured".into()),
            ("AWS_ACCESS_KEY_ID".into(), "override-attempt".into()),
        ]
        .into(),
        code_bytes: bundle(&[("index.js", source)]),
        code_sha256: String::new(),
        payload: Bytes::from_static(br#"{"text":"hello"}"#),
        log_type: LogType::None,
        deadline: Instant::now() + Duration::from_secs(5),
    }
}

pub fn value(outcome: &InvocationOutcome) -> Value {
    serde_json::from_slice(&outcome.payload).unwrap()
}

pub async fn authority() -> Arc<Authority> {
    authority_with_credential_limit(4096).await
}

pub async fn authority_with_credential_limit(max_credentials: u64) -> Arc<Authority> {
    let mut config = Config::new("http://127.0.0.1:39001").unwrap();
    config.network.allow_insecure_loopback = true;
    config.limits.max_credentials = max_credentials;
    let table = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
    let authority = Authority::new(table, config).await.unwrap();
    let actor = ActorAuthority::root();
    authority
        .authz_store()
        .upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();
    for (name, principal) in [
        ("lambda-exec", "lambda.amazonaws.com"),
        ("ec2-exec", "ec2.amazonaws.com"),
    ] {
        authority.authz_store().upsert_role(&actor, UpsertRoleInput {
            namespace: "root".into(), name: name.into(), description: None,
            trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                "Effect":"Allow", "Principal":{"Service":principal}, "Action":"sts:AssumeRole",
            }]}).to_string(),
            attached_policies: vec![],
            inline_policy_json: Some(json!({"Version":"2012-10-17","Statement":[{
                "Effect":"Allow", "Action":"s3:GetObject", "Resource":"arn:gamja:s3:::bucket/*",
            }]}).to_string()),
            permission_boundary: None, max_session_secs: 3600, allow_console_admin: false, enabled: true,
        }).unwrap();
    }
    authority
}
