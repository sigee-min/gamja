#![allow(clippy::expect_used)]

use auth::{
    Authority, Config as AuthConfig,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sigv4::SigV4Request,
    test_support::{MockOidcIdp, OidcSigningKey},
};
use contracts::{
    authz::Arn,
    headers,
    iam_actions::sqs as sqs_actions,
    ops::{ExternalAuthRuntimeConfig, WorkloadOidcIssuerConfig, auth::OperatorBinding},
    sqs::{GetQueueAttributesReq, GetQueueUrlReq, SqsPort},
    stack_rpc::mutation::Effect,
    table::{
        PlatformTableClient,
        platform_specs::{auth_resource_policies_spec, idp_directory_spec, shield_quarantine_spec},
    },
};
use gamja_agent::{AgentConfig, AgentNode};
use gamja_operator::{ControllerContext, NamespaceCredentials, OperatorConfig, OperatorMetrics};
use gateway_kit::{
    http::test_support::ClusterTestPki,
    sigv4::{GatewaySigV4Authorizer, QuarantineMode, SigV4AuthzInput},
};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::BodyExt;
use id_vault::{
    IdVaultConfig, IdVaultService, crypto::StaticAutoUnseal, idp::InMemoryMailSender,
    tables::VaultStore,
};
use k8s_openapi::api::authentication::v1::{TokenRequest, TokenRequestStatus};
use kube::{Client, client::Body as KubeBody};
use model::{
    Result,
    time::{Clock, ManualClock},
};
use pki::PeerRole;
use serde_json::{Value, json};
use std::{collections::BTreeMap, sync::Arc};
use tokio::task::JoinHandle;
use tower_test::mock;
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    bootstrap::write_pki_files_atomic,
    public_client::credentials::{CredentialError, CredentialProvider, Credentials},
};

#[derive(Default)]
pub(crate) struct ObjectCtl {
    seq: u64,
    pub(crate) fault: &'static str,
    pub(crate) delay: bool,
    pub(crate) deletes: usize,
}
impl ObjectCtl {
    pub(crate) fn handle(
        &mut self,
        store: &mut BTreeMap<(String, String), Value>,
        m: &Method,
        ns: &str,
        tail: &str,
        mut body: Value,
    ) -> Response<KubeBody> {
        let name = tail.strip_prefix('/');
        let n = name
            .or_else(|| body["metadata"]["name"].as_str())
            .expect("name");
        let k = (ns.to_owned(), n.to_owned());
        let nf = || k8s_status(StatusCode::NOT_FOUND, "NotFound", "absent");
        if *m == Method::GET {
            return store
                .get(&k)
                .map_or_else(nf, |v| json_response(StatusCode::OK, v));
        }
        let del = *m == Method::DELETE;
        if name.is_some() {
            match std::mem::take(&mut self.fault) {
                "rv" => store.get_mut(&k).expect("c")["metadata"]["resourceVersion"] = json!("8"),
                "replace" => drop(store.insert(k.clone(), foreign_obj(n, "rep-uid"))),
                "404" => drop(store.remove(&k)),
                _ => {}
            }
            self.deletes += usize::from(del);
            let Some(cur) = store.get(&k) else {
                return nf();
            };
            let (pre, cm) = (&body["preconditions"], &cur["metadata"]);
            let bad = if del {
                assert!(!pre["uid"].is_null() && !pre["resourceVersion"].is_null());
                pre["uid"] != cm["uid"] || pre["resourceVersion"] != cm["resourceVersion"]
            } else {
                body["metadata"]["resourceVersion"] != cm["resourceVersion"]
            };
            if bad {
                return k8s_status(StatusCode::CONFLICT, "Conflict", "conflict");
            }
            if del && !std::mem::take(&mut self.delay) {
                store.remove(&k);
                return json_response(StatusCode::OK, &json!({"kind":"Status","apiVersion":"v1"}));
            }
            let uid = cm["uid"].clone();
            if del {
                body = cur.clone();
                body["metadata"]["deletionTimestamp"] = json!("2026-12-21T00:00:00Z");
            } else {
                body["metadata"]["uid"] = uid;
            }
        }
        self.seq += 1;
        let md = body["metadata"].as_object_mut().expect("m");
        md.entry("uid").or_insert(json!(format!("o{}", self.seq)));
        md.insert("resourceVersion".into(), json!(self.seq.to_string()));
        store.insert(k, body.clone());
        json_response(StatusCode::OK, &body)
    }
}
pub(crate) fn foreign_obj(name: &str, uid: &str) -> Value {
    json!({"apiVersion":"v1","metadata":{"name":name,"uid":uid,"resourceVersion":"9","ownerReferences":[{"apiVersion":"stack.gamja.io/v1alpha1","kind":"Other","name":"x","uid":"o","controller":true}]},"data":{"k":"keep"}})
}

pub(crate) fn json_response<T: serde::Serialize>(
    status: StatusCode,
    value: &T,
) -> Response<KubeBody> {
    let bytes = serde_json::to_vec(value).expect("serialize JSON");
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(KubeBody::from(bytes))
        .expect("build response")
}

pub(crate) fn k8s_status(status: StatusCode, reason: &str, message: &str) -> Response<KubeBody> {
    json_response(
        status,
        &json!({
            "kind": "Status",
            "apiVersion": "v1",
            "metadata": {},
            "status": "Failure",
            "message": message,
            "reason": reason,
            "code": status.as_u16(),
        }),
    )
}

pub(crate) fn sign_sa_jwt(
    issuer: &str,
    signing_key: &OidcSigningKey,
    now: u64,
    namespace: &str,
    sa_name: &str,
    audience: &str,
) -> String {
    signing_key.sign(&json!({
        "iss": issuer,
        "sub": format!("system:serviceaccount:{namespace}:{sa_name}"),
        "aud": audience,
        "kubernetes.io": {"namespace": namespace, "serviceaccount": {"name": sa_name}},
        "iat": now,
        "exp": now + 900,
    }))
}

pub(crate) fn mint_token_response(
    issuer: &str,
    signing_key: &OidcSigningKey,
    now: u64,
    ns: &str,
    sa: &str,
    mut token_req: TokenRequest,
) -> Response<KubeBody> {
    let aud = token_req
        .spec
        .audiences
        .first()
        .map_or("gamja-sts", String::as_str);
    let token = sign_sa_jwt(issuer, signing_key, now, ns, sa, aud);
    let exp = i64::try_from(now + 900).unwrap_or(i64::MAX);
    token_req.status = Some(TokenRequestStatus {
        token,
        expiration_timestamp: k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
            k8s_openapi::jiff::Timestamp::from_second(exp).expect("ts"),
        ),
    });
    json_response(StatusCode::CREATED, &token_req)
}

pub(crate) struct TestAgent {
    pub(crate) clock: Arc<ManualClock>,
    _dir: tempfile::TempDir,
    pki: ClusterTestPki,
    pub(crate) config: AgentConfig,
    pub(crate) node: AgentNode,
}

impl TestAgent {
    pub(crate) fn start(node_id: &str, image_bytes: u64, initial_ms: u64) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let img = dir.path().join(format!("{node_id}.img"));
        drop(pool::Pool::create_image(
            &img,
            image_bytes,
            volume::Limits::default(),
        )?);
        let pki = ClusterTestPki::new();
        let ca = pki.ca_pem().as_bytes();
        let tls = dir.path().join("tls");
        let (cert, key) = pki.leaf_bytes(PeerRole::Agent, node_id);
        write_pki_files_atomic(&tls, ca, &cert, &key)?;
        let mut config = AgentConfig::from_env_with(|k| match k {
            "GAMJA_NODE_ID" => Some(node_id.into()),
            "GAMJA_DEVICES" => Some(img.to_str().expect("path").into()),
            "GAMJA_AGENT_BIND" => Some("127.0.0.1:0".into()),
            "GAMJA_METRICS_BIND" => Some("off".into()),
            "GAMJA_TLS_DIR" => Some(tls.to_str().expect("path").into()),
            _ => None,
        })?;
        let clock = ManualClock::arc(initial_ms);
        let node = AgentNode::start_with_clock(config.clone(), clock.clone())?;
        config.network.rpc_bind = node.rpc_addr();
        Ok(Self {
            clock,
            _dir: dir,
            pki,
            config,
            node,
        })
    }

    pub(crate) fn peer(&self, role: PeerRole) -> Result<AgentPool> {
        let ca = self.pki.ca_pem().as_bytes();
        let (cert, key) = self.pki.leaf_bytes(role, "client");
        AgentPool::direct(
            AgentEndpoint::direct(self.node.rpc_addr()),
            AgentPoolConfig::mtls(ca, &cert, &key)?,
        )
    }
}

pub(crate) async fn start_cluster_oidc(seed: [u8; 32]) -> MockOidcIdp {
    MockOidcIdp::builder()
        .ed25519(seed, "k8s-key-1")
        .audience("gamja-sts")
        .jwks_path("/openid/v1/jwks")
        .start()
        .await
}

/// Serve every Kubernetes request of the returned client from one JSON handler.
pub(crate) fn mock_kube(
    namespace: &str,
    mut respond: impl FnMut(&Method, &str, Value) -> Response<KubeBody> + Send + 'static,
) -> (Client, JoinHandle<()>) {
    let (service, mut handle) = mock::pair::<Request<KubeBody>, Response<KubeBody>>();
    let task = tokio::spawn(async move {
        while let Some((req, send)) = handle.next_request().await {
            let (parts, body) = req.into_parts();
            let bytes = body.collect().await.expect("k8s body").to_bytes();
            let body = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).expect("k8s json")
            };
            send.send_response(respond(&parts.method, parts.uri.path(), body));
        }
    });
    (Client::new(service, namespace), task)
}

pub(crate) fn controller_context(
    client: Client,
    endpoint: &str,
    credentials: Arc<NamespaceCredentials>,
) -> Result<ControllerContext> {
    Ok(ControllerContext {
        client,
        config: Arc::new(OperatorConfig::from_toml_str(&format!(
            "gamja_endpoint = {endpoint:?}"
        ))?),
        credentials,
        metrics: Arc::new(OperatorMetrics::new()),
    })
}

pub(crate) fn loopback_auth_config(endpoint: &str) -> Result<AuthConfig> {
    let mut cfg = AuthConfig::new(endpoint)?;
    cfg.network.allow_insecure_loopback = true;
    cfg.authz.security_max_staleness_secs = 3600;
    Ok(cfg)
}

/// An unsealed in-process id-vault over `store`, publishing stacks through `stack_pool`.
pub(crate) fn unsealed_vault(
    store: VaultStore,
    authority: Arc<Authority>,
    stack_pool: Option<AgentPool>,
) -> Result<Arc<IdVaultService>> {
    let svc = IdVaultService::new(
        store,
        authority,
        Arc::new(StaticAutoUnseal::from_bytes([0x33u8; 32])),
        IdVaultConfig {
            issuer: "https://id.gamja.test".to_owned(),
            region: "us-east-1".to_owned(),
            admin_token: Some("adm-tok".to_owned().into()),
            allow_loopback_webhooks: true,
            ..IdVaultConfig::default()
        },
        Some(Arc::new(InMemoryMailSender::default())),
    );
    let svc = match stack_pool {
        Some(pool) => svc.with_stack_pool(pool),
        None => svc,
    };
    svc.bootstrap_auto_unseal()?;
    Ok(svc)
}

pub(crate) async fn ensure_auth_platform_tables(tables: PlatformTableClient) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        tables.ensure_tables(&[auth_resource_policies_spec(), shield_quarantine_spec()])?;
        let directory = tables.ensure_table(&idp_directory_spec())?;
        auth::scim::ensure_scim_lookup_index_ready(tables.tables().as_ref(), directory)
    })
    .await
    .map_err(model::Error::backend)?
}

pub(crate) async fn replace_cluster_oidc_issuer(
    authority: &Authority,
    issuer_url: String,
    operator_bindings: Vec<OperatorBinding>,
) -> Result<()> {
    authority
        .replace_admin_issuers(
            vec![WorkloadOidcIssuerConfig {
                name: "cluster".into(),
                issuer_url,
                enabled: true,
                audiences: vec!["gamja-sts".into()],
                allowed_algorithms: vec!["EdDSA".into()],
                operator_bindings,
                ..Default::default()
            }],
            || async {
                let mut runtime = ExternalAuthRuntimeConfig::default();
                runtime.config.revision = u64::MAX;
                Ok(runtime)
            },
        )
        .await?;
    Ok(())
}

pub(crate) fn upsert_namespace_and_policy(
    svc: &IdVaultService,
    account: &str,
    policy_name: &str,
    actions: &[&str],
) -> Result<()> {
    let root = ActorAuthority::root();
    svc.authority.authz_store().upsert_namespace(
        &root,
        UpsertNamespaceInput {
            namespace: account.to_owned(),
            display_name: None,
            description: None,
            boundary_policy_json: None,
        },
    )?;
    svc.authority.authz_store().upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: account.to_owned(),
            name: policy_name.to_owned(),
            description: None,
            policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": actions,
                    "Resource": "*"
                }]
            })
            .to_string(),
        },
    )?;
    Ok(())
}

pub(crate) fn upsert_web_identity_role(
    svc: &IdVaultService,
    account: &str,
    role_name: &str,
    sub_condition: Value,
    attached_policy: &str,
) -> Result<()> {
    let root = ActorAuthority::root();
    svc.authority.authz_store().upsert_role(
        &root,
        UpsertRoleInput {
            namespace: account.to_owned(),
            name: role_name.to_owned(),
            description: None,
            trust_policy_json: json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Condition": {
                        "StringEquals": {
                            "gamja:sub": sub_condition
                        }
                    }
                }]
            })
            .to_string(),
            attached_policies: vec![attached_policy.to_owned()],
            inline_policy_json: None,
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    Ok(())
}

pub(crate) async fn open_readonly_authority(
    node: &AgentNode,
    endpoint: &str,
    clock: Arc<dyn Clock>,
) -> Result<Arc<Authority>> {
    let tables = PlatformTableClient::from_unified(node.table_router().expect("table router"));
    let cfg = loopback_auth_config(endpoint)?;
    let auth::ReadonlyAuthorityOpen::Ready(auth) =
        Authority::open_readonly_classified(tables, Box::new(cfg), clock).await?
    else {
        panic!("vault must be initialized before gateway startup")
    };
    auth.sync_authz_epoch()?;
    Ok(auth)
}

pub(crate) async fn open_sqs_gateway(
    node: &AgentNode,
    endpoint: &str,
    region: &str,
    stack_pool: AgentPool,
    clock: Arc<dyn Clock>,
) -> Result<GatewaySigV4Authorizer> {
    let auth = open_readonly_authority(node, endpoint, clock).await?;
    let mut gw = GatewaySigV4Authorizer::new(region, &["sqs"], 300, Some(auth));
    gw.stack_pool = Some(stack_pool);
    Ok(gw)
}

struct StaticCreds(Credentials);

#[async_trait::async_trait]
impl CredentialProvider for StaticCreds {
    async fn credentials(&self) -> std::result::Result<Credentials, CredentialError> {
        Ok(self.0.clone())
    }
}

pub(crate) async fn static_credentials_provider(
    svc: &IdVaultService,
    name: &str,
    account: &str,
    role_arn: &str,
) -> Result<Arc<dyn CredentialProvider>> {
    let key = svc
        .authority
        .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
            name: name.into(),
            namespace: Some(account.into()),
            role_arn: Some(role_arn.into()),
            ..Default::default()
        })
        .await?;
    Ok(Arc::new(StaticCreds(Credentials {
        access_key_id: key.access_key,
        secret_access_key: key.secret_access_key,
        session_token: None,
        expires_at: None,
    })))
}

pub(crate) async fn execute_sqs_gateway_op(
    gateway: &GatewaySigV4Authorizer,
    account: &str,
    region: &str,
    now_secs: u64,
    req: SigV4Request<'_>,
    check_name: impl FnOnce(&str),
) -> Result<Vec<u8>> {
    let body: Value = serde_json::from_slice(req.body).expect("sqs json");
    let url = body["QueueUrl"].as_str().unwrap_or_default();
    let parsed = contracts::sqs::parse_queue_url_parts(url, "root").ok();
    let name = body["QueueName"]
        .as_str()
        .or_else(|| {
            parsed
                .as_ref()
                .filter(|(ns, _)| ns == account)
                .map(|(_, n)| n.as_str())
        })
        .ok_or(model::Error::Unauthorized)?;
    check_name(name);
    let op = req.headers[headers::amz::TARGET].to_str().expect("target");
    let arn = Arn::sqs_queue(region, account, name).to_gamja_arn();
    let (action, effect) = match op {
        "AmazonSQS.CreateQueue" => (
            sqs_actions::CREATE_QUEUE,
            Some(Effect::CreateQueue {
                attributes: serde_json::from_value(body["Attributes"].clone()).unwrap_or_default(),
                tags: Default::default(),
            }),
        ),
        "AmazonSQS.GetQueueUrl" => (sqs_actions::GET_QUEUE_URL, None),
        "AmazonSQS.GetQueueAttributes" => (
            sqs_actions::GET_QUEUE_ATTRIBUTES,
            req.headers
                .contains_key(headers::STACK_MUTATION)
                .then_some(Effect::Recover),
        ),
        "AmazonSQS.SetQueueAttributes" => (
            sqs_actions::SET_QUEUE_ATTRIBUTES,
            Some(Effect::SetQueueAttributes(
                serde_json::from_value(body["Attributes"].clone()).unwrap_or_default(),
            )),
        ),
        "AmazonSQS.DeleteQueue" => (sqs_actions::DELETE_QUEUE, Some(Effect::Delete)),
        _ => return Err(model::Error::Unauthorized),
    };
    if let Some(effect) = effect {
        return gateway
            .publish_stack(req, auth::authz::AuthzRequest::new(action, &arn), effect)
            .await;
    }
    gateway
        .verify_and_authorize_with_freshness(
            req,
            QuarantineMode::AlwaysBlock,
            now_secs,
            SigV4AuthzInput {
                action: action.into(),
                resource_arn: arn,
                ..Default::default()
            },
            auth::VerificationFreshness::LiveControlPlane,
        )
        .await
        .map_err(|_| model::Error::Unauthorized)?;
    let sqs = gateway.stack_pool.as_ref().expect("pool").sqs_client()?;
    let value = if action == sqs_actions::GET_QUEUE_URL {
        let r = sqs
            .get_queue_url(&GetQueueUrlReq {
                namespace: account.into(),
                queue_name: name.into(),
                ..Default::default()
            })
            .await
            .map_err(|e| {
                assert_eq!(e.code, contracts::sqs::SqsErrorCode::NonExistentQueue);
                model::Error::NotFound
            })?;
        json!({"QueueUrl": r.queue_url})
    } else {
        let r = sqs
            .get_queue_attributes(&GetQueueAttributesReq {
                queue_url: url.into(),
                attribute_names: vec!["All".into()],
            })
            .await
            .expect("queue attrs");
        json!({"Attributes": r.attributes, "GamjaRevision": r.revision, "GamjaGeneration": r.generation})
    };
    Ok(value.to_string().into_bytes())
}
