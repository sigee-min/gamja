//! #631 E2E: ECR SigV4 JSON 1.1 + `GetAuthorizationToken` -> OCI v2 `Basic AWS:<token>`
//! bridge over a live `gamja-gw-registry` with a real `auth::Authority`.

#[path = "edge.rs"]
mod edge;
#[path = "forwarded.rs"]
mod forwarded;

use super::{mount_tables, registry_objects, seed_credential_authority, test_mtls};
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use auth::{
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertPolicyInput, UpsertRoleInput},
    sts::assume::AssumeRoleRequest,
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::{
    headers::amz,
    security_shield::{QuarantineTarget, QuarantinedPrincipal},
    table::{PlatformTableClient, TablePort, platform_specs::shield_quarantine_spec},
};
use contracts_test_support::MemTable;
use gamja_gateway::registry::{
    RegistryGatewayConfig, RegistryGatewayNode, config::BootstrapSettings,
};
use model::Result;
use serde_json::{Value, json};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};
use transport::{
    MultiplexServices, ObjectServices, ServerConfig,
    http_client::{HttpClient, HttpRequest, HttpResponse},
    start_multiplex_tls,
};

const HOST: &str = "127.0.0.1:5000";
const REGION: &str = "us-east-1";
const TARGET: &str = "AmazonEC2ContainerRegistry_V20150921.";
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const ADMIN_PW: &str = "Admin-Ecr-E2e-Pass-1234!";

struct Key {
    access: String,
    secret: String,
    session_token: Option<String>,
}

struct Harness {
    gw: RegistryGatewayNode,
    mem: Arc<MemTable>,
    quarantine_tid: contracts::table::TableId,
    client: HttpClient,
    _agent: transport::ServerHandle,
    _mtls_dir: tempfile::TempDir,
    _mtls: pki::test_support::TestMtls,
}

impl Harness {
    async fn start() -> Result<Self> {
        Self::start_with(|_| {}).await
    }

    async fn start_with(adjust: impl FnOnce(&mut RegistryGatewayConfig)) -> Result<Self> {
        let objs = registry_objects();
        let mem = Arc::new(MemTable::new());
        let platform = PlatformTableClient::from_unified(Arc::clone(&mem));
        let quarantine_tid = platform.ensure_table(&shield_quarantine_spec())?;
        let services = MultiplexServices::default()
            .with_objects(ObjectServices::scoped().with_scope("protocol:registry", objs))
            .with_table(mount_tables(&mem));
        let (mtls_dir, mtls, client_tls_dir) = test_mtls()?;
        let agent = start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            services,
            &mtls.srv_cert,
            &mtls.srv_key,
            &mtls.ca,
        )?;
        let mut cfg = RegistryGatewayConfig::default();
        cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        cfg.base.metrics_bind = None;
        cfg.origin.public_origin = format!("http://{HOST}");
        cfg.origin.allow_insecure_loopback = true;
        cfg.region = REGION.into();
        cfg.base.bootstrap = Some(BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: Some(client_tls_dir),
            cert_dns: Vec::new(),
            cert_ips: Vec::new(),
        });
        adjust(&mut cfg);
        seed_credential_authority(&mem).await?;
        let gw = RegistryGatewayNode::start(cfg).await?;
        Ok(Self {
            gw,
            mem,
            quarantine_tid,
            client: gateway_kit::http::test_support::peer_http_client(
                mtls.pki(),
                pki::PeerRole::Edge,
                "edge-1",
            ),
            _agent: agent,
            _mtls_dir: mtls_dir,
            _mtls: mtls,
        })
    }

    async fn key(&self, name: &str, statements: Value) -> Key {
        let policy = json!({"Version": "2012-10-17", "Statement": statements});
        let created = self
            .writer()
            .await
            .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
                name: name.into(),
                description: "ecr e2e".into(),
                namespace: Some("root".into()),
                role_arn: None,
                policy_json: Some(policy.to_string()),
                expires_at: None,
            })
            .await
            .unwrap();
        Key {
            access: created.access_key,
            secret: created.secret_access_key.expose_secret().to_owned(),
            session_token: None,
        }
    }

    /// Control-plane `Authority` over the same platform tables (the id-vault/Console writer):
    /// the gateway's own `Authority` only reads IAM state and syncs it by epoch.
    async fn writer(&self) -> Arc<auth::Authority> {
        let mut cfg = auth::OriginAuthFileSettings {
            allow_insecure_loopback: true,
            ..Default::default()
        }
        .to_auth_config()
        .unwrap();
        cfg.providers.bootstrap_admin_password = Some(zeroize::Zeroizing::new(ADMIN_PW.into()));
        let tables = PlatformTableClient::from_unified(Arc::clone(&self.mem));
        auth::Authority::new(tables, cfg).await.unwrap()
    }

    /// Pull the writer's revocation and authz epochs into the gateway, as its periodic
    /// `security-sync` task does.
    fn sync_gateway_epochs(&self) {
        let gw = self.gw.authority().unwrap();
        gw.sync_revocation_epoch().unwrap();
        gw.sync_authz_epoch().unwrap();
    }

    /// Mint real `ASIA...` STS credentials by assuming a role granted `statements`.
    async fn sts_key(
        &self,
        authority: &auth::Authority,
        role: &str,
        statements: Value,
    ) -> (Key, u64) {
        let store = authority.authz_store();
        let root = ActorAuthority::root();
        let policy_name = format!("{role}-pol");
        let policy = json!({"Version": "2012-10-17", "Statement": statements});
        store
            .upsert_namespace(
                &root,
                UpsertNamespaceInput {
                    namespace: "root".into(),
                    display_name: None,
                    description: None,
                    boundary_policy_json: None,
                },
            )
            .unwrap();
        store
            .upsert_policy(
                &root,
                UpsertPolicyInput {
                    namespace: "root".into(),
                    name: policy_name.clone(),
                    description: None,
                    policy_json: policy.to_string(),
                },
            )
            .unwrap();
        let trust = json!({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]});
        store
            .upsert_role(
                &root,
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: role.into(),
                    description: None,
                    trust_policy_json: trust.to_string(),
                    attached_policies: vec![policy_name],
                    inline_policy_json: None,
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
        authority.authorizer().invalidate_cache();
        let role_arn = format!("arn:gamja:iam::root:role/{role}");
        let caller_policy = json!({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": role_arn}]});
        let caller = authority
            .create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
                name: format!("{role}-caller"),
                description: "ecr e2e".into(),
                namespace: Some("root".into()),
                role_arn: None,
                policy_json: Some(caller_policy.to_string()),
                expires_at: None,
            })
            .await
            .unwrap()
            .access_key;
        let caller_session = authority.signing_session(&caller).await.unwrap().unwrap();
        let assumed = authority
            .assume_role_with_session(
                &caller,
                &caller_session,
                AssumeRoleRequest {
                    role_arn: &role_arn,
                    role_session_name: "ecr-e2e",
                    duration_seconds: Some(900),
                    policy_json: None,
                    external_id: None,
                    tags: &[],
                    transitive_tag_keys: &[],
                    source_identity: None,
                },
            )
            .await
            .unwrap();
        let creds = assumed.credentials;
        assert!(creds.access_key_id.starts_with("ASIA"));
        let key = Key {
            access: creds.access_key_id,
            secret: creds.secret_access_key.expose_secret().to_owned(),
            session_token: Some(creds.session_token),
        };
        self.sync_gateway_epochs();
        (key, creds.expiration)
    }

    async fn ecr(&self, key: &Key, op: &str, payload: Value) -> (u16, Value) {
        // The Edge-role client simulates a request received over HTTPS at ingress.
        self.ecr_with(key, op, payload, &[("x-forwarded-proto", "https")])
            .await
    }

    /// [`Self::ecr`] over the Edge HTTP/1.1 client with unsigned `extra` request headers.
    async fn ecr_with(
        &self,
        key: &Key,
        op: &str,
        payload: Value,
        extra: &[(&str, &str)],
    ) -> (u16, Value) {
        let body = serde_json::to_vec(&payload).unwrap();
        let date = model::time::format_amz_date(model::time::now_secs());
        let hash = sha256_hex(&body);
        let target = format!("{TARGET}{op}");
        let mut headers = vec![
            ("content-type", "application/x-amz-json-1.1"),
            ("host", HOST),
            (amz::CONTENT_SHA256, hash.as_str()),
            (amz::DATE, date.as_str()),
            (amz::TARGET, target.as_str()),
        ];
        if let Some(token) = key.session_token.as_deref() {
            headers.push((amz::SECURITY_TOKEN, token));
        }
        let creds = SigV4Credentials {
            access_key: &key.access,
            secret_key: &key.secret,
            region: REGION,
            service: "ecr",
        };
        let signature = sign_v4(creds, "POST", "/", "", &headers, &date, &hash);
        let mut req = HttpRequest::post(format!("https://{}/", self.gw.registry_addr()));
        for (k, v) in headers {
            req = req.header(k, v).unwrap();
        }
        for (k, v) in extra {
            req = req.header(k, v).unwrap();
        }
        let req = req.header("authorization", &signature).unwrap().body(body);
        let res = self.client.send(req).await.unwrap();
        (
            res.status.as_u16(),
            serde_json::from_slice(&res.body).unwrap_or(Value::Null),
        )
    }

    async fn oci(
        &self,
        method: &str,
        path: &str,
        basic: &str,
        body: Option<(&str, Vec<u8>)>,
    ) -> HttpResponse {
        let url = format!("https://{}/v2{path}", self.gw.registry_addr());
        let req = match method {
            "GET" => HttpRequest::get(url),
            "HEAD" => HttpRequest::head(url),
            "PUT" => HttpRequest::put(url),
            _ => HttpRequest::post(url),
        };
        let mut req = req
            .header("host", HOST)
            .unwrap()
            .header("x-forwarded-proto", "https")
            .unwrap()
            .header("authorization", basic)
            .unwrap();
        if let Some((ct, bytes)) = body {
            req = req
                .header("content-type", ct)
                .unwrap()
                .header("content-length", &bytes.len().to_string())
                .unwrap()
                .body(bytes);
        } else if method == "POST" {
            req = req.header("content-length", "0").unwrap();
        }
        self.client.send(req).await.unwrap()
    }

    async fn login(&self, key: &Key) -> (String, Value) {
        let (status, body) = self.ecr(key, "GetAuthorizationToken", json!({})).await;
        assert_eq!(status, 200, "{body}");
        let data = body["authorizationData"][0].clone();
        let raw = STANDARD
            .decode(data["authorizationToken"].as_str().unwrap())
            .unwrap();
        let login = String::from_utf8(raw).unwrap();
        assert!(login.starts_with("AWS:gecr1."), "{login}");
        (format!("Basic {}", STANDARD.encode(&login)), data)
    }

    fn quarantine(&self, principal_id: &str) -> Result<()> {
        self.persist_quarantine(principal_id)?;
        self.gw.sync_quarantine_now()
    }
    fn persist_quarantine(&self, principal_id: &str) -> Result<()> {
        let record = QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: principal_id.into(),
                reason: "ecr e2e".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-ecr-1".into(),
            quarantined_at_ms: model::time::now_ms(),
            quarantined_by: "controller".into(),
        };
        self.mem
            .transact_write(&contracts::shield::put_quarantine_record_transact(
                self.quarantine_tid,
                &record,
                None,
            )?)?;
        Ok(())
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Keep the genuine `gecr1.` claims (real access key) but replace the MAC.
fn forge_mac(basic: &str) -> String {
    let raw = STANDARD
        .decode(basic.strip_prefix("Basic ").unwrap())
        .unwrap();
    let login = String::from_utf8(raw).unwrap();
    let (body, _) = login.rsplit_once('.').unwrap();
    let forged = format!("{body}.{}", URL_SAFE_NO_PAD.encode([0u8; 32]));
    format!("Basic {}", STANDARD.encode(forged))
}

#[tokio::test]
async fn ecr_sigv4_login_token_drives_oci_push_pull_and_fails_closed_on_quarantine() -> Result<()> {
    let h = Harness::start().await?;
    let key = h
        .key(
            "ecr-admin",
            json!([{"Effect": "Allow", "Action": "ecr:*", "Resource": "*"}]),
        )
        .await;

    let (status, body) = h
        .ecr(
            &key,
            "CreateRepository",
            json!({"repositoryName": "team/app"}),
        )
        .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["repository"]["repositoryArn"],
        "arn:aws:ecr:us-east-1:000000000000:repository/team/app"
    );
    assert_eq!(body["repository"]["registryId"], "000000000000");

    let (basic, data) = h.login(&key).await;
    assert_eq!(data["proxyEndpoint"], format!("https://{HOST}"));
    let expires = data["expiresAt"].as_u64().unwrap();
    let now = model::time::now_secs();
    assert!(expires > now && expires <= now + 12 * 3600);

    // OCI v2 push (ecr:PutImage/UploadLayerPart) + pull (ecr:BatchGetImage) with the login token.
    let config = br#"{"architecture":"amd64","os":"linux"}"#.to_vec();
    let layer = b"gamja-ecr-layer".to_vec();
    for blob in [&config, &layer] {
        let path = format!("/team/app/blobs/uploads/?digest={}", digest(blob));
        let res = h
            .oci(
                "POST",
                &path,
                &basic,
                Some(("application/octet-stream", blob.to_vec())),
            )
            .await;
        assert_eq!(res.status, 201);
    }
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": digest(&config), "size": config.len()},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": digest(&layer), "size": layer.len()}]
    }))
    .unwrap();
    let put = h
        .oci(
            "PUT",
            "/team/app/manifests/v1",
            &basic,
            Some((OCI_MANIFEST, manifest.clone())),
        )
        .await;
    assert_eq!(put.status, 201);
    let pulled = h.oci("GET", "/team/app/manifests/v1", &basic, None).await;
    assert_eq!(pulled.status, 200);
    assert_eq!(pulled.body.as_ref(), manifest.as_slice());

    // ECR JSON 1.1 image APIs see the OCI-pushed image.
    let repo = json!({"repositoryName": "team/app"});
    let (status, body) = h.ecr(&key, "DescribeImages", repo.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["imageDetails"].as_array().unwrap().len(), 1);
    let (status, body) = h.ecr(&key, "ListImages", repo.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["imageIds"][0]["imageTag"], "v1");
    let ids = json!({"repositoryName": "team/app", "imageIds": [{"imageTag": "v1"}]});
    let (status, body) = h.ecr(&key, "BatchGetImage", ids.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["images"].as_array().unwrap().len(), 1);

    // Tampered and foreign tokens fail closed; native Basic callers are untouched.
    let tampered = format!("Basic {}", STANDARD.encode("AWS:gecr1.AAAA.BBBB"));
    assert_eq!(
        h.oci("GET", "/team/app/manifests/v1", &tampered, None)
            .await
            .status,
        401
    );

    // Quarantining the access key immediately rejects the already-minted login token.
    h.quarantine(&key.access)?;
    let blocked = h
        .oci("POST", "/team/app/blobs/uploads/", &basic, None)
        .await;
    assert_eq!(blocked.status, 403);
    // A forged token naming the quarantined key is rejected as unauthenticated (401) before
    // any quarantine state is observable: no quarantine-status oracle.
    let forged = forge_mac(&basic);
    let res = h
        .oci("POST", "/team/app/blobs/uploads/", &forged, None)
        .await;
    assert_eq!(res.status, 401);
    let (status, body) = h.ecr(&key, "BatchDeleteImage", ids).await;
    assert_eq!(status, 400);
    assert_eq!(body["__type"], "AccessDeniedException");
    h.gw.shutdown().await
}

#[tokio::test]
async fn ecr_policies_in_aws_canonical_and_legacy_arn_forms_authorize_consistently() -> Result<()> {
    let h = Harness::start().await?;
    let cases = [
        (
            "aws",
            "arn:aws:ecr:us-east-1:000000000000:repository/team/*",
            true,
        ),
        (
            "canonical",
            "arn:gamja:registry:us-east-1:root:repository/team/*",
            true,
        ),
        ("legacy", "arn:gamja:registry:::repository/team/*", false),
        (
            "missing-region",
            "arn:gamja:registry::root:repository/team/*",
            false,
        ),
        (
            "missing-namespace",
            "arn:gamja:registry:us-east-1::repository/team/*",
            false,
        ),
        (
            "region",
            "arn:aws:ecr:eu-west-1:000000000000:repository/team/*",
            false,
        ),
        (
            "namespace",
            "arn:gamja:registry:us-east-1:other:repository/team/*",
            false,
        ),
        (
            "repo",
            "arn:aws:ecr:us-east-1:000000000000:repository/other/*",
            false,
        ),
    ];
    for (name, resource, allowed) in cases {
        let key = h
            .key(
                &format!("ecr-{name}"),
                json!([{"Effect": "Allow", "Action": ["ecr:CreateRepository", "ecr:DeleteRepository"], "Resource": resource}]),
            )
            .await;
        let repo = json!({"repositoryName": format!("team/{name}")});
        let (status, body) = h.ecr(&key, "CreateRepository", repo.clone()).await;
        if allowed {
            assert_eq!(status, 200, "{name}: {body}");
            let (status, body) = h.ecr(&key, "DeleteRepository", repo).await;
            assert_eq!(status, 200, "{name}: {body}");
        } else {
            assert_eq!(status, 400, "{name}: {body}");
            assert_eq!(body["__type"], "AccessDeniedException", "{name}");
        }
    }
    // Unsigned ECR calls are rejected before the body is read.
    let unsigned = h
        .client
        .send(
            HttpRequest::post(format!("https://{}/", h.gw.registry_addr()))
                .header("host", HOST)
                .unwrap()
                .header("x-forwarded-proto", "https")
                .unwrap()
                .header(amz::TARGET, &format!("{TARGET}DescribeRepositories"))
                .unwrap()
                .body(b"{}".to_vec()),
        )
        .await
        .unwrap();
    assert_eq!(unsigned.status, 400);
    h.gw.shutdown().await
}

#[tokio::test]
async fn ecr_login_token_honours_explicit_deny_on_any_equivalent_action() -> Result<()> {
    let h = Harness::start().await?;
    let shapes = [
        (
            "deny-ecr-put",
            json!([
                {"Effect": "Allow", "Action": "ecr:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "ecr:PutImage", "Resource": "*"}
            ]),
        ),
        (
            "deny-registry-push",
            json!([
                {"Effect": "Allow", "Action": "ecr:*", "Resource": "*"},
                {"Effect": "Deny", "Action": "registry:Push", "Resource": "*"}
            ]),
        ),
    ];
    for (name, statements) in shapes {
        let key = h.key(name, statements).await;
        let (basic, _) = h.login(&key).await;
        // Sibling `ecr:GetAuthorizationToken` still grants discovery with the same token.
        assert_eq!(h.oci("GET", "/", &basic, None).await.status, 200, "{name}");
        // `ecr:UploadLayerPart` is allowed, but the explicit Deny on an equivalent push action
        // must win over the sibling Allow.
        let push = h
            .oci("POST", "/team/app/blobs/uploads/", &basic, None)
            .await;
        assert_eq!(push.status, 403, "{name}");
    }
    h.gw.shutdown().await
}

#[tokio::test]
async fn ecr_sts_login_token_is_bounded_by_session_and_dies_on_revocation() -> Result<()> {
    let h = Harness::start().await?;
    let writer = h.writer().await;
    let (key, session_expires_at) = h
        .sts_key(
            &writer,
            "ecr-sts",
            json!([{"Effect": "Allow", "Action": "ecr:*", "Resource": "*"}]),
        )
        .await;

    // GetAuthorizationToken signed with `x-amz-security-token` never outlives the STS session.
    let (basic, data) = h.login(&key).await;
    let expires = data["expiresAt"].as_u64().unwrap();
    assert!(expires > model::time::now_secs());
    assert!(
        expires <= session_expires_at,
        "{expires} > {session_expires_at}"
    );

    // The STS-bound token drives OCI v2 push.
    let blob = b"gamja-ecr-sts-layer".to_vec();
    let path = format!("/team/sts/blobs/uploads/?digest={}", digest(&blob));
    let res = h
        .oci(
            "POST",
            &path,
            &basic,
            Some(("application/octet-stream", blob)),
        )
        .await;
    assert_eq!(res.status, 201);
    assert_eq!(h.oci("GET", "/", &basic, None).await.status, 200);

    // Revoking the STS session on the control plane invalidates the already-minted login
    // token on `/v2/*` once the gateway syncs the bumped revocation epoch.
    let admin = writer
        .local_login(
            Ipv4Addr::LOCALHOST.into(),
            "admin",
            ADMIN_PW.to_owned().into(),
        )
        .await?;
    writer
        .revoke(&admin.cookie, &admin.csrf_token, &key.access)
        .await?;
    h.sync_gateway_epochs();
    assert_eq!(h.oci("GET", "/", &basic, None).await.status, 401);
    let path = "/team/sts/blobs/uploads/";
    assert_eq!(h.oci("POST", path, &basic, None).await.status, 401);
    let (status, body) = h.ecr(&key, "DescribeRepositories", json!({})).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["__type"], "UnrecognizedClientException");

    // Revoking a static IAM credential invalidates its minted login token the same way.
    let static_key = h
        .key(
            "ecr-static",
            json!([{"Effect": "Allow", "Action": "ecr:*", "Resource": "*"}]),
        )
        .await;
    let (static_basic, _) = h.login(&static_key).await;
    assert_eq!(h.oci("GET", "/", &static_basic, None).await.status, 200);
    writer
        .revoke_static_key(&admin.cookie, &admin.csrf_token, &static_key.access)
        .await?;
    h.sync_gateway_epochs();
    assert_eq!(h.oci("GET", "/", &static_basic, None).await.status, 401);
    h.gw.shutdown().await
}

#[tokio::test]
async fn streaming_plane_isolation() -> Result<()> {
    use gateway_kit::{
        PlaneClass,
        http::test_support::{assert_stream_metrics, single_slot_planes},
    };
    let h = Harness::start_with(|cfg| {
        cfg.base.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        cfg.base.plane_isolation = Some(single_slot_planes());
    })
    .await?;
    let key = h
        .key(
            "planes",
            json!([{"Effect":"Allow","Action":"ecr:*","Resource":"*"}]),
        )
        .await;
    let plane = h.gw.plane();
    let pre = plane.try_acquire_preauth().unwrap();
    let busy = h.oci("GET", "/", "invalid", None).await;
    assert_eq!(busy.status, 429);
    assert_eq!(busy.headers["retry-after"], "3");
    assert_eq!(
        serde_json::from_slice::<Value>(&busy.body).unwrap()["errors"][0]["code"],
        "TOOMANYREQUESTS"
    );
    let (status, body) = h.ecr(&key, "DescribeRepositories", json!({})).await;
    assert_eq!(status, 429);
    assert_eq!(body["__type"], "LimitExceededException");
    assert_eq!(plane.snapshot().control.admitted_total, 0);
    drop(pre);
    let (basic, _) = h.login(&key).await;
    let repo = json!({"repositoryName":"team/planes"});
    assert_eq!(h.ecr(&key, "CreateRepository", repo.clone()).await.0, 200);
    let dp = plane.try_acquire_post_auth(PlaneClass::Data).unwrap();
    assert_eq!(
        h.oci("GET", "/team/planes/manifests/latest", &basic, None)
            .await
            .status,
        429
    );
    let images = json!({"repositoryName":"team/planes","imageIds":[{"imageTag":"latest"}]});
    assert_eq!(h.ecr(&key, "BatchGetImage", images.clone()).await.0, 429);
    assert_eq!(h.ecr(&key, "DescribeRepositories", json!({})).await.0, 200);
    assert_eq!(h.oci("GET", "/", &basic, None).await.status, 200);
    drop(dp);
    let cp = plane.try_acquire_post_auth(PlaneClass::Control).unwrap();
    assert_eq!(h.oci("GET", "/", &basic, None).await.status, 429);
    assert_eq!(h.ecr(&key, "GetAuthorizationToken", json!({})).await.0, 429);
    assert_eq!(h.ecr(&key, "BatchGetImage", images).await.0, 200);
    assert_eq!(
        h.oci("GET", "/team/planes/manifests/latest", &basic, None)
            .await
            .status,
        404
    );
    drop(cp);
    h.persist_quarantine(&key.access)?;
    let before = plane.snapshot().control.admitted_total;
    let (status, body) = h.ecr(&key, "DeleteRepository", repo).await;
    assert_eq!(status, 400);
    assert_eq!(body["__type"], "AccessDeniedException");
    assert_eq!(plane.snapshot().control.admitted_total, before);
    assert_stream_metrics(h.gw.metrics_addr().unwrap(), plane).await;
    h.gw.shutdown().await
}
