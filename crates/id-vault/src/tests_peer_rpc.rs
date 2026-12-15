//! Internal STS peer RPCs over real cluster mTLS on the id-vault listener composition:
//! Function uses service sessions and Registry and WebDAV use web identity.
//! Peer-RPC-only roles never reach the public front door and
//! roles outside the listener admission set are rejected before routing.

use crate::{
    crypto::StaticAutoUnseal,
    http::{handle_hyper_request, listener_peer_roles},
    tests::{TestVaultHandle, open_test_vault},
};
use auth::authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput};
use bytes::Bytes;
use contracts::authz::{BEDROCK_SERVICE_PRINCIPAL, LAMBDA_SERVICE_PRINCIPAL};
use gateway_kit::http::{
    ClusterHttpClient, ClusterHttpClientConfig, HttpServerConfig, IdVaultStsClient, PeerRole,
    serve_api_http, test_support::ClusterTestPki, verified_peer,
};
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use model::Error;
use serde_json::json;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::id_vault_rpc::{
    AssumeRoleAsServiceRequest, AssumeRoleWithWebIdentityRequest, IdVaultRpc,
    ImportAutoRagSecretRequest, ImportedAutoRagSecret, ResolveServiceSecretRequest, Service,
    WebIdentityPort,
};

pub(crate) const EXEC_ROLE: &str = "arn:gamja:iam::root:role/lambda-exec";

struct Listener {
    _vault: TestVaultHandle,
    pki: ClusterTestPki,
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<model::Result<()>>,
}

impl Listener {
    async fn start() -> Self {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x5au8; 32])))
            .await
            .unwrap();
        Self::with_vault(vault).await
    }

    async fn with_vault(vault: TestVaultHandle) -> Self {
        vault.svc.bootstrap_auto_unseal().unwrap();
        seed_lambda_exec_role(&vault.svc.authority);
        let pki = ClusterTestPki::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopping) = watch::channel(false);
        let svc = Arc::clone(&vault.svc);
        // Same composition and admission set as the id-vault node `:8084` listener.
        let task = tokio::spawn(serve_api_http(
            listener,
            Some(pki.slot(PeerRole::IdVault, "id-vault-0")),
            HttpServerConfig::api(8, Duration::from_secs(5), Duration::from_millis(200))
                .with_allowed_roles(listener_peer_roles()),
            stopping,
            move |req: http::Request<hyper::body::Incoming>, peer: Option<SocketAddr>| {
                let svc = Arc::clone(&svc);
                async move {
                    let principal = verified_peer(req.extensions()).cloned();
                    handle_hyper_request(svc, req, peer.map(|p| p.ip()), principal.as_ref()).await
                }
            },
        ));
        Self {
            _vault: vault,
            pki,
            addr,
            stop,
            task,
        }
    }

    fn origin(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    fn sts_client(&self, role: PeerRole) -> IdVaultStsClient {
        let slot = self.pki.slot(role, &format!("{role}-0"));
        IdVaultStsClient::new(&self.origin(), Some(slot)).unwrap()
    }

    async fn raw_status(&self, role: PeerRole, path: &str) -> StatusCode {
        let client = ClusterHttpClient::new(
            Some(self.pki.slot(role, &format!("{role}-raw"))),
            ClusterHttpClientConfig::default(),
        );
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}{path}", self.origin()))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"Action=GetCallerIdentity&Version=2011-06-15",
            )))
            .unwrap();
        client.send(request).await.unwrap().status()
    }

    fn authority(&self) -> &Arc<auth::Authority> {
        &self._vault.svc.authority
    }

    async fn shutdown(self) {
        self.stop.send(true).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

/// Seed the `root` namespace and the `lambda-exec` role trusted by the Lambda service principal.
pub(crate) fn seed_lambda_exec_role(authority: &auth::Authority) {
    let store = authority.authz_store();
    store
        .upsert_namespace(
            &ActorAuthority::root(),
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();
    store
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: "root".into(),
                name: "lambda-exec".into(),
                description: None,
                trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                    "Effect":"Allow",
                    "Principal":{"Service":LAMBDA_SERVICE_PRINCIPAL},
                    "Action":"sts:AssumeRole",
                }]})
                .to_string(),
                attached_policies: vec![],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    let _ = authority.sync_authz_epoch().unwrap();
}

pub(crate) fn assume_request() -> AssumeRoleAsServiceRequest {
    AssumeRoleAsServiceRequest {
        role_arn: EXEC_ROLE.into(),
        role_session_name: "function-orders".into(),
        duration_seconds: 3600,
        policy: None,
        tags: Vec::new(),
    }
}

async fn web_identity_token(authority: &auth::Authority) -> (String, JoinHandle<()>) {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
    use jsonwebtoken::{Algorithm, EncodingKey, Header};

    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", socket.local_addr().unwrap());
    let key = SigningKey::from_bytes(&[42; 32]);
    let discovery = json!({"issuer":issuer, "jwks_uri":format!("{issuer}/jwks"),
        "authorization_endpoint":format!("{issuer}/authorize"), "token_endpoint":format!("{issuer}/token"),
        "code_challenge_methods_supported":["S256"]}).to_string();
    let jwks = json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"test","alg":"EdDSA",
        "use":"sig","x":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())}]})
    .to_string();
    let task = tokio::spawn(async move {
        loop {
            let (stream, _) = streaming::net::accept_resilient(&socket).await;
            let service = hyper::service::service_fn(|req: Request<hyper::body::Incoming>| {
                let body = if req.uri().path() == "/jwks" {
                    &jwks
                } else {
                    &discovery
                };
                std::future::ready(Ok::<_, std::convert::Infallible>(http::Response::new(
                    Full::new(Bytes::copy_from_slice(body.as_bytes())),
                )))
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .keep_alive(false)
                .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                .await;
        }
    });
    let mut config = auth::OidcConfig::new(&issuer, "storage");
    config.allowed_algorithms = vec![Algorithm::EdDSA];
    authority
        .reload_external_auth(auth::ExternalAuthState {
            oidc: Some(config),
            saml: None,
            scim: auth::ScimConfig::new(),
        })
        .await
        .unwrap();
    let now = model::time::now_secs();
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("test".into());
    let jwt = jsonwebtoken::encode(
        &header,
        &json!({"iss":issuer,"sub":"alice","aud":"storage","iat":now-1,"exp":now+600}),
        &EncodingKey::from_ed_der(key.to_pkcs8_der().unwrap().as_bytes()),
    )
    .unwrap();
    (jwt, task)
}

#[tokio::test]
async fn web_identity_mint_binds_peer_and_persists_session_and_audit() {
    let vault = crate::tests::open_test_vault_with_auth(
        Arc::new(StaticAutoUnseal::from_bytes([0x5au8; 32])),
        |cfg| cfg.network.allow_insecure_loopback = true,
    )
    .await
    .unwrap();
    let listener = Listener::with_vault(vault).await;
    let authority = listener.authority();
    let (jwt, issuer) = web_identity_token(authority).await;
    authority
        .authz_store()
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: "root".into(),
                name: "storage".into(),
                description: None,
                trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                    "Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity",
                    "Condition":{"StringEquals":{"gamja:sub":"alice"}}
                }]})
                .to_string(),
                attached_policies: vec![],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    authority.sync_authz_epoch().unwrap();
    let mut request = AssumeRoleWithWebIdentityRequest {
        token: jwt.into(),
        role_arn: "arn:gamja:iam::root:role/storage".into(),
        role_session_name: "gw-webdav".into(),
        duration_seconds: None,
    };
    let audit = &listener._vault.svc.audit;
    let before = audit.verify_chain().unwrap();
    for role in [
        PeerRole::GatewayRegistry,
        PeerRole::GatewayFunction,
        PeerRole::Agent,
        PeerRole::GatewayS3,
        PeerRole::GatewayRdb,
        PeerRole::Edge,
    ] {
        let result = listener
            .sts_client(role)
            .assume_role_with_web_identity(&request)
            .await;
        assert!(matches!(result, Err(Error::Unauthorized)), "{role}");
    }
    assert_eq!(audit.verify_chain().unwrap(), before);
    for (role, name) in [
        (PeerRole::GatewayWebdav, "gw-webdav"),
        (PeerRole::GatewayRegistry, "gw-registry"),
    ] {
        request.role_session_name = name.into();
        let minted = listener
            .sts_client(role)
            .assume_role_with_web_identity(&request)
            .await
            .unwrap();
        assert!(
            minted
                .assumed_role_arn
                .ends_with(&format!("/storage/{name}"))
        );
        assert!(
            authority
                .signing_session(&minted.access_key_id)
                .await
                .unwrap()
                .is_some()
        );
        let event = audit.list(0, 50).unwrap().pop().unwrap();
        assert_eq!(
            event.action,
            contracts::iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY
        );
        assert_eq!(event.actor, format!("arn:gamja:peer:::{role}/{role}-0"));
        assert_eq!(event.target, request.role_arn);
        assert_eq!(event.outcome, "intent");
    }
    assert_eq!(audit.verify_chain().unwrap(), before + 2);
    issuer.abort();
    listener.shutdown().await;
}

#[tokio::test]
async fn gateway_function_mints_and_revokes_service_sessions_over_mtls() {
    let listener = Listener::start().await;
    let client = listener.sts_client(PeerRole::GatewayFunction);
    let minted = client
        .assume_role_as_service(&assume_request())
        .await
        .unwrap();
    assert!(auth::sts::is_sts_access_key(&minted.access_key_id));
    assert_eq!(
        minted.assumed_role_arn.split('/').nth(1),
        Some("lambda-exec")
    );
    assert!(
        listener
            .authority()
            .signing_session(&minted.access_key_id)
            .await
            .unwrap()
            .is_some(),
        "id-vault persisted the minted session"
    );
    assert!(minted.expiration > model::time::now_secs() + 3000);

    client
        .revoke_sts_credential(&minted.access_key_id)
        .await
        .unwrap();
    assert!(
        listener
            .authority()
            .signing_session(&minted.access_key_id)
            .await
            .unwrap()
            .is_none()
    );
    // Revocation is idempotent.
    client
        .revoke_sts_credential(&minted.access_key_id)
        .await
        .unwrap();
    listener.shutdown().await;
}

#[tokio::test]
async fn other_peer_roles_are_denied_on_both_peer_rpcs() {
    let listener = Listener::start().await;
    let minted = listener
        .sts_client(PeerRole::GatewayFunction)
        .assume_role_as_service(&assume_request())
        .await
        .unwrap();
    for role in [PeerRole::GatewayS3, PeerRole::Edge] {
        let client = listener.sts_client(role);
        let denied = client.assume_role_as_service(&assume_request()).await;
        assert!(
            matches!(denied, Err(Error::Unauthorized)),
            "{role}: {denied:?}"
        );
        let denied = client.revoke_sts_credential(&minted.access_key_id).await;
        assert!(
            matches!(denied, Err(Error::Unauthorized)),
            "{role}: {denied:?}"
        );
    }
    assert!(
        listener
            .authority()
            .signing_session(&minted.access_key_id)
            .await
            .unwrap()
            .is_some(),
        "a denied revoke must leave the session intact"
    );
    listener.shutdown().await;
}

#[tokio::test]
async fn peer_rpc_only_roles_are_kept_off_the_front_door_and_unlisted_roles_off_the_listener() {
    let listener = Listener::start().await;
    for role in [
        PeerRole::GatewayFunction,
        PeerRole::GatewayRegistry,
        PeerRole::GatewayWebdav,
    ] {
        assert_eq!(
            listener.raw_status(role, "/").await,
            StatusCode::UNAUTHORIZED
        );
        for rpc in IdVaultRpc::ALL {
            if !rpc.peer_roles().contains(&role) {
                assert_eq!(
                    listener.raw_status(role, rpc.path()).await,
                    StatusCode::UNAUTHORIZED
                );
            }
        }
    }
    for rpc in IdVaultRpc::ALL {
        // The Agent listener is now admitted; only the two specific RPCs reach the parser.
        let expected = if rpc.peer_roles() == [PeerRole::Agent] {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::UNAUTHORIZED
        };
        assert_eq!(
            listener.raw_status(PeerRole::Agent, rpc.path()).await,
            expected
        );
        for role in [PeerRole::GatewayS3, PeerRole::GatewayRdb, PeerRole::Edge] {
            assert_eq!(
                listener.raw_status(role, rpc.path()).await,
                StatusCode::UNAUTHORIZED
            );
        }
    }
    assert_eq!(
        listener.raw_status(PeerRole::Agent, "/").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        listener.raw_status(PeerRole::Controller, "/").await,
        StatusCode::FORBIDDEN
    );
    listener.shutdown().await;
}

const AUTO_RAG_ROLE: &str = "gamja-auto-rag-service-role";
const KEY: &str = "unit-test-redacted-embedding-key";

fn import_request(account: &str, policy: &str) -> ImportAutoRagSecretRequest {
    ImportAutoRagSecretRequest {
        account_id: account.into(),
        policy_id: policy.into(),
        api_key: KEY.into(),
    }
}

fn resolve_request(account: &str, imported: &ImportedAutoRagSecret) -> ResolveServiceSecretRequest {
    ResolveServiceSecretRequest {
        account_id: account.into(),
        role_arn: imported.role_arn.clone(),
        secret_arn: imported.secret_arn.clone(),
        service: Service::AutoRag,
    }
}

fn seed_namespace(listener: &Listener, namespace: &str) {
    listener
        .authority()
        .authz_store()
        .upsert_namespace(
            &ActorAuthority::root(),
            UpsertNamespaceInput {
                namespace: namespace.into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();
}

fn edit_role(
    listener: &Listener,
    namespace: &str,
    trusted_service: &str,
    inline_policy_json: Option<String>,
) {
    listener.authority().authz_store().upsert_role(&ActorAuthority::root(), UpsertRoleInput {
        namespace: namespace.into(), name: AUTO_RAG_ROLE.into(), description: Some("tenant-edit".into()),
        trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
            "Effect":"Allow","Principal":{"Service":trusted_service},"Action":"sts:AssumeRole"
        }]}).to_string(),
        attached_policies: vec![], inline_policy_json, permission_boundary: None, max_session_secs: 3600,
        allow_console_admin: false, enabled: true,
    }).unwrap();
}

fn assert_one_secret(listener: &Listener, namespace: &str, policy: &str) {
    let svc = &listener._vault.svc;
    let name = format!("_gamja/auto-rag/{policy}");
    let items = svc
        .store
        .query_pk(
            svc.store.ids.vault_secrets,
            &crate::secrets::secret_pk(namespace, "main", &name),
            None,
            true,
            10,
        )
        .unwrap();
    assert_eq!(items.len(), 2, "one metadata row and one version row");
}

fn assert_canonical_role(listener: &Listener, namespace: &str, account: &str) {
    let roles = listener
        .authority()
        .authz_store()
        .list_roles(namespace, None, 10)
        .unwrap();
    let roles = roles
        .items
        .iter()
        .filter(|r| r.name == AUTO_RAG_ROLE)
        .collect::<Vec<_>>();
    assert_eq!(roles.len(), 1);
    let role = roles[0];
    assert!(role.enabled);
    assert!(!role.allow_console_admin);
    assert!(role.attached_policies.is_empty());
    assert!(role.permission_boundary.is_none());
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&role.trust_policy_json).unwrap(),
        json!({"Version":"2012-10-17","Statement":[{
            "Effect":"Allow","Principal":{"Service":BEDROCK_SERVICE_PRINCIPAL},"Action":"sts:AssumeRole"
        }]})
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(role.inline_policy_json.as_ref().unwrap())
            .unwrap(),
        json!({"Version":"2012-10-17","Statement":[{
            "Effect":"Allow","Action":"secretsmanager:GetSecretValue","Resource":format!("arn:gamja:secretsmanager:us-east-1:{account}:secret:_gamja/auto-rag/*")
        }]})
    );
}

#[tokio::test]
async fn import_is_idempotent_and_resolution_audits_without_releasing_credentials() {
    let listener = Listener::start().await;
    let client = listener.sts_client(PeerRole::Agent);
    let imported = client
        .import_auto_rag_secret(&import_request("root", "docs"))
        .await
        .unwrap();
    let epoch = listener.authority().authz_store().epoch().unwrap();
    let mut repeat = import_request("000000000000", "docs");
    repeat.api_key = "different-key".into();
    assert_eq!(
        client.import_auto_rag_secret(&repeat).await.unwrap(),
        imported
    );
    assert_eq!(
        listener.authority().authz_store().epoch().unwrap(),
        epoch,
        "must not write existing role again"
    );
    assert_one_secret(&listener, "root", "docs");
    assert_canonical_role(&listener, "root", "000000000000");
    let value = client
        .resolve_service_secret(&resolve_request("root", &imported))
        .await
        .unwrap();
    assert_eq!(value.value.as_slice(), KEY.as_bytes());
    assert!(!format!("{value:?}").contains(KEY));
    let svc = &listener._vault.svc;
    let logs = svc.audit.list(0, 50).unwrap();
    assert!(
        logs.iter()
            .any(|event| event.action == "secretsmanager:GetSecretValue"
                && event.actor.ends_with("/auto-rag")
                && event.outcome == "ok")
    );
    assert!(!format!("{logs:?}").contains(KEY));
    listener.shutdown().await;
}

#[tokio::test]
async fn resolve_denies_cross_account_role_and_secret_arns() {
    let listener = Listener::start().await;
    seed_namespace(&listener, "other");
    let client = listener.sts_client(PeerRole::Agent);
    let own = client
        .import_auto_rag_secret(&import_request("root", "docs"))
        .await
        .unwrap();
    let other = client
        .import_auto_rag_secret(&import_request("other", "docs"))
        .await
        .unwrap();
    let mut bad = resolve_request("root", &own);
    bad.role_arn = other.role_arn;
    assert!(matches!(
        client.resolve_service_secret(&bad).await,
        Err(Error::Unauthorized)
    ));
    let mut bad = resolve_request("root", &own);
    bad.secret_arn = other.secret_arn;
    assert!(matches!(
        client.resolve_service_secret(&bad).await,
        Err(Error::Unauthorized)
    ));
    listener.shutdown().await;
}

#[tokio::test]
async fn resolve_denies_incorrect_service_trust_and_import_preserves_tenant_edit() {
    let listener = Listener::start().await;
    let client = listener.sts_client(PeerRole::Agent);
    let imported = client
        .import_auto_rag_secret(&import_request("root", "docs"))
        .await
        .unwrap();
    let store = listener.authority().authz_store();
    let role = store.get_role("root", AUTO_RAG_ROLE).unwrap().unwrap();
    edit_role(
        &listener,
        "root",
        LAMBDA_SERVICE_PRINCIPAL,
        role.inline_policy_json,
    );
    let edited = store.get_role("root", AUTO_RAG_ROLE).unwrap().unwrap();
    let epoch = store.epoch().unwrap();
    let second = client
        .import_auto_rag_secret(&import_request("root", "different-policy"))
        .await
        .unwrap();
    assert_eq!(second.role_arn, imported.role_arn);
    assert_ne!(second.secret_arn, imported.secret_arn);
    assert_eq!(
        store.get_role("root", AUTO_RAG_ROLE).unwrap().unwrap(),
        edited
    );
    assert_eq!(store.epoch().unwrap(), epoch);
    assert!(matches!(
        client
            .resolve_service_secret(&resolve_request("root", &second))
            .await,
        Err(Error::Unauthorized)
    ));
    listener.shutdown().await;
}

#[tokio::test]
async fn resolve_denies_role_without_permission_and_revocation_on_next_call() {
    let listener = Listener::start().await;
    let client = listener.sts_client(PeerRole::Agent);
    let imported = client
        .import_auto_rag_secret(&import_request("root", "docs"))
        .await
        .unwrap();
    let request = resolve_request("root", &imported);
    assert_eq!(
        client
            .resolve_service_secret(&request)
            .await
            .unwrap()
            .value
            .as_slice(),
        KEY.as_bytes()
    );
    edit_role(&listener, "root", BEDROCK_SERVICE_PRINCIPAL, None);
    let error = client.resolve_service_secret(&request).await.unwrap_err();
    assert!(matches!(error, Error::Unauthorized));
    assert!(!format!("{error:?}").contains(KEY));
    let logs = listener._vault.svc.audit.list(0, 50).unwrap();
    assert!(
        logs.iter()
            .any(|event| event.action == "secretsmanager:GetSecretValue"
                && event.actor.ends_with("/auto-rag")
                && event.outcome == "denied")
    );
    assert!(!format!("{logs:?}").contains(KEY));
    listener
        .authority()
        .authz_store()
        .delete_role(&ActorAuthority::root(), "root", AUTO_RAG_ROLE)
        .unwrap();
    assert!(matches!(
        client.resolve_service_secret(&request).await,
        Err(Error::Unauthorized)
    ));
    listener.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_imports_leave_one_role_and_one_secret() {
    let listener = Listener::start().await;
    seed_namespace(&listener, "account-a");
    let client_a = listener.sts_client(PeerRole::Agent);
    let client_b = listener.sts_client(PeerRole::Agent);
    let request = import_request("account-a", "docs");
    let (a, b) = tokio::join!(
        client_a.import_auto_rag_secret(&request),
        client_b.import_auto_rag_secret(&request)
    );
    assert_eq!(a.unwrap(), b.unwrap());
    assert_canonical_role(&listener, "account-a", "account-a");
    assert_one_secret(&listener, "account-a", "docs");
    listener.shutdown().await;
}

#[tokio::test]
async fn import_rejects_names_outside_reserved_prefix_before_writes() {
    let listener = Listener::start().await;
    let client = listener.sts_client(PeerRole::Agent);
    let store = listener.authority().authz_store();
    let epoch = store.epoch().unwrap();
    for id in ["../../unrelated", "/unrelated", "", ".."] {
        assert!(matches!(
            client
                .import_auto_rag_secret(&import_request("root", id))
                .await,
            Err(Error::InvalidArgument(_))
        ));
    }
    assert_eq!(store.epoch().unwrap(), epoch);
    assert!(store.get_role("root", AUTO_RAG_ROLE).unwrap().is_none());
    listener.shutdown().await;
}

#[tokio::test]
async fn resolve_fails_closed_when_role_changes_between_trust_and_policy_checks() {
    let listener = Listener::start().await;
    let client = listener.sts_client(PeerRole::Agent);
    let imported = client
        .import_auto_rag_secret(&import_request("root", "docs"))
        .await
        .unwrap();
    let store = listener.authority().authz_store();
    let inline_policy = store
        .get_role("root", AUTO_RAG_ROLE)
        .unwrap()
        .unwrap()
        .inline_policy_json
        .expect("imported role must grant GetSecretValue");
    let request = resolve_request("root", &imported);

    // Revision 1: trusts Bedrock, but grants no secret-read permission.
    edit_role(&listener, "root", BEDROCK_SERVICE_PRINCIPAL, None);
    assert!(matches!(
        client.resolve_service_secret(&request).await,
        Err(Error::Unauthorized)
    ));

    // Between the trust check (sees revision 1: Bedrock trust) and live secret-access evaluation
    // (sees revision 2: Lambda trust + GetSecretValue), update the role so no single revision
    // allows both checks. Resolution must fail closed and audit a denial without releasing the key.
    let audit_before = listener._vault.svc.audit.list(0, 50).unwrap().len();
    let error = listener
        ._vault
        .svc
        .secrets
        .resolve_service_secret_between_checks(request.clone(), BEDROCK_SERVICE_PRINCIPAL, || {
            edit_role(
                &listener,
                "root",
                LAMBDA_SERVICE_PRINCIPAL,
                Some(inline_policy.clone()),
            );
        })
        .unwrap_err();
    assert!(matches!(error, Error::Unauthorized));
    assert!(!format!("{error:?}").contains(KEY));

    // Revision 2 alone must also deny because Bedrock is no longer trusted.
    assert!(matches!(
        client.resolve_service_secret(&request).await,
        Err(Error::Unauthorized)
    ));

    let logs = listener._vault.svc.audit.list(0, 50).unwrap();
    assert!(logs.len() > audit_before);
    assert!(
        logs[audit_before..]
            .iter()
            .any(|event| event.action == "secretsmanager:GetSecretValue"
                && event.actor.ends_with("/auto-rag")
                && event.outcome == "denied")
    );
    assert!(!format!("{logs:?}").contains(KEY));

    // Also verify revoking trust between checks on an initially valid role fails closed.
    edit_role(
        &listener,
        "root",
        BEDROCK_SERVICE_PRINCIPAL,
        Some(inline_policy.clone()),
    );
    let revoked_mid_flight = listener
        ._vault
        .svc
        .secrets
        .resolve_service_secret_between_checks(request, BEDROCK_SERVICE_PRINCIPAL, || {
            edit_role(
                &listener,
                "root",
                LAMBDA_SERVICE_PRINCIPAL,
                Some(inline_policy.clone()),
            );
        })
        .unwrap_err();
    assert!(matches!(revoked_mid_flight, Error::Unauthorized));
    listener.shutdown().await;
}
