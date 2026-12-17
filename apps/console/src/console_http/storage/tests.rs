use super::*;
#[path = "tests_discovery.rs"]
mod discovery;
use crate::{console_http::ConsoleHttpHandler, shared::tests::test_tables};
use auth::{
    Authority, Config,
    authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    test_support::MockOidcIdp,
    user::storage::{Directory, MoveOutcome, Node, Share, Storage},
};
use bytes::Bytes;
use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind};
use http::Request;
use http_body_util::{BodyExt, Full};
use model::{Error, Result};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

pub(crate) const ORIGIN: &str = "http://127.0.0.1:33334";

pub(crate) async fn start_oidc_idp(sub: &str, groups: &[&str], aud: &str) -> MockOidcIdp {
    MockOidcIdp::builder()
        .ed25519([29u8; 32], "move-key")
        .subject(sub)
        .groups(groups)
        .audience(aud)
        .start()
        .await
}

pub(crate) fn idp_config(idp: &MockOidcIdp, aud: &str) -> Config {
    let mut cfg = Config::new(ORIGIN).unwrap();
    cfg.network.allow_insecure_loopback = true;
    cfg.providers.oidc = Some(idp.oidc_config_for(aud));
    cfg
}

pub(crate) fn oidc_trust(issuer: &str, group: &str) -> String {
    json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRoleWithWebIdentity",
            "Condition": { "StringEquals": { "gamja:issuer": issuer, "gamja:claim/groups": [group] } }
        }]
    })
    .to_string()
}

pub(crate) fn upsert_role(
    auth: &Authority,
    name: &str,
    trust_json: &str,
    policy_json: &str,
) -> String {
    let actor = ActorAuthority::root();
    if auth.authz_store().get_namespace("root").unwrap().is_none() {
        auth.authz_store()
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
    }
    auth.authz_store()
        .upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: name.into(),
                description: None,
                trust_policy_json: trust_json.into(),
                attached_policies: Vec::new(),
                inline_policy_json: Some(policy_json.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    format!("arn:gamja:iam::root:role/{name}")
}

struct StoredFile {
    bytes: Vec<u8>,
    version: String,
}

struct MemFileStorage {
    shares: Vec<String>,
    fail_shares: Mutex<Option<&'static str>>,
    files: Mutex<BTreeMap<(String, String), StoredFile>>,
    move_calls: AtomicUsize,
}

impl MemFileStorage {
    fn share_metadata(id: &str) -> Share {
        Share {
            id: id.into(),
            name: id.into(),
            host: "127.0.0.1".into(),
            port: 2049,
            read_only: false,
            export_path: format!("/{id}"),
        }
    }

    fn new(shares: &[&str]) -> Self {
        Self {
            shares: shares.iter().map(|s| (*s).to_owned()).collect(),
            fail_shares: Mutex::new(None),
            files: Mutex::new(BTreeMap::new()),
            move_calls: AtomicUsize::new(0),
        }
    }

    fn seed(&self, share: &str, path: &str, bytes: &[u8], version: &str) {
        self.files.lock().insert(
            (share.to_owned(), path.to_owned()),
            StoredFile {
                bytes: bytes.to_vec(),
                version: version.to_owned(),
            },
        );
    }

    fn get_bytes(&self, share: &str, path: &str) -> Option<Vec<u8>> {
        self.files
            .lock()
            .get(&(share.to_owned(), path.to_owned()))
            .map(|f| f.bytes.clone())
    }

    fn get_version(&self, share: &str, path: &str) -> Option<String> {
        self.files
            .lock()
            .get(&(share.to_owned(), path.to_owned()))
            .map(|f| f.version.clone())
    }
}

impl Storage for MemFileStorage {
    fn share(&self, id: &str) -> Result<Arc<Share>> {
        if let Some(msg) = *self.fail_shares.lock() {
            return Err(Error::backend_message(msg));
        }
        if !self.shares.iter().any(|s| s == id) {
            return Err(Error::NotFound);
        }
        Ok(Arc::new(Self::share_metadata(id)))
    }
    fn shares(&self) -> Result<Vec<Share>> {
        if let Some(msg) = *self.fail_shares.lock() {
            return Err(Error::backend_message(msg));
        }
        Ok(self
            .shares
            .iter()
            .map(|id| Self::share_metadata(id))
            .collect())
    }
    fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
        Err(Error::NotFound)
    }
    fn stat(&self, _: &str, _: &str) -> Result<Node> {
        Err(Error::NotFound)
    }
    fn download(&self, _: &str, _: &str, _: &str, _: &mut dyn Write) -> Result<()> {
        Err(Error::NotFound)
    }
    fn upload(&self, _: &str, _: &str, _: &mut dyn Read) -> Result<Node> {
        Err(Error::NotFound)
    }
    fn replace(&self, _: &str, _: &str, _: &str, _: &mut dyn Read, _: &str) -> Result<Node> {
        Err(Error::NotFound)
    }
    fn mkdir(&self, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
    }
    fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
    }
    fn copy(&self, _: &str, _: &str, _: &str, _: &str, _: &str, _: &AtomicBool) -> Result<Node> {
        Err(Error::NotFound)
    }
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        _: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.move_calls.fetch_add(1, Ordering::SeqCst);
        let mut files = self.files.lock();
        let src_key = (share.to_owned(), path.to_owned());
        let entry = files.get(&src_key).ok_or(Error::NotFound)?;
        if entry.version != version {
            return Err(Error::Conflict("version mismatch".into()));
        }
        let moved = files.remove(&src_key).ok_or(Error::NotFound)?;
        files.insert((target_share.to_owned(), target.to_owned()), moved);
        Ok(MoveOutcome {
            source_removed: true,
        })
    }
}

fn build_handler(auth: Arc<Authority>, storage: Arc<MemFileStorage>) -> ConsoleHttpHandler {
    ConsoleHttpHandler {
        authority: auth,
        containers: None,
        user_catalog: None,
        user_objects: Some(storage.clone()),
        user_files: Some(storage),
        user_usage: None,
        uploads: None,
        user_registry: None,
        registry_region: "us-east-1".into(),
    }
}

fn post_json(uri: &str, payload: Value) -> Request<Full<Bytes>> {
    Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload.to_string())))
        .unwrap()
}

#[tokio::test]
async fn authenticated_cookie_with_invalid_owner_cannot_create_branch() -> Result<()> {
    use crate::{
        shared::auth_gate::authorize_http_caller,
        user_ops::{UserApiError, fixture_user_ops},
    };
    use contracts::{
        branch_rpc::{BranchRpcReq, BranchRpcResp, StackBranchRpcReq, StackBranchRpcResp},
        branch_stack::{BranchRequest, CreateStackReq, MemberService, MemberSpec},
    };
    use gateway_kit::security::SecuritySyncTracker;
    use transport::{
        AgentEndpoint, AgentPool, BranchRpcExtension, BranchRpcHandler, MultiplexServices,
    };

    struct CountingBranchRpc(AtomicUsize);
    impl BranchRpcHandler for CountingBranchRpc {
        fn handle_branch(&self, _: BranchRpcReq) -> Result<BranchRpcResp> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::Unauthorized)
        }
        fn handle_table_branch(
            &self,
            _: contracts::table::BranchTableRpcReq,
        ) -> Result<contracts::table::BranchTableRpcResp> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::Unauthorized)
        }
        fn handle_stack_branch(&self, _: StackBranchRpcReq) -> Result<StackBranchRpcResp> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(Error::Unauthorized)
        }
    }

    let idp = start_oidc_idp("AnOnYmOuS", &["operators"], "console").await;
    let auth = Authority::new(test_tables(), idp_config(&idp, "console")).await?;
    upsert_role(
        &auth,
        "operator",
        &oidc_trust(&idp.issuer, "operators"),
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
    );
    let session = idp.login(&auth).await?;
    let req = Request::get("/console/api/user/stack-branches")
        .header("cookie", format!("gamja_session={}", session.cookie))
        .body(())
        .unwrap();
    let caller = authorize_http_caller(
        &auth,
        &SecuritySyncTracker::default(),
        req.method(),
        req.headers(),
        ORIGIN,
    )
    .await?;
    assert_eq!(caller.principal, "AnOnYmOuS");
    assert!(caller.authz_principal.is_none());

    let rpc = Arc::new(CountingBranchRpc(AtomicUsize::new(0)));
    let mtls = crate::test_mtls::get();
    let ext = BranchRpcExtension::new(rpc.clone());
    let server = mtls.serve(MultiplexServices::default().with_extension(&ext)?)?;
    let pool = AgentPool::direct(AgentEndpoint::direct(server.address()), mtls.pool_cfg())?;
    let ops = fixture_user_ops(auth, pool)?;
    let create = CreateStackReq {
        name: "feature".into(),
        members: vec![MemberSpec::new(MemberService::S3, "shared-bucket")],
        as_of: contracts::branch::AsOfPoint::Latest,
        creation_token: None,
    };
    assert!(matches!(
        ops.console_branch(&caller, BranchRequest::CreateBranch(create))
            .await,
        Err(UserApiError::Forbidden(
            "invalid authenticated principal for branch authorization"
        ))
    ));
    assert_eq!(rpc.0.load(Ordering::SeqCst), 0);
    server.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn file_command_move_requires_source_read_and_leaves_source_unchanged_on_denial() {
    let idp = start_oidc_idp("move-user", &["operators"], "console").await;
    let auth = Authority::new(test_tables(), idp_config(&idp, "console"))
        .await
        .unwrap();
    let trust = oidc_trust(&idp.issuer, "operators");
    let storage = Arc::new(MemFileStorage::new(&["dataset-7"]));
    storage.seed("dataset-7", "private/secret.txt", b"top-secret", "v1");
    let handler = build_handler(auth.clone(), storage.clone());

    let denied_policies = [
        // Source delete + dest write/read, missing source read.
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:Delete","Resource":"arn:gamja:webdav:::share/dataset-7/private/*"},{"Effect":"Allow","Action":["webdav:Write","webdav:Read"],"Resource":"arn:gamja:webdav:::share/dataset-7/public/*"}]}"#,
        // Broad allow with explicit deny on source read.
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:*","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Deny","Action":"webdav:Read","Resource":"arn:gamja:webdav:::share/dataset-7/private/*"}]}"#,
        // Source read + dest write, missing source delete.
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:Read","Resource":"arn:gamja:webdav:::share/dataset-7/private/*"},{"Effect":"Allow","Action":"webdav:Write","Resource":"arn:gamja:webdav:::share/dataset-7/public/*"}]}"#,
        // Source read + delete, missing destination write.
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":["webdav:Read","webdav:Delete"],"Resource":"arn:gamja:webdav:::share/dataset-7/private/*"}]}"#,
    ];

    for policy in denied_policies {
        upsert_role(&auth, "files-mover", &trust, policy);
        let sess = idp.login(&auth).await.unwrap();
        let req = post_json(
            "/console/api/user/files/command",
            json!({"operation":"move","share":"dataset-7","path":"private/secret.txt","version":"v1","target":"public/stolen.txt","target_share":"dataset-7"}),
        );
        let err = handler
            .file_response(
                req,
                &sess.cookie,
                &sess.csrf_token,
                "/console/api/user/files/command",
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::Unauthorized),
            "expected Unauthorized, got {err:?}"
        );
        assert_eq!(storage.move_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            storage
                .get_bytes("dataset-7", "private/secret.txt")
                .as_deref(),
            Some(b"top-secret".as_slice())
        );
        assert_eq!(
            storage
                .get_version("dataset-7", "private/secret.txt")
                .as_deref(),
            Some("v1")
        );
        assert!(
            storage
                .get_bytes("dataset-7", "public/stolen.txt")
                .is_none()
        );
    }

    // Source read + delete and destination write (without destination read) succeeds.
    upsert_role(
        &auth,
        "files-mover",
        &trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":["webdav:Read","webdav:Delete"],"Resource":"arn:gamja:webdav:::share/dataset-7/private/*"},{"Effect":"Allow","Action":"webdav:Write","Resource":"arn:gamja:webdav:::share/dataset-7/public/*"}]}"#,
    );
    let sess = idp.login(&auth).await.unwrap();
    let resp = handler
        .file_response(
            post_json(
                "/console/api/user/files/command",
                json!({"operation":"move","share":"dataset-7","path":"private/secret.txt","version":"v1","target":"public/moved.txt","target_share":"dataset-7"}),
            ),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/files/command",
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["source_removed"], json!(true));
    assert_eq!(storage.move_calls.load(Ordering::SeqCst), 1);
    assert!(
        storage
            .get_bytes("dataset-7", "private/secret.txt")
            .is_none()
    );
    assert_eq!(
        storage
            .get_bytes("dataset-7", "public/moved.txt")
            .as_deref(),
        Some(b"top-secret".as_slice())
    );
}

#[tokio::test]
async fn object_command_move_requires_source_read_and_delete_consistently() {
    let idp = start_oidc_idp("obj-user", &["operators"], "console").await;
    let auth = Authority::new(test_tables(), idp_config(&idp, "console"))
        .await
        .unwrap();
    let trust = oidc_trust(&idp.issuer, "operators");
    let storage = Arc::new(MemFileStorage::new(&["bucket-a"]));
    storage.seed("bucket-a", "private/secret.bin", b"secret-obj", "v1");
    let handler = build_handler(auth.clone(), storage.clone());

    upsert_role(
        &auth,
        "obj-mover",
        &trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::bucket-a/private/*"},{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"arn:aws:s3:::bucket-a/public/*"}]}"#,
    );
    let sess = idp.login(&auth).await.unwrap();
    let denied = handler
        .file_response(
            post_json(
                "/console/api/user/objects/command",
                json!({"operation":"move","share":"bucket-a","path":"private/secret.bin","version":"v1","target":"public/stolen.bin","target_share":"bucket-a"}),
            ),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/objects/command",
        )
        .await
        .unwrap_err();
    assert!(matches!(denied, Error::Unauthorized));
    assert_eq!(storage.move_calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        storage
            .get_bytes("bucket-a", "private/secret.bin")
            .as_deref(),
        Some(b"secret-obj".as_slice())
    );

    upsert_role(
        &auth,
        "obj-mover",
        &trust,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:DeleteObject"],"Resource":"arn:aws:s3:::bucket-a/private/*"},{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::bucket-a/public/*"}]}"#,
    );
    let sess = idp.login(&auth).await.unwrap();
    let resp = handler
        .file_response(
            post_json(
                "/console/api/user/objects/command",
                json!({"operation":"move","share":"bucket-a","path":"private/secret.bin","version":"v1","target":"public/moved.bin","target_share":"bucket-a"}),
            ),
            &sess.cookie,
            &sess.csrf_token,
            "/console/api/user/objects/command",
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(storage.move_calls.load(Ordering::SeqCst), 1);
    assert!(
        storage
            .get_bytes("bucket-a", "private/secret.bin")
            .is_none()
    );
    assert_eq!(
        storage.get_bytes("bucket-a", "public/moved.bin").as_deref(),
        Some(b"secret-obj".as_slice())
    );
}

#[tokio::test]
async fn file_list_can_move_requires_source_read_for_directories() {
    let mut cfg = Config::new(ORIGIN).unwrap();
    cfg.network.allow_insecure_loopback = true;
    let auth = Authority::new(test_tables(), cfg).await.unwrap();
    let trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRole"}]}"#;
    let q = Query {
        share: "dataset-7".into(),
        path: String::new(),
        after: None,
        limit: 20,
    };
    let dir_node = || Node {
        name: "private".into(),
        kind: "directory".into(),
        size: 0,
        modified_unix_seconds: 1,
        mode: 0o755,
        uid: 0,
        gid: 0,
        version: "d1".into(),
    };

    for (name, policy, expected_move) in [
        (
            "dir-del-only",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":"webdav:Delete","Resource":"arn:gamja:webdav:::share/dataset-7/private"}]}"#,
            false,
        ),
        (
            "dir-read-del",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"webdav:List","Resource":["arn:gamja:webdav:::share/dataset-7","arn:gamja:webdav:::share/dataset-7/*"]},{"Effect":"Allow","Action":["webdav:Read","webdav:Delete"],"Resource":"arn:gamja:webdav:::share/dataset-7/private"}]}"#,
            true,
        ),
    ] {
        let role_arn = upsert_role(&auth, name, trust, policy);
        let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: role_arn.clone(),
            namespace: "root".into(),
            userid: name.into(),
            role_name: Some(name.into()),
            role_session_name: Some(name.into()),
            source_identity: None,
            issuer: Some("https://idp".into()),
            sub: Some(name.into()),
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::OidcCookie,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap();
        let access = auth::user::Access {
            is_admin: false,
            principal: name.into(),
            upload_owner: name.into(),
            role: Some(role_arn),
            authz_principal: Some(principal),
            authorizer: auth.authorizer().clone(),
            registry_only: false,
            revision: None,
        };
        let mut entries = vec![dir_node()];
        let encoded = encode_file_entries(&access, &q, false, &mut entries).unwrap();
        assert_eq!(encoded.len(), 1);
        assert_eq!(encoded[0]["can_delete"], json!(true));
        assert_eq!(encoded[0]["can_move"], json!(expected_move));
    }
}
