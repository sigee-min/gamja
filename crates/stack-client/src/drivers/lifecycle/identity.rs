//! Store, STS and Secrets Manager integration using the driver request documents.
use super::*;
use auth::authz::{ActorAuthority, apply_manifest};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use contracts::{table::PlatformTableClient, test_support::MemTable};

async fn identity() -> (Arc<auth::Authority>, impl Fn(&str) -> String) {
    use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
    use jsonwebtoken::{Algorithm, EncodingKey, Header};
    let key = SigningKey::from_bytes(&[19; 32]);
    let jwks = json!({"keys":[{"kty":"OKP","crv":"Ed25519","kid":"key","alg":"EdDSA","use":"sig","x":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())}]});
    let issuer = serve(move |req| {
        let url = format!("http://{}", req.headers()["host"].to_str().unwrap());
        if req.uri().path() == "/jwks" {
            return bytes(jwks.to_string());
        }
        bytes(
            json!({
                "issuer":url,
                "authorization_endpoint":format!("{url}/authorize"),
                "token_endpoint":format!("{url}/token"),
                "jwks_uri":format!("{url}/jwks"),
                "code_challenge_methods_supported":["S256"]
            })
            .to_string(),
        )
    })
    .await;
    let mut config = auth::Config::new("https://auth.example.test").unwrap();
    config.network.allow_insecure_loopback = true;
    let mut oidc = auth::OidcConfig::new(&issuer, "console");
    oidc.allowed_algorithms = vec![Algorithm::EdDSA];
    config.providers.oidc = Some(oidc);
    let table = Arc::new(MemTable::new());
    let auth = auth::Authority::new(PlatformTableClient::from_unified(table.clone()), config)
        .await
        .unwrap();
    let token = move |subject: &str| {
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some("key".into());
        let now = model::time::now_secs();
        jsonwebtoken::encode(
            &header,
            &json!({"iss":issuer,"sub":subject,"aud":"console","iat":now-1,"exp":now+600}),
            &EncodingKey::from_ed_der(key.to_pkcs8_der().unwrap().as_bytes()),
        )
        .unwrap()
    };
    (auth, token)
}
fn store_request(driver: &Data, node: &ResourceNode, store: &auth::AuthzStore) {
    let request = iam::request(driver, node, &Action::Create, "root").unwrap();
    let mut doc: Value = serde_json::from_slice(request.body()).unwrap();
    for key in ["policy_json", "trust_policy_json", "inline_policy_json"] {
        if !doc[key].is_null() {
            doc[key] = json!(doc[key].to_string())
        }
    }
    let actor = ActorAuthority::root();
    if driver.kind == Kind::IamPolicy {
        store
            .upsert_policy(&actor, serde_json::from_value(doc).unwrap())
            .unwrap();
    } else {
        store
            .upsert_role(&actor, serde_json::from_value(doc).unwrap())
            .unwrap();
    }
}
#[tokio::test]
async fn manifest_parity_and_kubernetes_subject() {
    let (auth, token) = identity().await;
    let store = auth.authz_store();
    let actor = ActorAuthority::root();
    let policy = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":iam_actions::s3::GET_OBJECT,"Resource":"*"}]});
    let graph = graph(json!({
        "apiVersion":"stack.gamja.io/v1alpha1","name":"shop",
        "iam":{"policies":{"reader":policy},"roles":{"worker":{
            "policies":["reader"],
            "trust":{"kubernetesServiceAccount":{"namespace":"default","name":"orders"}}
        }}}
    }));
    apply_manifest(
        store,
        &actor,
        serde_json::from_value(json!({"namespaces":[{"namespace":"root"}]})).unwrap(),
    )
    .unwrap();
    let api = client(|_| unreachable!()).await;
    for (kind, resource, name) in [
        (Kind::IamPolicy, ResourceKind::IamPolicy, "reader"),
        (Kind::IamRole, ResourceKind::IamRole, "worker"),
    ] {
        let node = graph.node(&ResourceAddr::new(resource, name)).unwrap();
        store_request(
            &Data {
                kind,
                client: api.clone(),
            },
            node,
            store,
        );
    }
    let trust = json!({
        "Version":"2012-10-17","Statement":[{
            "Effect":"Allow","Action":iam_actions::sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
            "Principal":"*","Condition":{"StringEquals":{"gamja:sub":"system:serviceaccount:default:orders"}}
        }]
    });
    let manifest = json!({"policies":[{"name":"reader","policy":policy}],"roles":[{"name":"worker","trust_policy":trust,"attached_policies":["reader"]}]});
    let report = apply_manifest(store, &actor, serde_json::from_value(manifest).unwrap()).unwrap();
    assert_eq!(report.skipped_unchanged, 2);
    let role = "arn:gamja:iam::root:role/worker";
    for (sub, ok) in [
        ("system:serviceaccount:default:orders", true),
        ("system:serviceaccount:other:orders", false),
        ("system:serviceaccount:default:other", false),
    ] {
        let (identity, token_exp) = auth
            .verify_external_workload_token(&token(sub))
            .await
            .unwrap();
        let result = auth
            .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
                identity,
                token_exp,
                email_verified: None,
                role_arn: role,
                session_name: "worker",
                duration_seconds: None,
                session_policy_json: None,
                tags: &[],
                transitive_tag_keys: &[],
                source_identity: None,
            })
            .await;
        assert_eq!(result.is_ok(), ok, "{sub} {:?}", result.err());
    }
}

async fn secret_call(
    vault: &id_vault::IdVaultService,
    creds: &Credentials,
    op: &str,
    body: Value,
) -> model::Result<Value> {
    let mut req = Request::post("https://id.example.test/")
        .header(headers::amz::TARGET, format!("secretsmanager.{op}"))
        .body(Bytes::from(body.to_string()))
        .unwrap();
    auth::sigv4::sign_request(
        &mut req,
        creds,
        REGION,
        "secretsmanager",
        model::time::now_secs(),
    )
    .unwrap();
    let caller = vault
        .iam
        .verify_sigv4(
            auth::SigV4Request {
                method: "POST",
                path: "/",
                query: "",
                headers: req.headers(),
                body: req.body(),
            },
            &["secretsmanager"],
        )
        .await
        .expect("verify signed secret request");
    vault
        .secrets
        .handle_target(op, &body, &caller, &Default::default())
}
#[tokio::test]
async fn execution_role_reads_only_the_configured_secret() -> model::Result<()> {
    let table = Arc::new(MemTable::new());
    let auth = auth::Authority::new(
        PlatformTableClient::from_unified(table.clone()),
        auth::Config::new("https://auth.example.test")?,
    )
    .await?;
    let ids = id_vault::tables::ensure_vault_tables(table.as_ref(), table.as_ref())?;
    let vault = id_vault::IdVaultService::new(
        id_vault::tables::VaultStore::new(table, ids),
        auth.clone(),
        Arc::new(id_vault::crypto::StaticAutoUnseal::from_bytes([42; 32])),
        id_vault::IdVaultConfig {
            region: REGION.into(),
            ..Default::default()
        },
        None,
    );
    vault.bootstrap_auto_unseal()?;
    apply_manifest(
        auth.authz_store(),
        &ActorAuthority::root(),
        serde_json::from_value(json!({"namespaces":[{"namespace":"root"}]})).unwrap(),
    )?;
    let graph = graph(input(json!({"bucket":"artifacts","key":"v.zip"})));
    let api = client(|_| unreachable!()).await;
    store_request(
        &Data {
            kind: Kind::IamRole,
            client: api,
        },
        graph
            .node(&ResourceAddr::new(ResourceKind::IamRole, "worker"))
            .unwrap(),
        auth.authz_store(),
    );
    let mut node = graph
        .node(&ResourceAddr::new(ResourceKind::Function, "orders"))
        .unwrap()
        .clone();
    node.desired["artifact"] = json!({"S3Bucket":"artifacts","S3Key":"v.zip"});
    let req = function::request(Kind::Function, &node, &Action::Create).unwrap();
    let config: Value = serde_json::from_slice(req.body()).unwrap();
    assert!(!config.to_string().contains("only-in-vault"));
    let arn = config["Environment"]["Variables"]["DB_PASSWORD_SECRET_ARN"]
        .as_str()
        .unwrap();
    let writer = auth.create_static_key_as_root(auth::static_key::CreateStaticKeyRequest {
        name:"fixture".into(),description:String::new(),namespace:None,role_arn:None,expires_at:None,
        policy_json:Some(json!({
            "Version":"2012-10-17",
            "Statement":[{"Effect":"Allow","Resource":"*","Action":iam_actions::secretsmanager::CREATE_SECRET}]
        }).to_string()),
    }).await?;
    let create = Credentials {
        access_key_id: writer.access_key,
        secret_access_key: writer.secret_access_key,
        session_token: None,
        expires_at: None,
    };
    for name in ["shop/db", "shop/other"] {
        secret_call(
            &vault,
            &create,
            "CreateSecret",
            json!({"Name":name,"SecretString":"only-in-vault"}),
        )
        .await
        .expect("create fixture secret");
    }
    let issued = auth
        .assume_role_as_service(
            contracts::authz::LAMBDA_SERVICE_PRINCIPAL,
            auth::sts::assume::AssumeRoleRequest {
                role_arn: config["Role"].as_str().unwrap(),
                role_session_name: "orders",
                ..Default::default()
            },
        )
        .await
        .expect("assume execution role")
        .credentials;
    let creds = Credentials {
        access_key_id: issued.access_key_id,
        secret_access_key: issued.secret_access_key,
        session_token: Some(issued.session_token.into()),
        expires_at: Some(issued.expiration),
    };
    assert_eq!(
        secret_call(&vault, &creds, "GetSecretValue", json!({"SecretId":arn}))
            .await
            .expect("read configured secret")["SecretString"],
        "only-in-vault"
    );
    assert!(
        secret_call(
            &vault,
            &creds,
            "GetSecretValue",
            json!({"SecretId":"shop/other"})
        )
        .await
        .is_err()
    );
    Ok(())
}
