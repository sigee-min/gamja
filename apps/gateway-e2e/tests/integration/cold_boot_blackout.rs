#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::{
    cluster::{free_port, prepare, sign_and_write_leaf},
    enrolled::enrolled_pair,
};
use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::controller::PeerRole;
use gamja_controller::ControllerNode;
use gamja_id::{
    IdVaultNode, NodePhase,
    config::{BootstrapSettings, IdVaultAppConfig},
};
use model::{
    Result,
    time::{format_rfc3339_utc, now_secs},
};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    time::{Duration, Instant},
};
use transport::http_client::{HttpClient, HttpClientConfig, HttpRequest, Method, TlsMode};

fn edge_client(ca: &CaAuthority, serial: u64) -> Result<HttpClient> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial,
        role: PeerRole::Edge,
        node_id: "edge-data-itest",
        dns_names: &[],
        ip_addrs: &[],
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now_secs(),
    })?;
    let cfg = pki::tls::client_http_mtls_config(
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
        ca.cert_pem().as_bytes(),
    )?;
    let mut cfg = (*cfg).clone();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    HttpClient::new(HttpClientConfig {
        https_only: false,
        tls: TlsMode::Custom(std::sync::Arc::new(cfg)),
        ..HttpClientConfig::default()
    })
    .map_err(|e| model::Error::backend_message(e.to_string()))
}

async fn http_call(
    client: &HttpClient,
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Result<(u16, Vec<u8>)> {
    let mut req = HttpRequest::new(method, url.to_owned()).body(body);
    for (k, v) in headers {
        req = req
            .header(k, v)
            .map_err(|e| model::Error::backend_message(e.to_string()))?;
    }
    let resp = client
        .send(req)
        .await
        .map_err(|e| model::Error::backend_message(e.to_string()))?;
    Ok((resp.status.as_u16(), resp.body.to_vec()))
}

async fn get_status(client: &HttpClient, url: &str) -> Result<u16> {
    Ok(http_call(client, Method::GET, url, &[], vec![]).await?.0)
}

async fn post_json(
    client: &HttpClient,
    url: &str,
    headers: &[(&str, &str)],
    body: Value,
) -> Result<(u16, Vec<u8>)> {
    http_call(
        client,
        Method::POST,
        url,
        headers,
        serde_json::to_vec(&body).expect("json"),
    )
    .await
}

fn make_id_cfg(
    ctrl_seed: String,
    id_pki: std::path::PathBuf,
    node_id: &str,
    auto_unseal_key: Option<String>,
    shamir: (u8, u8),
    admin_token: &str,
) -> (SocketAddr, IdVaultAppConfig) {
    let bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().expect("b");
    let metrics_bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().expect("mb");
    let cfg = IdVaultAppConfig {
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(metrics_bind),
            bootstrap: Some(BootstrapSettings {
                controller_seeds: vec![ctrl_seed],
                pki_dir: Some(id_pki),
                node_id: Some(node_id.to_owned()),
                ..BootstrapSettings::default()
            }),
            ..gateway_kit::BaseConfig::with_bind(bind)
        },
        issuer: format!("https://localhost:{}", bind.port()),
        region: "us-east-1".to_owned(),
        auto_unseal_key,
        auto_unseal_key_file: None,
        shamir_threshold: shamir.0,
        shamir_shares: shamir.1,
        admin_token: Some(admin_token.to_owned()),
        allow_loopback_webhooks: true,
        ..IdVaultAppConfig::default()
    };
    (bind, cfg)
}

/// The normal Service only publishes endpoints whose readiness probe succeeds.
/// Check both probes (and liveness) against each real replica, not a simulated seal flag.
async fn assert_replica_probes(client: &HttpClient, node: &IdVaultNode, ready: u16) -> Result<()> {
    for base in [
        format!("https://localhost:{}", node.http_addr().port()),
        format!("http://{}", node.metrics_addr().expect("metrics listener")),
    ] {
        assert_eq!(
            get_status(client, &format!("{base}/readyz")).await?,
            ready,
            "{base}/readyz"
        );
        assert_eq!(
            get_status(client, &format!("{base}/livez")).await?,
            200,
            "{base}/livez"
        );
    }
    Ok(())
}

async fn verify_resealed_replica_is_excluded(
    client: &HttpClient,
    primary: &IdVaultNode,
    mut replica_cfg: IdVaultAppConfig,
    ca: &CaAuthority,
    pki_dir: &Path,
) -> Result<()> {
    let node_id = "id-vault-2";
    sign_and_write_leaf(ca, pki_dir, 103, PeerRole::IdVault, node_id)?;
    let bootstrap = replica_cfg
        .base
        .bootstrap
        .as_mut()
        .expect("cluster bootstrap");
    bootstrap.pki_dir = Some(pki_dir.to_owned());
    bootstrap.node_id = Some(node_id.to_owned());
    replica_cfg.base.bind = (Ipv4Addr::LOCALHOST, 0).into();
    replica_cfg.base.metrics_bind = Some((Ipv4Addr::LOCALHOST, 0).into());
    let replica = IdVaultNode::start(replica_cfg).await?;
    tokio::time::timeout(Duration::from_secs(20), async {
        while replica.phase() != NodePhase::Ready {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("second auto-unseal replica must converge");
    assert_replica_probes(client, primary, 200).await?;
    assert_replica_probes(client, &replica, 200).await?;

    let primary_base = format!("https://localhost:{}", primary.http_addr().port());
    let replica_base = format!("https://localhost:{}", replica.http_addr().port());
    assert_eq!(
        http_call(
            client,
            Method::POST,
            &format!("{primary_base}/v1/sys/seal"),
            &[("x-vault-token", "adm-blackout-tok")],
            vec![]
        )
        .await?
        .0,
        200
    );
    assert_eq!(
        (primary.phase(), replica.phase()),
        (NodePhase::Sealed, NodePhase::Ready)
    );
    assert_replica_probes(client, primary, 503).await?;
    assert_replica_probes(client, &replica, 200).await?;
    assert_eq!(
        http_call(
            client,
            Method::POST,
            &format!("{primary_base}/sts"),
            &[],
            vec![]
        )
        .await?
        .0,
        503
    );
    assert_eq!(
        get_status(
            client,
            &format!("{replica_base}/.well-known/openid-configuration")
        )
        .await?,
        200
    );
    replica.shutdown().await
}

fn amz_date_now() -> String {
    format_rfc3339_utc(now_secs())
        .chars()
        .filter(|c| *c != '-' && *c != ':')
        .collect()
}

#[tokio::test]
async fn reverse_order_cold_boot_blackout_converges_and_serves_full_stack() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (ctrl_cfg, ca, ctrl_seed) = prepare(&dir, "blackout-cluster", "ctrl-1", 1)?;
    let id_pki = dir.path().join("id-pki");
    sign_and_write_leaf(&ca, &id_pki, 101, PeerRole::IdVault, "id-vault-1")?;
    let client = edge_client(&ca, 102)?;

    // Step 1: Start `gamja-id` FIRST (total control/agent blackout!)
    let (id_bind, id_cfg) = make_id_cfg(
        ctrl_seed.clone(),
        id_pki,
        "id-vault-1",
        Some("11".repeat(32)),
        (1, 1),
        "adm-blackout-tok",
    );
    let id_node = IdVaultNode::start(id_cfg.clone()).await?;
    let id_base = format!("https://localhost:{}", id_node.http_addr().port());
    let metrics_base = format!("http://{}", id_node.metrics_addr().expect("maddr"));
    assert_eq!(id_node.phase(), NodePhase::Bootstrapping);
    assert_eq!(
        get_status(&client, &format!("{metrics_base}/livez")).await?,
        200
    );
    assert_eq!(
        get_status(&client, &format!("{metrics_base}/readyz")).await?,
        503
    );

    // Step 2: Start `gamja-controller` SECOND (no `gamja-agent` yet -> id-vault still 503!)
    let ctrl_node = ControllerNode::start(ctrl_cfg)?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        get_status(&client, &format!("{id_base}/readyz")).await?,
        503
    );

    // Step 3: Start `gamja-agent` THIRD (cluster converges -> id-vault Ready!)
    let agents = enrolled_pair(dir.path(), &ca, &ctrl_seed, &ctrl_node)?;
    let dl = Instant::now() + Duration::from_secs(20);
    let mut converged = false;
    while Instant::now() < dl {
        if get_status(&client, &format!("{id_base}/readyz")).await? == 200 {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        converged,
        "gamja-id failed to converge; phase={:?}",
        id_node.phase()
    );
    assert_eq!(id_node.phase(), NodePhase::Ready);
    assert_eq!(
        get_status(&client, &format!("{metrics_base}/readyz")).await?,
        200
    );

    // Step 4: Live TCP full-stack OIDC -> STS -> Secrets Manager -> KMS roundtrip!
    let (disc_st, disc_body) = http_call(
        &client,
        Method::GET,
        &format!("{id_base}/.well-known/openid-configuration"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!(
        (
            disc_st,
            &serde_json::from_slice::<Value>(&disc_body).expect("disc")["issuer"]
        ),
        (200, &json!(id_base))
    );

    let adm_hdr = [
        ("authorization", "Bearer adm-blackout-tok"),
        ("content-type", "application/json"),
    ];
    let json_hdr = [("content-type", "application/json")];
    for (path, body) in [
        (
            "/v1/sys/authz/manifest",
            json!({
                "namespaces": [],
                "policies": [{"namespace":"acme","name":"vault-rw","policy":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["secretsmanager:*","kms:*"],"Resource":"*"}]}}],
                "roles": [{"namespace":"acme","name":"AppRole","trust_policy":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":id_base},"Action":"sts:AssumeRoleWithWebIdentity"}]},"attached_policies":["vault-rw"],"max_session_secs":3600,"enabled":true}]
            }),
        ),
        (
            "/v1/idp/users",
            json!({"tenant":"acme","user_id":"svc-1","email":"svc1@acme.test","password":"Password!1234","email_verified":true}),
        ),
        (
            "/v1/idp/clients",
            json!({"tenant":"acme","client_id":"app-cli","confidential":false,"redirect_uris":["http://localhost/cb"],"allowed_scopes":["openid"],"enabled":true,"created_at_ms":1}),
        ),
    ] {
        assert_eq!(
            post_json(&client, &format!("{id_base}{path}"), &adm_hdr, body)
                .await?
                .0,
            200,
            "{path}"
        );
    }

    let verifier = "v-blackout-123456789012345678901234567890123456";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let (authz_st, authz_b) = post_json(&client, &format!("{id_base}/oauth2/authorize"), &json_hdr, json!({
        "tenant":"acme","client_id":"app-cli","user_id":"svc-1","password":"Password!1234",
        "redirect_uri":"http://localhost/cb","code_challenge":challenge,"code_challenge_method":"S256"
    })).await?;
    assert_eq!(authz_st, 200);
    let code = serde_json::from_slice::<Value>(&authz_b).expect("j")["code"]
        .as_str()
        .expect("code")
        .to_owned();
    let (tok_st, tok_b) = post_json(&client, &format!("{id_base}/oauth2/token"), &json_hdr, json!({
        "grant_type":"authorization_code","code":code,"client_id":"app-cli","redirect_uri":"http://localhost/cb","code_verifier":verifier
    })).await?;
    assert_eq!(tok_st, 200);
    let access_tok = serde_json::from_slice::<Value>(&tok_b).expect("j")["access_token"]
        .as_str()
        .expect("at")
        .to_owned();

    let sts_form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRoleWithWebIdentity")
        .append_pair("RoleArn", "arn:gamja:iam::acme:role/AppRole")
        .append_pair("RoleSessionName", "blackout-sess")
        .append_pair("WebIdentityToken", &access_tok)
        .finish();
    let (sts_st, sts_b) = http_call(
        &client,
        Method::POST,
        &format!("{id_base}/sts"),
        &[("content-type", "application/x-www-form-urlencoded")],
        sts_form.into_bytes(),
    )
    .await?;
    assert_eq!(sts_st, 200);
    let el = xmltree::Element::parse(sts_b.as_slice()).expect("xml");
    let creds = el
        .get_child("AssumeRoleWithWebIdentityResult")
        .and_then(|r| r.get_child("Credentials"))
        .expect("creds");
    let field = |name: &str| {
        creds
            .get_child(name)
            .and_then(|e| e.get_text())
            .expect(name)
            .into_owned()
    };
    let (ak, sk, st) = (
        field("AccessKeyId"),
        field("SecretAccessKey"),
        field("SessionToken"),
    );
    assert!(
        auth::sts::is_sts_access_key(&ak),
        "expected 20-char ASIA key, got {ak}"
    );

    let (date, host_val) = (amz_date_now(), id_bind.to_string());
    let signed_aws = async |service: &str, target: &str, body: Value| -> Result<(u16, Vec<u8>)> {
        let bytes = serde_json::to_vec(&body).expect("body");
        let auth = sign_v4(
            SigV4Credentials {
                access_key: &ak,
                secret_key: &sk,
                region: "us-east-1",
                service,
            },
            "POST",
            "/",
            "",
            &[
                ("host", &host_val),
                ("x-amz-date", &date),
                ("x-amz-target", target),
                ("x-amz-security-token", &st),
            ],
            &date,
            &sha256_hex(&bytes),
        );
        http_call(
            &client,
            Method::POST,
            &format!("{id_base}/"),
            &[
                ("host", &host_val),
                ("x-amz-date", &date),
                ("x-amz-target", target),
                ("x-amz-security-token", &st),
                ("authorization", &auth),
                ("content-type", "application/x-amz-json-1.1"),
            ],
            bytes,
        )
        .await
    };
    let (kst, kb) = signed_aws(
        "kms",
        "TrentService.CreateKey",
        json!({"KeySpec": "SYMMETRIC_DEFAULT"}),
    )
    .await?;
    assert_eq!(kst, 200);
    let kms_kid = serde_json::from_slice::<Value>(&kb).expect("kj")["KeyMetadata"]["KeyId"]
        .as_str()
        .expect("kid")
        .to_owned();
    assert_eq!(
        signed_aws(
            "secretsmanager",
            "secretsmanager.CreateSecret",
            json!({"Name":"prod/db","SecretString":"blackout-verified-secret","KmsKeyId":kms_kid})
        )
        .await?
        .0,
        200
    );

    let (aud_st, aud_b) = http_call(
        &client,
        Method::GET,
        &format!("{id_base}/v1/sys/audit/verify"),
        &adm_hdr,
        vec![],
    )
    .await?;
    assert_eq!(
        (
            aud_st,
            &serde_json::from_slice::<Value>(&aud_b).expect("aj")["valid"]
        ),
        (200, &json!(true))
    );

    verify_resealed_replica_is_excluded(
        &client,
        &id_node,
        id_cfg,
        &ca,
        &dir.path().join("id-replica-pki"),
    )
    .await?;
    id_node.shutdown().await?;
    for agent in agents {
        agent.shutdown()?;
    }
    ctrl_node.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn cluster_shamir_init_and_unseal_flow() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (ctrl_cfg, ca, ctrl_seed) = prepare(&dir, "shamir-cluster", "ctrl-shamir", 2)?;
    let id_pki = dir.path().join("id-pki");
    sign_and_write_leaf(&ca, &id_pki, 201, PeerRole::IdVault, "id-vault-shamir")?;
    let ctrl_node = ControllerNode::start(ctrl_cfg)?;
    let agents = enrolled_pair(dir.path(), &ca, &ctrl_seed, &ctrl_node)?;

    let (_, cfg) = make_id_cfg(
        ctrl_seed,
        id_pki,
        "id-vault-shamir",
        None,
        (2, 3),
        "shamir-admin-token",
    );
    let node = IdVaultNode::start(cfg).await?;
    let dl = Instant::now() + Duration::from_secs(20);
    while Instant::now() < dl && node.phase() == NodePhase::Bootstrapping {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(node.phase(), NodePhase::Sealed);

    let client = edge_client(&ca, 202)?;
    let base = format!("https://localhost:{}", node.http_addr().port());
    assert_replica_probes(&client, &node, 200).await?;
    assert_eq!(
        http_call(&client, Method::POST, &format!("{base}/sts"), &[], vec![])
            .await?
            .0,
        503
    );

    let shamir_adm = [
        ("content-type", "application/json"),
        ("x-vault-token", "shamir-admin-token"),
    ];
    let (ist, ib) = post_json(
        &client,
        &format!("{base}/v1/sys/init"),
        &shamir_adm,
        json!({"secret_threshold":2,"secret_shares":3}),
    )
    .await?;
    assert_eq!(ist, 200);
    let init_json: Value = serde_json::from_slice(&ib).expect("ij");
    let keys = init_json["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 3);

    let _ = http_call(
        &client,
        Method::POST,
        &format!("{base}/v1/sys/seal"),
        &[("x-vault-token", "shamir-admin-token")],
        vec![],
    )
    .await?;
    assert_eq!(node.phase(), NodePhase::Sealed);
    assert_replica_probes(&client, &node, 200).await?;
    assert_eq!(
        http_call(&client, Method::POST, &format!("{base}/sts"), &[], vec![])
            .await?
            .0,
        503
    );
    for key in [keys[0].as_str().expect("k0"), keys[2].as_str().expect("k2")] {
        let _ = post_json(
            &client,
            &format!("{base}/v1/sys/unseal"),
            &shamir_adm,
            json!({"key": key}),
        )
        .await?;
    }
    assert_eq!(node.phase(), NodePhase::Ready);
    assert_replica_probes(&client, &node, 200).await?;
    node.shutdown().await?;
    for agent in agents {
        agent.shutdown()?;
    }
    ctrl_node.shutdown()?;
    Ok(())
}
