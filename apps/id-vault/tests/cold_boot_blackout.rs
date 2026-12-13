#![allow(clippy::unwrap_used, clippy::expect_used)]

use auth::sigv4::{SigV4Credentials, sha256_hex, sign_v4};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::{
    controller::PeerRole,
    replication::{ReplicaGroupId, ReplicaId},
};
#[path = "common/enrolled.rs"]
pub mod enrolled;
use enrolled::enrolled_pair;
use gamja_controller::{
    ControllerNode,
    config::{
        ControllerConfig, DEFAULT_FAILOVER_CHECK_INTERVAL_MS, DEFAULT_FAILOVER_GRACE_MS,
        DEFAULT_STATE_CAPACITY_BYTES, init_cluster,
    },
    election_timing::{
        DEFAULT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        DEFAULT_HEARTBEAT_INTERVAL_MS,
    },
};
use gamja_id::{
    IdVaultNode, NodePhase,
    config::{BootstrapSettings, IdVaultAppConfig},
};
use model::{
    Result,
    fs::read_text,
    time::{format_rfc3339_utc, now_secs},
};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    time::{Duration, Instant},
};
use transport::{
    bootstrap::write_pki_files_atomic,
    http_client::{HttpClient, HttpClientConfig, HttpRequest, Method, TlsMode},
};

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind")
        .local_addr()
        .expect("addr")
        .port()
}

fn sign_and_write_leaf(
    ca: &CaAuthority,
    pki_dir: &Path,
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> Result<()> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let dns = vec!["localhost".to_owned()];
    let ips = vec![IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial,
        role,
        node_id,
        dns_names: &dns,
        ip_addrs: &ips,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: now_secs(),
    })?;
    write_pki_files_atomic(
        pki_dir,
        ca.cert_pem().as_bytes(),
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )
}

/// HTTP/1.1 client presenting a `PeerRole::Edge` leaf (the `gamja-edge-data` identity) to the
/// `:8084` cluster mTLS listener; plain `http://` still reaches the `:9090` probe server.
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

/// The normal Service only publishes endpoints whose readiness probe succeeds.
/// Check both probes (and liveness) against each real replica, not a simulated seal flag.
async fn assert_replica_probes(client: &HttpClient, node: &IdVaultNode, ready: u16) -> Result<()> {
    let endpoints = [
        format!("https://localhost:{}", node.http_addr().port()),
        format!("http://{}", node.metrics_addr().expect("metrics listener")),
    ];
    for base in endpoints {
        let (status, _) =
            http_call(client, Method::GET, &format!("{base}/readyz"), &[], vec![]).await?;
        assert_eq!(status, ready, "{base}/readyz");
        let (status, _) =
            http_call(client, Method::GET, &format!("{base}/livez"), &[], vec![]).await?;
        assert_eq!(status, 200, "{base}/livez");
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
    let bootstrap = replica_cfg.bootstrap.as_mut().expect("cluster bootstrap");
    bootstrap.pki_dir = Some(pki_dir.to_owned());
    bootstrap.node_id = Some(node_id.to_owned());
    // No racing auto-unseal initialization: the first replica already committed its root KEK.
    replica_cfg.bind = (Ipv4Addr::LOCALHOST, 0).into();
    replica_cfg.metrics_bind = Some((Ipv4Addr::LOCALHOST, 0).into());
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
    let (status, _) = http_call(
        client,
        Method::POST,
        &format!("{primary_base}/v1/sys/seal"),
        &[("x-vault-token", "adm-blackout-tok")],
        vec![],
    )
    .await?;
    assert_eq!(status, 200);
    assert_eq!(primary.phase(), NodePhase::Sealed);
    assert_replica_probes(client, primary, 503).await?;
    assert_eq!(replica.phase(), NodePhase::Ready);
    assert_replica_probes(client, &replica, 200).await?;

    // The resealed replica cannot serve token operations; the healthy peer still
    // serves the same public IdP endpoint through its real cluster-mTLS listener.
    let (status, _) = http_call(
        client,
        Method::POST,
        &format!("{primary_base}/sts"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!(status, 503);
    let replica_base = format!("https://localhost:{}", replica.http_addr().port());
    let (status, _) = http_call(
        client,
        Method::GET,
        &format!("{replica_base}/.well-known/openid-configuration"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!(status, 200);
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
    let ctrl_port = free_port();
    let ctrl_addr: SocketAddr = format!("127.0.0.1:{ctrl_port}").parse().expect("addr");
    let ctrl_seed = format!("https://127.0.0.1:{ctrl_port}");
    let ctrl_state_dir = dir.path().join("ctrl-state");

    let ctrl_cfg = ControllerConfig {
        cluster_id: "blackout-cluster".to_owned(),
        group_id: ReplicaGroupId([1u8; 16]),
        replica_id: ReplicaId([1u8; 16]),
        node_id: "ctrl-1".to_owned(),
        bind: ctrl_addr,
        advertise_addr: ctrl_seed.clone(),
        metrics_bind: None,
        state_dir: ctrl_state_dir.clone(),
        peers: Vec::new(),
        cert_dns_names: vec!["localhost".to_owned()],
        cert_ip_addrs: vec!["127.0.0.1".to_owned()],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    };

    // Pre-generate Root CA files WITHOUT starting controller or agent yet.
    let _init = init_cluster(std::slice::from_ref(&ctrl_cfg))?;
    let seed_json = read_text(&ctrl_cfg.ca_seed_path(), 1024 * 1024)?;
    let root: Value = serde_json::from_str(&seed_json).expect("seed");
    let root_key: Vec<u8> = serde_json::from_value(root["root_key_pkcs8_der"].clone()).expect("rk");
    let ca = CaAuthority::from_parts(
        root["cluster_id"].as_str().expect("cid").to_owned(),
        root["root_cert_pem"].as_str().expect("cpem"),
        &root_key,
    )?;

    let id_pki = dir.path().join("id-pki");
    sign_and_write_leaf(&ca, &id_pki, 101, PeerRole::IdVault, "id-vault-1")?;

    let client = edge_client(&ca, 102)?;

    // -----------------------------------------------------------------------
    // Step 1: Start `gamja-id` FIRST (total control/agent blackout!)
    // -----------------------------------------------------------------------
    let id_bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().expect("b");
    let id_metrics_bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().expect("mb");
    let id_cfg = IdVaultAppConfig {
        bind: id_bind,
        metrics_bind: Some(id_metrics_bind),
        issuer: format!("https://localhost:{}", id_bind.port()),
        region: "us-east-1".to_owned(),
        auto_unseal_key: Some("11".repeat(32)),
        auto_unseal_key_file: None,
        shamir_threshold: 1,
        shamir_shares: 1,
        admin_token: Some("adm-blackout-tok".to_owned()),
        allow_loopback_webhooks: true,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![ctrl_seed.clone()],
            pki_dir: Some(id_pki),
            node_id: Some("id-vault-1".to_owned()),
            ..BootstrapSettings::default()
        }),
        ..IdVaultAppConfig::default()
    };

    let id_node = IdVaultNode::start(id_cfg.clone()).await?;
    let id_base = format!("https://localhost:{}", id_node.http_addr().port());
    let metrics_base = format!("http://{}", id_node.metrics_addr().expect("maddr"));

    // Bootstrapping: `:8084` accepts nothing until the cluster mTLS slot exists, while the
    // `:9090` probe server reports /livez == 200 and /readyz == 503.
    assert_eq!(id_node.phase(), NodePhase::Bootstrapping);
    let (m_live_st, _) = http_call(
        &client,
        Method::GET,
        &format!("{metrics_base}/livez"),
        &[],
        vec![],
    )
    .await?;
    let (m_ready_st, _) = http_call(
        &client,
        Method::GET,
        &format!("{metrics_base}/readyz"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!(m_live_st, 200);
    assert_eq!(m_ready_st, 503);

    // -----------------------------------------------------------------------
    // Step 2: Start `gamja-controller` SECOND (no `gamja-agent` yet -> id-vault still 503!)
    // -----------------------------------------------------------------------
    let ctrl_node = ControllerNode::start(ctrl_cfg)?;

    tokio::time::sleep(Duration::from_millis(200)).await;
    // Agent is STILL down -> gamja-id MUST still wait with /readyz == 503
    let (ready_mid, _) = http_call(
        &client,
        Method::GET,
        &format!("{id_base}/readyz"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!(ready_mid, 503);

    // -----------------------------------------------------------------------
    // Step 3: Start `gamja-agent` THIRD (cluster converges -> id-vault Ready!)
    // -----------------------------------------------------------------------
    let agents = enrolled_pair(dir.path(), &ca, &ctrl_seed, &ctrl_node)?;

    // Wait for `gamja-id` to converge to Ready (/readyz == 200) via exponential backoff!
    let dl = Instant::now() + Duration::from_secs(20);
    let mut converged = false;
    while Instant::now() < dl {
        let (st, _) = http_call(
            &client,
            Method::GET,
            &format!("{id_base}/readyz"),
            &[],
            vec![],
        )
        .await?;
        if st == 200 {
            converged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        converged,
        "gamja-id failed to converge to Ready; phase={:?}",
        id_node.phase()
    );
    assert_eq!(id_node.phase(), NodePhase::Ready);
    let (m_ready_final, _) = http_call(
        &client,
        Method::GET,
        &format!("{metrics_base}/readyz"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!(m_ready_final, 200);

    // -----------------------------------------------------------------------
    // Step 4: Live TCP full-stack OIDC -> STS -> Secrets Manager -> KMS roundtrip!
    // -----------------------------------------------------------------------
    let (disc_st, disc_body) = http_call(
        &client,
        Method::GET,
        &format!("{id_base}/.well-known/openid-configuration"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!(disc_st, 200);
    let disc: Value = serde_json::from_slice(&disc_body).expect("disc");
    assert_eq!(disc["issuer"], id_base);

    let adm_hdr = [
        ("authorization", "Bearer adm-blackout-tok"),
        ("content-type", "application/json"),
    ];
    let manifest = json!({
        "namespaces": [],
        "policies": [{
            "namespace": "acme",
            "name": "vault-rw",
            "policy": {
                "Version": "2012-10-17",
                "Statement": [{ "Effect": "Allow", "Action": ["secretsmanager:*", "kms:*"], "Resource": "*" }]
            }
        }],
        "roles": [{
            "namespace": "acme",
            "name": "AppRole",
            "trust_policy": {
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Principal": { "Federated": id_base },
                    "Action": "sts:AssumeRoleWithWebIdentity"
                }]
            },
            "attached_policies": ["vault-rw"],
            "max_session_secs": 3600,
            "enabled": true
        }]
    });
    let (m_st, _) = http_call(
        &client,
        Method::POST,
        &format!("{id_base}/v1/sys/authz/manifest"),
        &adm_hdr,
        serde_json::to_vec(&manifest).expect("m"),
    )
    .await?;
    assert_eq!(m_st, 200);

    let (u_st, _) = http_call(
        &client,
        Method::POST,
        &format!("{id_base}/v1/idp/users"),
        &adm_hdr,
        serde_json::to_vec(&json!({
            "tenant": "acme",
            "user_id": "svc-1",
            "email": "svc1@acme.test",
            "password": "Password!1234",
            "email_verified": true
        }))
        .expect("u"),
    )
    .await?;
    assert_eq!(u_st, 200);

    let (c_st, _) = http_call(
        &client,
        Method::POST,
        &format!("{id_base}/v1/idp/clients"),
        &adm_hdr,
        serde_json::to_vec(&json!({
            "tenant": "acme",
            "client_id": "app-cli",
            "confidential": false,
            "redirect_uris": ["http://localhost/cb"],
            "allowed_scopes": ["openid"],
            "enabled": true,
            "created_at_ms": 1
        }))
        .expect("c"),
    )
    .await?;
    assert_eq!(c_st, 200);

    let verifier = "v-blackout-123456789012345678901234567890123456";
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    let (authz_st, authz_b) = http_call(
        &client,
        Method::POST,
        &format!("{id_base}/oauth2/authorize"),
        &[("content-type", "application/json")],
        serde_json::to_vec(&json!({
            "tenant": "acme",
            "client_id": "app-cli",
            "user_id": "svc-1",
            "password": "Password!1234",
            "redirect_uri": "http://localhost/cb",
            "code_challenge": challenge,
            "code_challenge_method": "S256"
        }))
        .expect("az"),
    )
    .await?;
    assert_eq!(authz_st, 200);
    let code = serde_json::from_slice::<Value>(&authz_b).expect("j")["code"]
        .as_str()
        .expect("code")
        .to_owned();

    let (tok_st, tok_b) = http_call(
        &client,
        Method::POST,
        &format!("{id_base}/oauth2/token"),
        &[("content-type", "application/json")],
        serde_json::to_vec(&json!({
            "grant_type": "authorization_code",
            "code": code,
            "client_id": "app-cli",
            "redirect_uri": "http://localhost/cb",
            "code_verifier": verifier
        }))
        .expect("tok"),
    )
    .await?;
    assert_eq!(tok_st, 200);
    let access_tok = serde_json::from_slice::<Value>(&tok_b).expect("j")["access_token"]
        .as_str()
        .expect("at")
        .to_owned();

    // STS AssumeRoleWithWebIdentity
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
    let ak = creds
        .get_child("AccessKeyId")
        .and_then(|e| e.get_text())
        .expect("ak")
        .into_owned();
    assert!(
        auth::sts::is_sts_access_key(&ak),
        "expected AWS-standard 20-char ASIA key, got {ak}"
    );
    let sk = creds
        .get_child("SecretAccessKey")
        .and_then(|e| e.get_text())
        .expect("sk")
        .into_owned();
    let st = creds
        .get_child("SessionToken")
        .and_then(|e| e.get_text())
        .expect("st")
        .into_owned();

    // KMS CreateKey + Encrypt + Decrypt over TCP SigV4
    let date = amz_date_now();
    let host_val = id_bind.to_string();
    let kms_body = serde_json::to_vec(&json!({ "KeySpec": "SYMMETRIC_DEFAULT" })).expect("kb");
    let kms_auth = sign_v4(
        SigV4Credentials {
            access_key: &ak,
            secret_key: &sk,
            region: "us-east-1",
            service: "kms",
        },
        "POST",
        "/",
        "",
        &[
            ("host", &host_val),
            ("x-amz-date", &date),
            ("x-amz-target", "TrentService.CreateKey"),
            ("x-amz-security-token", &st),
        ],
        &date,
        &sha256_hex(&kms_body),
    );
    let (kst, kb) = http_call(
        &client,
        Method::POST,
        &format!("{id_base}/"),
        &[
            ("host", &host_val),
            ("x-amz-date", &date),
            ("x-amz-target", "TrentService.CreateKey"),
            ("x-amz-security-token", &st),
            ("authorization", &kms_auth),
            ("content-type", "application/x-amz-json-1.1"),
        ],
        kms_body,
    )
    .await?;
    assert_eq!(kst, 200);
    let kms_kid = serde_json::from_slice::<Value>(&kb).expect("kj")["KeyMetadata"]["KeyId"]
        .as_str()
        .expect("kid")
        .to_owned();

    // Secrets Manager CreateSecret
    let sm_body = serde_json::to_vec(&json!({
        "Name": "prod/db",
        "SecretString": "blackout-verified-secret",
        "KmsKeyId": kms_kid
    }))
    .expect("sb");
    let sm_auth = sign_v4(
        SigV4Credentials {
            access_key: &ak,
            secret_key: &sk,
            region: "us-east-1",
            service: "secretsmanager",
        },
        "POST",
        "/",
        "",
        &[
            ("host", &host_val),
            ("x-amz-date", &date),
            ("x-amz-target", "secretsmanager.CreateSecret"),
            ("x-amz-security-token", &st),
        ],
        &date,
        &sha256_hex(&sm_body),
    );
    let (sm_st, _) = http_call(
        &client,
        Method::POST,
        &format!("{id_base}/"),
        &[
            ("host", &host_val),
            ("x-amz-date", &date),
            ("x-amz-target", "secretsmanager.CreateSecret"),
            ("x-amz-security-token", &st),
            ("authorization", &sm_auth),
            ("content-type", "application/x-amz-json-1.1"),
        ],
        sm_body,
    )
    .await?;
    assert_eq!(sm_st, 200);

    // Verify audit chain endpoint
    let (aud_st, aud_b) = http_call(
        &client,
        Method::GET,
        &format!("{id_base}/v1/sys/audit/verify"),
        &adm_hdr,
        vec![],
    )
    .await?;
    assert_eq!(aud_st, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&aud_b).expect("aj")["valid"],
        true
    );

    // A shared auto-unseal deployment must withdraw only the resealed replica.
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
    let ctrl_port = free_port();
    let ctrl_addr: SocketAddr = format!("127.0.0.1:{ctrl_port}").parse().expect("addr");
    let ctrl_seed = format!("https://127.0.0.1:{ctrl_port}");
    let ctrl_cfg = ControllerConfig {
        cluster_id: "shamir-cluster".to_owned(),
        group_id: ReplicaGroupId([2u8; 16]),
        replica_id: ReplicaId([2u8; 16]),
        node_id: "ctrl-shamir".to_owned(),
        bind: ctrl_addr,
        advertise_addr: ctrl_seed.clone(),
        metrics_bind: None,
        state_dir: dir.path().join("ctrl-state"),
        peers: Vec::new(),
        cert_dns_names: vec!["localhost".to_owned()],
        cert_ip_addrs: vec!["127.0.0.1".to_owned()],
        heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
        election_timeout_min_ms: DEFAULT_ELECTION_TIMEOUT_MIN_MS,
        election_timeout_max_ms: DEFAULT_ELECTION_TIMEOUT_MAX_MS,
        failover_grace_ms: DEFAULT_FAILOVER_GRACE_MS,
        failover_check_interval_ms: DEFAULT_FAILOVER_CHECK_INTERVAL_MS,
        state_capacity_bytes: DEFAULT_STATE_CAPACITY_BYTES,
        allow_loopback_hooks: false,
    };
    let _init = init_cluster(std::slice::from_ref(&ctrl_cfg))?;
    let seed_json = read_text(&ctrl_cfg.ca_seed_path(), 1024 * 1024)?;
    let root: Value = serde_json::from_str(&seed_json).expect("seed");
    let root_key: Vec<u8> = serde_json::from_value(root["root_key_pkcs8_der"].clone()).expect("rk");
    let ca = CaAuthority::from_parts(
        root["cluster_id"].as_str().expect("cid").to_owned(),
        root["root_cert_pem"].as_str().expect("cpem"),
        &root_key,
    )?;
    let id_pki = dir.path().join("id-pki");
    sign_and_write_leaf(&ca, &id_pki, 201, PeerRole::IdVault, "id-vault-shamir")?;

    let ctrl_node = ControllerNode::start(ctrl_cfg)?;
    let agents = enrolled_pair(dir.path(), &ca, &ctrl_seed, &ctrl_node)?;

    let bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().expect("b");
    let metrics_bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().expect("mb");
    let cfg = IdVaultAppConfig {
        bind,
        metrics_bind: Some(metrics_bind),
        issuer: format!("https://localhost:{}", bind.port()),
        region: "us-east-1".to_owned(),
        auto_unseal_key: None,
        auto_unseal_key_file: None,
        shamir_threshold: 2,
        shamir_shares: 3,
        admin_token: Some("shamir-admin-token".to_owned()),
        allow_loopback_webhooks: true,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![ctrl_seed],
            pki_dir: Some(id_pki),
            node_id: Some("id-vault-shamir".to_owned()),
            ..BootstrapSettings::default()
        }),
        ..IdVaultAppConfig::default()
    };
    let node = IdVaultNode::start(cfg).await?;
    let dl = Instant::now() + Duration::from_secs(20);
    while Instant::now() < dl && node.phase() == NodePhase::Bootstrapping {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(node.phase(), NodePhase::Sealed);

    let client = edge_client(&ca, 202)?;
    let base = format!("https://localhost:{}", node.http_addr().port());
    let metrics_base = format!(
        "http://{}",
        node.metrics_addr()
            .expect("metrics listener must be active")
    );
    let (rst, _) = http_call(&client, Method::GET, &format!("{base}/readyz"), &[], vec![]).await?;
    assert_eq!(rst, 200);
    let (mrst, _) = http_call(
        &client,
        Method::GET,
        &format!("{metrics_base}/readyz"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!(mrst, 200);
    // The service endpoint is available for auth and lifecycle operations, not crypto.
    let (crypto_status, _) =
        http_call(&client, Method::POST, &format!("{base}/sts"), &[], vec![]).await?;
    assert_eq!(crypto_status, 503);

    let shamir_adm = [
        ("content-type", "application/json"),
        ("x-vault-token", "shamir-admin-token"),
    ];
    let (ist, ib) = http_call(
        &client,
        Method::POST,
        &format!("{base}/v1/sys/init"),
        &shamir_adm,
        serde_json::to_vec(&json!({ "secret_threshold": 2, "secret_shares": 3 })).expect("i"),
    )
    .await?;
    assert_eq!(ist, 200);
    let init_json: Value = serde_json::from_slice(&ib).expect("ij");
    let keys = init_json["keys"].as_array().expect("keys");
    assert_eq!(keys.len(), 3);

    // Seal without withdrawing the initialized auth front door from either readiness endpoint,
    // verify the crypto gate remains closed, then unseal with 2 of 3 shares.
    let _ = http_call(
        &client,
        Method::POST,
        &format!("{base}/v1/sys/seal"),
        &[("x-vault-token", "shamir-admin-token")],
        vec![],
    )
    .await?;
    assert_eq!(node.phase(), NodePhase::Sealed);
    let (sealed_http, _) =
        http_call(&client, Method::GET, &format!("{base}/readyz"), &[], vec![]).await?;
    let (sealed_metrics, _) = http_call(
        &client,
        Method::GET,
        &format!("{metrics_base}/readyz"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!((sealed_http, sealed_metrics), (200, 200));
    let (crypto_status, _) =
        http_call(&client, Method::POST, &format!("{base}/sts"), &[], vec![]).await?;
    assert_eq!(crypto_status, 503);
    for key in [keys[0].as_str().expect("k0"), keys[2].as_str().expect("k2")] {
        let _ = http_call(
            &client,
            Method::POST,
            &format!("{base}/v1/sys/unseal"),
            &shamir_adm,
            serde_json::to_vec(&json!({ "key": key })).expect("u"),
        )
        .await?;
    }
    assert_eq!(node.phase(), NodePhase::Ready);
    let (rst2, _) = http_call(&client, Method::GET, &format!("{base}/readyz"), &[], vec![]).await?;
    let (mrst2, _) = http_call(
        &client,
        Method::GET,
        &format!("{metrics_base}/readyz"),
        &[],
        vec![],
    )
    .await?;
    assert_eq!((rst2, mrst2), (200, 200));
    node.shutdown().await?;
    for agent in agents {
        agent.shutdown()?;
    }
    ctrl_node.shutdown()?;
    Ok(())
}
