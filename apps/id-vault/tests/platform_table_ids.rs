#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Regression (#646 Compose smoke): other services create agent-local platform tables before
//! `gamja-id` activates. `gamja-id` must ensure `_gamja.{idp,vault}.*` through the same agent
//! `TableId` allocator, get ids distinct from the existing tables, reach `Ready`, and converge
//! again on a second activation against the same cluster.

#[path = "common/enrolled.rs"]
pub mod enrolled;
use enrolled::enrolled_pair;

use contracts::{
    controller::PeerRole,
    replication::{ReplicaGroupId, ReplicaId},
    table::{
        EnsurePlatformTablesRequest, PartitionDirectoryPort, TableId, TableName,
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec, s3_buckets_spec,
        },
    },
};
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
use model::{Result, fs::read_text, time::now_secs};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    path::Path,
    time::{Duration, Instant},
};
use transport::{BootstrapHandle, PooledTableClient, bootstrap::write_pki_files_atomic};

const IDP_TABLES: [&str; 3] = [
    "_gamja.idp.directory",
    "_gamja.idp.oidc",
    "_gamja.idp.tokens",
];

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

fn settings(seed: &str, pki_dir: &Path, node_id: &str) -> BootstrapSettings {
    BootstrapSettings {
        controller_seeds: vec![seed.to_owned()],
        pki_dir: Some(pki_dir.to_path_buf()),
        node_id: Some(node_id.to_owned()),
        ..BootstrapSettings::default()
    }
}

fn id_vault_config(seed: &str, pki_dir: &Path, node_id: &str) -> IdVaultAppConfig {
    let bind: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().expect("bind");
    let metrics: SocketAddr = format!("127.0.0.1:{}", free_port())
        .parse()
        .expect("metrics");
    IdVaultAppConfig {
        bind,
        metrics_bind: Some(metrics),
        issuer: "https://localhost".to_owned(),
        region: "us-east-1".to_owned(),
        auto_unseal_key: Some("22".repeat(32)),
        bootstrap: Some(settings(seed, pki_dir, node_id)),
        ..IdVaultAppConfig::default()
    }
}

async fn wait_ready(node: &IdVaultNode) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline && node.phase() != NodePhase::Ready {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(node.phase(), NodePhase::Ready, "gamja-id did not converge");
}

fn table_id(client: &PooledTableClient, name: &str) -> Result<TableId> {
    Ok(client
        .get_table_schema_by_name(&TableName::parse(name)?)?
        .id)
}

fn controller(dir: &tempfile::TempDir) -> Result<(ControllerNode, CaAuthority, String)> {
    let ctrl_port = free_port();
    let ctrl_seed = format!("https://127.0.0.1:{ctrl_port}");
    let ctrl_cfg = ControllerConfig {
        cluster_id: "platform-ids".to_owned(),
        group_id: ReplicaGroupId([3u8; 16]),
        replica_id: ReplicaId([3u8; 16]),
        node_id: "ctrl-1".to_owned(),
        bind: format!("127.0.0.1:{ctrl_port}").parse().expect("addr"),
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
    let root: Value =
        serde_json::from_str(&read_text(&ctrl_cfg.ca_seed_path(), 1 << 20)?).expect("seed");
    let root_key: Vec<u8> = serde_json::from_value(root["root_key_pkcs8_der"].clone()).expect("rk");
    let ca = CaAuthority::from_parts(
        root["cluster_id"].as_str().expect("cid").to_owned(),
        root["root_cert_pem"].as_str().expect("cpem"),
        &root_key,
    )?;

    Ok((ControllerNode::start(ctrl_cfg)?, ca, ctrl_seed))
}

#[test]
fn fresh_standalone_boot_commits_platform_ownership_and_serves_metadata() -> Result<()> {
    use contracts::agent::AgentAdmin;
    use enrolled::replicated_pair::k4_agent_cfg;
    let dir = tempfile::tempdir()?;
    let (ctrl, ca, seed) = controller(&dir)?;
    let pki = dir.path().join("agent-pki");
    sign_and_write_leaf(&ca, &pki, 204, PeerRole::Agent, "agent-1")?;
    let mut cfg = k4_agent_cfg(
        "agent-1",
        "rack-a",
        &dir.path().join("data"),
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        false,
        32,
    );
    cfg.security.tls_dir = None;
    cfg.cluster =
        Some(toml::from_str(&format!("controller_seeds=[{seed:?}]\npki_dir={pki:?}")).unwrap());
    let console_pki = dir.path().join("console-pki");
    sign_and_write_leaf(&ca, &console_pki, 201, PeerRole::Console, "console-1")?;
    let mut original = None;
    for _ in 0..2 {
        assert!(cfg.replication.is_none());
        let node = gamja_agent::AgentNode::start(cfg.clone())?;
        let status = node.agent_admin().status()?;
        let groups = ctrl.store().list_replica_groups_arc()?;
        assert_eq!(groups.len(), 1);
        let group = &groups[0];
        assert_eq!(group.members, [status.replica_id]);
        assert_eq!(group.leader_replica, status.replica_id);
        assert_eq!(Some(group.group_id), status.group_id);
        assert_eq!(group.term, status.last_term);
        assert_eq!(node.microstore_router().shards().len(), 4);
        for shard in node.microstore_router().shards().iter() {
            shard.runtime().read_fence()?;
        }
        let boot = settings(&seed, &console_pki, "console-1").to_bootstrap_config("console")?;
        let console = transport::bootstrap(boot, None)?;
        console.agent_pool().wait_ready(Duration::from_secs(20))?;
        let tables = console.agent_pool().pooled_platform_table();
        let ensured = tables.ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![auth_policies_spec()],
        })?;
        let entry = &ensured.tables[0];
        assert_eq!(table_id(&tables, &entry.name)?, entry.table_id);
        let directory = ctrl
            .store()
            .get_partition_directory(entry.table_id)?
            .unwrap();
        assert_eq!(directory.partitions.len(), 1);
        assert_eq!(directory.partitions[0].group_id, group.group_id);
        assert_eq!(original.get_or_insert(directory.clone()), &directory);
    }
    Ok(())
}

#[tokio::test]
async fn id_vault_activation_converges_after_agent_local_platform_tables_exist() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (ctrl_node, ca, ctrl_seed) = controller(&dir)?;
    let console_pki = dir.path().join("console-pki");
    let id1_pki = dir.path().join("id1-pki");
    let id2_pki = dir.path().join("id2-pki");
    sign_and_write_leaf(&ca, &console_pki, 201, PeerRole::Console, "console-1")?;
    sign_and_write_leaf(&ca, &id1_pki, 202, PeerRole::IdVault, "id-vault-1")?;
    sign_and_write_leaf(&ca, &id2_pki, 203, PeerRole::IdVault, "id-vault-2")?;

    let agents = enrolled_pair(dir.path(), &ca, &ctrl_seed, &ctrl_node)?;

    // Another service (Console here, gateways in Compose) creates agent-local platform tables
    // first, exactly as `auth::Authority::new` does through `AgentPool::platform_tables`.
    let boot = settings(&ctrl_seed, &console_pki, "console-1").to_bootstrap_config("console")?;
    let console: BootstrapHandle = tokio::task::spawn_blocking(move || {
        let handle = transport::bootstrap(boot, None)?;
        handle.agent_pool().wait_ready(Duration::from_secs(20))?;
        Ok::<_, model::Error>(handle)
    })
    .await
    .expect("console bootstrap")?;
    let tables = console.agent_pool().pooled_platform_table();
    let pre = tables.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![
            auth_policies_spec(),
            auth_resource_policies_spec(),
            auth_sessions_spec(),
            s3_buckets_spec(),
        ],
    })?;
    let pre_ids: BTreeSet<TableId> = pre.tables.iter().map(|t| t.table_id).collect();
    assert_eq!(pre_ids.len(), 4);

    // First activation: distinct ids, vault ops succeed (no cross-table `unauthorized`).
    let first = IdVaultNode::start(id_vault_config(&ctrl_seed, &id1_pki, "id-vault-1")).await?;
    wait_ready(&first).await;
    let mut idp_ids = Vec::new();
    for name in IDP_TABLES {
        let id = table_id(&tables, name)?;
        assert!(
            !pre_ids.contains(&id),
            "{name} reused an existing table id {id}"
        );
        idp_ids.push(id);
    }
    assert_eq!(
        idp_ids.iter().collect::<BTreeSet<_>>().len(),
        IDP_TABLES.len()
    );
    for t in &pre.tables {
        assert_eq!(table_id(&tables, &t.name)?, t.table_id);
    }

    // Second activation against the same cluster re-ensures idempotently and converges.
    let second = IdVaultNode::start(id_vault_config(&ctrl_seed, &id2_pki, "id-vault-2")).await?;
    wait_ready(&second).await;
    for (name, id) in IDP_TABLES.iter().zip(&idp_ids) {
        assert_eq!(table_id(&tables, name)?, *id);
    }

    second.shutdown().await?;
    first.shutdown().await?;
    tokio::task::spawn_blocking(move || {
        drop(console);
        drop(agents);
        drop(ctrl_node);
    })
    .await
    .expect("teardown");
    Ok(())
}
