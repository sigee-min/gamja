#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Regression (#646 Compose smoke): other services create agent-local platform tables before
//! `gamja-id` activates. `gamja-id` must ensure `_gamja.{idp,vault}.*` through the same agent
//! `TableId` allocator, get ids distinct from the existing tables, reach `Ready`, and converge
//! again on a second activation against the same cluster.

use crate::enrolled::enrolled_pair;

use crate::cluster::{controller, free_port, sign_and_write_leaf};
use contracts::{
    controller::PeerRole,
    table::{
        EnsurePlatformTablesRequest, PartitionDirectoryPort, TableId, TableName,
        platform_specs::{
            auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec, s3_multipart_spec,
        },
    },
};
use gamja_id::{
    IdVaultNode, NodePhase,
    config::{BootstrapSettings, IdVaultAppConfig},
};
use model::Result;
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr},
    path::Path,
    time::{Duration, Instant},
};
use transport::{BootstrapHandle, PooledTableClient};

const IDP_TABLES: [&str; 3] = [
    "_gamja.idp.directory",
    "_gamja.idp.oidc",
    "_gamja.idp.tokens",
];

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
        base: gateway_kit::BaseConfig {
            metrics_bind: Some(metrics),
            bootstrap: Some(settings(seed, pki_dir, node_id)),
            ..gateway_kit::BaseConfig::with_bind(bind)
        },
        issuer: "https://localhost".to_owned(),
        region: "us-east-1".to_owned(),
        auto_unseal_key: Some("22".repeat(32)),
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

#[test]
fn fresh_standalone_boot_commits_platform_ownership_and_serves_metadata() -> Result<()> {
    use contracts::agent::AgentAdmin;
    use gamja_agent::test_support::replicated_pair::k4_agent_cfg;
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
            s3_multipart_spec(),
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
