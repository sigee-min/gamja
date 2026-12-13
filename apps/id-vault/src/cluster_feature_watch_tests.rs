//! A real controller and two enrolled agent nodes in the cross-service test harness.
use contracts::{
    branch::{BranchId, BranchRef, BranchScope, BranchStatus, CreateBranchReq},
    controller::{CTRL_BINARY_CONTENT_TYPE, JoinTokenSpec, PeerRole, binary_codec},
    replication::{ReplicaGroupId, ReplicaId},
};
use gamja_agent::{AgentConfig, AgentNode};
use gamja_controller::{
    ControllerNode,
    config::{ControllerConfig, init_cluster},
};
use model::{Error, Result, binary::Magic};
use std::{
    path::Path,
    time::{Duration, Instant},
};
use transport::{
    ControllerClient, ControllerHttpRequest, PreboundListener,
    bootstrap::{SharedClusterMap, write_pki_files_atomic},
};

fn enroll(dir: &Path, admin: &ControllerClient, seeds: &[String], id: u8) -> Result<AgentConfig> {
    let name = format!("agent-{id}");
    let token = admin.issue_join_token(&JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some(name.clone()),
        ttl_secs: 300,
        max_uses: 1,
    })?;
    let (cert, key) = ControllerClient::enroll_with_token(
        seeds,
        &pki::JoinToken::parse(&token.token)?,
        &name,
        vec!["localhost".into()],
        vec!["127.0.0.1".into()],
    )?;
    let pki = dir.join(format!("{name}-pki"));
    write_pki_files_atomic(
        &pki,
        cert.ca_cert_pem.as_bytes(),
        cert.cert_pem.as_bytes(),
        key.key_pem.as_bytes(),
    )?;
    let image = dir.join(format!("{name}.img"));
    drop(pool::Pool::create_image(
        &image,
        64 << 20,
        volume::Limits::default(),
    )?);
    let mut cfg: AgentConfig = toml::from_str(&format!(
        r#"
        node_id="{name}"
        rack="rack-a"
        devices=[{image:?}]
        rpc_bind="127.0.0.1:0"
        heartbeat_interval_ms=100
        max_blocking_workers=2
        drain_timeout_seconds=5
        buckets_enabled=true
        shares_enabled=false
        [storage]
        media_class="nvme"
        nvme_shards_per_disk=4
        [cluster]
        controller_seeds={seeds:?}
        pki_dir={pki:?}
        [gc]
        interval_secs=0
        scrub_interval_secs=0
    "#
    ))
    .expect("agent config");
    cfg.network.metrics_bind = None;
    Ok(cfg)
}

fn assert_frame(agent: &AgentNode, meta: &BranchRef, magic: Magic) -> Result<()> {
    let frame =
        branch::codec::encode_branch_ref(meta, agent.branch_store()?.branch_frame_format()?)?;
    assert!(frame.starts_with(magic.as_bytes()));
    Ok(())
}

#[test]
fn feature_watch_two_agents_upgrade_and_resync() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let listener = PreboundListener::bind_loopback_ephemeral(false)?;
    let seeds = vec![format!("https://{}", listener.addr())];
    let config: ControllerConfig = serde_json::from_value(serde_json::json!({
        "cluster_id":"feature-watch", "group_id":ReplicaGroupId([1;16]).to_hex(),
        "replica_id": ReplicaId([1;16]).to_hex(), "node_id":"ctrl-1", "bind":listener.addr(),
        "advertise_addr":seeds[0], "metrics_bind":"127.0.0.1:0", "state_dir": dir.path().join("ctrl"),
        "peers":[], "cert_dns_names":["localhost"], "cert_ip_addrs":["127.0.0.1"]
    })).unwrap();
    let init = init_cluster(std::slice::from_ref(&config))?;
    let node = ControllerNode::start_with_listener(config, Some(listener))?;
    let admin = ControllerClient::connect_mtls(
        seeds.clone(),
        init.ca_cert_pem.as_bytes(),
        init.admin_cert_pem.as_bytes(),
        init.admin_key_pem.as_bytes(),
    )?;
    let first_cfg = enroll(dir.path(), &admin, &seeds, 2)?;
    let first = AgentNode::start(first_cfg.clone())?;
    let second = AgentNode::start(enroll(dir.path(), &admin, &seeds, 3)?)?;
    let request = CreateBranchReq {
        branch_id: BranchId::parse("release")?,
        parent_branch: None,
        scope: BranchScope::Bucket("demo".into()),
        as_of: None,
        owner: None,
    };
    let legacy = BranchRef {
        branch_id: request.branch_id.clone(),
        parent_branch: None,
        scope: request.scope.clone(),
        base_generation: 1,
        base_timestamp_ms: 1,
        created_at_ms: 1,
        overlay_key_count: 0,
        status: BranchStatus::Active,
        owner: None,
    };
    for agent in [&first, &second] {
        assert_frame(agent, &legacy, Magic::BranchRef)?;
        assert!(matches!(
            agent.branch_store()?.create_branch(&request),
            Err(Error::FeatureNotActive)
        ));
    }
    // Check the very next incremental response separately from scheduling the agents.
    let observer = SharedClusterMap::default();
    assert!(observer.sync(&admin, 0)?);
    assert!(
        !observer
            .active_features()
            .iter()
            .any(|name| name == contracts::controller::BRANCH_FRAME_V2)
    );
    let report = admin.upgrade_verify(env!("CARGO_PKG_VERSION"))?;
    assert!(report.verified);
    assert_eq!(report.nodes_at_target, 2);
    assert!(observer.sync(&admin, 0)?);
    assert_eq!(
        observer.active_features().as_ref(),
        report.feature_gate.active_features
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let deadline = Instant::now() + Duration::from_secs(5);
    for agent in [&first, &second] {
        let store = agent.branch_store()?;
        while !store.frame_format_source().is_gjbr02() && Instant::now() < deadline {
            runtime.block_on(async { tokio::time::sleep(Duration::from_millis(10)).await });
        }
        assert_frame(agent, &legacy, Magic::BranchRefV2)?;
        let created = store.create_branch(&request)?;
        let snapshot = agent.read_snapshot().expect("running agent").snapshot()?;
        let raw = snapshot
            .get(&branch::keys::branch_meta_key(&created.branch_id))?
            .expect("created branch");
        assert!(raw.starts_with(Magic::BranchRefV2.as_bytes()));
    }
    // An unadvertised request must still produce the original sealed wire image.
    let reconnect = SharedClusterMap::default();
    let req = reconnect.read(|s| s.watch_request(0));
    let response = runtime.block_on(gamja_controller::api::build_handler(
        node.consensus().clone(),
    )(ControllerHttpRequest {
        path: "/v1/ctrl/watch-delta".into(),
        content_type: CTRL_BINARY_CONTENT_TYPE.into(),
        body: binary_codec::encode_watch_topology_delta_request(&req)?,
        peer: Some(pki::PeerPrincipal {
            role: PeerRole::Agent,
            node_id: "agent-2".into(),
            fingerprint: [2; 16],
        }),
        fingerprint: None,
        remote_addr: None,
    }));
    let old = binary_codec::decode_watch_topology_delta_reply(&response.body)?;
    assert!(old.active_features.is_none());
    assert_eq!(
        binary_codec::encode_watch_topology_delta_reply(&old)?,
        response.body
    );
    first.shutdown()?;
    let restarted = AgentNode::start(first_cfg)?;
    assert_frame(&restarted, &legacy, Magic::BranchRefV2)?;
    assert_eq!(
        restarted
            .branch_store()?
            .get_branch(&request.branch_id)?
            .branch_id,
        request.branch_id
    );
    restarted.shutdown()?;
    second.shutdown()?;
    node.shutdown()
}
