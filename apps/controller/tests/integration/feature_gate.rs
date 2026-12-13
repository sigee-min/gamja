use super::common::{
    build_single_node_cluster, enroll_peer, free_port, mk_admin, replica_id, sample_agent_status,
    sample_heartbeat,
};
use contracts::{
    agent::NodeState,
    controller::{BRANCH_FRAME_V2, PeerRole},
    replication::ReplicaRole,
};
use gamja_controller::ControllerNode;
use model::Result;
use std::net::{Ipv4Addr, SocketAddr};
use transport::bootstrap::SharedClusterMap;

#[test]
fn mixed_fleet_blocks_branch_frames_even_when_every_agent_meets_target() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "branch-gate")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let node = ControllerNode::start(cfg.clone())?;
    let admin = mk_admin(seeds.clone(), &init)?;
    let enroll = |id, name: &str, version: &str| {
        let (_, _, client) = enroll_peer(&admin, &seeds, PeerRole::Agent, name)?;
        let mut status = sample_agent_status(
            replica_id(id),
            name,
            SocketAddr::from((Ipv4Addr::LOCALHOST, free_port())),
            ReplicaRole::Standalone,
            NodeState::Active,
        );
        status.group_id = None;
        status.version = version.into();
        client.heartbeat(&sample_heartbeat(status.clone()))?;
        Ok::<_, model::Error>((client, status))
    };
    let _current = enroll(2, "current", "0.1.1")?;
    let (client, mut status) = enroll(3, "legacy", "0.1.0")?;
    let active =
        |map: &SharedClusterMap| map.active_features().iter().any(|f| f == BRANCH_FRAME_V2);
    let blocked = admin.upgrade_verify("0.1.0")?;
    assert_eq!(blocked.nodes_at_target, 2);
    assert!(!blocked.verified);
    assert!(
        blocked
            .issues
            .iter()
            .any(|issue| issue.contains("legacy") && issue.contains(BRANCH_FRAME_V2))
    );
    let observer = SharedClusterMap::default();
    observer.sync(&admin, 0)?;
    assert!(!active(&observer));

    for version in ["0.1.1-rc.1", "unknown"] {
        status.version = version.into();
        client.heartbeat(&sample_heartbeat(status.clone()))?;
        assert!(!admin.upgrade_verify("0.1.0")?.verified);
    }
    status.version = "0.1.1".into();
    client.heartbeat(&sample_heartbeat(status.clone()))?;
    observer.sync(&admin, 0)?;
    assert!(!active(&observer));
    let lagging = SharedClusterMap::default();
    assert!(lagging.sync(&admin, 0)?);
    let verified = admin.upgrade_verify("0.1.0")?;
    assert!(verified.verified, "{:?}", verified.issues);
    assert_eq!(verified.feature_gate.min_node_version, "0.1.1");
    observer.sync(&admin, 0)?;
    assert!(active(&observer));

    // A previously activated gate cannot supply missing reader evidence on restart.
    status.version.clear();
    client.heartbeat(&sample_heartbeat(status.clone()))?;
    assert!(lagging.sync(&admin, 0)?);
    assert!(!active(&lagging));
    assert!(observer.sync(&admin, 0)?);
    assert!(!active(&observer));

    // Both incremental observers consumed the suppressed gate. Restoring the
    // reader alone must publish the same feature list as a fresh full sync.
    status.version = "0.1.1".into();
    client.heartbeat(&sample_heartbeat(status.clone()))?;
    assert!(lagging.sync(&admin, 0)?);
    assert!(observer.sync(&admin, 0)?);
    let fresh = SharedClusterMap::default();
    assert!(fresh.sync(&admin, 0)?);
    assert!(active(&fresh));
    for map in [&lagging, &observer] {
        assert_eq!(map.read(|s| s.revision()), fresh.read(|s| s.revision()));
        assert_eq!(map.active_features(), fresh.active_features());
    }

    status.version.clear();
    client.heartbeat(&sample_heartbeat(status))?;
    node.shutdown()?;
    let restarted = ControllerNode::start(cfg)?;
    let admin = mk_admin(seeds, &init)?;
    let resync = SharedClusterMap::default();
    assert!(resync.sync(&admin, 0)?);
    assert!(!active(&resync));
    let blocked = admin.upgrade_verify("0.1.0")?;
    assert!(!blocked.verified);
    assert!(
        !blocked
            .feature_gate
            .active_features
            .iter()
            .any(|f| f == BRANCH_FRAME_V2)
    );
    restarted.shutdown()
}
