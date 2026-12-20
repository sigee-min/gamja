use crate::cluster::sign_and_write_leaf;
use contracts::{
    agent::AgentAdmin,
    controller::{AgentRecord, PeerRole},
};
use gamja_agent::AgentNode;
use gamja_controller::{ControllerNode, store::ControllerCommand};
use model::Result;
use pki::CaAuthority;
use std::path::Path;

use gamja_agent::test_support::replicated_pair;

pub fn enrolled_pair(
    root: &Path,
    ca: &CaAuthority,
    seed: &str,
    controller: &ControllerNode,
) -> Result<[AgentNode; 2]> {
    use replicated_pair::{ReplSpec, attach_repl, bind_ephemeral_listeners, k4_agent_cfg};
    let mut listeners = bind_ephemeral_listeners(2).into_iter();
    let primary = listeners.next().unwrap();
    let follower = listeners.next().unwrap();
    let addresses = [primary.addr(), follower.addr()];
    let start = |i: usize, listener| -> Result<(AgentNode, String)> {
        let peer = 1 - i;
        let names = ["agent-1", "agent-2"];
        let racks = ["rack-a", "rack-b"];
        let node = names[i];
        let dir = root.join(node);
        let pki = dir.join("pki");
        sign_and_write_leaf(ca, &pki, 204 + i as u64, PeerRole::Agent, node)?;
        let mut cfg = k4_agent_cfg(node, racks[i], &dir.join("data"), addresses[i], false, 32);
        cfg.security.tls_dir = None;
        cfg.cluster =
            Some(toml::from_str(&format!("controller_seeds=[{seed:?}]\npki_dir={pki:?}")).unwrap());
        attach_repl(
            &mut cfg,
            ReplSpec {
                role: ["primary", "follower"][i],
                replica_id: [1, 2][i],
                group_id: 9,
                peer_id: [1, 2][peer],
                peer_node: names[peer],
                peer_rack: racks[peer],
                peer_addr: addresses[peer],
                root: &dir,
            },
        );
        let media_class = cfg.storage.media_class_str().to_owned();
        Ok((AgentNode::start_with_listener(cfg, listener)?, media_class))
    };
    let [(n0, mc0), (n1, mc1)] = [start(0, primary)?, start(1, follower)?];
    let nodes = [n0, n1];
    let media_classes = [mc0, mc1];
    // Placement verifies the committed peer set and reachable quorum. Compact
    // heartbeats alone do not carry the peer statuses from the replication lanes.
    for shard in nodes[0].microstore_router().shards().iter() {
        shard.runtime().read_fence()?;
    }
    for (node, media_class) in nodes.iter().zip(media_classes) {
        assert_eq!(node.microstore_router().shards().len(), 4);
        let status = node.agent_admin().status()?;
        let record = AgentRecord {
            replica_id: status.replica_id,
            pool_id: status.pool_id.clone(),
            node_id: status.node_id.clone(),
            rack: status.rack.clone(),
            rpc_addr: node.rpc_addr().to_string(),
            metrics_addr: None,
            role: status.role,
            node_state: status.node_state,
            last_heartbeat_ms: model::time::now_ms(),
            last_status: Some(status),
            zone: None,
            media_class: Some(media_class),
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
            disks: Vec::new(),
        };
        controller
            .consensus()
            .propose(ControllerCommand::UpsertAgent {
                record: Box::new(record),
            })?
            .into_result()?;
    }
    Ok(nodes)
}
