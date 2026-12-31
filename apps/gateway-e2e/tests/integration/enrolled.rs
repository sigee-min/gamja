use crate::cluster::{
    AgentEnrollMeta, enroll_agent, fence_agent_shards, k4_cluster_agent_cfg, sign_and_write_leaf,
};
use contracts::controller::PeerRole;
use gamja_agent::{AgentNode, test_support::replicated_pair};
use gamja_controller::ControllerNode;
use model::Result;
use pki::CaAuthority;
use std::path::Path;

pub fn enrolled_pair(
    root: &Path,
    ca: &CaAuthority,
    seed: &str,
    controller: &ControllerNode,
) -> Result<[AgentNode; 2]> {
    use replicated_pair::{ReplSpec, attach_repl, bind_ephemeral_listeners};
    let mut listeners = bind_ephemeral_listeners(2).into_iter();
    let primary = listeners.next().unwrap();
    let follower = listeners.next().unwrap();
    let addresses = [primary.addr(), follower.addr()];
    let start = |i: usize, listener| -> Result<(AgentNode, AgentEnrollMeta)> {
        let peer = 1 - i;
        let names = ["agent-1", "agent-2"];
        let racks = ["rack-a", "rack-b"];
        let node = names[i];
        let dir = root.join(node);
        let pki = dir.join("pki");
        sign_and_write_leaf(ca, &pki, 204 + i as u64, PeerRole::Agent, node)?;
        let mut cfg = k4_cluster_agent_cfg(
            node,
            racks[i],
            &dir.join("data"),
            addresses[i],
            32,
            seed,
            &pki,
        )?;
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
        let meta = AgentEnrollMeta::from_cfg(&cfg);
        Ok((AgentNode::start_with_listener(cfg, listener)?, meta))
    };
    // Side by side: the first campaign of the primary waits for the other voter.
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| start(0, primary));
        (start(1, follower), first.join().expect("primary start"))
    });
    let ((n1, m1), (n0, m0)) = (first?, second?);
    let nodes = [n0, n1];
    // Placement verifies the committed peer set and reachable quorum. Compact
    // heartbeats alone do not carry the peer statuses from the replication lanes.
    fence_agent_shards(&nodes[0])?;
    for (node, meta) in nodes.iter().zip([m0, m1]) {
        assert_eq!(node.microstore_router().shards().len(), 4);
        enroll_agent(controller, node, meta)?;
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !(nodes.iter()).all(|node| node.replication_cluster().unwrap().ready()) {
        assert!(
            std::time::Instant::now() < deadline,
            "the group has no leader"
        );
        std::thread::park_timeout(std::time::Duration::from_millis(5));
    }
    Ok(nodes)
}
