use super::*;
use pki::PeerRole;
use std::{net::Ipv4Addr, sync::Barrier, thread};

fn ep(name: &str, r: u8, port: u16, pri: bool) -> AgentEndpoint {
    AgentEndpoint {
        node_id: name.into(),
        replica_id: Some(ReplicaId([r; 16])),
        address: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
        is_primary: pri,
        ready: true,
    }
}

#[test]
fn agent_pool_arcswap_topology_and_cached_client_convergence() -> Result<()> {
    let pair = crate::tests::mtls_pair("pool-test", PeerRole::Agent, PeerRole::Console)?;
    let pool = AgentPool::direct(
        ep("agent-0", 1, 17100, true),
        AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
    )?;
    let group = ReplicaGroupId([7; 16]);
    let bar = Arc::new(Barrier::new(5));
    thread::scope(|s| {
        for _ in 0..4 {
            let (p, b) = (pool.clone(), bar.clone());
            s.spawn(move || {
                b.wait();
                let mut last = 0;
                for _ in 0..256 {
                    let g = p.generation();
                    assert!(
                        g >= last
                            && p.group_endpoint(group).unwrap().ready
                            && !p.endpoints().is_empty()
                    );
                    last = g;
                }
            });
        }
        bar.wait();
        for rev in 1..=64u64 {
            let port = 17100 + rev as u16;
            let gs = [ReplicaGroupRecord {
                group_id: group,
                leader_replica: ReplicaId([2; 16]),
                term: contracts::replication::AuthorityTerm(rev),
                members: vec![ReplicaId([1; 16]), ReplicaId([2; 16])],
                erasure: None,
                last_promotion_ms: rev,
                sub_quorum_fail_closed: false,
            }];
            pool.replace_topology(
                rev,
                vec![
                    ep("agent-a", 1, port, true),
                    ep("agent-b", 2, port + 100, false),
                ],
                &gs,
            )
            .unwrap();
        }
    });
    assert_eq!(
        (
            pool.revision(),
            pool.generation(),
            pool.group_endpoint(group)?.node_id.as_str()
        ),
        (64, 65, "agent-b")
    );
    Ok(())
}

#[test]
fn agent_pool_peer_connections_share_across_table_and_agent_and_refresh_on_generation_and_evict()
-> Result<()> {
    use crate::tests::mtls_pair;
    use pki::PeerRole;

    let addr_a = SocketAddr::from((Ipv4Addr::LOCALHOST, 17_801));
    let addr_b = SocketAddr::from((Ipv4Addr::LOCALHOST, 17_802));
    let group_b = ReplicaGroupId([9; 16]);
    let pair1 = mtls_pair("peer-conn-ca-1", PeerRole::Agent, PeerRole::GatewayTable)?;
    let pair2 = mtls_pair("peer-conn-ca-2", PeerRole::Agent, PeerRole::GatewayTable)?;

    let pool = AgentPool::new(
        vec![
            ep("agent-a", 1, addr_a.port(), true),
            ep("agent-b", 2, addr_b.port(), false),
        ],
        AgentPoolConfig::mtls(&pair1.ca_pem, &pair1.cli_cert, &pair1.cli_key)?,
    )?;
    pool.replace_group_leaders(
        1,
        &[ReplicaGroupRecord {
            group_id: group_b,
            leader_replica: ReplicaId([2; 16]),
            term: contracts::replication::AuthorityTerm(1),
            members: vec![ReplicaId([2; 16])],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        }],
    )?;
    let gen1 = pool.generation();

    // Repeated table_client_at / table_client_for_group / agent_client_for share cached connections.
    let ta1 = pool.table_client_at(addr_a)?;
    let ta2 = pool.table_client_at(addr_a)?;
    let tb1 = pool.table_client_at(addr_b)?;
    let tb_grp = pool.table_client_for_group(group_b)?;
    let aa1 = pool.agent_client_for("agent-a")?;
    let aa2 = pool.agent_client_for("agent-a")?;
    let ab1 = pool.agent_client_for("agent-b")?;

    assert!(ta1.shares_connection(&ta2));
    assert!(
        pool.table_client()?
            .shares_connection(&pool.platform_table_client_at(addr_a)?)
    );
    assert!(tb1.shares_connection(&tb_grp));
    assert!(!ta1.shares_connection(&tb1));
    assert!(aa1.shares_connection(&aa2));
    assert!(!aa1.shares_connection(&ab1));
    assert_eq!(pool.inner.peer_connections.len(), 2);

    // Explicit eviction removes only the evicted peer and forces a fresh connection on next call.
    pool.evict_peer_connection(addr_a);
    assert_eq!(pool.inner.peer_connections.len(), 1);
    let ta_after_evict = pool.table_client_at(addr_a)?;
    assert!(!ta1.shares_connection(&ta_after_evict));
    assert!(pool.table_client()?.shares_connection(&ta_after_evict));
    assert!(tb1.shares_connection(&pool.table_client_at(addr_b)?));

    // Topology change bumps generation and refreshes peer_connections cleanly.
    pool.replace_endpoints(
        2,
        vec![
            ep("agent-a", 1, addr_a.port(), true),
            ep("agent-b", 2, addr_b.port(), false),
            ep("agent-c", 3, 17_803, false),
        ],
    )?;
    assert!(pool.generation() > gen1);
    assert_eq!(pool.inner.peer_connections.len(), 0);
    let ta_topo = pool.table_client_at(addr_a)?;
    let aa_topo = pool.agent_client_for("agent-a")?;
    assert!(!ta_after_evict.shares_connection(&ta_topo));
    assert!(!aa1.shares_connection(&aa_topo));

    // Live mTLS reload bumps generation and refreshes peer_connections cleanly.
    let gen_before_tls = pool.generation();
    pool.reload_tls(&pair2.ca_pem, &pair2.cli_cert, &pair2.cli_key)?;
    assert!(pool.generation() > gen_before_tls);
    assert_eq!(pool.inner.peer_connections.len(), 0);
    let ta_tls = pool.table_client_at(addr_a)?;
    let aa_tls = pool.agent_client_for("agent-a")?;
    assert!(!ta_topo.shares_connection(&ta_tls));
    assert!(!aa_topo.shares_connection(&aa_tls));
    assert!(ta_tls.shares_connection(&pool.table_client_at(addr_a)?));

    // Peer connection cache stays bounded to DEFAULT_PEER_CONNECTION_CACHE_CAPACITY (256).
    for offset in 0..300u16 {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 20_000 + offset));
        let _ = pool.table_client_at(addr)?;
    }
    assert!(pool.inner.peer_connections.len() <= DEFAULT_PEER_CONNECTION_CACHE_CAPACITY);
    Ok(())
}

#[test]
fn agent_pool_group_endpoint_fails_closed_for_unmapped_group_in_multi_agent_pool() -> Result<()> {
    let pair = crate::tests::mtls_pair("pool-failclosed", PeerRole::Agent, PeerRole::Console)?;
    let cfg = AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?;
    let g1 = ReplicaGroupId([1; 16]);
    let g2 = ReplicaGroupId([2; 16]);

    // 1. Single-endpoint direct mode (empty group_leaders, 1 endpoint) routes to the sole agent.
    let direct = AgentPool::direct(ep("agent-0", 1, 18_100, true), cfg.clone())?;
    assert_eq!(direct.group_endpoint(g1)?.node_id, "agent-0");
    assert!(direct.try_group_endpoint(g1).is_none());

    // 2. Multi-agent pool with empty group_leaders: try_group_endpoint returns None so
    //    controller-backed callers refresh topology on demand, while group_endpoint still
    //    supports pre-group bootstrap via primary selection.
    let pool = AgentPool::new(
        vec![
            ep("agent-a", 1, 18_101, true),
            ep("agent-b", 2, 18_102, false),
        ],
        cfg,
    )?;
    assert!(pool.try_group_endpoint(g1).is_none());
    assert_eq!(pool.group_endpoint(g1)?.node_id, "agent-a");

    // 3. Multi-agent pool with only g1 mapped MUST fail closed for newly allocated g2.
    let g1_rec = ReplicaGroupRecord {
        group_id: g1,
        leader_replica: ReplicaId([1; 16]),
        term: contracts::replication::AuthorityTerm(1),
        members: vec![ReplicaId([1; 16])],
        erasure: None,
        last_promotion_ms: 1,
        sub_quorum_fail_closed: false,
    };
    let g2_rec = ReplicaGroupRecord {
        group_id: g2,
        leader_replica: ReplicaId([2; 16]),
        term: contracts::replication::AuthorityTerm(1),
        members: vec![ReplicaId([2; 16])],
        erasure: None,
        last_promotion_ms: 2,
        sub_quorum_fail_closed: false,
    };
    pool.replace_group_leaders(1, std::slice::from_ref(&g1_rec))?;
    assert_eq!(pool.group_endpoint(g1)?.node_id, "agent-a");
    assert!(matches!(
        pool.group_endpoint(g2),
        Err(Error::ResourceExhausted(_))
    ));

    // 4. Sub-quorum fail-closed group MUST fail closed even when endpoints are ready.
    let mut g2_closed = g2_rec.clone();
    g2_closed.sub_quorum_fail_closed = true;
    pool.replace_group_leaders(2, &[g1_rec.clone(), g2_closed.clone()])?;
    assert!(matches!(
        pool.group_endpoint(g2),
        Err(Error::ResourceExhausted(_))
    ));

    // 5. All groups sub-quorum fail-closed => group_leaders becomes empty, MUST still fail closed
    //    (never falling back to pool primary once replica-group topology has been published).
    let mut g1_closed = g1_rec.clone();
    g1_closed.sub_quorum_fail_closed = true;
    pool.replace_group_leaders(3, &[g1_closed, g2_closed])?;
    assert!(matches!(
        pool.group_endpoint(g1),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        pool.group_endpoint(g2),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        pool.require_group_endpoint(g2),
        Err(Error::ResourceExhausted(_))
    ));

    // 6. Once topology refreshes with healthy g2 -> agent-b, group_endpoint resolves to agent-b.
    pool.replace_group_leaders(4, &[g1_rec, g2_rec])?;
    assert_eq!(pool.group_endpoint(g2)?.node_id, "agent-b");
    Ok(())
}
