//! Exercise the actual platform RPC with two replicated four-shard groups.
//! The binary boundary is an mTLS fixture serving the controller reply tested
//! against Raft replay in controller::table_split::binding.
use super::super::platform_id_tests::spec;
use super::*;
use contracts::{
    controller::ReplicaGroupRecord,
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId},
};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
};
use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, ControllerClient, ControllerHandler,
    ControllerHttpResponse, MultiplexServices, PooledTableClient, ServerConfig, TableServices,
    control::PlatformDirectoryReply, start_controller_tls, start_multiplex_tls,
};

struct Pair {
    primary: MultiDiskFixture,
    follower: MultiDiskFixture,
    leader: Arc<ReplicaApplier>,
    peer: Arc<ReplicaApplier>,
    quorum: Arc<QuorumCoordinator>,
}

impl Pair {
    fn open(seed: u8) -> Result<Self> {
        let primary = MultiDiskFixture::open(4)?;
        let follower = MultiDiskFixture::open(4)?;
        let group = ReplicaGroupId([seed; 16]);
        let open = |node: &MultiDiskFixture, id| -> Result<_> {
            node.router.install_shard_replication_router();
            let shard = node.router.primary_shard();
            Ok(Arc::new(ReplicaApplier::new(
                group,
                ReplicaId([id; 16]),
                shard.runtime().clone(),
                Arc::new(shard.repl_state()),
                Arc::new(shard.open_catchup_log(node._dir.path().join("log"), 1 << 20)?),
            )?))
        };
        let leader = open(&primary, seed)?;
        let peer = open(&follower, seed + 1)?;
        follower.router.set_all_follower_mode();
        let quorum = QuorumCoordinator::new(
            QuorumConfig::new(group, leader.replica_id(), AuthorityTerm(1)),
            vec![QuorumPeer {
                replica: peer.replica_id(),
                node: "follower".into(),
                client: peer.clone(),
            }],
            Arc::clone(leader.repl_state()),
            leader.replicated_log().clone(),
        )?;
        leader.attach_coordinator(&quorum);
        primary.router.attach_quorum_all(&quorum)?;
        Ok(Self {
            primary,
            follower,
            leader,
            peer,
            quorum,
        })
    }

    fn record(&self) -> ReplicaGroupRecord {
        ReplicaGroupRecord {
            group_id: self.quorum.group(),
            leader_replica: self.quorum.replica(),
            term: self.quorum.term(),
            members: vec![self.leader.replica_id(), self.peer.replica_id()],
            erasure: None,
            last_promotion_ms: 0,
            sub_quorum_fail_closed: false,
        }
    }

    fn promote(&mut self) -> Result<()> {
        let (_, order) = self
            .quorum
            .planned_step_down(self.quorum.term(), std::time::Duration::from_secs(5))?;
        self.primary.router.demote_all_shards_to_follower();
        self.quorum.shutdown();
        let term = AuthorityTerm(2);
        self.peer.promote_to_term(term, order)?;
        self.quorum = self.peer.assume_leadership(
            QuorumConfig::new(self.peer.group(), self.peer.replica_id(), term),
            vec![QuorumPeer {
                replica: self.leader.replica_id(),
                node: "old".into(),
                client: self.leader.clone(),
            }],
        )?;
        self.follower.router.replace_quorum_all(&self.quorum);
        Ok(())
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        self.quorum.shutdown();
    }
}

#[test]
fn platform_ownership_four_shards_promotion_and_stale_directory() -> Result<()> {
    let left = Pair::open(1)?;
    let mut right = Pair::open(4)?;
    let id = left.primary.find_table_id_for_shard(3, 1);
    let schema = spec("_gamja.sqs.queues", PlatformService::Sqs).to_table_schema(id, 1)?;
    let lower = PartitionRange {
        id: PartitionId(10),
        table_id: id,
        start_key: vec![],
        end_key: None,
        group_id: left.quorum.group(),
        epoch: 1,
    };
    let initial = PartitionDirectorySnapshot {
        table_id: id,
        epoch: 1,
        partitions: vec![lower.clone()],
    };
    let view = Arc::new(parking_lot::RwLock::new(PlatformDirectoryReply {
        binding: PlatformTableIdRecord::from_schema(&schema)?,
        directory: initial.clone(),
        groups: vec![left.record()],
    }));
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("platform-routing", now)?;
    let leaf = |serial, role, node_id| -> Result<_> {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let cert = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &["localhost".into()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })?;
        Ok((cert.cert_pem, kp.key_pem))
    };

    let (cert, secret) = leaf(1, PeerRole::Agent, "platform-agent")?;
    let (ctrl, ctrl_key) = leaf(2, PeerRole::Controller, "platform-controller")?;
    let config = || ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let published = view.clone();
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let data = serde_json::to_vec(&*published.read()).unwrap();
        Box::pin(async move {
            assert_eq!(req.path, "/v1/ctrl/tables/directory");
            ControllerHttpResponse::json(200, data)
        })
    });
    let authority = start_controller_tls(
        config(),
        MultiplexServices::default().with_controller_api(handler),
        ctrl.as_bytes(),
        ctrl_key.as_bytes(),
        ca.cert_pem().as_bytes(),
    )?;
    let controller = ControllerClient::connect_mtls(
        vec![format!("https://{}", authority.address())],
        ca.cert_pem().as_bytes(),
        cert.as_bytes(),
        secret.as_bytes(),
    )?;
    let serve = |node: &MultiDiskFixture, replica: &ReplicaApplier| -> Result<_> {
        let tables = Arc::new(MicroStoreTableRouter::new(
            node.router.clone(),
            TableRuntimeConfig {
                group_id: replica.group(),
                enrolled: true,
                platform_authority: Some((controller.clone(), replica.replica_id())),
                ..Default::default()
            },
            node.slab.clone(),
            None,
        ));
        let srv = start_multiplex_tls(
            config(),
            MultiplexServices::default()
                .with_table(TableServices::new(tables.clone()).with_directory(tables.clone())),
            cert.as_bytes(),
            secret.as_bytes(),
            ca.cert_pem().as_bytes(),
        )?;
        let ep = AgentEndpoint {
            replica_id: Some(replica.replica_id()),
            node_id: replica.replica_id().to_hex(),
            ..AgentEndpoint::direct(srv.address())
        };
        Ok((tables, ep, srv))
    };
    let (a, ea, sa) = serve(&left.primary, &left.leader)?;
    let (b, eb, sb) = serve(&right.primary, &right.leader)?;
    a.engine_for_table(id)?.create_table(&schema)?;
    b.engine_for_table(id)?.create_table(&schema)?;
    let connect = |serial, role| -> Result<_> {
        let (client, key) = leaf(serial, role, "platform-client")?;
        AgentPool::direct(
            ea.clone(),
            AgentPoolConfig::mtls(ca.cert_pem().as_bytes(), client.as_bytes(), key.as_bytes())?,
        )
    };
    let pool = connect(3, PeerRole::GatewaySqs)?;
    pool.replace_topology(1, vec![ea.clone()], &view.read().groups)?;
    let tables = PooledTableClient::for_platform(pool.clone(), None);
    let denied = PooledTableClient::for_platform(connect(4, PeerRole::GatewayTable)?, None);
    assert!(matches!(denied.get_directory(id), Err(Error::Unauthorized)));
    assert!(matches!(
        denied.route_key(id, b"x"),
        Err(Error::Unauthorized)
    ));
    assert_eq!(tables.get_directory(id)?, initial);
    let put = |pk| PutItemReq {
        table_id: id,
        item: item(pk, "value"),
        condition: None,
        return_values: ReturnValues::None,
    };
    // A cached valid directory and installed schema cannot replace missing topology.
    view.write().groups.clear();
    let before = left.quorum.committed_order();
    assert!(matches!(
        a.put_item(&put("a")),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(tables.put_item(&put("a")).is_err());
    assert_eq!(left.quorum.committed_order(), before);
    view.write().groups.push(left.record());
    tables.put_item(&put("a"))?;
    let cut = key("m").encode_partition_key()?;
    let upper = PartitionRange {
        id: PartitionId(11),
        table_id: id,
        start_key: cut.clone(),
        end_key: None,
        group_id: right.quorum.group(),
        epoch: 2,
    };
    let split = PartitionDirectorySnapshot {
        table_id: id,
        epoch: 2,
        partitions: vec![
            PartitionRange {
                epoch: 2,
                end_key: Some(cut.clone()),
                ..lower
            },
            upper.clone(),
        ],
    };
    a.seal_split_range(&SplitSealReq::unconditional(id, vec![], Some(cut.clone())))?;
    b.seal_split_range(&SplitSealReq::unconditional(id, cut, None))?;
    // Local target installation alone cannot confer ownership.
    let order = right.quorum.committed_order();
    assert!(is_partition_moved_error(
        &b.put_item(&put("m")).unwrap_err()
    ));
    assert_eq!(right.quorum.committed_order(), order);
    {
        let mut v = view.write();
        v.directory = split.clone();
        v.groups.push(right.record());
    }
    pool.replace_topology(2, vec![ea.clone(), eb], &view.read().groups)?;
    for pk in ["l", "m", "n"] {
        let bytes = key(pk).encode_partition_key()?;
        tables.put_cached_directory(initial.clone())?;
        let expected = split.locate(&bytes)?;
        for port in [&*a as &dyn PartitionDirectoryPort, &*b, &tables] {
            assert_eq!(port.route_key(id, &bytes)?, *expected);
            assert_eq!(port.get_directory(id)?, split);
        }
    }
    assert!(is_partition_moved_error(
        &a.put_item(&put("m")).unwrap_err()
    ));
    tables.put_item(&put("m"))?;
    let order = right.quorum.committed_order();
    // Deliberately leave the former primary writable while publishing a later term.
    {
        let mut v = view.write();
        v.groups[1].term = AuthorityTerm(2);
        v.groups[1].leader_replica = right.peer.replica_id();
    }
    assert!(matches!(
        tables.put_item(&put("n")),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(right.quorum.committed_order(), order);
    right.promote()?;
    assert_eq!(right.record(), view.read().groups[1]);
    let (next, en, sn) = serve(&right.follower, &right.peer)?;
    pool.replace_topology(3, vec![ea, en], &view.read().groups)?;
    assert_eq!(
        next.route_key(id, &key("m").encode_partition_key()?)?,
        upper
    );
    assert_eq!(tables.get_directory(id)?, split);
    tables.put_item(&put("n"))?;
    for pk in ["m", "n"] {
        assert_eq!(
            tables
                .get_item(&GetItemReq {
                    table_id: id,
                    key: key(pk),
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default()
                })?
                .item,
            Some(item(pk, "value"))
        );
    }
    // A valid binding, matching partition hint and healthy table lane cannot
    // authorize writes when the metadata authority is fenced.
    assert!(
        right
            .follower
            .router
            .primary_shard()
            .fence("test: authority unavailable")
    );
    assert!(!next.shard_for_table(id)?.is_fenced());
    let before = right.quorum.committed_order();
    assert!(matches!(
        next.confirm_owner(&schema, Some(upper.id), true),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        next.put_item(&put("o")),
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(right.quorum.committed_order(), before);
    sn.shutdown()?;
    sb.shutdown()?;
    sa.shutdown()?;
    authority.shutdown()?;
    Ok(())
}
