//! Exercise the actual platform RPC with two replicated four-shard groups.
//! The binary boundary is an mTLS fixture serving the controller reply tested
//! against Raft replay in controller::table_split::binding.
use super::super::{
    platform_id_tests::{Node, spec},
    table_batch::MicroStoreTx2pcResolver,
};
use super::*;
use contracts::table::decision::*;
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
    fn replica(
        router: &Arc<MicroStoreRouter>,
        dir: &std::path::Path,
        group: ReplicaGroupId,
        id: u8,
    ) -> Result<Arc<ReplicaApplier>> {
        router.install_shard_replication_router();
        let shard = router.primary_shard();
        Ok(Arc::new(ReplicaApplier::new(
            group,
            ReplicaId([id; 16]),
            shard.runtime().clone(),
            Arc::new(shard.repl_state()),
            Arc::new(shard.open_catchup_log(dir.join("log"), 1 << 20)?),
        )?))
    }
    fn link(
        primary: &MicroStoreRouter,
        follower: &MicroStoreRouter,
        leader: &Arc<ReplicaApplier>,
        peer: &Arc<ReplicaApplier>,
    ) -> Result<Arc<QuorumCoordinator>> {
        let group = leader.group();
        follower.set_all_follower_mode();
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
        primary.attach_quorum_all(&quorum)?;
        Ok(quorum)
    }

    fn open(seed: u8) -> Result<Self> {
        let primary = MultiDiskFixture::open(4)?;
        let follower = MultiDiskFixture::open(4)?;
        let group = ReplicaGroupId([seed; 16]);
        let leader = Self::replica(&primary.router, primary._dir.path(), group, seed)?;
        let peer = Self::replica(&follower.router, follower._dir.path(), group, seed + 1)?;
        let quorum = Self::link(&primary.router, &follower.router, &leader, &peer)?;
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
        self.follower.router.replace_quorum_all(&self.quorum)?;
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
    exercise_groups(false, false)
}

#[test]
fn platform_only_on_b_survives_lower_group_return_and_replays_decisions_on_a() -> Result<()> {
    exercise_groups(true, false)
}

#[test]
fn guarded_platform_cross_group_restart_and_promotion() -> Result<()> {
    exercise_groups(false, true)
}

fn exercise_groups(only_b: bool, guarded: bool) -> Result<()> {
    let mut left = Pair::open(1)?;
    let mut right = Pair::open(4)?;
    let id = left.primary.find_table_id_for_shard(3, 1);
    let spec = if guarded {
        platform_specs::autopilot_leases_spec()
    } else {
        spec(platform_specs::SQS_QUEUES_TABLE, PlatformService::Sqs)
    };
    let schema = spec.to_table_schema(id, 1)?;
    let initial_owner = if only_b { &right } else { &left };
    let lower = PartitionRange {
        id: PartitionId(10),
        table_id: id,
        start_key: vec![],
        end_key: None,
        group_id: initial_owner.quorum.group(),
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
        groups: vec![initial_owner.record()],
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
    let decision_table = left.primary.find_table_id_for_shard(2, 1);
    let decision_spec = platform_specs::tx_decisions_spec();
    let decisions = Arc::new(parking_lot::RwLock::new(PlatformDirectoryReply {
        binding: PlatformTableIdRecord::from_spec(&decision_spec, decision_table)?,
        directory: PartitionDirectorySnapshot {
            table_id: decision_table,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(12),
                table_id: decision_table,
                group_id: left.quorum.group(),
                ..lower.clone()
            }],
        },
        groups: vec![left.record()],
    }));
    let state_id = right.primary.find_table_id_for_shard(1, 1);
    let state = platform_specs::autopilot_state_spec().to_table_schema(state_id, 1)?;
    let state_view = Arc::new(parking_lot::RwLock::new(PlatformDirectoryReply {
        binding: PlatformTableIdRecord::from_schema(&state)?,
        directory: PartitionDirectorySnapshot {
            table_id: state_id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(11),
                table_id: state_id,
                group_id: right.quorum.group(),
                ..lower.clone()
            }],
        },
        groups: vec![right.record()],
    }));
    let published_state = state_view.clone();
    let decision_view = decisions.clone();
    let published = view.clone();
    use contracts::{agent::NodeState, controller::*, replication::ReplicaRole};
    let replica_groups = vec![left.record(), right.record()];
    let agents = replica_groups
        .iter()
        .flat_map(|g| {
            g.members.iter().map(move |&replica_id| AgentRecord {
                replica_id,
                pool_id: "test".into(),
                node_id: format!("node-{}", replica_id.0[0]),
                rack: String::new(),
                rpc_addr: "127.0.0.1:7444".into(),
                metrics_addr: None,
                role: if replica_id == g.leader_replica {
                    ReplicaRole::Primary
                } else {
                    ReplicaRole::Follower
                },
                node_state: NodeState::Active,
                last_heartbeat_ms: 1,
                last_status: None,
                zone: None,
                media_class: None,
                tier_role: None,
                labels: Default::default(),
                primary_affinity: None,
            })
        })
        .collect();
    let topology = Arc::new(parking_lot::RwLock::new(ClusterMapEpoch {
        revision: 7,
        epoch: 1,
        min_term: 1,
        decision_group: None,
        agents,
        replica_groups,
        unavailable_replicas: vec![],
    }));
    let roster = topology.clone();
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        if req.path == "/v1/ctrl/watch-delta" {
            let reply = WatchTopologyDeltaReply {
                revision: 7,
                epoch: 1,
                leader_id: ReplicaId([1; 16]),
                leader_addr: "https://127.0.0.1:7443".into(),
                delta: Some(
                    TopologyDelta {
                        to_revision: 7,
                        epoch: 1,
                        requires_full_resync: true,
                        ..Default::default()
                    }
                    .with_computed_hash()
                    .unwrap(),
                ),
                full_snapshot: Some(roster.read().clone()),
                active_features: None,
                next_snapshot_cursor: None,
            };
            return Box::pin(async move {
                ControllerHttpResponse::binary(
                    200,
                    binary_codec::encode_watch_topology_delta_reply(&reply).unwrap(),
                )
            });
        }
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        let view = if body["table_id"] == serde_json::json!(decision_table)
            || body["create"]["name"] == decision_spec.name
        {
            decision_view.read()
        } else if guarded && body["table_id"] == serde_json::json!(state_id) {
            published_state.read()
        } else {
            published.read()
        };
        let bound = EnsuredPlatformTable {
            table_id: view.binding.table_id(),
            name: view.binding.name().into(),
            service: view.binding.service(),
            created: false,
        };
        let data = match req.path.as_str() {
            "/v1/ctrl/tables/directory" => serde_json::to_vec(&*view),
            "/v1/ctrl/tables/platform/ensure" => serde_json::to_vec(&bound),
            "/v1/ctrl/tables/platform/adopt" => {
                serde_json::to_vec(&transport::AdoptPlatformTablesReply {
                    tables: vec![bound],
                })
            }
            path => panic!("unexpected controller route {path}"),
        }
        .unwrap();
        Box::pin(async move { ControllerHttpResponse::json(200, data) })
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
    let serve = |router: &Arc<MicroStoreRouter>,
                 slab: &Arc<dyn SlabPort>,
                 replica: &ReplicaApplier|
     -> Result<_> {
        let tables = Arc::new(
            MicroStoreTableRouter::new(
                router.clone(),
                TableRuntimeConfig {
                    group_id: replica.group(),
                    enrolled: true,
                    platform_authority: Some((controller.clone(), replica.replica_id())),
                    ..Default::default()
                },
                slab.clone(),
                None,
            )
            .with_table_id_authority(Arc::new(controller.clone())),
        );
        router.mount_writer(tables.clone())?;
        let srv = start_multiplex_tls(
            config(),
            MultiplexServices::default().with_table(
                TableServices::new(tables.clone())
                    .with_directory(tables.clone())
                    .with_platform_ensure(tables.clone())
                    .with_gateway_decisions(tables.clone()),
            ),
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
    let (a, ea, sa) = serve(&left.primary.router, &left.primary.slab, &left.leader)?;
    let (b, eb, sb) = serve(&right.primary.router, &right.primary.slab, &right.leader)?;
    let connect = |serial, role| -> Result<_> {
        let (client, key) = leaf(serial, role, "platform-client")?;
        AgentPool::direct(
            ea.clone(),
            AgentPoolConfig::mtls(ca.cert_pem().as_bytes(), client.as_bytes(), key.as_bytes())?,
        )
    };
    if guarded {
        let pool = connect(3, PeerRole::Autopilot)?;
        let agents = connect(4, PeerRole::Agent)?;
        let groups = [left.record(), right.record()];
        for clients in [&pool, &agents] {
            clients.replace_topology(1, vec![ea.clone(), eb.clone()], &groups)?;
        }
        attach(&a, &left.quorum, &agents)?;
        attach(&b, &right.quorum, &agents)?;
        a.engine_for_table(id)?.create_table(&schema)?;
        b.engine_for_table(state_id)?.create_table(&state)?;
        let tables = pool.pooled_platform_table();
        let tx = GuardedCase {
            a: &a,
            b: &b,
            left: &left,
            right: &right,
            id,
            state_id,
            decision_table,
            state_view: &state_view,
        }
        .interrupt(&pool, ea.address)?;
        let before = u64::MAX;
        // Reopen both decision replicas from disk and promote the remote
        // participant with prepared state still outstanding.
        sa.shutdown()?;
        drop(a);
        let first = std::mem::replace(&mut left.primary._dir, TempDir::new()?);
        let second = std::mem::replace(&mut left.follower._dir, TempDir::new()?);
        drop(left);
        let primary = Node::open(first.path())?;
        let follower = Node::open(second.path())?;
        let p = primary.tables(Arc::new(EmbeddedTableIdCatalog));
        let f = follower.tables(Arc::new(EmbeddedTableIdCatalog));
        let group = groups[0].group_id;
        let leader = Pair::replica(&p.router, first.path(), group, 1)?;
        let peer = Pair::replica(&f.router, second.path(), group, 2)?;
        let quorum = Pair::link(&p.router, &f.router, &leader, &peer)?;
        let (restored, er, sr) = serve(&p.router, &p.slab, &leader)?;
        attach(&restored, &quorum, &agents)?;
        right.promote()?;
        let (next, en, sn) = serve(&right.follower.router, &right.follower.slab, &right.peer)?;
        attach(&next, &right.quorum, &agents)?;
        for clients in [&pool, &agents] {
            clients.replace_topology(
                2,
                vec![er.clone(), en.clone()],
                &[groups[0].clone(), right.record()],
            )?;
        }
        let saved = lookup(&restored, &tx, before)?;
        assert_eq!(saved.decision, Some(Outcome::Commit));
        let mut cursor = DecisionCursor {
            bucket: saved.reservation.id.bucket(),
            after: None,
        };
        assert_eq!(restored.recover_decisions(&mut cursor)?, 2);
        assert!(lookup(&restored, &tx, before)?.settled());
        tables.transact_write_before(&tx, before)?;
        assert_eq!(
            TableConflictReason::of(&tables.transact_write_before(&tx, before - 1).unwrap_err()),
            Some(TableConflictReason::IdempotencyMismatch)
        );
        check_rows(
            &tables,
            &[(id, "lease"), (state_id, "state"), (state_id, "cursor")],
            Some("1"),
        )?;
        no_prepares(&restored, id)?;
        no_prepares(&next, state_id)?;
        quorum.shutdown();
        sr.shutdown()?;
        sn.shutdown()?;
        sb.shutdown()?;
        authority.shutdown()?;
        return Ok(());
    }
    let pool = connect(3, PeerRole::GatewaySqs)?;
    let tables = PooledTableClient::for_platform(pool.clone(), None);
    if only_b {
        pool.replace_topology(1, vec![eb.clone()], &view.read().groups)?;
        let request = EnsurePlatformTablesRequest { tables: vec![spec] };
        assert!(tables.ensure_platform_tables(&request)?.tables[0].created);
        let denied = connect(4, PeerRole::GatewayTable)?;
        for clients in [&pool, &denied] {
            clients.replace_topology(
                2,
                vec![ea.clone(), eb.clone()],
                &[left.record(), right.record()],
            )?;
        }
        let denied = denied.pooled_platform_table();
        assert!(matches!(denied.get_directory(id), Err(Error::Unauthorized)));
        assert!(matches!(
            denied.ensure_platform_tables(&request),
            Err(Error::Unauthorized)
        ));
        let retry = tables.ensure_platform_tables(&request)?;
        assert_eq!(retry.tables[0].table_id, id);
        assert!(!retry.tables[0].created);
        assert_eq!(tables.get_directory(id)?, initial);
        assert_eq!(tables.schema_by_id(id)?.name, schema.name);
        tables.clear_cache();
        assert_eq!(
            tables.schema_by_name(&TableName::parse(&schema.name)?)?.id,
            id
        );
        for pk in ["l", "m", "n"] {
            assert_eq!(
                tables.route_key(id, &key(pk).encode_partition_key()?)?,
                lower
            );
            tables.put_item(&PutItemReq {
                table_id: id,
                item: item(pk, "value"),
                condition: None,
                return_values: ReturnValues::None,
            })?;
            assert_eq!(
                tables
                    .get_item(&GetItemReq {
                        table_id: id,
                        key: key(pk),
                        consistent_read: true,
                        projection_expr: None,
                        expr_attr_names: Default::default(),
                    })?
                    .item,
                Some(item(pk, "value"))
            );
        }

        let agents = connect(5, PeerRole::Agent)?;
        agents.replace_topology(
            2,
            vec![ea.clone(), eb.clone()],
            &[left.record(), right.record()],
        )?;
        attach(&a, &left.quorum, &agents)?;
        attach(&b, &right.quorum, &agents)?;
        let tx = TransactWriteReq {
            client_request_token: Some("platform-owner-retry".into()),
            items: vec![
                TransactWriteAction::Put {
                    table_id: id,
                    item: item("token", "once"),
                    condition: None,
                }
                .into(),
            ],
        };
        let before = model::time::now_ms() + 60_000;
        let order = right.quorum.committed_order();
        decisions.write().groups.clear();
        assert!(tables.transact_write_before(&tx, before).is_err());
        assert_eq!(right.quorum.committed_order(), order);
        decisions.write().groups.push(left.record());
        tables.transact_write_before(&tx, before)?;
        assert!(a.get_table_schema(decision_table)?.is_platform_managed());
        assert!(matches!(
            b.get_table_schema(decision_table),
            Err(Error::NotFound)
        ));
        let committed = right.quorum.committed_order();
        assert!(committed > order);
        let (base, digest) = guarded_identity(&tx, before)?;
        let resolver = MicroStoreTx2pcResolver(&b);
        let mut token = DecisionId::table(base);
        let DecisionReply::Record(record) = resolver.decision(&DecisionRequest::Lookup(token))?
        else {
            panic!("missing decision after guarded commit");
        };
        assert!(record.settled());
        assert_eq!(record.decision, Some(Outcome::Commit));
        assert_eq!(record.reservation.digest, digest);
        assert_eq!(record.reservation.id.authority, a.decision_authority()?);
        assert_eq!(record.reservation.groups, vec![right.quorum.group()]);
        assert_eq!(record.reservation.participants[0].partition, lower.id);
        token.authority = b.decision_authority()?;
        assert!(resolver.decision(&DecisionRequest::Lookup(token)).is_err());
        token.authority = Some(DecisionAuthority {
            group: left.quorum.group(),
            term: AuthorityTerm(2),
        });
        assert!(resolver.decision(&DecisionRequest::Lookup(token)).is_err());
        tables.transact_write_before(&tx, before)?;
        assert_eq!(right.quorum.committed_order(), committed);
        assert_eq!(
            tables
                .get_item(&GetItemReq {
                    table_id: id,
                    key: key("token"),
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                })?
                .item,
            Some(item("token", "once"))
        );
        // B must route to A over the authenticated Agent connection. A bound
        // message cannot bounce through B or use a stale directory term.
        let hold = super::decision::inspect_branch(1);
        let lookup = BranchDecision::Read(hold.branch.clone());
        let claim = BranchDecision::CompareExchange {
            expected: None,
            next: hold.clone(),
        };
        assert_eq!(b.branch_decision(claim)?, Some(hold.clone()));
        assert_eq!(a.branch_decision(lookup.clone())?, Some(hold.clone()));
        projection_race(&a, &b)?;
        let clustered = topology.read().clone();
        {
            let mut map = topology.write();
            map.replica_groups.clear();
            map.agents
                .retain(|agent| agent.replica_id == left.leader.replica_id());
        }
        assert!(a.branch_cover().is_err());
        topology.write().agents[0].role = ReplicaRole::Standalone;
        assert!(b.branch_cover().is_err());
        topology
            .write()
            .unavailable_replicas
            .push(left.leader.replica_id());
        assert!(a.branch_cover().is_err());
        topology.write().unavailable_replicas.clear();
        topology.write().agents.push(clustered.agents[1].clone());
        assert!(a.branch_cover().is_err());
        topology.write().agents.pop();
        standalone_projection(&left.primary, &a)?;
        *topology.write() = clustered;
        let cover = b.branch_cover()?;
        assert!(b.discover_branch(&hold, &cover)?.is_empty());
        let stale = hold.successor(BranchPhase::Creating)?;
        assert!(b.discover_branch(&stale, &cover).is_err());
        topology.write().replica_groups[0].term = AuthorityTerm(2);
        assert!(b.discover_branch(&hold, &cover).is_err());
        topology.write().replica_groups[0] = left.record();
        let bound = |term| DecisionRequest::Branch {
            authority: Some(DecisionAuthority {
                group: left.quorum.group(),
                term,
            }),
            request: Box::new(lookup.clone()),
        };
        assert!(b.decision(&bound(left.quorum.term())).is_err());
        assert!(
            a.decision(&bound(AuthorityTerm(left.quorum.term().get() + 1)))
                .is_err()
        );
        decisions.write().groups.clear();
        assert!(a.decision(&bound(left.quorum.term())).is_err());
        assert!(b.branch_decision(lookup).is_err());
        // Neither the cached directory nor B's schema and binding can
        // authorize a request after loss of committed placement.
        view.write().groups.clear();
        assert!(tables.ensure_platform_tables(&request).is_err());
        assert!(
            tables
                .route_key(id, &key("m").encode_partition_key()?)
                .is_err()
        );
        assert!(matches!(a.get_table_schema(id), Err(Error::NotFound)));
        sb.shutdown()?;
        sa.shutdown()?;
        authority.shutdown()?;
        return Ok(());
    }
    a.engine_for_table(id)?.create_table(&schema)?;
    b.engine_for_table(id)?.create_table(&schema)?;
    pool.replace_topology(1, vec![ea.clone()], &view.read().groups)?;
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
    let agents = connect(5, PeerRole::Agent)?;
    agents.replace_topology(2, vec![ea.clone(), eb.clone()], &view.read().groups)?;
    attach(&a, &left.quorum, &agents)?;
    attach(&b, &right.quorum, &agents)?;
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
    // One schema, two ranges. The first key chooses the coordinator.
    let split_tx = guarded_request(&[(id, "l"), (id, "y")]);
    assert!(is_partition_moved_error(
        &b.transact_write_before(&split_tx, u64::MAX).unwrap_err()
    ));
    tables.transact_write_before(&split_tx, u64::MAX)?;
    let record = lookup(&a, &split_tx, u64::MAX)?;
    assert!(record.settled());
    assert_eq!(
        record.reservation.groups,
        vec![left.quorum.group(), right.quorum.group()]
    );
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
    let (next, en, sn) = serve(&right.follower.router, &right.follower.slab, &right.peer)?;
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

#[test]
fn enrolled_queue_reopens_primary_and_follower_without_serving() -> Result<()> {
    use contracts::{sqs::SYSTEM_QUEUE_NAMESPACE, table::platform_specs::sqs_queues_spec};
    for queue in ["current", "_gamja.lambda.async"] {
        let mut pair = Pair::open(8)?;
        let id = pair.primary.find_table_id_for_shard(3, 1);
        let schema = sqs_queues_spec().to_table_schema(id, 1)?;
        let tables = MicroStoreTableRouter::new(
            pair.primary.router.clone(),
            TableRuntimeConfig::default(),
            pair.primary.slab.clone(),
            None,
        );
        tables.create_table_with_id(&schema)?;
        let schema = tables.get_table_schema(id)?;
        let row = BTreeMap::from([
            (
                "namespace".into(),
                AttributeValue::S(SYSTEM_QUEUE_NAMESPACE.into()),
            ),
            ("queue_name".into(), AttributeValue::S(queue.into())),
        ]);
        let key = TableKey::from_item(&row, &schema.key_schema)?;
        tables.put_item(&PutItemReq {
            table_id: id,
            item: row,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        drop(tables);
        let dirs = [
            std::mem::replace(&mut pair.primary._dir, TempDir::new()?),
            std::mem::replace(&mut pair.follower._dir, TempDir::new()?),
        ];
        drop(pair);
        for (index, dir) in dirs.into_iter().enumerate() {
            let node = Node::open(dir.path())?;
            let mut tables = node.tables(Arc::new(UnreachableTableIdAuthority));
            tables.config.enrolled = true;
            if index == 1 {
                tables.router.set_all_follower_mode();
            }
            let tables = tables.open_checked_tables()?;

            assert_eq!(tables.get_table_schema(id)?, schema);
            assert!(matches!(
                tables.get_item(&GetItemReq {
                    table_id: id,
                    key: key.clone(),
                    consistent_read: false,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                }),
                Err(Error::ResourceExhausted(_))
            ));
        }
    }
    Ok(())
}

fn lookup(
    router: &MicroStoreTableRouter,
    tx: &TransactWriteReq,
    deadline: u64,
) -> Result<DecisionRecord> {
    let id = DecisionId::table(guarded_identity(tx, deadline)?.0);
    let DecisionReply::Record(r) =
        MicroStoreTx2pcResolver(router).decision(&DecisionRequest::Lookup(id))?
    else {
        panic!("missing decision")
    };
    Ok(r)
}

fn no_prepares(router: &MicroStoreTableRouter, id: TableId) -> Result<()> {
    let engine = router.engine_for_table(id)?;
    let snap = engine.engine().store().snapshot()?;
    for prefix in [b"2pc/".as_slice(), b"2pc_lock/"] {
        assert!(
            snap.scan_prefix(&::table::keys::global_meta_key(prefix)?, None, 1)?
                .entries
                .is_empty()
        );
    }
    Ok(())
}

// The agent cannot depend on Autopilot. Exercise the wire contract on both
// local shards and the real, separately replicated lease and snapshot owners.
fn takeover_before_snapshot(tables: &dyn TablePort, lease: TableId, state: TableId) -> Result<()> {
    let number = |v: u64| AttributeValue::N(v.to_string());
    let text = |v: &str| AttributeValue::S(v.to_owned());
    let install = |holder: &str, epoch: u64| {
        tables.put_item(&PutItemReq {
            table_id: lease,
            item: [
                ("lease_key".into(), text("active-leader")),
                ("holder_id".into(), text(holder)),
                ("fence_epoch".into(), number(epoch)),
                ("expires_at_ms".into(), number(u64::MAX)),
            ]
            .into(),
            condition: None,
            return_values: ReturnValues::None,
        })
    };
    let request = |holder: &str, epoch: u64| TransactWriteReq {
        client_request_token: Some(format!("takeover-{epoch}")),
        items: vec![
            Arc::new(TransactWriteAction::ConditionCheck {
                table_id: lease,
                key: key("active-leader"),
                condition: ConditionExpr {
                    expression:
                        "holder_id = :me AND fence_epoch = :epoch AND expires_at_ms = :expiry"
                            .into(),
                    expr_attr_names: Default::default(),
                    expr_attr_values: [
                        (":me".into(), text(holder)),
                        (":epoch".into(), number(epoch)),
                        (":expiry".into(), number(u64::MAX)),
                    ]
                    .into(),
                },
            }),
            Arc::new(TransactWriteAction::Put {
                table_id: state,
                item: [
                    ("state_key".into(), text("engine-state")),
                    ("revision".into(), number(1)),
                    ("fence_epoch".into(), number(epoch)),
                ]
                .into(),
                condition: Some(ConditionExpr {
                    expression: "attribute_not_exists(state_key)".into(),
                    expr_attr_names: Default::default(),
                    expr_attr_values: Default::default(),
                }),
            }),
        ],
    };
    let snapshot = || {
        tables.get_item(&GetItemReq {
            table_id: state,
            key: key("engine-state"),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
    };
    install("a", 1)?;
    let delayed = request("a", 1);
    install("b", 2)?;
    assert!(tables.transact_write_before(&delayed, u64::MAX).is_err());
    assert!(snapshot()?.item.is_none());
    tables.transact_write_before(&request("b", 2), u64::MAX)?;
    assert_eq!(snapshot()?.item.unwrap()["fence_epoch"], number(2));
    Ok(())
}

fn guarded_request(rows: &[(TableId, &str)]) -> TransactWriteReq {
    TransactWriteReq {
        client_request_token: Some("conditional".into()),
        items: rows
            .iter()
            .map(|&(table_id, pk)| {
                Arc::new(TransactWriteAction::Update {
                    table_id,
                    key: key(pk),
                    condition: Some(ConditionExpr {
                        expression: "attribute_not_exists(n)".into(),
                        expr_attr_names: Default::default(),
                        expr_attr_values: Default::default(),
                    }),
                    update: UpdateExpr {
                        expression: "ADD n :one".into(),
                        expr_attr_names: Default::default(),
                        expr_attr_values: [(":one".into(), AttributeValue::N("1".into()))].into(),
                    },
                })
            })
            .collect(),
    }
}

#[test]
fn guarded_local_platform_replays_once() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let reply = tables.ensure_platform_tables(&EnsurePlatformTablesRequest {
        tables: vec![
            platform_specs::autopilot_leases_spec(),
            platform_specs::autopilot_state_spec(),
        ],
    })?;
    let lease = reply.tables[0].table_id;
    let state = reply.tables[1].table_id;
    takeover_before_snapshot(&tables, lease, state)?;
    let tx = guarded_request(&[(lease, "lease"), (state, "state"), (state, "cursor")]);
    tables.transact_write_before(&tx, u64::MAX)?;
    tables.transact_write_before(&tx, u64::MAX)?;
    let record = lookup(&tables, &tx, u64::MAX)?;
    assert!(record.settled());
    assert_eq!(record.decision, Some(Outcome::Commit));
    assert!(record.reservation.groups.is_empty());
    no_prepares(&tables, lease)?;
    no_prepares(&tables, state)
}

fn attach(
    router: &MicroStoreTableRouter,
    quorum: &Arc<QuorumCoordinator>,
    agents: &AgentPool,
) -> Result<()> {
    let q = quorum.clone();
    router.attach_leader_term(move || Ok(q.term()))?;
    let peers = agents.clone();
    router.attach_decision_peers(move |group| peers.table_client_for_group(group))
}

fn check_rows(
    tables: &PooledTableClient,
    rows: &[(TableId, &str)],
    expected: Option<&str>,
) -> Result<()> {
    for &(table_id, pk) in rows {
        let row = tables.get_item(&GetItemReq {
            table_id,
            key: key(pk),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })?;
        assert_eq!(
            row.item.map(|i| i["n"].clone()),
            expected.map(|n| AttributeValue::N(n.into()))
        );
    }
    Ok(())
}

struct GuardedCase<'a> {
    a: &'a MicroStoreTableRouter,
    b: &'a MicroStoreTableRouter,
    left: &'a Pair,
    right: &'a Pair,
    id: TableId,
    state_id: TableId,
    decision_table: TableId,
    state_view: &'a parking_lot::RwLock<PlatformDirectoryReply>,
}

impl GuardedCase<'_> {
    fn interrupt(self, pool: &AgentPool, address: SocketAddr) -> Result<TransactWriteReq> {
        let Self {
            a,
            b,
            left,
            right,
            id,
            state_id,
            decision_table,
            state_view,
        } = self;
        let tables = pool.pooled_platform_table();
        let rows = [(id, "lease"), (state_id, "state"), (state_id, "cursor")];
        let mut tx = guarded_request(&rows);
        let check = || check_rows(&tables, &rows, None);
        let before = u64::MAX;
        // A valid first action cannot authorize writes to the decision table.
        a.ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![platform_specs::tx_decisions_spec()],
        })?;
        takeover_before_snapshot(&tables, id, state_id)?;
        let mut denied = tx.clone();
        if let TransactWriteAction::Update { table_id, .. } = Arc::make_mut(&mut denied.items[2]) {
            *table_id = decision_table;
        }
        let order = left.quorum.committed_order();
        assert!(matches!(
            tables.transact_write_before(&denied, before),
            Err(Error::Unauthorized)
        ));
        let mut future = right.record();
        future.term = AuthorityTerm(2);
        future.leader_replica = right.peer.replica_id();
        state_view.write().groups[0] = future.clone();
        assert!(tables.transact_write_before(&tx, before).is_err());
        assert_eq!(left.quorum.committed_order(), order);
        state_view.write().groups[0] = right.record();
        let mut failed = tx.clone();
        if let TransactWriteAction::Update {
            condition: Some(c), ..
        } = Arc::make_mut(&mut failed.items[2])
        {
            c.expression = "attribute_exists(n)".into();
        }
        assert!(tables.transact_write_before(&failed, before).is_err());
        let aborted = lookup(a, &failed, before)?;
        assert_eq!(aborted.decision, Some(Outcome::Abort));
        assert!(aborted.settled());
        check()?;
        no_prepares(a, id)?;
        no_prepares(b, state_id)?;

        let (ready, mut waiting) = tokio::sync::mpsc::channel(1);
        let paused = ready.clone();
        let (release, resume) = std::sync::mpsc::channel();
        let resume = parking_lot::Mutex::new(resume);
        assert!(
            a.decision_routes
                .after_prepare
                .set(Box::new(move |r| {
                    paused.blocking_send(Some(r.clone())).unwrap();
                    resume.lock().recv().unwrap()
                }))
                .is_ok()
        );
        for (token, deadline) in [("expired", 1), ("timely", before)] {
            tx.client_request_token = Some(token.into());
            let port = tables.clone();
            let request = tx.clone();
            let done = ready.clone();
            let task = std::thread::spawn(move || {
                let result = port.transact_write_before(&request, deadline);
                let _ = done.blocking_send(None);
                result
            });
            let Some(prepared) = waiting.blocking_recv().unwrap() else {
                panic!("request ended before prepare: {:?}", task.join());
            };
            assert_eq!(prepared.commit_before_ms, Some(deadline));
            assert_eq!(prepared.digest, guarded_identity(&tx, deadline)?.1);
            assert_eq!(prepared.id.authority, a.decision_authority()?);
            assert_eq!(prepared.participants.len(), 3);
            for (p, group) in prepared.participants.iter().zip(&prepared.groups) {
                assert_eq!(
                    (p.partition, *group),
                    if p.table == id {
                        (PartitionId(10), left.quorum.group())
                    } else {
                        (PartitionId(11), right.quorum.group())
                    }
                );
            }
            check()?;
            let read = DecisionRequest::Lookup(prepared.id);
            assert!(
                pool.platform_table_client_at(address)?
                    .decision(&read)
                    .is_err()
            );
            assert!(pool.table_client_at(address)?.decision(&read).is_err());
            if deadline == before {
                // Make remote delivery impossible after every participant voted.
                state_view.write().groups[0] = future.clone();
            }
            // Drop the timely Decide reply. The coordinator must look up the exact generation.
            release.send(deadline == before).unwrap();
            let err = task.join().unwrap().unwrap_err();
            assert!(waiting.blocking_recv().unwrap().is_none());
            let record = lookup(a, &tx, deadline)?;
            if deadline == before {
                assert!(matches!(err, Error::OutcomeUnknown(_)), "{err:?}");
                assert_eq!(record.decision, Some(Outcome::Commit));
                assert!(!record.settled());
            } else {
                assert_eq!(record.decision, Some(Outcome::Abort));
                assert!(record.settled());
                check()?;
                no_prepares(a, id)?;
                no_prepares(b, state_id)?;
            }
        }

        Ok(tx)
    }
}

fn single_member_sqs_node() -> Result<(
    MultiDiskFixture,
    Arc<ReplicaApplier>,
    Arc<QuorumCoordinator>,
)> {
    // Enrolled single-agent deployments use real approval even without peers.
    let node = MultiDiskFixture::open(4)?;
    let leader = Pair::replica(&node.router, node._dir.path(), ReplicaGroupId([8; 16]), 8)?;
    let quorum = QuorumCoordinator::new(
        QuorumConfig::new(leader.group(), leader.replica_id(), AuthorityTerm(1)),
        vec![],
        leader.repl_state().clone(),
        leader.replicated_log().clone(),
    )?;
    leader.attach_coordinator(&quorum);
    node.router.attach_quorum_all(&quorum)?;
    Ok((node, leader, quorum))
}

#[test]
fn function_queue_approval_on_rpc_runtimes() -> Result<()> {
    use contracts::sqs::{
        ChangeMessageVisibilityReq, CreateQueueReq, DeleteMessageReq, FUNCTION_DLQ_QUEUE_NAME,
        ReceiveMessageReq, SYSTEM_QUEUE_NAMESPACE, SendMessageReq, SqsRpcRequest, SqsRpcResponse,
        decode_rpc_response, encode_rpc_request,
    };
    use tokio::runtime::Builder;
    use transport::{ExtensionContext, MultiplexRouter, RpcServiceExtension, client::sqs as paths};

    let mut multi = Builder::new_multi_thread();
    multi.worker_threads(2);
    for mut builder in [Builder::new_current_thread(), multi] {
        let (node, _leader, quorum) = single_member_sqs_node()?;
        let tables = Arc::new(MicroStoreTableRouter::new(
            node.router.clone(),
            TableRuntimeConfig::default(),
            node.slab.clone(),
            None,
        ));
        let extension = crate::runtime::sqs::build_sqs_extension(
            node.router.clone(),
            node.slab.clone(),
            tables.clone(),
            tables,
        );
        let mut routes = MultiplexRouter::new();
        extension.register(&mut routes)?;
        let runtime = builder.enable_all().build()?;
        let call = |path: &str, req: SqsRpcRequest| -> Result<SqsRpcResponse> {
            let handler = routes.get(path).unwrap().handler();
            let ctx = ExtensionContext {
                path: path.into(),
                headers: Default::default(),
                peer: Some(pki::PeerPrincipal {
                    role: PeerRole::GatewayFunction,
                    node_id: "function".into(),
                    fingerprint: [0; 16],
                }),
                fingerprint: Some([0; 16]),
                body: encode_rpc_request(&req)?.into(),
            };
            let reply =
                runtime.block_on(async { tokio::spawn(handler.handle(ctx)).await.unwrap() })?;
            decode_rpc_response(&reply)
        };
        let before = quorum.committed_order();
        let created = call(
            paths::PATH_SQS_CREATE_QUEUE,
            SqsRpcRequest::CreateQueue(CreateQueueReq {
                namespace: SYSTEM_QUEUE_NAMESPACE.into(),
                queue_name: FUNCTION_DLQ_QUEUE_NAME.into(),
                ..Default::default()
            }),
        )?;
        let SqsRpcResponse::CreateQueue(queue) = created else {
            panic!("queue creation failed: {created:?}");
        };
        assert!(quorum.committed_order() > before);
        let after_create = quorum.committed_order();
        // The first poll durably activates the queue even when it has no messages.
        let receive = || {
            call(
                paths::PATH_SQS_RECEIVE_MESSAGE,
                SqsRpcRequest::ReceiveMessage(ReceiveMessageReq {
                    queue_url: queue.queue_url.clone(),
                    wait_time_seconds: Some(0),
                    ..Default::default()
                }),
            )
        };
        let received = receive()?;
        assert!(
            matches!(&received, SqsRpcResponse::ReceiveMessage(r) if r.messages.is_empty()),
            "{received:?}"
        );
        assert!(quorum.committed_order() > after_create);

        let before_send = quorum.committed_order();
        let sent = call(
            paths::PATH_SQS_SEND_MESSAGE,
            SqsRpcRequest::SendMessage(SendMessageReq {
                queue_url: queue.queue_url.clone(),
                message_body: "function event".into(),
                ..Default::default()
            }),
        )?;
        let SqsRpcResponse::SendMessage(sent) = sent else {
            panic!("send failed: {sent:?}");
        };
        assert!(quorum.committed_order() > before_send);
        let before_receive = quorum.committed_order();
        let received = receive()?;
        let SqsRpcResponse::ReceiveMessage(received) = received else {
            panic!("receive failed: {received:?}");
        };
        assert_eq!(received.messages.len(), 1);
        let message = &received.messages[0];
        assert_eq!(message.message_id, sent.message_id);
        assert_eq!(message.body, "function event");
        assert!(quorum.committed_order() > before_receive);

        let before_visibility = quorum.committed_order();
        let changed = call(
            paths::PATH_SQS_CHANGE_VISIBILITY,
            SqsRpcRequest::ChangeMessageVisibility(ChangeMessageVisibilityReq {
                queue_url: queue.queue_url.clone(),
                receipt_handle: message.receipt_handle.clone(),
                visibility_timeout: 60,
                execution: None,
            }),
        )?;
        assert_eq!(changed, SqsRpcResponse::Ack);
        assert!(quorum.committed_order() > before_visibility);
        let before_delete = quorum.committed_order();
        let deleted = call(
            paths::PATH_SQS_DELETE_MESSAGE,
            SqsRpcRequest::DeleteMessage(DeleteMessageReq {
                queue_url: queue.queue_url.clone(),
                receipt_handle: message.receipt_handle.clone(),
            }),
        )?;
        assert_eq!(deleted, SqsRpcResponse::Ack);
        assert!(quorum.committed_order() > before_delete);
        assert!(matches!(receive()?, SqsRpcResponse::ReceiveMessage(r) if r.messages.is_empty()));
        quorum.shutdown();
    }
    Ok(())
}

#[test]
fn function_queue_approval_on_wheel_visibility_expiry() -> Result<()> {
    use contracts::sqs::{CreateQueueReq, ReceiveMessageReq, SendMessageReq, SqsPort};
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    #[derive(Default)]
    struct ExpiryClock {
        expired: AtomicBool,
        observed: Notify,
    }
    impl model::time::Clock for ExpiryClock {
        fn now_ms(&self) -> u64 {
            if self.expired.load(Ordering::SeqCst) {
                self.observed.notify_one();
                12_000
            } else {
                10_000
            }
        }
    }

    let (node, _leader, quorum) = single_member_sqs_node()?;
    let tables = Arc::new(MicroStoreTableRouter::new(
        node.router.clone(),
        TableRuntimeConfig::default(),
        node.slab.clone(),
        None,
    ));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let clock = Arc::new(ExpiryClock::default());
    // Handle::block_on runs setup without driving background tasks on a current-thread runtime.
    let (engine, dlq, source) = runtime.handle().block_on(async {
        let engine = sqs::SqsEngine::open_with_router_and_clock(
            Arc::new(crate::runtime::sqs::MicroStoreSqsRouter::new(
                node.router.clone(),
            )),
            node.slab.clone(),
            tables.clone(),
            tables,
            Default::default(),
            clock.clone(),
        );
        let dlq = engine
            .create_queue(&CreateQueueReq {
                queue_name: "wheel-dlq".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let source = engine
            .create_queue(&CreateQueueReq {
                queue_name: "wheel-source".into(),
                attributes: [(
                    "RedrivePolicy".into(),
                    serde_json::json!({
                        "deadLetterTargetArn": dlq.queue_arn, "maxReceiveCount": 1
                    })
                    .to_string(),
                )]
                .into(),
                ..Default::default()
            })
            .await
            .unwrap();
        engine
            .send_message(&SendMessageReq {
                queue_url: source.queue_url.clone(),
                message_body: "expired event".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let received = engine
            .receive_message(&ReceiveMessageReq {
                queue_url: source.queue_url.clone(),
                visibility_timeout: Some(1),
                wait_time_seconds: Some(0),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(received.messages.len(), 1);
        (engine, dlq, source)
    });
    let before = quorum.committed_order();
    clock.expired.store(true, Ordering::SeqCst);
    runtime.block_on(async {
        // Only the wheel runs until it observes the deadline. Join its in-flight commit
        // before any receive can opportunistically advance the wheel.
        clock.observed.notified().await;
        engine.shutdown().await;
        assert!(quorum.committed_order() > before);
        let receive = |queue_url| ReceiveMessageReq {
            queue_url,
            wait_time_seconds: Some(0),
            ..Default::default()
        };
        let moved = engine
            .receive_message(&receive(dlq.queue_url))
            .await
            .unwrap();
        assert_eq!(moved.messages.len(), 1);
        assert_eq!(moved.messages[0].body, "expired event");
        assert!(
            engine
                .receive_message(&receive(source.queue_url))
                .await
                .unwrap()
                .messages
                .is_empty()
        );
    });
    quorum.shutdown();
    Ok(())
}

fn projection_race(a: &MicroStoreTableRouter, other: &Arc<MicroStoreTableRouter>) -> Result<()> {
    use BranchPhase::*;
    let b = other.as_ref();
    let peer = other.clone();
    let id = contracts::unified_view::ProjectionId::parse("shared-view")?;
    assert_ne!(
        BranchDecision::ProjectionRead(id.clone()).key(),
        BranchDecision::Read(id.as_str().to_owned()).key()
    );
    let mut origin = super::decision::inspect_branch(3);
    origin.placement.participant = b.decision_authority()?.unwrap();
    origin.phase = Live;
    origin.revision = 3;
    let cow = ProjectionClaim {
        id: id.clone(),
        phase: Inspect,
        operation: [1; 16],
        fingerprint: [2; 32],
        placement: origin.placement,
        origin: Some(Box::new(origin)),
        revision: 1,
        incarnation: 1,
    };
    let read_only = ProjectionClaim {
        placement: BranchPlacement {
            participant: a.decision_authority()?.unwrap(),
            ..cow.placement
        },
        operation: [3; 16],
        fingerprint: [4; 32],
        origin: None,
        ..cow.clone()
    };
    let (x, y) = model::exec::global_fanout_pool().join(
        || read_only.publish(a, None),
        move || cow.publish(peer.as_ref(), None),
    )?;
    let mut prior = match (x, y) {
        (Ok(row), Err(Error::Conflict(_))) | (Err(Error::Conflict(_)), Ok(row)) => row,
        other => panic!("expected one projection claim: {other:?}"),
    };
    assert_eq!(ProjectionClaim::lookup(b, &id)?.as_ref(), Some(&prior));
    assert_eq!(prior.clone().publish(a, None)?, prior);
    for phase in [Creating, Live] {
        prior = ProjectionClaim {
            phase,
            revision: prior.revision + 1,
            ..prior.clone()
        }
        .publish(b, Some(&prior))?;
    }
    let delete = ProjectionClaim {
        phase: Deleting,
        revision: 4,
        operation: [5; 16],
        ..prior.clone()
    }
    .publish(a, Some(&prior))?;
    let vacant = ProjectionClaim {
        phase: Vacant,
        revision: 5,
        ..delete.clone()
    }
    .publish(b, Some(&delete))?;
    let new = ProjectionClaim {
        phase: Inspect,
        revision: 6,
        incarnation: 6,
        operation: [6; 16],
        ..vacant.clone()
    }
    .publish(a, Some(&vacant))?;
    assert!(matches!(
        delete.publish(b, Some(&prior)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(ProjectionClaim::lookup(a, &id)?, Some(new));
    Ok(())
}

fn standalone_projection(fx: &MultiDiskFixture, tables: &Arc<MicroStoreTableRouter>) -> Result<()> {
    use contracts::{
        containers::{Create, Directory, Kind, UploadActivity},
        projection_rpc::ProjectionRpcReq,
        unified_view::*,
    };
    use transport::ProjectionRpcHandler;
    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }
    let cfg = toml::from_str("devices = []").unwrap();
    let catalog = crate::catalog::Catalog::open(
        fx.owner.clone(),
        fx.router.clone(),
        &cfg,
        None,
        Arc::new(NoUploads),
    )?;
    catalog.create(Create {
        kind: Kind::Bucket,
        name: "datasets".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    let rpc =
        crate::runtime::AgentProjectionRpc::routed(fx.router.clone(), catalog, tables.clone());
    let id = ProjectionId::parse("train-s3")?;
    let owner = rpc.shard_for_projection(&id)?;
    let req = CreateProjectionReq::new(MountProjectionSpec {
        projection_id: id.clone(),
        export_path: "/proj/train-s3".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "datasets".into(),
            prefix: "train/".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: ProjectionRbacScope {
            owner_principal: "root".into(),
            allowed_principals: vec![],
            allow_read_roles: vec![],
            allow_write_roles: vec![],
            read_only_for_non_owners: true,
        },
        entries: vec![ProjectedSourceObject {
            logical_path: "sample".into(),
            size_bytes: 0,
            chunks: vec![],
        }],
    });
    rpc.handle(ProjectionRpcReq::Create(Box::new(req)))?;
    let pin = ProjectionClaim::lookup(tables.as_ref(), &id)?.unwrap();
    assert_eq!(pin.phase, BranchPhase::Live);
    assert_eq!(pin.placement, tables.projection_placement(owner.shard_id)?);
    assert!(owner.projection_store().has_catalog_entry(&id)?);
    Ok(())
}

#[test]
fn enrolled_guide_snapshot_tolerates_non_topology_revision_and_rejects_real_conflicts() -> Result<()>
{
    use crate::catalog::{Catalog, MicroStoreBranchRouter, StackBranchDeps, StackBranchService};
    use contracts::{
        BlobPort,
        agent::NodeState,
        branch::{AsOfPoint, BranchId, BranchOwner, BranchScope, CreateBranchReq},
        branch_cow::branch_obj_key,
        branch_stack::{
            CreateStackReq, MemberService, MemberSpec, StackAuthContext, StackBranchError,
            StackBranchPort,
        },
        containers::{Create, Directory, Kind, UploadActivity},
        controller::{
            AgentRecord, ClusterMapEpoch, TopologyDelta, WatchTopologyDeltaReply, binary_codec,
        },
        projection_rpc::ProjectionRpcReq,
        replication::ReplicaRole,
        table::PlatformTableIdRecord,
        unified_view::*,
    };
    use model::ObjectCondition;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use transport::ProjectionRpcHandler;

    struct NoUploads;
    impl UploadActivity for NoUploads {
        fn has_pending(&self, _: DatasetId) -> Result<bool> {
            Ok(false)
        }
    }

    let now = now_secs();
    let (_, ca) = CaAuthority::generate("gamja-standalone-branch-test", now)?;
    let issue = |serial: u64, role: PeerRole, node_id: &str| -> Result<_> {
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
    let (ctrl_cert, ctrl_key) = issue(1, PeerRole::Controller, "ctrl-1")?;
    let (agent_cert, agent_key) = issue(2, PeerRole::Agent, "agent-1")?;

    let (fx, leader, quorum) = single_member_sqs_node()?;
    let replica = leader.replica_id();
    let group_id = leader.group();
    let agent_record = AgentRecord {
        replica_id: replica,
        pool_id: "pool-1".into(),
        node_id: "agent-1".into(),
        rack: "rack-a".into(),
        rpc_addr: "127.0.0.1:7000".into(),
        metrics_addr: None,
        role: ReplicaRole::Standalone,
        node_state: NodeState::Active,
        last_heartbeat_ms: 1_000,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    };

    #[derive(Clone)]
    struct MockCtrlState {
        epoch: u64,
        revision: u64,
        next_table_id: u64,
        agent: AgentRecord,
        tables: BTreeMap<String, PlatformDirectoryReply>,
        tables_by_id: BTreeMap<u64, PlatformDirectoryReply>,
        ring: BTreeMap<u64, TopologyDelta>,
        /// Optional one-shot mutation fired when a `watch-delta(since_revision: 0)` arrives.
        inject_on_watch: Option<(usize, InjectKind)>,
        watch_zero_calls: usize,
    }

    #[derive(Clone)]
    enum InjectKind {
        NonTopologyOutboxEvent,
        RealAgentTopologyChange,
        RealAbaAgentRemoval,
        RealEpochBump,
        RingOverflow,
    }

    impl MockCtrlState {
        fn bump_non_topology(&mut self) {
            let from = self.revision;
            self.revision += 1;
            let delta = TopologyDelta {
                from_revision: from,
                to_revision: self.revision,
                epoch: self.epoch,
                requires_full_resync: false,
                ..Default::default()
            }
            .with_computed_hash()
            .unwrap();
            self.ring.insert(self.revision, delta);
        }

        fn bump_real_agent_change(&mut self) {
            let from = self.revision;
            self.revision += 1;
            let delta = TopologyDelta {
                from_revision: from,
                to_revision: self.revision,
                epoch: self.epoch,
                upserted_agents: vec![self.agent.clone()],
                requires_full_resync: false,
                ..Default::default()
            }
            .with_computed_hash()
            .unwrap();
            self.ring.insert(self.revision, delta);
        }

        fn bump_aba_agent_removal(&mut self) {
            let from = self.revision;
            self.revision += 1;
            let delta = TopologyDelta {
                from_revision: from,
                to_revision: self.revision,
                epoch: self.epoch,
                removed_agents: vec![ReplicaId([99; 16])],
                requires_full_resync: false,
                ..Default::default()
            }
            .with_computed_hash()
            .unwrap();
            self.ring.insert(self.revision, delta);
        }

        fn bump_epoch(&mut self) {
            let from = self.revision;
            self.epoch += 1;
            self.revision += 1;
            let delta = TopologyDelta {
                from_revision: from,
                to_revision: self.revision,
                epoch: self.epoch,
                upserted_agents: vec![self.agent.clone()],
                requires_full_resync: false,
                ..Default::default()
            }
            .with_computed_hash()
            .unwrap();
            self.ring.insert(self.revision, delta);
        }

        fn overflow_ring(&mut self) {
            self.bump_non_topology();
            self.ring.clear();
            self.bump_non_topology();
        }

        fn full_snapshot(&self) -> ClusterMapEpoch {
            ClusterMapEpoch {
                revision: self.revision,
                epoch: self.epoch,
                min_term: self.epoch,
                decision_group: None,
                agents: vec![self.agent.clone()],
                replica_groups: vec![],
                unavailable_replicas: vec![],
            }
        }

        fn watch_delta(&mut self, since: u64) -> WatchTopologyDeltaReply {
            if since == 0 {
                self.watch_zero_calls += 1;
                if let Some((target, kind)) = self.inject_on_watch.clone()
                    && self.watch_zero_calls == target
                {
                    self.inject_on_watch = None;
                    match kind {
                        InjectKind::NonTopologyOutboxEvent => self.bump_non_topology(),
                        InjectKind::RealAgentTopologyChange => self.bump_real_agent_change(),
                        InjectKind::RealAbaAgentRemoval => self.bump_aba_agent_removal(),
                        InjectKind::RealEpochBump => self.bump_epoch(),
                        InjectKind::RingOverflow => self.overflow_ring(),
                    }
                }
                let snap = self.full_snapshot();
                return WatchTopologyDeltaReply {
                    revision: snap.revision,
                    epoch: snap.epoch,
                    leader_id: ReplicaId([1; 16]),
                    leader_addr: "https://127.0.0.1:7443".into(),
                    delta: Some(
                        TopologyDelta {
                            from_revision: 0,
                            to_revision: snap.revision,
                            epoch: snap.epoch,
                            requires_full_resync: true,
                            ..Default::default()
                        }
                        .with_computed_hash()
                        .unwrap(),
                    ),
                    full_snapshot: Some(snap),
                    active_features: None,
                    next_snapshot_cursor: None,
                };
            }
            if since >= self.revision {
                return WatchTopologyDeltaReply {
                    revision: self.revision,
                    epoch: self.epoch,
                    leader_id: ReplicaId([1; 16]),
                    leader_addr: "https://127.0.0.1:7443".into(),
                    delta: None,
                    full_snapshot: None,
                    active_features: None,
                    next_snapshot_cursor: None,
                };
            }
            let oldest_from = self
                .ring
                .first_key_value()
                .map(|(_, entry)| entry.from_revision);
            if !oldest_from.is_some_and(|from| since >= from) {
                let snap = self.full_snapshot();
                return WatchTopologyDeltaReply {
                    revision: snap.revision,
                    epoch: snap.epoch,
                    leader_id: ReplicaId([1; 16]),
                    leader_addr: "https://127.0.0.1:7443".into(),
                    delta: Some(
                        TopologyDelta {
                            from_revision: since,
                            to_revision: snap.revision,
                            epoch: snap.epoch,
                            requires_full_resync: true,
                            ..Default::default()
                        }
                        .with_computed_hash()
                        .unwrap(),
                    ),
                    full_snapshot: Some(snap),
                    active_features: None,
                    next_snapshot_cursor: None,
                };
            }
            let mut upserted_agents = Vec::new();
            let mut removed_agents = Vec::new();
            let mut upserted_groups = Vec::new();
            let mut removed_groups = Vec::new();
            let mut unavailable_replicas = Vec::new();
            for (_, entry) in self.ring.range((since + 1)..) {
                upserted_agents.extend(entry.upserted_agents.clone());
                removed_agents.extend(entry.removed_agents.clone());
                upserted_groups.extend(entry.upserted_groups.clone());
                removed_groups.extend(entry.removed_groups.clone());
                unavailable_replicas.extend(entry.unavailable_replicas.clone());
            }
            let delta = TopologyDelta {
                from_revision: since,
                to_revision: self.revision,
                epoch: self.epoch,
                upserted_agents,
                removed_agents,
                upserted_groups,
                removed_groups,
                unavailable_replicas,
                requires_full_resync: false,
                ..Default::default()
            }
            .with_computed_hash()
            .unwrap();
            WatchTopologyDeltaReply {
                revision: self.revision,
                epoch: self.epoch,
                leader_id: ReplicaId([1; 16]),
                leader_addr: "https://127.0.0.1:7443".into(),
                delta: Some(delta),
                full_snapshot: None,
                active_features: None,
                next_snapshot_cursor: None,
            }
        }
    }

    let state = Arc::new(parking_lot::Mutex::new(MockCtrlState {
        epoch: 1,
        revision: 2,
        next_table_id: 100,
        agent: agent_record,
        tables: BTreeMap::new(),
        tables_by_id: BTreeMap::new(),
        ring: BTreeMap::from([(
            2,
            TopologyDelta {
                from_revision: 1,
                to_revision: 2,
                epoch: 1,
                requires_full_resync: false,
                ..Default::default()
            }
            .with_computed_hash()
            .unwrap(),
        )]),
        inject_on_watch: None,
        watch_zero_calls: 0,
    }));
    let ensure_calls = Arc::new(AtomicUsize::new(0));
    let st = state.clone();
    let ec = ensure_calls.clone();
    let standalone_group = ReplicaGroupRecord {
        group_id,
        leader_replica: replica,
        term: AuthorityTerm(1),
        members: vec![replica],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    };
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        if req.path == "/v1/ctrl/watch-delta" {
            let parsed = binary_codec::decode_watch_topology_delta_request(&req.body).unwrap();
            let reply = st.lock().watch_delta(parsed.since_revision);
            return Box::pin(async move {
                ControllerHttpResponse::binary(
                    200,
                    binary_codec::encode_watch_topology_delta_reply(&reply).unwrap(),
                )
            });
        }
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        let data = match req.path.as_str() {
            "/v1/ctrl/tables/platform/ensure" => {
                ec.fetch_add(1, Ordering::SeqCst);
                let spec_val = body.get("create").or_else(|| body.get("spec")).unwrap();
                let spec: EnsurePlatformTableSpec =
                    serde_json::from_value(spec_val.clone()).unwrap();
                let mut g = st.lock();
                let (view, created) = if let Some(existing) = g.tables.get(&spec.name).cloned() {
                    (existing, false)
                } else {
                    let id = TableId(g.next_table_id);
                    g.next_table_id += 1;
                    let view = PlatformDirectoryReply {
                        binding: PlatformTableIdRecord::from_spec(&spec, id).unwrap(),
                        directory: PartitionDirectorySnapshot {
                            table_id: id,
                            epoch: 1,
                            partitions: vec![PartitionRange {
                                id: PartitionId(id.get()),
                                table_id: id,
                                start_key: vec![],
                                end_key: None,
                                group_id,
                                epoch: 1,
                            }],
                        },
                        groups: vec![standalone_group.clone()],
                    };
                    g.tables.insert(spec.name.clone(), view.clone());
                    g.tables_by_id.insert(id.get(), view.clone());
                    // Real controller advances global meta.revision with an empty TopologyDelta.
                    g.bump_non_topology();
                    (view, true)
                };
                serde_json::to_vec(&EnsuredPlatformTable {
                    table_id: view.binding.table_id(),
                    name: view.binding.name().into(),
                    service: view.binding.service(),
                    created,
                })
                .unwrap()
            }
            "/v1/ctrl/tables/platform/adopt" => {
                let g = st.lock();
                let tables = g
                    .tables
                    .values()
                    .map(|v| EnsuredPlatformTable {
                        table_id: v.binding.table_id(),
                        name: v.binding.name().into(),
                        service: v.binding.service(),
                        created: false,
                    })
                    .collect();
                serde_json::to_vec(&transport::AdoptPlatformTablesReply { tables }).unwrap()
            }
            "/v1/ctrl/tables/directory" => {
                let tid = body["table_id"].as_u64().unwrap();
                let view = st.lock().tables_by_id.get(&tid).cloned().unwrap();
                serde_json::to_vec(&view).unwrap()
            }
            path => panic!("unexpected controller route {path}"),
        };
        Box::pin(async move { ControllerHttpResponse::json(200, data) })
    });

    let authority = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        ctrl_cert.as_bytes(),
        ctrl_key.as_bytes(),
        ca.cert_pem().as_bytes(),
    )?;
    let controller = ControllerClient::connect_mtls(
        vec![format!("https://{}", authority.address())],
        ca.cert_pem().as_bytes(),
        agent_cert.as_bytes(),
        agent_key.as_bytes(),
    )?;

    let tables = Arc::new(
        MicroStoreTableRouter::new(
            fx.router.clone(),
            TableRuntimeConfig {
                group_id,
                enrolled: true,
                platform_authority: Some((controller.clone(), replica)),
                ..Default::default()
            },
            fx.slab.clone(),
            None,
        )
        .with_table_id_authority(Arc::new(controller.clone())),
    );
    tables.attach_leader_term(|| Ok(AuthorityTerm(1)))?;
    fx.router.mount_writer(tables.clone())?;

    let cfg = toml::from_str("devices = []").unwrap();
    let catalog = Catalog::open(
        fx.owner.clone(),
        fx.router.clone(),
        &cfg,
        None,
        Arc::new(NoUploads),
    )?;
    let docs_ds = DatasetId(
        catalog
            .create(Create {
                kind: Kind::Bucket,
                name: "docs".into(),
                read_only: false,
                uid: None,
                gid: None,
                mode: None,
                creation_token: None,
            })?
            .dataset,
    );
    let branch_router = Arc::new(MicroStoreBranchRouter::new(
        fx.router.clone(),
        catalog.clone(),
        tables.clone(),
    ));
    let shard = fx.router.shard_for_dataset_healthy(docs_ds)?;
    shard.user_objects().put_object_bytes(
        docs_ds,
        "dr-runbook.pdf",
        b"runbook",
        ObjectCondition::Any,
        &[],
    )?;
    let clock: Arc<dyn model::time::Clock> = Arc::new(model::time::SystemClock);
    let stack = StackBranchService::new(StackBranchDeps {
        branch_router: branch_router.clone(),
        catalog: catalog.clone(),
        table_router: tables.clone(),
        table_port: tables.clone(),
        ensure_port: tables.clone(),
    })
    .with_clock(clock);

    let owner = BranchOwner::parse("v1 local up-smoke sub guide-user")?;
    let ctx = StackAuthContext::new("user:guide-user", owner.clone(), "us-east-1");

    // 1. Clean stack first creation before `_gamja.tx.decisions` is provisioned:
    // provisioning `_gamja.tx.decisions` advances global `meta.revision` with an empty
    // TopologyDelta between `branch_placement()` and `discover_branch()`.
    let snapshot = stack
        .create(
            &ctx,
            CreateStackReq {
                name: "runbook-snapshot".into(),
                members: vec![MemberSpec::new(MemberService::S3, "docs")],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .expect("clean-stack first snapshot must succeed despite decision-table revision bump");
    let [member] = snapshot.members.as_slice() else {
        panic!("expected precisely one member: {:?}", snapshot.members);
    };
    assert_eq!(member.service, MemberService::S3);
    assert_eq!(member.resource, "docs");
    assert!(member.base_timestamp_ms > 0);

    // Overwrite on `main` and verify historical `as_of` read at `base_timestamp_ms`.
    shard.user_objects().put_object_bytes(
        docs_ds,
        "dr-runbook.pdf",
        b"updated",
        ObjectCondition::Any,
        &[],
    )?;
    let hist_view = shard.branch_store().open_view(
        &BranchId::main(),
        Some(AsOfPoint::TimestampMs(member.base_timestamp_ms)),
    )?;
    let raw = hist_view
        .get(&branch_obj_key(docs_ds, "dr-runbook.pdf")?)?
        .ok_or(Error::NotFound)?;
    let receipt = objects::decode_branch_receipt(&raw)?.ok_or(Error::NotFound)?;
    let mut body = Vec::new();
    shard
        .pool()
        .blob()
        .read_range(&receipt, 0, receipt.logical_bytes, &mut body)?;
    assert_eq!(body, b"runbook");
    drop(hist_view);

    // 2. Legitimate conflict: duplicate stack name must fail with StackExists (HTTP 409)
    // without partial state.
    let dup = stack.create(
        &ctx,
        CreateStackReq {
            name: "runbook-snapshot".into(),
            members: vec![MemberSpec::new(MemberService::S3, "docs")],
            as_of: AsOfPoint::Latest,
            creation_token: None,
        },
    );
    assert!(
        matches!(dup, Err(StackBranchError::StackExists(ref n)) if n == "runbook-snapshot"),
        "duplicate stack create must return StackExists, got: {dup:?}"
    );

    // 3. Reproduce CI run 49729276750: after `_gamja.tx.decisions` already exists, a concurrent
    // S3 object-event `RecordOutboxEvent` bumps controller `meta.revision` with an empty
    // TopologyDelta between `branch_placement()` (watch #1) and `probe_mounts()` (watch #2).
    {
        let mut g = state.lock();
        let next = g.watch_zero_calls + 2;
        g.inject_on_watch = Some((next, InjectKind::NonTopologyOutboxEvent));
    }
    let second = stack
        .create(
            &ctx,
            CreateStackReq {
                name: "runbook-snapshot-after-outbox".into(),
                members: vec![MemberSpec::new(MemberService::S3, "docs")],
                as_of: AsOfPoint::Latest,
                creation_token: None,
            },
        )
        .expect(
            "snapshot must succeed when non-topology outbox event advances controller revision",
        );
    assert_eq!(second.members.len(), 1);
    assert!(second.members[0].base_timestamp_ms > 0);

    // 4. Projection creation must also tolerate a concurrent non-topology revision bump.
    let proj_rpc = crate::runtime::AgentProjectionRpc::routed(
        fx.router.clone(),
        catalog.clone(),
        tables.clone(),
    );
    {
        let mut g = state.lock();
        let next = g.watch_zero_calls + 2;
        g.inject_on_watch = Some((next, InjectKind::NonTopologyOutboxEvent));
    }
    let proj_id = ProjectionId::parse("docs-proj")?;
    let proj_req = CreateProjectionReq::new(MountProjectionSpec {
        projection_id: proj_id.clone(),
        export_path: "/proj/docs".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "docs".into(),
            prefix: "".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: ProjectionRbacScope {
            owner_principal: "root".into(),
            allowed_principals: vec![],
            allow_read_roles: vec![],
            allow_write_roles: vec![],
            read_only_for_non_owners: true,
        },
        entries: vec![ProjectedSourceObject {
            logical_path: "dr-runbook.pdf".into(),
            size_bytes: 0,
            chunks: vec![],
        }],
    });
    proj_rpc.handle(ProjectionRpcReq::Create(Box::new(proj_req)))?;
    assert!(
        proj_rpc
            .shard_for_projection(&proj_id)?
            .projection_store()
            .has_catalog_entry(&proj_id)?
    );

    // 5. Real topology change (non-empty TopologyDelta, ABA removal, epoch bump, or delta ring
    // overflow) between placement and probe must STILL fail closed with Conflict and install zero
    // physical branch state.
    for (branch_name, inject) in [
        ("real-agent-change", InjectKind::RealAgentTopologyChange),
        ("real-aba-removal", InjectKind::RealAbaAgentRemoval),
        ("real-epoch-bump", InjectKind::RealEpochBump),
        ("ring-overflow", InjectKind::RingOverflow),
    ] {
        let branch_id = BranchId::parse(branch_name)?;
        let req = CreateBranchReq {
            branch_id: branch_id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("docs".into()),
            as_of: Some(AsOfPoint::Latest),
            owner: Some(owner.clone()),
        };
        {
            let mut g = state.lock();
            let next = g.watch_zero_calls + 2;
            g.inject_on_watch = Some((next, inject));
        }
        let err = tables.reserve_install(&req, shard.store_id(), b"");
        assert!(
            matches!(err, Err(Error::Conflict(_))),
            "real topology change for {branch_name} must fail with Conflict, got: {err:?}"
        );
        assert!(
            matches!(
                shard.branch_store().get_branch(&branch_id),
                Err(Error::NotFound)
            ),
            "failed conflict for {branch_name} must leave zero physical branch metadata"
        );
    }

    authority.shutdown()?;
    quorum.shutdown();
    Ok(())
}
