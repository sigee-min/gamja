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
    exercise_groups(false)
}

#[test]
fn platform_only_on_b_survives_lower_group_return_and_replays_decisions_on_a() -> Result<()> {
    exercise_groups(true)
}

fn exercise_groups(only_b: bool) -> Result<()> {
    let left = Pair::open(1)?;
    let mut right = Pair::open(4)?;
    let id = left.primary.find_table_id_for_shard(3, 1);
    let spec = spec(platform_specs::SQS_QUEUES_TABLE, PlatformService::Sqs);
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
    let decision_view = decisions.clone();
    let published = view.clone();
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
        let view = if body["table_id"] == serde_json::json!(decision_table)
            || body["create"]["name"] == decision_spec.name
        {
            decision_view.read()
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
    let serve = |node: &MultiDiskFixture, replica: &ReplicaApplier| -> Result<_> {
        let tables = Arc::new(
            MicroStoreTableRouter::new(
                node.router.clone(),
                TableRuntimeConfig {
                    group_id: replica.group(),
                    enrolled: true,
                    platform_authority: Some((controller.clone(), replica.replica_id())),
                    ..Default::default()
                },
                node.slab.clone(),
                None,
            )
            .with_table_id_authority(Arc::new(controller.clone())),
        );
        let srv = start_multiplex_tls(
            config(),
            MultiplexServices::default().with_table(
                TableServices::new(tables.clone())
                    .with_directory(tables.clone())
                    .with_platform_ensure(tables.clone()),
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
    let (a, ea, sa) = serve(&left.primary, &left.leader)?;
    let (b, eb, sb) = serve(&right.primary, &right.leader)?;
    let connect = |serial, role| -> Result<_> {
        let (client, key) = leaf(serial, role, "platform-client")?;
        AgentPool::direct(
            ea.clone(),
            AgentPoolConfig::mtls(ca.cert_pem().as_bytes(), client.as_bytes(), key.as_bytes())?,
        )
    };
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
        use super::super::table_batch::MicroStoreTx2pcResolver;
        use contracts::table::decision::*;

        let agents = connect(5, PeerRole::Agent)?;
        agents.replace_topology(
            2,
            vec![ea.clone(), eb.clone()],
            &[left.record(), right.record()],
        )?;
        b.attach_decision_peers(move |group| agents.table_client_for_group(group))?;
        for (router, pair) in [(&a, &left), (&b, &right)] {
            let quorum = pair.quorum.clone();
            router.attach_primary_term(move || Ok(quorum.term()))?;
        }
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

#[test]
fn enrolled_queue_guard_reopens_primary_and_follower_without_serving() -> Result<()> {
    use super::super::platform_id_tests::Node;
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
            let opened = tables.open_checked_tables();
            if queue == "_gamja.lambda.async" {
                assert!(
                    matches!(opened, Err(Error::InvalidArgument(msg)) if msg.contains("legacy SQS queue"))
                );
                continue;
            }
            let tables = opened?;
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
