use super::super::{platform_id_tests::Node, table_batch::MicroStoreTx2pcResolver};
use super::*;
use contracts::table::decision::*;
use transport::table_2pc::Tx2pcResolver;

fn sized_put(table_id: TableId, pk: &str, value: &str, size: usize) -> Arc<TransactWriteAction> {
    let item = [
        (pk.to_owned(), AttributeValue::S(value.into())),
        (
            "v".into(),
            AttributeValue::B(vec![42; size - pk.len() - value.len() - 1]),
        ),
    ]
    .into();
    Arc::new(TransactWriteAction::Put {
        table_id,
        item,
        condition: None,
    })
}

#[test]
fn transaction_limits_keep_canonical_bytes_and_separate_rpc_frame_caps() -> Result<()> {
    // GJTB01 Put on table 42 with pk="a", v=0x2a and no condition.
    let mut canonical = Vec::new();
    encode_transact_action_into_with_limit(
        &sized_put(TableId(42), "pk", "a", 5),
        MAX_PLATFORM_ITEM_BYTES,
        &mut canonical,
    )?;
    assert_eq!(
        model::hex::encode(&canonical),
        "474a544230310701000000000000002a0000000200000002706b000000000161000000017602000000012a00"
    );
    for (limit, frame) in [
        (MAX_ITEM_BYTES, MAX_WIRE_FRAME_BYTES),
        (MAX_PLATFORM_ITEM_BYTES, MAX_PLATFORM_WIRE_FRAME_BYTES),
    ] {
        let action = sized_put(TableId(42), "pk", "a", limit);
        let mut bytes = Vec::new();
        encode_transact_action_into_with_limit(&action, limit, &mut bytes)?;
        assert_eq!(decode_transact_action_with_limit(&bytes, limit)?, *action);
        let mut req = TransactWriteReq {
            items: vec![action.clone()],
            client_request_token: Some("token".into()),
        };
        let digest = hash_transact_write_req_with_limit(&req, limit)?;
        if limit == MAX_ITEM_BYTES {
            let mut ordinary = vec![];
            encode_transact_action_into(&action, &mut ordinary)?;
            assert_eq!(ordinary, bytes);
            assert_eq!(digest, hash_transact_write_req(&req)?);
            assert_eq!(
                digest,
                hash_transact_write_req_with_limit(&req, MAX_PLATFORM_ITEM_BYTES)?
            );
            assert_eq!(
                guarded_identity(&req, 123)?,
                guarded_identity_with_limit(&req, 123, MAX_PLATFORM_ITEM_BYTES)?
            );
        } else {
            assert!(bytes.len() > MAX_WIRE_FRAME_BYTES);
            assert!(decode_transact_action(&bytes).is_err());
            assert!(hash_transact_write_req(&req).is_err());
        }
        let encode = |req| {
            if limit == MAX_ITEM_BYTES {
                encode_rpc_request(&TableRpcRequest::TransactWrite(req))
            } else {
                encode_platform_rpc_request(&TableRpcRequest::TransactWrite(req))
            }
        };
        assert!(encode(req.clone())?.len() <= frame);
        req.items[0] = sized_put(TableId(42), "pk", "a", limit + 1);
        assert!(hash_transact_write_req_with_limit(&req, limit).is_err());
        assert!(encode(req.clone()).is_err());
        req.items = (0..=frame / limit)
            .map(|i| sized_put(TableId(42), "pk", &i.to_string(), limit))
            .collect();
        req.validate_with_limit(limit)?;
        assert!(encode(req).unwrap_err().to_string().contains("wire frame"));
    }
    Ok(())
}

#[test]
fn transaction_limits_follow_schema_on_local_and_distributed_routes() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let id = |shard| {
        (1000..2000)
            .map(TableId)
            .find(|id| {
                tables
                    .shard_for_table(*id)
                    .is_ok_and(|s| s.shard_id == shard)
            })
            .unwrap()
    };
    let user = id(0);
    let platform = id(1);
    let peer = id(2);
    tables.create_table_with_id(&user_schema(user, "user_limits"))?;
    tables.create_table_with_id(&user_schema(peer, "peer_limits"))?;
    tables.create_table_with_id(
        &platform_specs::autopilot_leases_spec().to_table_schema(platform, 1)?,
    )?;
    let guarded = TransactWriteReq {
        items: vec![sized_put(platform, "lease_key", "guarded", 401 * 1024)],
        client_request_token: Some("large-guarded".into()),
    };
    tables.transact_write_before(&guarded, u64::MAX)?;
    tables.transact_write_before(&guarded, u64::MAX)?;
    // Bypass coordinator preflight to exercise local token hashing and schema checks.
    for tid in [user, platform] {
        let engine = tables.engine_for_table(tid)?;
        let req = TransactWriteReq {
            items: vec![sized_put(
                tid,
                if tid == user { "pk" } else { "lease_key" },
                "direct",
                401 * 1024,
            )],
            client_request_token: Some("local-large".into()),
        };
        let result = engine.engine().transact_write(&req);
        if tid == user {
            assert!(
                matches!(result, Err(Error::InvalidArgument(ref msg)) if msg.contains("item exceeds"))
            );
        } else {
            assert_eq!(result?, engine.engine().transact_write(&req)?);
        }
    }
    for distributed in [false, true] {
        for (tid, pk, limit) in [
            (user, "pk", MAX_ITEM_BYTES),
            (platform, "lease_key", MAX_PLATFORM_ITEM_BYTES),
        ] {
            for size in [401 * 1024, limit, limit + 1] {
                let name = format!("{distributed}-{size}");
                let mut req = TransactWriteReq {
                    items: vec![sized_put(tid, pk, &name, size)],
                    client_request_token: None,
                };
                if distributed {
                    req.items.push(sized_put(peer, "pk", "peer", 32));
                }
                let result = tables.transact_write(&req);
                if size <= limit {
                    result?;
                } else {
                    assert!(
                        matches!(result, Err(Error::InvalidArgument(ref msg)) if msg.contains("item exceeds"))
                    );
                }
                let read = tables.get_item(&GetItemReq {
                    table_id: tid,
                    key: key(&name),
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                })?;
                assert_eq!(
                    read.item
                        .as_ref()
                        .map(|it| validated_item_bytes(it, limit))
                        .transpose()?,
                    (size <= limit).then_some(size)
                );
            }
        }
    }
    Ok(())
}

#[test]
fn quorum_decision_survives_promotion_and_demoted_authority_fails_closed() -> Result<()> {
    promotion(None)
}

fn promotion(commit_before_ms: Option<u64>) -> Result<()> {
    with_promotion(
        |before| {
            let resolver = MicroStoreTx2pcResolver(before);
            let r = prepare_four(before, before, &resolver, "comet-nettle", commit_before_ms)?;
            let winner = record(resolver.decision(&decide(&r, Outcome::Commit))?);
            before.commit_transact(&commit_req(&r, 0))?;
            let pending = expire(before, &r, 1)?;
            Ok((r, winner, pending))
        },
        |before, (r, winner, pending)| {
            let resolver = MicroStoreTx2pcResolver(before);
            let lookup = DecisionRequest::Lookup(r.id);
            assert!(matches!(
                pending.sweep_expired_2pc_state_once(8),
                Err(Error::OutcomeUnknown(_))
            ));
            for req in [
                lookup.clone(),
                decide(&r, Outcome::Abort),
                DecisionRequest::Unresolved {
                    cursor: DecisionCursor::default(),
                    limit: 1,
                },
            ] {
                assert!(matches!(
                    resolver.decision(&req),
                    Err(Error::OutcomeUnknown(_))
                ));
            }
            Ok((r, winner))
        },
        |after, (r, winner)| {
            let lookup = DecisionRequest::Lookup(r.id);
            let promoted = MicroStoreTx2pcResolver(after);
            assert_eq!(record(promoted.decision(&lookup)?), winner);
            assert_eq!(
                promoted.decision(&decide(&r, Outcome::Abort))?,
                DecisionReply::Rejected
            );
            let ack = DecisionRequest::Ack {
                reservation: r.clone(),
                outcome: Outcome::Commit,
                participant: r.participants[0],
            };
            assert_eq!(record(promoted.decision(&ack)?).revision, 3);
            let delayed = expire(after, &r, 1)?;
            assert!(matches!(
                delayed.put_item(&PutItemReq {
                    table_id: r.participants[1].table,
                    item: item("home", "conflict"),
                    condition: None,
                    return_values: ReturnValues::None
                }),
                Err(Error::Conflict(_))
            ));
            delayed.commit_transact(&commit_req(&r, 1))?;
            expire(after, &r, 2)?.commit_transact(&commit_req(&r, 2))?;
            assert_eq!(expire(after, &r, 3)?.sweep_expired_2pc_state_once(8)?, 1);
            after.recover_decisions(&mut DecisionCursor {
                bucket: r.id.bucket(),
                after: None,
            })?;
            check_committed(after, &r)?;
            Ok(())
        },
    )
}

fn with_promotion<T, U>(
    run: impl FnOnce(&MicroStoreTableRouter) -> Result<T>,
    demoted: impl FnOnce(&MicroStoreTableRouter, T) -> Result<U>,
    promoted: impl FnOnce(&MicroStoreTableRouter, U) -> Result<()>,
) -> Result<()> {
    with_promotion_capacity(16 << 20, run, demoted, promoted)
}

fn with_promotion_capacity<T, U>(
    capacity: u64,
    run: impl FnOnce(&MicroStoreTableRouter) -> Result<T>,
    demoted: impl FnOnce(&MicroStoreTableRouter, T) -> Result<U>,
    promoted: impl FnOnce(&MicroStoreTableRouter, U) -> Result<()>,
) -> Result<()> {
    use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
    use replication::{QuorumConfig, QuorumCoordinator, QuorumPeer, ReplicaApplier};
    use std::time::Duration;
    let primary = MultiDiskFixture::open_with_capacity(4, capacity)?;
    let follower = MultiDiskFixture::open_with_capacity(4, capacity)?;
    let dir = TempDir::new()?;
    let group = ReplicaGroupId([57; 16]);
    let primary_id = ReplicaId([1; 16]);
    let follower_id = ReplicaId([2; 16]);
    let make_replica = |fixture: &MultiDiskFixture, tag: &str, id| -> Result<_> {
        fixture.router.install_shard_replication_router();
        let shard = fixture.router.primary_shard();
        Ok(Arc::new(ReplicaApplier::new(
            group,
            id,
            shard.runtime().clone(),
            Arc::new(shard.repl_state()),
            Arc::new(shard.open_catchup_log(dir.path().join(tag), 1 << 20)?),
        )?))
    };
    let p = make_replica(&primary, "primary-log", primary_id)?;
    let f = make_replica(&follower, "follower-log", follower_id)?;
    follower.router.set_all_follower_mode();
    let term = AuthorityTerm(1);
    let coordinator = QuorumCoordinator::new(
        QuorumConfig::new(group, primary_id, term),
        vec![QuorumPeer {
            replica: follower_id,
            node: "follower".into(),
            client: f.clone(),
        }],
        Arc::clone(p.repl_state()),
        p.replicated_log().clone(),
    )?;
    p.attach_coordinator(&coordinator);
    primary.router.attach_quorum_all(&coordinator)?;
    let tables = |fixture: &MultiDiskFixture| {
        MicroStoreTableRouter::new(
            fixture.router.clone(),
            TableRuntimeConfig::default(),
            fixture.slab.clone(),
            None,
        )
    };
    let before = tables(&primary);
    let state = run(&before)?;
    let (_, order) = coordinator.planned_step_down(term, Duration::from_secs(5))?;
    primary.router.demote_all_shards_to_follower();
    coordinator.shutdown();
    let state = demoted(&before, state)?;
    let term = AuthorityTerm(2);
    f.promote_to_term(term, order)?;
    let next = f.assume_leadership(
        QuorumConfig::new(group, follower_id, term),
        vec![QuorumPeer {
            replica: primary_id,
            node: "old-primary".into(),
            client: p,
        }],
    )?;
    follower.router.replace_quorum_all(&next)?;
    let after = tables(&follower);
    promoted(&after, state)?;
    next.shutdown();
    Ok(())
}

fn reservation(name: &str) -> Reservation {
    let digest = model::ChunkId::from_bytes(name.as_bytes()).0;
    let transaction = TransactId::from_token_and_digest(name, digest);
    Reservation {
        commit_before_ms: None,
        groups: vec![],
        id: DecisionId {
            authority: None,
            scope: model::ChunkId::from_bytes(b"tenant-ochre").0,
            transaction,
        },
        digest,
        attempt: 1,
        participants: (0..2)
            .map(|i| Participant {
                table: TableId(100 + i),
                partition: PartitionId(1),
                action: transaction.derive_sub_tx_id(i as usize),
            })
            .collect(),
    }
}

fn decide(r: &Reservation, outcome: Outcome) -> DecisionRequest {
    DecisionRequest::Decide {
        reservation: r.clone(),
        revision: 1,
        outcome,
        votes: if outcome == Outcome::Commit {
            r.participants.clone()
        } else {
            vec![]
        },
    }
}

fn record(reply: DecisionReply) -> DecisionRecord {
    let DecisionReply::Record(r) = reply else {
        panic!("expected decision, got {reply:?}")
    };
    r
}

fn race(
    tables: &Arc<MicroStoreTableRouter>,
    left: DecisionRequest,
    right: DecisionRequest,
) -> Result<DecisionRecord> {
    let other = Arc::clone(tables);
    let (a, b) = model::exec::global_fanout_pool().join(
        || MicroStoreTx2pcResolver(tables).decision(&left),
        move || MicroStoreTx2pcResolver(&other).decision(&right),
    )?;
    match (a?, b?) {
        (DecisionReply::Record(w), DecisionReply::Rejected)
        | (DecisionReply::Rejected, DecisionReply::Record(w)) => Ok(w),
        results => panic!("expected one winner: {results:?}"),
    }
}

#[test]
fn race_replay_identity_and_settlement() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let tables = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
    let resolver = &MicroStoreTx2pcResolver(&tables) as &dyn Tx2pcResolver;
    let original = reservation("monsoon-copper-37");
    let mut rival = original.clone();
    rival.digest[0] ^= 1;
    let reserved = race(
        &tables,
        DecisionRequest::Reserve(original),
        DecisionRequest::Reserve(rival),
    )?;
    assert_eq!(reserved.revision, 1);
    assert_eq!(reserved.decision, None);
    let r = reserved.reservation.clone();
    for n in 0..4 {
        let mut bad = r.clone();
        match n {
            0 => bad.attempt -= 1,
            1 => bad.digest[0] ^= 1,
            2 => {
                bad.participants.pop();
            }
            _ => bad.participants.reverse(),
        }
        for req in [
            DecisionRequest::Reserve(bad.clone()),
            decide(&bad, Outcome::Abort),
        ] {
            assert_eq!(resolver.decision(&req)?, DecisionReply::Rejected);
        }
    }
    let mut incomplete = decide(&r, Outcome::Commit);
    if let DecisionRequest::Decide { votes, .. } = &mut incomplete {
        votes.pop();
    }
    let mut stale = decide(&r, Outcome::Abort);
    if let DecisionRequest::Decide { revision, .. } = &mut stale {
        *revision = 0;
    }
    for req in [incomplete, stale] {
        assert_eq!(resolver.decision(&req)?, DecisionReply::Rejected);
    }
    let winner = race(
        &tables,
        decide(&r, Outcome::Abort),
        decide(&r, Outcome::Commit),
    )?;
    assert_eq!(winner.revision, 2);
    let outcome = winner.decision.unwrap();
    let other = if outcome == Outcome::Commit {
        Outcome::Abort
    } else {
        Outcome::Commit
    };
    for (claimed, participant) in [
        (other, r.participants[0]),
        (
            outcome,
            Participant {
                table: TableId(999),
                ..r.participants[0]
            },
        ),
    ] {
        assert_eq!(
            resolver.decision(&DecisionRequest::Ack {
                reservation: r.clone(),
                outcome: claimed,
                participant
            })?,
            DecisionReply::Rejected
        );
    }
    assert_eq!(record(resolver.decision(&decide(&r, outcome))?), winner);
    for (i, p) in r.participants.iter().enumerate() {
        let req = DecisionRequest::Ack {
            reservation: r.clone(),
            outcome,
            participant: *p,
        };
        let result = record(resolver.decision(&req)?);
        assert_eq!(result.revision, 3 + i as u64);
        assert_eq!(record(resolver.decision(&req)?), result);
    }
    let settled = record(resolver.decision(&DecisionRequest::Reserve(r.clone()))?);
    assert!(settled.settled());
    let cursor = DecisionCursor {
        bucket: r.id.bucket(),
        after: None,
    };
    let DecisionReply::Page { records, .. } =
        resolver.decision(&DecisionRequest::Unresolved { cursor, limit: 1 })?
    else {
        panic!()
    };
    assert!(records.is_empty());
    model::binary::assert_unchecksummed_codec_contract(
        &settled,
        model::binary::Magic::TableWire,
        DecisionRecord::encode,
        DecisionRecord::decode,
    );
    model::binary::assert_rejects_legacy_json(DecisionRecord::decode);
    Ok(())
}

#[test]
fn abort_remains_recoverable_until_every_ack_and_replayable_afterwards() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let resolver = MicroStoreTx2pcResolver(&tables);
    let r = reservation("kestrel-orchard");
    let request = decide(&r, Outcome::Abort);
    let page = DecisionRequest::Unresolved {
        cursor: DecisionCursor {
            bucket: r.id.bucket(),
            after: None,
        },
        limit: 1,
    };
    let pending = || -> Result<Vec<DecisionRecord>> {
        let DecisionReply::Page { records, .. } = resolver.decision(&page)? else {
            panic!()
        };
        Ok(records)
    };
    let reserved = record(resolver.decision(&DecisionRequest::Reserve(r.clone()))?);
    assert_eq!(pending()?, [reserved]);
    let ack = |participant| DecisionRequest::Ack {
        reservation: r.clone(),
        outcome: Outcome::Abort,
        participant,
    };
    assert_eq!(
        resolver.decision(&ack(r.participants[0]))?,
        DecisionReply::Rejected
    );
    let aborted = record(resolver.decision(&request)?);
    assert_eq!(aborted.decision, Some(Outcome::Abort));
    assert_eq!(pending()?, [aborted]);
    let partial = record(resolver.decision(&ack(r.participants[1]))?);
    assert_eq!(pending()?, [partial]);
    let final_record = record(resolver.decision(&ack(r.participants[0]))?);
    assert!(final_record.settled());
    assert!(pending()?.is_empty());
    assert_eq!(record(resolver.decision(&request)?), final_record);
    assert_eq!(
        resolver.decision(&decide(&r, Outcome::Commit))?,
        DecisionReply::Rejected
    );
    Ok(())
}

#[test]
fn bounded_bucket_pages_and_scope_isolation() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let resolver = MicroStoreTx2pcResolver(&tables);
    let first = reservation("tundra-river");
    // The sparse index must paginate ordinary transactions even when an
    // unrelated branch holds this same bucket indefinitely.
    let hold = BranchDecision::CompareExchange {
        expected: None,
        next: inspect_branch(1),
    };
    let bucket = hold.bucket();
    assert_ne!(hold.key().len(), first.id.key().len());
    assert!(resolver.branch_decision(hold)?.is_some());
    let mut cursor = DecisionCursor {
        bucket,
        after: None,
    };
    for limit in [0, MAX_DECISION_PAGE + 1] {
        assert_eq!(
            resolver.decision(&DecisionRequest::Unresolved { cursor, limit })?,
            DecisionReply::Rejected
        );
    }
    let mut ids = vec![];
    for i in 0..4096 {
        let mut r = first.clone();
        r.id.scope = model::ChunkId::from_bytes(&i32::to_be_bytes(i)).0;
        if r.id.bucket() == bucket {
            ids.push(r.id);
            record(resolver.decision(&DecisionRequest::Reserve(r))?);
            if ids.len() == 3 {
                break;
            }
        }
    }
    assert_eq!(ids.len(), 3);
    ids.sort_by_key(|id| id.key());
    let mut observed = vec![];
    for _ in 0..4 {
        let DecisionReply::Page { records, next } =
            resolver.decision(&DecisionRequest::Unresolved { cursor, limit: 1 })?
        else {
            panic!()
        };
        assert!(records.len() <= 1);
        observed.extend(records.into_iter().map(|r| r.reservation.id));
        let Some(next) = next else { break };
        if next.bucket != bucket {
            break;
        }
        cursor = next;
    }
    assert_eq!(observed, ids);
    assert_eq!(
        resolver.decision(&DecisionRequest::Lookup(first.id))?,
        DecisionReply::Absent
    );
    Ok(())
}

fn rpc_fixture(
    role: pki::PeerRole,
    tables: Arc<MicroStoreTableRouter>,
) -> Result<(
    transport::AgentPool,
    transport::ServerHandle,
    impl Fn() -> Result<transport::ServerHandle>,
)> {
    rpc_services(role, decision_services(tables))
}

fn decision_services(tables: Arc<MicroStoreTableRouter>) -> transport::MultiplexServices {
    use transport::{MultiplexServices, TableServices};
    MultiplexServices::default().with_table(
        TableServices::new(tables.clone())
            .with_directory(tables.clone())
            .with_platform_ensure(tables.clone())
            .with_gateway_decisions(tables.clone()),
    )
}

fn rpc_services(
    role: pki::PeerRole,
    services: transport::MultiplexServices,
) -> Result<(
    transport::AgentPool,
    transport::ServerHandle,
    impl Fn() -> Result<transport::ServerHandle>,
)> {
    use pki::{
        CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use transport::{AgentEndpoint, AgentPool, AgentPoolConfig, ServerConfig, start_multiplex_tls};
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("decision-test", now)?;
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
    let (cert, key) = leaf(1, PeerRole::Agent, "decision-agent")?;
    let (client, secret) = leaf(2, role, "decision-client")?;
    let config = AgentPoolConfig::mtls(
        ca.cert_pem().as_bytes(),
        client.as_bytes(),
        secret.as_bytes(),
    )?;
    let start = move || {
        start_multiplex_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            services.clone(),
            cert.as_bytes(),
            key.as_bytes(),
            ca.cert_pem().as_bytes(),
        )
    };
    let server = start()?;
    let pool = AgentPool::direct(AgentEndpoint::direct(server.address()), config)?;
    Ok((pool, server, start))
}

#[test]
fn gateway_recovers_direct_reservation_after_restart_and_route_refresh() -> Result<()> {
    use transport::AgentEndpoint;
    let dir = TempDir::new()?;
    let r = reservation("winter-juniper-892");
    {
        let node = Node::open(dir.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let resolver = MicroStoreTx2pcResolver(&t);
        assert!(matches!(
            resolver.decision(&DecisionRequest::Lookup(r.id)),
            Err(Error::OutcomeUnknown(_))
        ));
        // Discard the reply as if the connection broke after the durable put.
        resolver.decision(&DecisionRequest::Reserve(r.clone()))?;
    }
    let node = Node::open(dir.path())?;
    let tables = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
    let local = MicroStoreTx2pcResolver(&tables);
    let lookup = DecisionRequest::Lookup(r.id);
    let saved = record(local.decision(&lookup)?);
    assert_eq!(saved.reservation, r);
    let (pool, server, start) = rpc_fixture(pki::PeerRole::GatewayTable, tables.clone())?;
    let pooled = pool.pooled_table();
    let gateway = &pooled as &dyn Tx2pcResolver;
    assert_eq!(record(gateway.decision(&lookup)?), saved);
    let schema =
        tables.get_table_schema_by_name(&TableName::parse(platform_specs::TX_DECISIONS_TABLE)?)?;
    let get = GetItemReq {
        table_id: schema.id,
        key: TableKey {
            pk: KeyScalar::Binary(vec![r.id.bucket()]),
            sk: Some(KeyScalar::Binary(r.id.key())),
        },
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: Default::default(),
    };
    assert!(matches!(
        pool.table_client()?.get_item(&get),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        pool.platform_table_client()?.get_item(&get),
        Err(Error::Unauthorized)
    ));
    gateway.decision(&decide(&r, Outcome::Commit))?;
    let second = start()?;
    pool.replace_endpoints(2, vec![AgentEndpoint::direct(second.address())])?;
    drop(server);
    let committed = record(gateway.decision(&decide(&r, Outcome::Commit))?);
    assert_eq!(committed.decision, Some(Outcome::Commit));
    assert_eq!(record(local.decision(&lookup)?), committed);
    assert_eq!(
        gateway.decision(&decide(&r, Outcome::Abort))?,
        DecisionReply::Rejected
    );
    let participant = r.participants[0];
    let ack = DecisionRequest::Ack {
        reservation: r.clone(),
        outcome: Outcome::Commit,
        participant,
    };
    assert_eq!(
        record(gateway.decision(&ack)?),
        record(local.decision(&ack)?)
    );
    let page = DecisionRequest::Unresolved {
        cursor: DecisionCursor {
            bucket: r.id.bucket(),
            after: None,
        },
        limit: 1,
    };
    assert_eq!(gateway.decision(&page)?, local.decision(&page)?);
    assert_eq!(tables.list_tables()?.len(), 1);
    let client = pool.table_client()?;
    let partial = prepare_four(&tables, &client, gateway, "gateway-partial", None)?;
    gateway.decision(&decide(&partial, Outcome::Commit))?;
    client.commit_transact(&commit_req(&partial, 0))?;
    // Simulate the first reply being lost through the full marker retention period.
    for i in 0..4 {
        assert_eq!(
            expire(&tables, &partial, i)?.sweep_expired_2pc_state_once(8)?,
            1
        );
    }
    check_committed(&tables, &partial)?;
    client.commit_transact(&commit_req(&partial, 0))?;
    tables.router.demote_all_shards_to_follower();
    assert!(matches!(
        gateway.decision(&DecisionRequest::Lookup(partial.id)),
        Err(Error::OutcomeUnknown(_))
    ));
    Ok(())
}

#[test]
fn election_waits_for_secondary_lock_release_projection() -> Result<()> {
    use crate::{config::ReplicationRole, replicated_pair::K4ReplicatedAgentPair};
    use contracts::{controller::ClusterMapEpoch, replication::AuthorityTerm};
    use std::time::{Duration, Instant};
    let pair = K4ReplicatedAgentPair::start("projection", 91)?;
    let before = pair.primary().table_router().unwrap();
    let candidate = pair.follower().replication_cluster().unwrap();
    let r = prepare_four(&before, before.as_ref(), before.as_ref(), "promotion", None)?;
    let i = r
        .participants
        .iter()
        .position(|p| before.shard_for_table(p.table).unwrap().shard_id == 3)
        .unwrap();
    let write = PutItemReq {
        table_id: r.participants[i].table,
        item: item("home", "successor"),
        condition: None,
        return_values: ReturnValues::None,
    };
    assert_eq!(
        TableConflict::of(&before.put_item(&write).unwrap_err()),
        Some(TableConflict::ItemLocked)
    );
    before.decision(&decide(&r, Outcome::Commit))?;
    for j in 0..4 {
        if j != i {
            before.commit_transact(&commit_req(&r, j))?;
        }
    }
    let source = before.shard_for_table(write.table_id)?;
    source.runtime().read_fence()?;
    let router = pair.follower().microstore_router();
    let shard = router.shard_by_id(3).unwrap();
    let delayed = shard.runtime();
    let epoch = ClusterMapEpoch {
        epoch: 2,
        revision: 2,
        min_term: 2,
        unavailable_replicas: vec![pair.primary().replica_id()],
        ..Default::default()
    };
    // Observer initialization excludes KV projection before the edits reach the store.
    // Record the role again as the lock deletion applies, before its watermark advances.
    let at_apply = Arc::new(std::sync::OnceLock::new());
    let observed = at_apply.clone();
    let weak = Arc::downgrade(candidate);
    let observer: pool::approval::TableKvProjectObserver = Arc::new(move |_| {
        observed.get_or_init(|| weak.upgrade().unwrap().role());
    });
    let required = source.runtime().projected_order() + 1;
    std::thread::scope(|scope| -> Result<()> {
        let mut election = None;
        delayed.install_table_kv_project_observer(observer, || {
            let prior = delayed.projected_order();
            before.commit_transact(&commit_req(&r, i)).unwrap();
            assert_eq!(
                source.runtime().quorum().unwrap().committed_order(),
                required
            );
            assert_eq!(required, prior + 1);
            election = Some(scope.spawn(|| candidate.promote_from_cluster_epoch(&epoch)));
            // Wait for the preceding lane to vote while the final lane holds the commit.
            let previous = router.shard_by_id(2).unwrap().repl_state();
            let start = Instant::now();
            while previous.load_meta().unwrap().unwrap().voted_for
                != Some(pair.follower().replica_id())
                || delayed.last_order() < required
            {
                assert!(start.elapsed() < Duration::from_secs(5));
                std::thread::yield_now();
            }
            assert_eq!(delayed.projected_order(), prior);
            assert_eq!(candidate.role(), ReplicationRole::Follower);
            assert!(candidate.primary_term().is_err());
            assert!(delayed.require_writable().is_err());
        });
        assert!(election.unwrap().join().unwrap()?.unwrap().promoted_locally);
        Ok(())
    })?;
    assert_eq!(candidate.primary_term()?, AuthorityTerm(2));
    delayed.require_writable()?;
    assert_eq!(at_apply.get(), Some(&ReplicationRole::Follower));
    assert!(delayed.projected_order() >= required);
    let after = pair.follower().table_router().unwrap();
    let read = GetItemReq {
        table_id: write.table_id,
        key: key("home"),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: Default::default(),
    };
    assert_eq!(after.get_item(&read)?.item, Some(item("home", "new")));
    after.put_item(&write)?;
    assert_eq!(after.get_item(&read)?.item, Some(write.item));
    pair.shutdown()
}

fn prepare_four(
    tables: &MicroStoreTableRouter,
    port: &dyn TablePort,
    authority: &dyn DecisionPort,
    label: &str,
    commit_before_ms: Option<u64>,
) -> Result<Reservation> {
    let mut r = reservation(label);
    r.id.authority = tables.decision_authority()?;
    r.commit_before_ms = commit_before_ms;
    r.participants.clear();
    for i in 0..4 {
        let tid = (1000..2000)
            .map(TableId)
            .find(|t| tables.shard_for_table(*t).is_ok_and(|s| s.shard_id == i))
            .unwrap();
        tables.create_table_with_id(&user_schema(tid, &format!("participant_{i}")))?;
        r.participants.push(Participant {
            table: tid,
            partition: PartitionId(1),
            action: r.id.transaction.derive_sub_tx_id(i as usize),
        });
    }
    r.participants.sort_unstable();
    assert_eq!(
        record(authority.decision(&DecisionRequest::Reserve(r.clone()))?).decision,
        None
    );
    for p in &r.participants {
        assert!(
            port.prepare_transact_item(&PrepareTransactReq {
                decision_id: r.id,
                tx_id: p.action,
                partition_id: p.partition,
                action: TransactWriteAction::Put {
                    table_id: p.table,
                    item: item("home", "new"),
                    condition: None
                }
                .into()
            })?
            .prepared
        );
    }
    Ok(r)
}

fn commit_req(r: &Reservation, index: usize) -> CommitTransactReq {
    let p = r.participants[index];
    CommitTransactReq {
        decision_id: r.id,
        table_id: p.table,
        tx_id: p.action,
        partition_id: p.partition,
    }
}

fn check_committed(tables: &MicroStoreTableRouter, r: &Reservation) -> Result<()> {
    for p in &r.participants {
        assert_eq!(
            tables
                .get_item(&GetItemReq {
                    table_id: p.table,
                    key: key("home"),
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default()
                })?
                .item,
            Some(item("home", "new"))
        );
    }
    let resolver = MicroStoreTx2pcResolver(tables);
    let result = record(resolver.decision(&DecisionRequest::Lookup(r.id))?);
    assert_eq!(result.decision, Some(Outcome::Commit));
    assert!(result.settled());
    Ok(())
}

#[test]
fn restart_after_decision_before_any_delivery_redrives_the_whole_set() -> Result<()> {
    let dir = TempDir::new()?;
    let r = {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let authority = MicroStoreTx2pcResolver(&tables);
        let r = prepare_four(&tables, &tables, &authority, "decision-before-crash", None)?;
        assert!(matches!(
            tables.commit_transact(&commit_req(&r, 0)),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(
            record(authority.decision(&decide(&r, Outcome::Commit))?).decision,
            Some(Outcome::Commit)
        );
        r
    };
    let node = Node::open(dir.path())?;
    let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let cursor = DecisionCursor {
        bucket: r.id.bucket(),
        after: None,
    };
    assert_eq!(tables.recover_decisions(&mut cursor.clone())?, 4);
    assert_eq!(tables.recover_decisions(&mut cursor.clone())?, 0);
    check_committed(&tables, &r)
}

fn expire(tables: &MicroStoreTableRouter, r: &Reservation, index: usize) -> Result<TableEngine> {
    let rt = tables.engine_for_table(r.participants[index].table)?;
    Ok(rt
        .engine()
        .clone()
        .with_clock(Arc::new(|| u64::MAX - 1_000_000)))
}

mod expiry;

mod publication;

pub(super) fn inspect_branch(operation: u8) -> BranchReservation {
    use contracts::replication::{AuthorityTerm, ReplicaGroupId};
    BranchReservation {
        branch: "release/candidate".into(),
        revision: 1,
        incarnation: 1,
        operation: [operation; 16],
        placement: BranchPlacement {
            participant: DecisionAuthority {
                group: ReplicaGroupId([57; 16]),
                term: AuthorityTerm(1),
            },
            shard: 3,
            epoch: 1,
            revision: 7,
        },
        fork: None,
        phase: BranchPhase::Inspect,
    }
}

#[test]
fn branch_reservation_survives_four_shard_promotion_and_fences_recreation() -> Result<()> {
    let first = inspect_branch(1);
    let acquire = BranchDecision::CompareExchange {
        expected: None,
        next: first.clone(),
    };
    let lookup = BranchDecision::Read(first.branch.clone());
    with_promotion(
        |primary| {
            assert_eq!(
                primary.branch_decision(acquire.clone())?,
                Some(first.clone())
            );
            Ok(())
        },
        |old, ()| {
            assert!(
                old.branch_decision(BranchDecision::CompareExchange {
                    expected: Some(Box::new(first.clone())),
                    next: BranchReservation {
                        revision: 2,
                        phase: BranchPhase::Creating,
                        ..first.clone()
                    },
                })
                .is_err()
            );
            Ok(())
        },
        |promoted, ()| {
            assert_eq!(
                promoted.branch_decision(lookup.clone())?,
                Some(first.clone())
            );
            assert_eq!(
                promoted.branch_decision(acquire.clone())?,
                Some(first.clone())
            );
            let mut old = first.clone();
            for (phase, op, incarnation) in [
                (BranchPhase::Creating, 1, 1),
                (BranchPhase::Live, 1, 1),
                (BranchPhase::Deleting, 2, 1),
                (BranchPhase::Vacant, 2, 1),
                (BranchPhase::Inspect, 3, 6),
            ] {
                let next = BranchReservation {
                    phase,
                    operation: [op; 16],
                    incarnation,
                    revision: old.revision + 1,
                    ..first.clone()
                };
                let change = BranchDecision::CompareExchange {
                    expected: Some(Box::new(old)),
                    next: next.clone(),
                };
                assert_eq!(promoted.branch_decision(change)?, Some(next.clone()));
                old = next;
            }
            assert!(matches!(
                promoted.branch_decision(acquire.clone()),
                Err(Error::Conflict(_))
            ));
            assert_eq!(promoted.branch_decision(lookup.clone())?, Some(old));
            Ok(())
        },
    )
}

#[test]
fn branch_reservation_is_exclusive_and_agent_only() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let tables = Arc::new(node.tables(Arc::new(EmbeddedTableIdCatalog)));
    let a = inspect_branch(1);
    let b = inspect_branch(2);
    let acquire = |next| BranchDecision::CompareExchange {
        expected: None,
        next,
    };
    let read = BranchDecision::Read(a.branch.clone());
    let other = tables.clone();
    let (left, right) = model::exec::global_fanout_pool().join(
        || tables.branch_decision(acquire(a.clone())),
        move || other.branch_decision(acquire(b)),
    )?;
    let winner = match (left, right) {
        (Ok(Some(row)), Err(Error::Conflict(_))) | (Err(Error::Conflict(_)), Ok(Some(row))) => row,
        results => panic!("expected one inspection hold: {results:?}"),
    };
    assert_eq!(tables.branch_decision(read.clone())?, Some(winner.clone()));
    let change = BranchDecision::CompareExchange {
        expected: Some(Box::new(winner.clone())),
        next: BranchReservation {
            revision: 2,
            phase: BranchPhase::Creating,
            ..winner.clone()
        },
    };
    let (pool, server, _) = rpc_fixture(pki::PeerRole::GatewayTable, tables.clone())?;
    for authority in [Some(a.placement.participant), None] {
        let request = DecisionRequest::Branch {
            authority,
            request: Box::new(change.clone()),
        };
        let wire = TableRpcRequest::Decision(request.clone());
        assert_eq!(decode_rpc_request(&encode_rpc_request(&wire)?)?, wire);
        // DecisionPort maps any RPC rejection to an ambiguous outcome.
        assert!(matches!(
            pool.table_client()?.decision(&request),
            Err(Error::OutcomeUnknown(_))
        ));
        assert_eq!(tables.branch_decision(read.clone())?, Some(winner.clone()));
    }
    server.shutdown()?;
    let reply = TableRpcResponse::Decision(DecisionReply::Branch(Some(winner)));
    assert_eq!(decode_rpc_response(&encode_rpc_response(&reply)?)?, reply);
    assert!(tables.branch_decision(change)?.is_some());
    Ok(())
}

#[test]
fn branch_reservation_recovers_ambiguous_hold_by_id_after_restart() -> Result<()> {
    let dir = TempDir::new()?;
    let first = inspect_branch(1);
    {
        let node = Node::open(dir.path())?;
        let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
        tables.branch_decision(BranchDecision::CompareExchange {
            expected: None,
            next: first.clone(),
        })?;
    }
    let node = Node::open(dir.path())?;
    let tables = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let mut wrong = first.clone();
    wrong.operation = [2; 16];
    assert!(matches!(
        tables.branch_decision(BranchDecision::CompareExchange {
            expected: Some(Box::new(wrong.clone())),
            next: BranchReservation {
                phase: BranchPhase::Vacant,
                revision: 2,
                ..wrong
            },
        }),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        tables.branch_decision(BranchDecision::Read(first.branch.clone()))?,
        Some(first)
    );
    Ok(())
}

#[test]
fn branch_reservation_extension_preserves_ordinary_lookup_wire() -> Result<()> {
    use contracts::table::codec::TABLE_WIRE_MAGIC;
    let id = reservation("ordinary").id;
    let request = TableRpcRequest::Decision(DecisionRequest::Lookup(id));
    let mut original = TABLE_WIRE_MAGIC.to_vec();
    original.extend_from_slice(&[5, 32, 1]);
    original.extend_from_slice(&id.scope);
    original.extend_from_slice(&id.transaction.0);
    original.extend_from_slice(&[0; 24]);
    assert_eq!(encode_rpc_request(&request)?, original);
    assert_eq!(decode_rpc_request(&original)?, request);
    let reply = TableRpcResponse::Decision(DecisionReply::Absent);
    let original = [TABLE_WIRE_MAGIC.as_slice(), &[6, 26, 0]].concat();
    assert_eq!(encode_rpc_response(&reply)?, original);
    assert_eq!(decode_rpc_response(&original)?, reply);
    Ok(())
}
