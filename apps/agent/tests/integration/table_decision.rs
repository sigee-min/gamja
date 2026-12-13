//! Independent four-lane groups. Only A owns the decision table.
use super::{
    gid,
    k4_harness::{K4ReplicatedAgentPair, assert_zero_residual_storage},
    table_cdc::streamed_tables,
};
use contracts::table::{decision::*, *};
use gamja_agent::AgentNode;
use model::Result;
use std::{sync::Arc, time::Duration};
use transport::{AgentPool, TableClient};

const C: u8 = 70;
const A: u8 = 71;
const B: u8 = 72;

fn connect(node: &AgentNode, other: &AgentNode, group: u8) -> Result<TableClient> {
    let peers = node.peer_pool();
    let address = other.rpc_addr();
    node.table_router()
        .unwrap()
        .attach_decision_peers(move |target| {
            assert_eq!(target, gid(group));
            peers.table_client(address, Duration::from_secs(3))
        })?;
    node.peer_pool()
        .table_client(node.rpc_addr(), Duration::from_secs(3))
}

fn pool() -> Result<AgentPool> {
    let pki = super::test_pki();
    let (ca, cert, key_pem) = pki.table_gateway_tls();
    AgentPool::new(vec![], transport::AgentPoolConfig::mtls(ca, cert, key_pem)?)
}

fn publish(pool: &AgentPool, nodes: &[(u8, &AgentNode)], revision: u64, term: u64) -> Result<()> {
    use contracts::{
        agent::NodeState,
        controller::{
            AgentRecord, ClusterMapEpoch, ReplicaGroupRecord, WatchTopologyDeltaReply, binary_codec,
        },
        replication::{AuthorityTerm, ReplicaRole},
    };
    let agents = nodes
        .iter()
        .map(|&(id, node)| AgentRecord {
            // Change the preferred primary after promotion.
            node_id: format!("group-{}", if term == 1 { id } else { u8::MAX - id }),
            replica_id: super::rid(id),
            pool_id: node.pool_id_hex(),
            rpc_addr: node.rpc_addr().to_string(),
            role: ReplicaRole::Primary,
            node_state: NodeState::Active,
            last_heartbeat_ms: 1,
            rack: "rack-a".into(),
            metrics_addr: None,
            last_status: None,
            zone: None,
            media_class: None,
            tier_role: None,
            labels: Default::default(),
            primary_affinity: None,
        })
        .collect();
    let groups: Vec<_> = nodes
        .iter()
        .map(|&(id, _)| ReplicaGroupRecord {
            group_id: gid(id),
            leader_replica: super::rid(id),
            term: AuthorityTerm(term),
            members: vec![super::rid(id)],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        })
        .collect();
    let reply = WatchTopologyDeltaReply {
        revision,
        epoch: term,
        leader_id: super::rid(A),
        leader_addr: "https://127.0.0.1:7443".into(),
        delta: None,
        full_snapshot: Some(ClusterMapEpoch {
            epoch: term,
            revision,
            min_term: term,
            decision_group: Some(gid(A)),
            agents,
            replica_groups: groups,
            unavailable_replicas: vec![],
        }),
        next_snapshot_cursor: None,
        active_features: None,
    };
    let frame = binary_codec::encode_watch_topology_delta_reply(&reply)?;
    let mut map = transport::ClusterMapState::default();
    map.apply_watch_reply(binary_codec::decode_watch_topology_delta_reply(&frame)?)?;
    map.publish_to_pool(pool)
}

fn client_for(
    pool: &AgentPool,
    a: &AgentNode,
    b: &AgentNode,
    tables: [TableId; 2],
) -> Result<transport::PooledTableClient> {
    let client = pool.pooled_table();
    for (node, table) in [a, b].into_iter().zip(tables) {
        let router = node.table_router().unwrap();
        client.put_cached_schema(router.get_table_schema(table)?)?;
        client.put_cached_directory(router.get_directory(table)?)?;
    }
    Ok(client)
}

fn pooled_write(a: &AgentNode, b: &AgentNode, tables: [TableId; 2], term: u64) -> Result<()> {
    use contracts::replication::AuthorityTerm;
    let pool = pool()?;
    publish(&pool, &[(A, a), (B, b)], term, term)?;
    let client = client_for(&pool, a, b, tables)?;
    let mut req = increments([tables[1], tables[0]], "pooled");
    req.client_request_token = Some("pooled-replay".into());
    client.transact_write(&req)?;
    let id = DecisionId::table(TransactId::from_token_and_digest(
        "pooled-replay",
        hash_transact_write_req(&req)?,
    ));
    let saved = record(client.decision(&DecisionRequest::Lookup(id))?);
    assert!(saved.settled());
    assert_eq!(saved.reservation.groups, vec![gid(A), gid(B)]);
    assert_eq!(
        saved.reservation.id.authority,
        Some(DecisionAuthority {
            group: gid(A),
            term: AuthorityTerm(1)
        })
    );
    Ok(())
}

fn key(label: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(label.into()),
        sk: None,
    }
}

fn record(reply: DecisionReply) -> DecisionRecord {
    let DecisionReply::Record(r) = reply else {
        panic!("unexpected decision {reply:?}")
    };
    r
}

fn increments(tables: [TableId; 2], label: &str) -> TransactWriteReq {
    TransactWriteReq {
        client_request_token: Some(label.into()),
        items: tables
            .into_iter()
            .map(|table_id| TransactWriteAction::Update {
                table_id,
                key: key(label),
                condition: None,
                update: UpdateExpr {
                    expression: "ADD n :one".into(),
                    expr_attr_names: Default::default(),
                    expr_attr_values: [(":one".into(), AttributeValue::N("1".into()))].into(),
                },
            })
            .collect(),
    }
}

fn interrupt(
    clients: [&TableClient; 2],
    tables: [TableId; 2],
    label: &str,
    outcome: Outcome,
) -> Result<Reservation> {
    let req = increments(tables, label);
    let digest = hash_transact_write_req(&req)?;
    let id = DecisionId::table(TransactId::from_token_and_digest(label, digest));
    let participants = tables
        .into_iter()
        .enumerate()
        .map(|(i, table)| Participant {
            table,
            partition: PartitionId(1),
            action: id.action(1, i),
        })
        .collect();
    let r = Reservation {
        id,
        digest,
        attempt: 1,
        participants,
        groups: vec![gid(A), gid(B)],
    };
    let r = record(clients[0].decision(&DecisionRequest::Reserve(r))?).reservation;
    let owner = r.id.authority.unwrap();
    assert_eq!(owner.group, gid(A));
    assert_eq!(owner.term.get(), 1);
    let mut future = r.id;
    future.authority = Some(DecisionAuthority {
        term: owner.term.next()?,
        ..owner
    });
    assert!(
        clients[0]
            .decision(&DecisionRequest::Lookup(future))
            .is_err()
    );
    assert!(clients[1].decision(&DecisionRequest::Lookup(r.id)).is_err());
    for ((client, p), action) in clients.into_iter().zip(&r.participants).zip(&req.items) {
        let reply = client.prepare_transact_item(&PrepareTransactReq {
            decision_id: r.id,
            tx_id: p.action,
            partition_id: p.partition,
            action: action.clone(),
        })?;
        assert!(reply.prepared);
    }
    let decided = record(clients[0].decision(&DecisionRequest::Decide {
        reservation: r.clone(),
        revision: 1,
        outcome,
        votes: if outcome == Outcome::Commit {
            r.participants.clone()
        } else {
            vec![]
        },
    })?);
    assert_eq!(decided.decision, Some(outcome));
    assert!(decided.acknowledged.is_empty());
    Ok(r)
}

fn verify(node: &AgentNode, table_id: TableId) -> Result<()> {
    let runtime = node.table_router().unwrap().engine_for_table(table_id)?;
    for (label, expected) in [
        ("commit", Some(AttributeValue::N("1".into()))),
        ("abort", None),
        ("pooled", Some(AttributeValue::N("1".into()))),
    ] {
        let row = runtime.engine().get_item(&GetItemReq {
            table_id,
            key: key(label),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })?;
        assert_eq!(row.item.map(|item| item["n"].clone()), expected);
    }
    assert_eq!(
        runtime
            .engine()
            .poll_cdc(&PollCdcReq {
                table_id,
                partition_id: PartitionId(1),
                after_sequence: 0,
                limit: 4
            })?
            .high_watermark,
        2
    );
    assert_zero_residual_storage(
        node,
        &[
            &table::keys::global_meta_key(b"2pc/")?,
            &table::keys::global_meta_key(b"2pc_lock/")?,
        ],
    )
}

#[test]
fn table_decision_survives_two_group_promotion() -> Result<()> {
    let mut a = K4ReplicatedAgentPair::start("decision-owner", A)?;
    let mut b = K4ReplicatedAgentPair::start("decision-peer", B)?;
    let tables = [
        streamed_tables(a.primary())?[0],
        streamed_tables(b.primary())?[1],
    ];
    assert!(tables[0] < tables[1]);
    let (commit, abort) = {
        let ca = connect(a.primary(), b.primary(), B)?;
        let cb = connect(b.primary(), a.primary(), A)?;
        pooled_write(a.primary(), b.primary(), tables, 1)?;
        (
            interrupt([&ca, &cb], tables, "commit", Outcome::Commit)?,
            interrupt([&ca, &cb], tables, "abort", Outcome::Abort)?,
        )
    };
    a.restart(true)?;
    b.restart(true)?;
    {
        let ca = connect(a.primary(), b.primary(), B)?;
        let cb = connect(b.primary(), a.primary(), A)?;
        pooled_write(a.primary(), b.primary(), tables, 2)?;
        // A redelivers the abort to B. B independently recovers the commit.
        assert_ne!(abort.id.bucket(), commit.id.bucket());
        a.primary()
            .table_router()
            .unwrap()
            .recover_decisions(&mut DecisionCursor {
                bucket: abort.id.bucket(),
                after: None,
            })?;
        assert!(record(ca.decision(&DecisionRequest::Lookup(abort.id))?).settled());
        let engine = b
            .primary()
            .table_router()
            .unwrap()
            .engine_for_table(tables[1])?
            .engine()
            .clone()
            .with_clock(Arc::new(|| u64::MAX - 1_000_000));
        engine.sweep_expired_2pc_state_once(16)?;
        for r in [&commit, &abort] {
            let saved = record(ca.decision(&DecisionRequest::Lookup(r.id))?);
            assert!(saved.acknowledged.contains(&r.participants[1]));
            let mut cursor = DecisionCursor {
                bucket: r.id.bucket(),
                after: None,
            };
            a.primary()
                .table_router()
                .unwrap()
                .recover_decisions(&mut cursor)?;
            assert!(record(ca.decision(&DecisionRequest::Lookup(r.id))?).settled());
        }
        for (i, client) in [&ca, &cb].into_iter().enumerate() {
            let c = commit.participants[i];
            client.commit_transact(&CommitTransactReq {
                decision_id: commit.id,
                table_id: c.table,
                tx_id: c.action,
                partition_id: c.partition,
            })?;
            let p = abort.participants[i];
            client.abort_transact(&AbortTransactReq {
                decision_id: abort.id,
                table_id: p.table,
                tx_id: p.action,
                partition_id: p.partition,
            })?;
        }
    }
    a.restart(true)?;
    b.restart(true)?;
    let ca = connect(a.primary(), b.primary(), B)?;
    for r in [&commit, &abort] {
        let saved = record(ca.decision(&DecisionRequest::Lookup(r.id))?);
        assert_eq!(saved.reservation, *r);
        assert_eq!(saved.acknowledged, r.participants);
    }
    for (pair, id) in [&a, &b].into_iter().zip(tables) {
        verify(pair.primary(), id)?;
        verify(pair.follower(), id)?;
    }
    a.shutdown()?;
    b.shutdown()
}

#[test]
fn table_decision_replays_after_staggered_gc_and_lower_group_join() -> Result<()> {
    let mut a = K4ReplicatedAgentPair::start("early", A)?;
    let mut b = K4ReplicatedAgentPair::start("late", B)?;
    let tables = [
        streamed_tables(a.primary())?[0],
        streamed_tables(b.primary())?[1],
    ];
    let ca = connect(a.primary(), b.primary(), B)?;
    let cb = connect(b.primary(), a.primary(), A)?;
    let initial = [(A, a.primary()), (B, b.primary())];
    let refreshed = pool()?;
    let stale = pool()?;
    for p in [&refreshed, &stale] {
        publish(p, &initial, 1, 1)?;
    }
    let label = "staggered";
    let r = interrupt([&ca, &cb], tables, label, Outcome::Commit)?;
    let deliver = |client: &TableClient, participant: Participant| -> Result<DecisionRecord> {
        client.commit_transact(&CommitTransactReq {
            decision_id: r.id,
            table_id: participant.table,
            tx_id: participant.action,
            partition_id: participant.partition,
        })?;
        Ok(record(ca.decision(&DecisionRequest::Ack {
            reservation: r.clone(),
            outcome: Outcome::Commit,
            participant,
        })?))
    };
    let first = deliver(&ca, r.participants[0])?;
    assert_eq!(first.acknowledged, vec![r.participants[0]]);
    let early = a
        .primary()
        .table_router()
        .unwrap()
        .engine_for_table(tables[0])?;
    let gc = early
        .engine()
        .clone()
        .with_clock(Arc::new(|| u64::MAX - 1_000_000));
    assert_eq!(gc.sweep_expired_2pc_state_once(16)?, 1);
    assert_zero_residual_storage(a.primary(), &[&table::keys::global_meta_key(b"2pc_done/")?])?;
    let settled = deliver(&cb, r.participants[1])?;
    assert!(settled.settled());

    let c = K4ReplicatedAgentPair::start("lower", C)?;
    let expanded = [(C, c.primary()), initial[0], initial[1]];
    let fresh = pool()?;
    publish(&refreshed, &expanded, 2, 1)?;
    publish(&fresh, &expanded, 2, 1)?;
    for p in [&refreshed, &fresh, &stale] {
        let client = client_for(p, a.primary(), b.primary(), tables)?;
        client.transact_write(&increments(tables, label))?;
        assert_eq!(
            record(client.decision(&DecisionRequest::Lookup(DecisionId::table(
                r.id.transaction
            )))?),
            settled
        );
    }
    // Losing the home must fence an unbound lookup, even with B and C healthy.
    publish(&refreshed, &[expanded[0], expanded[2]], 3, 1)?;
    let client = refreshed.pooled_table();
    assert!(matches!(
        client.decision(&DecisionRequest::Lookup(DecisionId::table(
            r.id.transaction
        ))),
        Err(model::Error::OutcomeUnknown(_))
    ));
    let name = TableName::parse(platform_specs::TX_DECISIONS_TABLE)?;
    for pair in [&b, &c] {
        assert!(matches!(
            pair.primary()
                .table_router()
                .unwrap()
                .get_table_schema_by_name(&name),
            Err(model::Error::NotFound)
        ));
    }
    drop(gc);
    drop(early);
    // Reopen the replicated state on both sides before reading the followers.
    a.restart(true)?;
    b.restart(true)?;
    let promoted = connect(a.primary(), b.primary(), B)?;
    assert_eq!(
        record(promoted.decision(&DecisionRequest::Lookup(r.id))?),
        settled
    );
    for (pair, table_id) in [&a, &b].into_iter().zip(tables) {
        for node in [pair.primary(), pair.follower()] {
            let runtime = node.table_router().unwrap().engine_for_table(table_id)?;
            let row = runtime.engine().get_item(&GetItemReq {
                table_id,
                key: key(label),
                consistent_read: false,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?;
            assert_eq!(
                row.item.map(|item| item["n"].clone()),
                Some(AttributeValue::N("1".into())),
                "{}",
                node.node_id()
            );
            assert_zero_residual_storage(
                node,
                &[
                    &table::keys::global_meta_key(b"2pc/")?,
                    &table::keys::global_meta_key(b"2pc_lock/")?,
                ],
            )?;
        }
    }
    c.shutdown()?;
    b.shutdown()?;
    a.shutdown()
}
