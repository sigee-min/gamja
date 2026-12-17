use super::*;
use contracts::{
    branch::{DiffImage, DiffKey},
    table::{
        AttributeValue, ConditionExpr, PlatformTableClient, TransactWriteAction, TransactWriteReq,
        kv_branch::*, platform_specs::kvstore_platform_table_specs,
    },
};
use kvstore::{KvEngine, RespValue, SessionState, engine::schema::*};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs,
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, TableServices,
    start_multiplex_tls,
};

fn cmd(engine: &KvEngine, session: &mut SessionState, command: &str) -> RespValue {
    engine.execute(
        session,
        &command
            .split(' ')
            .map(|s| bytes::Bytes::copy_from_slice(s.as_bytes()))
            .collect::<Vec<_>>(),
    )
}

#[test]
fn kv_stack_conditional_resp_transaction() -> Result<()> {
    let fx = K4Fixture::open_new(model::time::now_ms());
    let id = cache(&fx)?;
    let tables = fx.tables();
    let main = KvEngine::new(id, tables.clone(), fx.clock.clone(), None);
    let mut trunk = SessionState::new(1, "root", "cache", false);
    assert_eq!(cmd(&main, &mut trunk, "SET snap before"), RespValue::ok());
    let scope = StackScope {
        name: "trial".into(),
        members: vec![MemberSpec::new(MemberService::Kv, "cache")],
    };
    let cut = fx.clock.now_ms();
    tables.engine_for_table(id)?.record_branch_timestamp(cut)?;
    fork(&fx.stack, scope.clone());
    assert_eq!(cmd(&main, &mut trunk, "SET snap after"), RespValue::ok());
    let historical = fx.stack.create(
        &alice_ctx(),
        CreateStackReq {
            name: "other".into(),
            members: scope.members.clone(),
            as_of: AsOfPoint::TimestampMs(cut),
            creation_token: None,
        },
    )?;
    assert_eq!(historical.as_of_ms, cut);
    let race = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let triggered = race.clone();
    let stacks = fx.stack.clone();
    let recreate = scope.clone();
    let service = Arc::new(
        crash_service(&fx, |_| false).with_fault_hook(Arc::new(move |point| {
            if matches!(point, SagaFaultPoint::KvWriteResolved)
                && triggered.swap(false, Ordering::SeqCst)
            {
                stacks
                    .delete(&alice_ctx(), DeleteStackReq::by_name(&recreate.name))
                    .unwrap();
                fork(&stacks, recreate.clone());
            }
            SagaFaultAction::Continue
        })),
    );
    tables.kv_branches.set(Arc::downgrade(&service)).unwrap();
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
    let srv = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default()
            .with_table(TableServices::new(tables.clone()).with_directory(tables.clone())),
        cert.as_bytes(),
        secret.as_bytes(),
        ca.cert_pem().as_bytes(),
    )?;
    let connect = |serial, role| -> Result<_> {
        let (client, key) = leaf(serial, role, "client")?;
        let pool = AgentPool::direct(
            AgentEndpoint::direct(srv.address()),
            AgentPoolConfig::mtls(ca.cert_pem().as_bytes(), client.as_bytes(), key.as_bytes())?,
        )?;
        Ok(Arc::new(pool.platform_table_client()?))
    };
    let port = connect(2, PeerRole::GatewayKvstore)?;
    let wrong = connect(3, PeerRole::GatewayTable)?;
    let selector = Selector {
        owner: alice_ctx().owner.encode(),
        namespace: "root".into(),
        region: alice_ctx().region,
        stack: "trial".into(),
        cluster: "cache".into(),
    };
    assert!(wrong.bind(&selector).is_err());
    assert!(
        port.bind(&Selector {
            namespace: "foreign".into(),
            ..selector.clone()
        })
        .is_err()
    );
    assert!(
        port.bind(&Selector {
            cluster: "foreign".into(),
            ..selector.clone()
        })
        .is_err()
    );
    let bind = |selector: Selector| -> Result<_> {
        let b = Binding {
            incarnation: port.bind(&selector)?,
            selector,
        };
        let mut session = SessionState::new(2, "root", "cache", false);
        session.branch = Some(b.clone());
        Ok((main.for_branch(port.clone(), b.clone()), session, b))
    };
    let (child, mut session, b) = bind(selector.clone())?;
    let (other, mut sibling, _) = bind(Selector {
        stack: "other".into(),
        ..selector.clone()
    })?;
    assert_eq!(
        cmd(&other, &mut sibling, "GET snap"),
        RespValue::bulk("before")
    );
    assert_eq!(
        cmd(&child, &mut session, "GET snap"),
        RespValue::bulk("before")
    );
    assert_eq!(
        cmd(&child, &mut session, "MSET a one b two"),
        RespValue::ok()
    );
    assert_eq!(cmd(&child, &mut session, "GET b"), RespValue::bulk("two"));
    assert_eq!(cmd(&other, &mut sibling, "GET b"), RespValue::Null);
    assert_eq!(cmd(&main, &mut trunk, "GET a"), RespValue::Null);
    assert_eq!(
        cmd(&child, &mut session, "DEL missing"),
        RespValue::integer(0)
    );
    let foreign = GetItemReq {
        table_id: id,
        key: table_key("d:other:cache:0:61", META_SK),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: Default::default(),
    };
    assert!(port.read(&b, Read::Get(foreign)).is_err());
    let guard = |pk: &str, sk: &str| TransactWriteAction::Delete {
        table_id: id,
        key: table_key(pk, sk),
        condition: Some(ConditionExpr {
            expression: "attribute_exists(pk)".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: Default::default(),
        }),
    };
    let pk = data_pk(&session.keyspace(), b"a").unwrap();
    let index = key_index_key(&session.keyspace(), b"a").unwrap();
    let tx = |last| {
        TransactWriteReq::untokenized(vec![
            guard(&pk, META_SK),
            TransactWriteAction::Delete {
                table_id: id,
                key: index.clone(),
                condition: None,
            },
            last,
        ])
    };
    let failed = tx(TransactWriteAction::ConditionCheck {
        table_id: id,
        key: table_key(data_pk(&session.keyspace(), b"b").unwrap(), META_SK),
        condition: ConditionExpr {
            expression: "attribute_not_exists(pk)".into(),
            expr_attr_names: Default::default(),
            expr_attr_values: Default::default(),
        },
    });
    let rows = |binding: &Binding| -> Result<Vec<_>> {
        let mut result = Vec::new();
        for raw in [b"a", b"b"] {
            let partition = data_pk(&session.keyspace(), raw).unwrap();
            for key in [
                table_key(&partition, META_SK),
                table_key(&partition, WATERMARK_SK),
                key_index_key(&session.keyspace(), raw).unwrap(),
            ] {
                let req = GetItemReq {
                    table_id: id,
                    key,
                    consistent_read: true,
                    projection_expr: None,
                    expr_attr_names: Default::default(),
                };
                let contracts::table::TableRpcResponse::GetItem(row) =
                    port.read(binding, Read::Get(req.clone()))?
                else {
                    panic!("expected KV row");
                };
                result.push((row.item.unwrap(), tables.get_item(&req)?.item));
            }
        }
        Ok(result)
    };
    let original = rows(&b)?;
    assert!(original.iter().all(|(_, main)| main.is_none()));
    assert!(port.transact(&b, &failed).is_err());
    assert!(
        port.transact(&b, &tx(guard("d:root:other:0:62", META_SK)))
            .is_err()
    );
    assert!(
        wrong
            .transact(&b, &tx(guard("d:root:cache:0:62", META_SK)))
            .is_err()
    );
    assert_eq!(rows(&b)?, original);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for detail in [false, true] {
        let diff = fx.stack.diff(
            rt.block_on(
                StackDiffReq {
                    detail,
                    member: 0,
                    cursor: None,
                    limit: None,
                }
                .authorize(alice_ctx(), scope.clone(), &ALLOW),
            )?,
        )?;
        let entries = &diff.page.entries;
        assert_eq!(entries.len(), 2);
        assert_eq!(
            diff.details.as_ref().map(Vec::len),
            detail.then_some(entries.len())
        );
        for raw in [b"a", b"b"] {
            let index = entries
                .iter()
                .position(|e| {
                    e.key
                        == DiffKey::Kv {
                            cluster: "cache".into(),
                            db: 0,
                            key: raw.to_vec(),
                            r#type: "string".into(),
                        }
                })
                .expect("missing KV root");
            assert_eq!(entries[index].service, MemberService::Kv);
            if let Some(images) = &diff.details {
                let DiffImage::Table(root) = &images[index].branch else {
                    panic!("expected KV root image");
                };
                let pk = data_pk(&session.keyspace(), raw).unwrap();
                assert_eq!(root[ATTR_PK], AttributeValue::S(pk));
                assert_eq!(root[ATTR_SK], AttributeValue::S(META_SK.into()));
            }
        }
    }
    fx.stack.merge(
        rt.block_on(
            MergeReq {
                strategy: MergeStrategy::FailOnConflict,
                merge_id: "kv-test".into(),
            }
            .authorize(alice_ctx(), scope.clone(), &ALLOW),
        )?,
    )?;
    assert_eq!(cmd(&main, &mut trunk, "GET a"), RespValue::bulk("one"));
    assert_eq!(cmd(&main, &mut trunk, "GET snap"), RespValue::bulk("after"));
    fx.stack
        .delete(&alice_ctx(), DeleteStackReq::by_name("trial"))?;
    fork(&fx.stack, scope);
    let (racing, mut writer, previous) = bind(selector.clone())?;
    let before_race = rows(&previous)?;
    race.store(true, Ordering::SeqCst);
    assert!(matches!(
        cmd(&racing, &mut writer, "MSET a stale b stale"),
        RespValue::SimpleError(_)
    ));
    assert!(!race.load(Ordering::SeqCst));
    let (replacement, mut current, next) = bind(selector.clone())?;
    assert_eq!(rows(&next)?, before_race);
    assert_ne!(previous.incarnation, next.incarnation);
    assert_eq!(
        cmd(&replacement, &mut current, "GET a"),
        RespValue::bulk("one")
    );
    assert_eq!(
        cmd(&replacement, &mut current, "GET b"),
        RespValue::bulk("two")
    );
    assert_ne!(port.bind(&selector)?, b.incarnation);
    assert!(port.read(&b, Read::Check).is_err());
    assert!(
        port.transact(&b, &tx(guard("d:root:cache:0:62", META_SK)))
            .is_err()
    );
    assert_eq!(cmd(&main, &mut trunk, "GET a"), RespValue::bulk("one"));
    Ok(())
}

fn cache(fx: &K4Fixture) -> Result<TableId> {
    let tables = fx.tables();
    let ids = PlatformTableClient::from_unified(tables.clone())
        .ensure_tables(&kvstore_platform_table_specs())?;
    let id = ids[0];
    kvstore::KvstoreControlStore::new(
        ids[2],
        tables.clone(),
        fx.clock.clone(),
        kvstore::ClusterEndpoint::new("localhost", 6379)?,
    )
    .create_cluster(kvstore::CreateClusterInput {
        namespace: "root".into(),
        cluster_id: "cache".into(),
        engine: None,
        tls_enabled: true,
        tags: Default::default(),
    })?;

    Ok(id)
}

#[test]
fn kv_stack_restart_and_cleanup() -> Result<()> {
    let mut fx = K4Fixture::open_new(model::time::now_ms());
    let id = cache(&fx)?;
    let stack = fork(
        &fx.stack,
        StackScope {
            name: "test".into(),
            members: vec![MemberSpec::new(MemberService::Kv, "cache")],
        },
    );
    let selector = Selector {
        owner: alice_ctx().owner.encode(),
        namespace: "root".into(),
        region: alice_ctx().region,
        stack: stack.name.clone(),
        cluster: "cache".into(),
    };
    let binding = Binding {
        incarnation: fx.stack.bind(&selector)?,
        selector,
    };
    let mut session = SessionState::new(1, "root", "cache", false);
    session.branch = Some(binding.clone());
    let engine = |fx: &K4Fixture| {
        KvEngine::new(id, fx.tables(), fx.clock.clone(), None)
            .for_branch(fx.stack.clone(), binding.clone())
    };
    assert_eq!(
        cmd(&engine(&fx), &mut session, "HSET h field value"),
        RespValue::integer(1)
    );
    fx.reopen_clean();
    assert_eq!(
        cmd(&engine(&fx), &mut session, "HGET h field"),
        RespValue::bulk("value")
    );
    fx.stack
        .delete(&alice_ctx(), DeleteStackReq::by_name(&stack.name))?;
    fx.reopen_clean();
    assert!(fx.stack.read(&binding, Read::Check).is_err());
    assert!(fx.branch_router.list_branches(None)?.is_empty());
    for shard in fx.router.shards().iter() {
        assert!(
            shard
                .branch_store()
                .get_snapshot_anchor(&stack.stack_id)?
                .is_none()
        );
        let snap = shard.raw_store().snapshot()?;
        for prefix in [
            BRANCH_OVERLAY_PREFIX,
            BRANCH_META_PREFIX,
            contracts::branch_cow::pins::PREFIX,
        ] {
            assert!(snap.scan_prefix(prefix, None, 1)?.entries.is_empty());
        }
    }
    Ok(())
}
