use super::*;
use crate::catalog::stack_branch::tests::K4Fixture;
use contracts::stack_rpc::{Operation, decode, encode};
use flate2::{Compression, write::GzEncoder};
use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
use stack::{engine::*, registry::Key, spec::MAX_SPEC_BYTES};
use stack_client::StackRegistryClient;
use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, MultiplexServices, ServerConfig, ServerHandle,
    ext_rpc::stack::Extension, start_multiplex_tls,
};

#[derive(Default)]
pub(super) struct Probe {
    now: AtomicU64,
    calls: parking_lot::Mutex<Vec<usize>>,
    stop: AtomicU64,
}
impl Clock for Probe {
    fn now_ms(&self) -> u64 {
        model::time::now_ms() + self.now.load(Ordering::Relaxed)
    }
}
struct Agent(Service, Arc<Probe>);
impl Handler for Agent {
    type Api = Registry;
    fn handle(&self, r: Call<Registry>) -> Reply<Registry> {
        if let Operation::Journal { entries, .. } = &r.op {
            let mut calls = self.1.calls.lock();
            if calls.len() as u64 == self.1.stop.load(Ordering::Relaxed) {
                return Err(storage("interrupted"));
            }
            calls.push(entries.len());
        }
        let id = self.0.table_id()?;
        let table = self.0.router.engine_for_table(id).map_err(storage)?;
        Db {
            table: table.as_ref(),
            id,
            t: &r.target,
        }
        .execute(r.op, self.1.as_ref())
    }
}

pub(super) fn serve(f: &K4Fixture) -> (ServerHandle, AgentPool, Arc<Probe>) {
    let (ca_cert, ca) = CaAuthority::generate("registry-test", model::time::now_secs()).unwrap();
    let issue = |serial, role| {
        let kp = generate_keypair_and_pop(|_| b"registry".to_vec()).unwrap();
        let signed = ca
            .sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id: "registry",
                dns_names: &["localhost".into()],
                ip_addrs: &[Ipv4Addr::LOCALHOST.into()],
                pubkey_sec1: &kp.pubkey_sec1,
                now_unix_secs: model::time::now_secs(),
                ttl_secs: 3600,
            })
            .unwrap();
        (signed.cert_pem, kp.key_pem)
    };
    let (cert, key) = issue(1, PeerRole::Agent);
    let p = Arc::new(Probe::default());
    p.stop.store(u64::MAX, Ordering::Relaxed);
    let ext = Extension(Arc::new(Agent(Service::new(f.tables()), p.clone())));
    let services = MultiplexServices::builder()
        .with_extension(&ext)
        .unwrap()
        .build();
    let config = ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let ca = ca_cert.cert_pem.as_bytes();
    let server =
        start_multiplex_tls(config, services, cert.as_bytes(), key.as_bytes(), ca).unwrap();
    let (cert, key) = issue(2, PeerRole::CliAdmin);
    let config = AgentPoolConfig::mtls(ca, cert.as_bytes(), key.as_bytes()).unwrap();
    let pool = AgentPool::direct(AgentEndpoint::direct(server.address()), config).unwrap();
    (server, pool, p)
}
pub(super) fn gzip(n: usize) -> Vec<u8> {
    let mut gz = GzEncoder::new(vec![], Compression::fast());
    let mut data = vec![b'x'; n];
    for (i, chunk) in data[..n / 2].as_chunks_mut::<8>().0.iter_mut().enumerate() {
        chunk.copy_from_slice(&model::hash::splitmix64(i as u64).to_le_bytes())
    }
    gz.write_all(&data).unwrap();
    gz.finish().unwrap()
}
fn target(s: &str) -> StackTarget {
    StackTarget::new("acme", s, "main")
}
const TTL: Duration = Duration::from_secs(120);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lease_and_spec() {
    let mut f = K4Fixture::open_new(1000);
    let gz = gzip(MAX_SPEC_BYTES);
    let t = target("shop");
    let (server, pool, p) = serve(&f);
    let s = StackRegistryClient::new(pool.clone(), gz.clone());
    let l = s
        .acquire_lease(&t, "first", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    assert!(matches!(
        s.acquire_lease(&t, "second", LeaseIntent::Apply, TTL).await,
        Err(StateError::StackBusy { .. })
    ));
    p.now.store(120001, Ordering::Relaxed);
    let next = s
        .acquire_lease(&t, "second", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    assert!(matches!(
        s.journal(
            &t,
            &l,
            JournalEntry::Removed {
                addr: ResourceAddr::new(ResourceKind::Table, "orders")
            }
        )
        .await,
        Err(StateError::LeaseLost { .. })
    ));
    let l = s.renew_lease(&t, &next, TTL).await.unwrap();
    let d = Digest::from("digest");
    let big = StackRegistryClient::new(pool.clone(), gzip(MAX_SPEC_BYTES + 1));
    assert_eq!(
        big.commit(&t, &l, 1, &d).await,
        Err(StateError::SpecTooLarge {
            bytes: MAX_SPEC_BYTES + 1,
            limit: MAX_SPEC_BYTES
        })
    );
    let frame =
        StackRegistryClient::new(pool, vec![0; transport::ext_rpc::stack::REQUEST_LIMIT + 1]);
    assert!(matches!(
        frame.commit(&t, &l, 1, &d).await,
        Err(StateError::SpecTooLarge { .. })
    ));
    s.commit(&t, &l, 1, &d).await.unwrap();
    s.release_lease(&t, &l).await.unwrap();
    assert_eq!(s.list("acme", "sh".into(), None).await.unwrap().0.len(), 1);
    drop((s, big, frame));
    server.shutdown().unwrap();
    f.reopen_clean();
    let (server, pool, _) = serve(&f);
    let s = StackRegistryClient::new(pool, gzip(100));
    let (summary, r, read) = s.get(&t).await.unwrap();
    assert_eq!(summary.manager.as_deref(), Some("cli"));
    assert_eq!(r.generation, 1);
    assert_eq!(read, gz);
    let other = s
        .clone()
        .managed("operator:uid/ns/name".into(), false, false);
    assert!(matches!(
        other
            .acquire_lease(&t, "changed", LeaseIntent::Apply, TTL)
            .await,
        Err(StateError::ManagedElsewhere { .. })
    ));
    let s = s.managed("operator:uid/ns/name".into(), true, false);
    let graph = ResourceGraph::with_spec_digest(vec![], d.clone()).unwrap();
    let drivers = DriverRegistry::new();
    let opts = ApplyOptions::default();
    for _ in 0..2 {
        let report = apply(&t, &graph, &s, &drivers, &opts).await.unwrap();
        assert_eq!(report.generation, 1);
        assert!(report.applied.is_empty());
        assert_eq!(s.get(&t).await.unwrap().0.state, Status::Idle);
    }
    assert!(matches!(
        s.finalize_unchanged(&t, &l, 1, &d).await,
        Err(StateError::LeaseLost { .. })
    ));
    drop((s, other));
    server.shutdown().unwrap();
    f.reopen_clean();
    let (server, pool, _) = serve(&f);
    let s = StackRegistryClient::new(pool, gzip(100)).managed(
        "operator:uid/ns/name".into(),
        false,
        false,
    );
    let (summary, _, read) = s.get(&t).await.unwrap();
    assert_eq!(summary.manager.as_deref(), Some("operator:uid/ns/name"));
    assert_eq!(summary.generation, 1);
    assert_eq!(summary.state, Status::Idle);
    assert_eq!(read, gz);
    let stale = ApplyOptions {
        expected_plan_digest: Some("stale".into()),
        ..opts
    };
    assert!(apply(&t, &graph, &s, &drivers, &stale).await.is_err());
    assert_eq!(s.get(&t).await.unwrap().0.state, Status::Failed);
    let l = s
        .acquire_lease(&t, "changed", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    s.commit(&t, &l, 2, &d).await.unwrap();
    s.release_lease(&t, &l).await.unwrap();
    s.delete(&t).await.unwrap();
    assert_eq!(s.load(&t).await.unwrap(), DeploymentRecord::default());
    drop(s);
    server.shutdown().unwrap();
}

use stack_client::conformance::{addr, lifecycle, publish, replace};

fn assert_owners(f: &K4Fixture, t: &StackTarget, r: &DeploymentRecord) {
    let svc = Service::new(f.tables());
    let id = svc.table_id().unwrap();
    let table = svc.router.engine_for_table(id).unwrap();
    let db = Db {
        table: table.as_ref(),
        id,
        t,
    };
    let mut expected = BTreeMap::new();
    for (a, i) in r
        .inventory()
        .iter()
        .chain(r.retiring().values().map(|x| (&x.addr, &x.old)))
    {
        let key = Key::Owner(a.kind, i.id.clone()).sk(t);
        assert!(expected.insert(key, a.clone()).is_none());
    }
    let mut cursor = None;
    loop {
        let (rows, next) = db.page("own/", cursor.as_deref(), 32).unwrap();
        for row in rows {
            let owner: serde_json::Value = unpack(payload(&row).unwrap()).unwrap();
            assert_eq!(owner["stack"], t.stack);
            assert_eq!(owner["target"], t.target);
            assert_eq!(
                owner["addr"],
                serde_json::to_value(expected.remove(sk(&row).unwrap()).unwrap()).unwrap()
            );
        }
        cursor = next;
        if cursor.is_none() {
            break;
        }
    }
    assert!(expected.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn packing_and_interrupted_prefixes() {
    let f = K4Fixture::open_new(1000);
    let (server, pool, p) = serve(&f);
    let s = StackRegistryClient::new(pool, gzip(128));
    for (n, widths) in [
        (24, vec![24]),
        (25, vec![24, 1]),
        (48, vec![24, 24]),
        (49, vec![24, 24, 1]),
    ] {
        let t = StackTarget::new(format!("acct-{n}"), "shop", "main");
        let l = s
            .acquire_lease(&t, "a", LeaseIntent::Apply, TTL)
            .await
            .unwrap();
        let initial = (0..n)
            .map(|i| publish(i, format!("old{i}")))
            .collect::<Vec<_>>();
        let mut expected = DeploymentRecord::default();
        for e in &initial {
            expected.apply_journal(e.clone()).unwrap()
        }
        s.journal_many(&t, &l, initial).await.unwrap();
        let entries = (0..n).map(replace).collect::<Vec<_>>();
        let mut start = 0;
        p.calls.lock().clear();
        for (i, width) in widths.iter().enumerate() {
            p.stop.store((i + 1) as u64, Ordering::Relaxed);
            let result = s
                .journal_many(&t, &l, entries[start..].iter().cloned())
                .await;
            assert_eq!(result.is_ok(), i + 1 == widths.len(), "{result:?}");
            for e in &entries[start..start + width] {
                expected.apply_journal(e.clone()).unwrap()
            }
            start += width;
            assert_eq!(expected, s.load(&t).await.unwrap());
            assert_owners(&f, &t, &expected);
        }
        assert_eq!(*p.calls.lock(), widths);
        p.stop.store(u64::MAX, Ordering::Relaxed);
    }
    let t = target("missing-retirements");
    let l = s
        .acquire_lease(&t, "a", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    p.calls.lock().clear();
    s.journal_many(
        &t,
        &l,
        (0..200).map(|i| JournalEntry::Retired {
            addr: addr(0),
            id: format!("missing-{i}").into(),
        }),
    )
    .await
    .unwrap();
    assert_eq!(*p.calls.lock(), [99, 99, 2]);
    stack_client::conformance::packing(&s, || std::mem::take(&mut *p.calls.lock()))
        .await
        .unwrap();
    lifecycle(&s).await.unwrap();
    drop(s);
    server.shutdown().unwrap();
}

#[test]
fn codes_and_lowering() {
    let errors = [
        StateError::StackBusy {
            holder: "h".into(),
            expires_at_ms: 1,
        },
        StateError::LeaseLost { holder: "h".into() },
        StateError::GenerationConflict {
            expected: 1,
            actual: 2,
        },
        StateError::PendingNotEmpty(3),
        StateError::Storage("e".into()),
        StateError::PhysicalOwnershipConflict {
            addr: addr(0),
            other: addr(1),
            id: "i".into(),
        },
        StateError::NotEmpty,
        StateError::OwnedByOther {
            stack: "s".into(),
            target: "main".into(),
        },
        StateError::ManagedElsewhere {
            manager: "cli".into(),
        },
        StateError::SpecTooLarge { bytes: 5, limit: 4 },
    ];
    for error in errors {
        assert_eq!(
            decode::<StateError>(&encode(&error).unwrap()).unwrap(),
            error
        );
    }
    use stack::{
        lower::{MainTarget, lower},
        spec::{parse_toml, validate},
    };
    let shop = include_str!("../../../../../crates/stack/tests/fixtures/shop.toml");
    let resolver = MainTarget {
        region: "us-east-1",
        account: "acme",
    };
    let spec = validate(&parse_toml(shop).unwrap()).unwrap();
    let g = lower(&spec, &resolver).unwrap();
    assert_eq!(g.len(), 5);
    assert_eq!(
        g.spec_digest(),
        lower(&spec, &resolver).unwrap().spec_digest()
    );
    let node = |k, n| g.node(&ResourceAddr::new(k, n)).unwrap();
    assert_eq!(
        node(ResourceKind::AutoIndex, "assets").deps,
        vec![ResourceAddr::new(ResourceKind::Bucket, "assets")]
    );
    assert_eq!(
        node(ResourceKind::Trigger, "on-order").deps,
        vec![
            ResourceAddr::new(ResourceKind::Table, "orders"),
            ResourceAddr::new(ResourceKind::Function, "ingest")
        ]
    );
    let extra = format!(
        "{shop}\n[iam.policies.read]\nStatement = [{{ Effect='Allow', Action='s3:*', Resource='ref:bucket.assets/*' }}]\n"
    );
    let g = lower(&validate(&parse_toml(&extra).unwrap()).unwrap(), &resolver).unwrap();
    assert_eq!(
        g.node(&ResourceAddr::new(ResourceKind::IamPolicy, "read"))
            .unwrap()
            .desired["Statement"][0]["Resource"],
        "arn:gamja:s3:::assets/*"
    );
}

thread_local! {
    pub(super) static PAGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static LOSE_REPLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn transaction_reply() -> model::Result<()> {
    if LOSE_REPLY.take() {
        Err(model::Error::Backend("lost transaction reply".into()))
    } else {
        Ok(())
    }
}

fn invoke(s: &Service, t: &StackTarget, op: Operation<JournalEntry>) -> Reply<Registry> {
    s.handle(Call::<Registry> {
        target: t.clone(),
        op,
    })
}

fn acquire(s: &Service, t: &StackTarget, destroy: bool) -> Lease {
    let Response::Lease(l) = invoke(
        s,
        t,
        Operation::AcquireLease {
            intent: contracts::stack_rpc::LeaseIntent::Apply,
            holder: "first".into(),
            manager: "cli".into(),
            takeover: false,
            ttl_ms: 120000,
            destroy,
        },
    )
    .unwrap() else {
        panic!("expected lease")
    };
    l
}

#[derive(PartialEq)]
pub(super) enum Stage {
    Publication,
    Claims,
    Write,
}

struct Pause {
    stage: Stage,
    reached: std::sync::mpsc::Sender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}

thread_local! {
    static PAUSE: std::cell::Cell<Option<Pause>> = const { std::cell::Cell::new(None) };
}

pub(super) fn pause(stage: Stage) {
    if let Some(gate) = PAUSE.take() {
        if gate.stage == stage {
            gate.reached.send(()).unwrap();
            gate.resume.recv().unwrap();
        } else {
            PAUSE.set(Some(gate));
        }
    }
}

#[test]
fn operator_fences_kv_publication_and_receipt_across_restart_and_promotion() -> model::Result<()> {
    use crate::replicated_pair::K4ReplicatedAgentPair;
    use contracts::{
        stack_rpc::mutation::{
            self as wire, DIRECTORY_CONTROL, DIRECTORY_READY, DIRECTORY_REVISION, EpochGuards,
            WORKLOAD_CONTROL,
        },
        table::{
            AttributeValue::S, PlatformTableClient, PutItemReq, ReturnValues, platform_specs::*,
        },
    };
    use stack::publication::{Caller, Descriptor, Intent, Mutation, Scope};
    let mut pair = K4ReplicatedAgentPair::start("operator-receipt", 85)?;
    let router = pair.primary().table_router().unwrap();
    let tables = PlatformTableClient::from_unified(router.clone());
    tables.ensure_tables(&[
        auth_policies_spec(),
        auth_resource_policies_spec(),
        auth_sessions_spec(),
        shield_quarantine_spec(),
    ])?;
    let directory = tables.ensure_table(&idp_directory_spec())?;
    let issuer = tables.ensure_table(&idp_oidc_spec())?;
    let clusters = tables.ensure_table(&kvstore_clusters_spec())?;
    let t = target("operator");
    let mut lease = acquire(&Service::new(router.clone()), &t, false);
    let body = br#"{"cluster_id":"orders","tls_enabled":true}"#;
    let context = wire::MutationContext {
        target: t.clone(),
        lease: lease.clone(),
        kind: wire::Kind::KvCluster,
        logical: "orders".into(),
        name: "orders".into(),
        action: wire::Action::Create,
        expected_revision: None,
        operation_id: "b".repeat(64),
        dependencies: Default::default(),
        payload: model::ChunkId::from_bytes(body).0,
    };
    let binding = canonical_json_digest(&("east", &t, &context.logical)).unwrap();
    let (id, action) = kvstore::control::ClusterPublication {
        table: router.as_ref(),
        table_id: clusters,
        context: &context,
        scope: binding.as_str(),
    }
    .plan(body)?;
    let recover = |table: &dyn TablePort| {
        kvstore::control::ClusterPublication {
            table,
            table_id: clusters,
            context: &context,
            scope: binding.as_str(),
        }
        .recover(&id)
    };
    let descriptor = Descriptor {
        intent: Intent {
            target: t.clone(),
            address: ResourceAddr::new(ResourceKind::KvCluster, "orders"),
            name: "orders".into(),
            mutation: Mutation::Create,
            operation_id: Digest(context.operation_id.clone()),
            digest: Digest(model::hex::encode(&context.intent_digest()?)),
        },
        region: "east".into(),
        incarnation: PhysicalId(id.clone()),
        owner_digest: context.payload,
    };
    let owner = publication::TableParticipant(Some(vec![action]));
    let write = |table_id, pk: &str, sk: &str, attr: &str, value: &str| PutItemReq {
        table_id,
        item: [
            ("pk".into(), S(pk.into())),
            ("sk".into(), S(sk.into())),
            (attr.into(), S(value.into())),
        ]
        .into(),
        condition: None,
        return_values: ReturnValues::None,
    };
    let payload = r#"{"id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","pending":false}"#;
    router.put_item(&write(
        issuer,
        WORKLOAD_CONTROL,
        WORKLOAD_CONTROL,
        "payload",
        payload,
    ))?;
    router.put_item(&write(
        directory,
        DIRECTORY_CONTROL,
        DIRECTORY_READY,
        "v",
        "1",
    ))?;
    let revision = |ch: &str| {
        write(
            directory,
            DIRECTORY_CONTROL,
            DIRECTORY_REVISION,
            "payload",
            &ch.repeat(32),
        )
    };
    let scope = |ch: &str| Scope {
        principal: Caller::Gateway {
            account: "acme",
            arn: "arn:gamja:iam::acme:role/operator",
            userid: "operator",
        },
        region: "east",
        guards: EpochGuards::new(None, None, None, None, u64::MAX)
            .unwrap()
            .with_operator(payload.into(), ch.repeat(32))
            .unwrap(),
    };
    use contracts::stack_rpc::publication::{Publication, SigningSession};
    let session = SigningSession::verified("operator-key")?;
    let public = |l: &Lease, destroy| -> model::Result<_> {
        let mut c = context.clone();
        c.lease = l.clone();
        c.lease.token = Publication {
            session,
            account: "acme",
            arn: "arn:gamja:iam::acme:role/operator",
            userid: "operator",
            region: "east",
            target: &t,
            destroy,
        }
        .issue(l, "sealed")?;
        Ok(c)
    };
    let first = public(&lease, false)?;
    router.put_item(&revision("a"))?;
    let stale = scope("a");
    router.put_item(&revision("b"))?;
    drop(tables);
    drop(router);
    pair.restart(false)?;
    {
        let router = pair.primary().table_router().unwrap();
        let svc = Publications::new(router.clone());
        assert!(svc.publish(&stale, &lease, &descriptor, &owner).is_err());
        assert!(recover(router.as_ref()).is_err());
        let admitted = scope("b");
        assert_eq!(svc.lookup(&admitted, &descriptor.intent).unwrap(), None);
        let mut expired = lease.clone();
        expired.expires_at_ms = model::time::now_ms();
        for invalid in [&context, &public(&expired, false)?] {
            assert!(
                svc.admit(&admitted, session, invalid, &descriptor.intent)
                    .is_err()
            );
        }
        let (verified, prior) = svc.admit(&admitted, session, &first, &descriptor.intent)?;
        assert!(prior.is_none());
        // Replace the incarnation after the proof and all participant actions
        // have been checked, immediately before reserving the header CAS.
        std::thread::scope(|threads| {
            let (reached, ready) = std::sync::mpsc::channel();
            let (resume, wait) = std::sync::mpsc::channel();
            let publish = || svc.publish(&admitted, &verified, &descriptor, &owner);
            let call = threads.spawn(move || {
                PAUSE.set(Some(Pause {
                    stage: Stage::Publication,
                    reached,
                    resume: wait,
                }));
                publish()
            });
            ready.recv().unwrap();
            let registry = Service::new(router.clone());
            invoke(
                &registry,
                &t,
                Operation::ReleaseLease {
                    lease: lease.clone(),
                },
            )
            .unwrap();
            lease = acquire(&registry, &t, false);
            resume.send(()).unwrap();
            assert!(call.join().unwrap().is_err());
        });
        assert!(recover(router.as_ref()).is_err());
        assert!(svc.lookup(&admitted, &descriptor.intent).unwrap().is_none());
        assert!(
            svc.admit(&admitted, session, &first, &descriptor.intent)
                .is_err()
        );
        let (lease, _) = svc.admit(
            &admitted,
            session,
            &public(&lease, false)?,
            &descriptor.intent,
        )?;
        assert_eq!(
            svc.publish(&admitted, &lease, &descriptor, &owner).unwrap(),
            descriptor.incarnation
        );
        assert_eq!(recover(router.as_ref())?, 1);
        router.put_item(&revision("c"))?;
    }
    pair.restart(true)?;
    {
        let router = pair.primary().table_router().unwrap();
        let svc = Publications::new(router.clone());
        let revoked = scope("b");
        assert!(svc.lookup(&revoked, &descriptor.intent).is_err());
        assert!(svc.replay(&revoked, &lease, &descriptor.intent).is_err());
        assert!(svc.publish(&revoked, &lease, &descriptor, &owner).is_err());
        let fresh = scope("c");
        let active = public(&lease, false)?;
        for invalid in [&first, &context] {
            assert!(
                svc.admit(&fresh, session, invalid, &descriptor.intent)
                    .is_err()
            );
        }
        assert!(
            svc.admit(
                &fresh,
                SigningSession::verified("new-key")?,
                &active,
                &descriptor.intent
            )
            .is_err()
        );
        assert!(
            svc.admit(&revoked, session, &active, &descriptor.intent)
                .is_err()
        );
        let (_, receipt) = svc.admit(&fresh, session, &active, &descriptor.intent)?;
        assert_eq!(receipt.unwrap().incarnation, descriptor.incarnation);
        assert_eq!(
            svc.lookup(&fresh, &descriptor.intent).unwrap(),
            Some(descriptor.incarnation.clone())
        );
        assert_eq!(
            svc.publish(&fresh, &lease, &descriptor, &owner).unwrap(),
            descriptor.incarnation
        );
        assert_eq!(recover(router.as_ref())?, 1);
        let registry = Service::new(router.clone());
        invoke(&registry, &t, Operation::ReleaseLease { lease }).unwrap();
        let Response::Lease(reader) = invoke(
            &registry,
            &t,
            Operation::AcquireLease {
                intent: LeaseIntent::Observe,
                holder: "reader".into(),
                manager: "cli".into(),
                takeover: false,
                ttl_ms: 120000,
                destroy: true,
            },
        )
        .unwrap() else {
            panic!("expected observation lease")
        };
        let mut read = public(&reader, true)?;
        read.action = wire::Action::Recover;
        svc.admit(&fresh, session, &read, &descriptor.intent)?;
        read.lease = public(&reader, false)?.lease;
        assert!(
            svc.admit(&fresh, session, &read, &descriptor.intent)
                .is_err()
        );
    }
    pair.shutdown()
}

#[test]
fn header_round_trips_and_rejects_omitted_or_null_required_fields() {
    let header = Header {
        deployment: "dep-1".into(),
        etag: "etag-1".into(),
        revision: "rev-1".into(),
        destroy: true,
        ..Header::default()
    };
    let raw = pack(&header).unwrap();
    let decoded: Header = unpack(&raw).unwrap();
    assert_eq!(decoded.deployment, "dep-1");
    assert_eq!(decoded.etag, "etag-1");
    assert_eq!(decoded.revision, "rev-1");
    assert!(decoded.destroy);

    let json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    for field in ["deployment", "revision", "destroy"] {
        let mut omitted = json.clone();
        omitted.as_object_mut().unwrap().remove(field);
        assert!(
            unpack::<Header>(&serde_json::to_vec(&omitted).unwrap()).is_err(),
            "omitted {field} must fail decode"
        );

        let mut null_val = json.clone();
        null_val[field] = serde_json::Value::Null;
        assert!(
            unpack::<Header>(&serde_json::to_vec(&null_val).unwrap()).is_err(),
            "explicit null {field} must fail decode"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stack_branch_binding_blocks_commit_enforces_exclusivity_and_gates_delete() {
    use contracts::{
        branch::AsOfPoint,
        branch_stack::{MemberService, MemberSpec},
    };
    use stack::engine::StackBranchBinding;

    let f = K4Fixture::open_new(1000);
    let (server, pool, _) = serve(&f);
    let state = stack_client::StackRegistryClient::new(pool, gzip(32));
    let target_a = StackTarget::new("acme", "shop", "branch/pr-1");
    let target_b = StackTarget::new("acme", "other", "branch/pr-1");
    let creation_token = "creation-token-1".to_owned();
    let as_of = AsOfPoint::Latest;
    let members = vec![
        MemberSpec::new(MemberService::S3, "assets"),
        MemberSpec::new(MemberService::Table, "orders"),
    ];

    let lease_a = state
        .acquire_lease(&target_a, "cli", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    state
        .journal(
            &target_a,
            &lease_a,
            JournalEntry::StackBranchPendingCreate {
                name: "shop--pr-1".into(),
                creation_token: creation_token.clone(),
                as_of,
                members: members.clone(),
            },
        )
        .await
        .unwrap();

    // Unconfirmed create intent counts as a blocker and prevents commit.
    let loaded = state.load(&target_a).await.unwrap();
    assert_eq!(
        loaded.stack_branch(),
        Some(&StackBranchBinding::PendingCreate {
            name: "shop--pr-1".into(),
            creation_token,
            as_of,
            members,
        })
    );
    assert!(matches!(
        state
            .commit(&target_a, &lease_a, 1, &"digest".into())
            .await
            .unwrap_err(),
        StateError::PendingNotEmpty(1)
    ));

    // Confirming ownership clears the blocker, persists stack_id, and claims global exclusivity.
    let stack_id = "01JSTACKBRANCH000000000001".to_owned();
    state
        .journal(
            &target_a,
            &lease_a,
            JournalEntry::StackBranchOwned {
                name: "shop--pr-1".into(),
                stack_id: stack_id.clone(),
            },
        )
        .await
        .unwrap();
    state
        .commit(&target_a, &lease_a, 1, &"digest".into())
        .await
        .unwrap();
    state.release_lease(&target_a, &lease_a).await.unwrap();
    assert_eq!(
        state.load(&target_a).await.unwrap().stack_branch(),
        Some(&StackBranchBinding::Owned {
            name: "shop--pr-1".into(),
            stack_id: stack_id.clone(),
        })
    );

    // Another deployment cannot claim the same stack_id.
    let lease_b = state
        .acquire_lease(&target_b, "cli", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    let err = state
        .journal(
            &target_b,
            &lease_b,
            JournalEntry::StackBranchOwned {
                name: "other--pr-1".into(),
                stack_id: stack_id.clone(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(
        err,
        StateError::OwnedByOther {
            stack: "shop".into(),
            target: "branch/pr-1".into(),
        }
    );
    state.release_lease(&target_b, &lease_b).await.unwrap();

    // DeleteDeployment refuses while stack_branch binding is still present.
    assert_eq!(
        state.delete(&target_a).await.unwrap_err(),
        StateError::NotEmpty
    );

    // Clearing the binding releases exclusivity and permits DeleteDeployment.
    let lease_a2 = state
        .acquire_lease(&target_a, "cli", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    state
        .journal(&target_a, &lease_a2, JournalEntry::StackBranchCleared)
        .await
        .unwrap();
    state.release_lease(&target_a, &lease_a2).await.unwrap();
    state.delete(&target_a).await.unwrap();
    assert!(
        state
            .load(&target_a)
            .await
            .unwrap()
            .stack_branch()
            .is_none()
    );

    drop(state);
    server.shutdown().unwrap();
}
