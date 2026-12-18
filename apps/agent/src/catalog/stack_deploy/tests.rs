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

use stack_client::conformance::{addr, item, lifecycle, publish, replace};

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

#[test]
fn journal_preflight_bounds_strong_reads_and_fences() {
    let f = K4Fixture::open_new(1000);
    let svc = Service::new(f.tables());
    let t = target("bounded");
    let lease = acquire(&svc, &t, false);
    let id = svc.table_id().unwrap();
    let runtime = svc.router.engine_for_table(id).unwrap();
    let reads = Arc::new(AtomicU64::default());
    let count = reads.clone();
    let table =
        contracts::test_support::HookedTable::new(runtime.clone()).on_get(move |port, req| {
            assert!(req.consistent_read);
            count.fetch_add(1, Ordering::Relaxed);
            port.get_item(req)
        });
    let db = Db {
        table: &table,
        id,
        t: &t,
    };
    let plan = |entries, expected| {
        let mut header = Header {
            blockers: 0,
            ..Default::default()
        };
        let before = runtime.bridge().read_fences_total();
        let result = db.journal(entries, &mut vec![], &mut header);
        assert_eq!(reads.swap(0, Ordering::Relaxed), expected);
        assert_eq!(runtime.bridge().read_fences_total() - before, expected);
        result.map(|actions| actions.len())
    };
    let remove = |i| JournalEntry::Removed { addr: addr(i) };
    let removals = |n| (0..n).map(remove).collect();
    assert_eq!(plan(removals(49), 49).unwrap(), 98);
    for range in [0..33, 33..49] {
        invoke(
            &svc,
            &t,
            Operation::Journal {
                lease: lease.clone(),
                entries: range.map(|i| publish(i, format!("owned-{i}"))).collect(),
            },
        )
        .unwrap();
    }
    // Owner deletes depend on inventory. Mandatory writes alone exclude 50.
    assert_eq!(plan(removals(33), 66).unwrap(), 99);
    for (n, reads) in [(34, 34), (49, 49), (50, 0), (500, 0)] {
        assert!(plan(removals(n), reads).is_err());
    }
    assert_eq!(plan(vec![remove(0); 500], 2).unwrap(), 3);
    let missing = |i| JournalEntry::Retired {
        addr: addr(0),
        id: format!("missing-{i}").into(),
    };
    assert_eq!(plan(vec![missing(0); 500], 2).unwrap(), 0);
    assert_eq!(plan((0..99).map(missing).collect(), 100).unwrap(), 0);
    assert!(plan((0..100).map(missing).collect(), 0).is_err());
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mixed_journal() {
    let f = K4Fixture::open_new(1000);
    let (server, pool, p) = serve(&f);
    let s = StackRegistryClient::new(pool, gzip(128));
    let t = target("mixed");
    let l = s
        .acquire_lease(&t, "a", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    let mut expected = DeploymentRecord::default();
    let mut seed = 722;
    let mut entries = vec![];
    for n in 0..350 {
        seed = model::hash::splitmix64(seed);
        let i = seed as usize % 48;
        let a = addr(i);
        let id = format!("id-{n}");
        let e = match (seed % 5, expected.inventory().get(&a)) {
            (0, _) => JournalEntry::Removed { addr: a },
            (1, Some(old)) => JournalEntry::ReplacementCreated {
                addr: a,
                item: item(id),
                old: old.clone(),
            },
            (2, _) if !expected.retiring().is_empty() => {
                let (a, id) = expected.retiring().keys().next().unwrap().clone();
                JournalEntry::Retired { addr: a, id }
            }
            (3, _) => JournalEntry::Pending(Pending {
                addr: a,
                op: PendingOp::Create,
                physical: "p".into(),
                desired_digest: "d".into(),
                operation_id: "o".into(),
                desired: serde_json::Value::Null,
                deletion: DeletionPolicy::Delete,
                deps: vec![],
                bindings: vec![],
            }),
            _ => publish(i, id),
        };
        expected.apply_journal(e.clone()).unwrap();
        entries.push(e)
    }
    let mut start = 0;
    let mut prefix = DeploymentRecord::default();
    while start < entries.len() {
        p.calls.lock().clear();
        p.stop.store(1, Ordering::Relaxed);
        let result = s
            .journal_many(&t, &l, entries[start..].iter().cloned())
            .await;
        let count = p.calls.lock()[0];
        let mut delta = stack::registry::Changes::default();
        for e in &entries[start..start + count] {
            delta.append(&mut prefix, e.clone()).unwrap()
        }
        assert!(delta.rows.len() < contracts::table::MAX_TRANSACT_WRITE_ITEMS);
        start += count;
        if let Some(next) = entries.get(start) {
            assert!(result.is_err());
            delta.append(&mut prefix.clone(), next.clone()).unwrap();
            assert!(delta.rows.len() >= contracts::table::MAX_TRANSACT_WRITE_ITEMS);
        } else {
            result.unwrap()
        }
        assert_eq!(s.load(&t).await.unwrap(), prefix);
        assert_owners(&f, &t, &prefix);
    }
    assert_eq!(prefix, expected);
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

#[test]
fn crash_before_publish() {
    let mut f = K4Fixture::open_new(1000);
    let t = target("crash");
    {
        let svc = Service::new(f.tables());
        let id = svc.table_id().unwrap();
        let table = svc.router.engine_for_table(id).unwrap();
        let db = Db {
            table: table.as_ref(),
            id,
            t: &t,
        };
        let items = db
            .journal(
                vec![publish(1, "id")],
                &mut vec![],
                &mut Header {
                    blockers: 0,
                    ..Header::default()
                },
            )
            .unwrap();
        let req = db
            .prepare(
                None,
                Some(&Header {
                    etag: token().unwrap(),
                    ..Header::default()
                }),
                items,
            )
            .unwrap();
        assert_eq!(req.items.len(), 4);
        drop(req);
    }
    f.reopen_clean();
    let svc = Service::new(f.tables());
    let id = svc.table_id().unwrap();
    let table = svc.router.engine_for_table(id).unwrap();
    let db = Db {
        table: table.as_ref(),
        id,
        t: &t,
    };
    for prefix in ["own/", "inv/", "ret/", "dep/", "pend/"] {
        assert!(db.page(prefix, None, 1).unwrap().0.is_empty())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_smoke() {
    let f = K4Fixture::open_new(1000);
    let (server, pool, _) = serve(&f);
    let s = StackRegistryClient::new(pool, gzip(64));
    stack_client::conformance::property::run(|| s.clone(), 1)
        .await
        .unwrap();
    drop(s);
    server.shutdown().unwrap();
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

fn page(cursor: Option<String>, etag: Option<String>) -> Operation<JournalEntry> {
    Operation::GetDeployment {
        cursor,
        etag,
        state_only: true,
    }
}

#[test]
fn renewal_preserves_pages_but_journal_and_takeover_invalidate_them() {
    let f = K4Fixture::open_new(1000);
    let svc = Service::new(f.tables());
    let t = target("paging");
    let l = acquire(&svc, &t, false);
    let mut expected = DeploymentRecord::default();
    for start in [0, 25] {
        let entries: Vec<_> = (start..start + 25)
            .map(|n| publish(n, format!("old{n}")))
            .collect();
        for entry in &entries {
            expected.apply_journal(entry.clone()).unwrap();
        }
        invoke(
            &svc,
            &t,
            Operation::Journal {
                lease: l.clone(),
                entries,
            },
        )
        .unwrap();
    }
    let mut collected = stack::registry::Rows::default();
    let mut request = page(None, None);
    let mut pages = 0;
    loop {
        let Response::Deployment {
            rows, next, etag, ..
        } = invoke(&svc, &t, request.clone()).unwrap()
        else {
            panic!()
        };
        pages += 1;
        for row in rows {
            collected.push(row).unwrap();
        }
        let Some(next) = next else { break };
        invoke(
            &svc,
            &t,
            Operation::RenewLease {
                lease: l.clone(),
                ttl_ms: 180000,
            },
        )
        .unwrap();
        request = page(Some(next), Some(etag));
    }
    assert!(pages >= 3);
    assert_eq!(collected.build().unwrap(), expected);
    invoke(
        &svc,
        &t,
        Operation::Journal {
            lease: l.clone(),
            entries: vec![replace(0)],
        },
    )
    .unwrap();
    assert!(invoke(&svc, &t, request).is_err());
    let Response::Deployment { next, etag, .. } = invoke(&svc, &t, page(None, None)).unwrap()
    else {
        panic!()
    };
    invoke(&svc, &t, Operation::ReleaseLease { lease: l }).unwrap();
    acquire(&svc, &t, false);
    assert!(invoke(&svc, &t, page(next, Some(etag))).is_err());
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

fn overlap(svc: &Service, t: &StackTarget, op: Operation<JournalEntry>, retry_stage: Stage) {
    let id = svc.table_id().unwrap();
    let table = svc.router.engine_for_table(id).unwrap();
    let db = Db {
        table: table.as_ref(),
        id,
        t,
    };
    let etag = || db.header().unwrap().unwrap().etag;
    let initial = etag();
    std::thread::scope(|scope| {
        let start = |stage, request| {
            let (reached, ready) = std::sync::mpsc::channel();
            let (resume, wait) = std::sync::mpsc::channel();
            let call = scope.spawn(move || {
                PAUSE.set(Some(Pause {
                    stage,
                    reached,
                    resume: wait,
                }));
                invoke(svc, t, request)
            });
            ready.recv().unwrap();
            (resume, call)
        };
        // Both requests have planned against the same pre-publication rows.
        let (publish, first) = start(Stage::Write, op.clone());
        let (resume, retry) = start(retry_stage, op);
        publish.send(()).unwrap();
        assert!(matches!(first.join().unwrap().unwrap(), Response::Unit));
        let committed = etag();
        assert_ne!(initial, committed);
        resume.send(()).unwrap();
        assert!(matches!(retry.join().unwrap().unwrap(), Response::Unit));
        assert_eq!(etag(), committed);
    });
}

#[test]
fn overlapping_journals_and_releases_share_one_transition() {
    let f = K4Fixture::open_new(1000);
    let svc = Service::new(f.tables());
    let t = target("overlap");
    let lease = acquire(&svc, &t, false);
    let journal = |lease: &Lease, n| Operation::Journal {
        lease: lease.clone(),
        entries: vec![publish(n, format!("id{n}"))],
    };
    overlap(&svc, &t, journal(&lease, 0), Stage::Claims);
    overlap(&svc, &t, journal(&lease, 1), Stage::Write);
    let mut rival = lease.clone();
    rival.holder = "rival".into();
    assert!(matches!(
        invoke(&svc, &t, journal(&rival, 1)),
        Err(StateError::LeaseLost { .. })
    ));
    let other = target("other");
    let other_lease = acquire(&svc, &other, false);
    assert!(matches!(
        invoke(&svc, &other, journal(&other_lease, 1)),
        Err(StateError::OwnedByOther { .. })
    ));
    let release = Operation::ReleaseLease {
        lease: lease.clone(),
    };
    overlap(&svc, &t, release.clone(), Stage::Write);
    assert!(matches!(
        invoke(&svc, &t, Operation::ReleaseLease { lease: rival }),
        Err(StateError::LeaseLost { .. })
    ));
    assert!(matches!(
        invoke(&svc, &t, journal(&lease, 1)),
        Err(StateError::LeaseLost { .. })
    ));
    let next = acquire(&svc, &t, false);
    invoke(&svc, &t, journal(&next, 1)).unwrap();
    assert!(matches!(
        invoke(&svc, &t, journal(&lease, 1)),
        Err(StateError::LeaseLost { .. })
    ));
    invoke(&svc, &t, Operation::ReleaseLease { lease: next }).unwrap();
    assert!(matches!(
        invoke(&svc, &t, release),
        Err(StateError::LeaseLost { .. })
    ));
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
fn committed_journal_replies_survive_promotion() {
    use crate::replicated_pair::{K4ReplicatedAgentPair, assert_zero_residual_storage};
    let mut pair = K4ReplicatedAgentPair::start("journal-reply", 83).unwrap();
    let service =
        |pair: &K4ReplicatedAgentPair| Service::new(pair.primary().table_router().unwrap());
    let t = target("ambiguous");
    let svc = service(&pair);
    let id = svc.table_id().unwrap();
    let l = acquire(&svc, &t, true);
    let journal = |entry| Operation::Journal {
        lease: l.clone(),
        entries: vec![entry],
    };
    let commit = |generation| Operation::Commit {
        lease: l.clone(),
        generation,
        spec_digest: "d".into(),
        spec_toml_gz: gzip(64),
    };
    let lost = |svc: &Service, op| {
        LOSE_REPLY.set(true);
        invoke(svc, &t, op).unwrap();
        assert!(!LOSE_REPLY.take());
    };
    lost(&svc, journal(publish(0, "old0")));
    drop(svc);
    pair.restart(true).unwrap();
    let svc = service(&pair);
    invoke(&svc, &t, journal(publish(0, "old0"))).unwrap();
    invoke(&svc, &t, commit(1)).unwrap();
    assert!(invoke(&svc, &t, journal(publish(1, "old0"))).is_err());
    let summary = |svc: &Service| {
        let Response::Deployment { summary, .. } = invoke(svc, &t, page(None, None)).unwrap()
        else {
            panic!()
        };
        summary.state
    };
    assert_eq!(summary(&svc), Status::Idle);
    lost(&svc, journal(replace(0)));
    drop(svc);
    pair.restart(true).unwrap();
    let svc = service(&pair);
    assert_eq!(summary(&svc), Status::Destroying);
    invoke(&svc, &t, journal(replace(0))).unwrap();
    let mut changed = replace(0);
    if let JournalEntry::ReplacementCreated { item, .. } = &mut changed {
        item.digest = "different".into();
    }
    assert!(invoke(&svc, &t, journal(changed)).is_err());
    assert_eq!(
        invoke(&svc, &t, commit(2)).unwrap_err(),
        StateError::PendingNotEmpty(1)
    );
    let release = Operation::ReleaseLease { lease: l.clone() };
    lost(&svc, release.clone());
    drop(svc);
    pair.restart(true).unwrap();
    let svc = service(&pair);
    invoke(&svc, &t, release.clone()).unwrap();
    assert_eq!(summary(&svc), Status::Failed);
    let next = acquire(&svc, &t, false);
    assert!(matches!(
        invoke(&svc, &t, release),
        Err(StateError::LeaseLost { .. })
    ));
    assert!(matches!(
        invoke(&svc, &t, journal(replace(0))),
        Err(StateError::LeaseLost { .. })
    ));
    invoke(
        &svc,
        &t,
        Operation::Journal {
            lease: next.clone(),
            entries: vec![
                JournalEntry::Retired {
                    addr: addr(0),
                    id: "old0".into(),
                },
                JournalEntry::Removed { addr: addr(0) },
            ],
        },
    )
    .unwrap();
    invoke(
        &svc,
        &t,
        Operation::Commit {
            lease: next.clone(),
            generation: 2,
            spec_digest: "empty".into(),
            spec_toml_gz: gzip(64),
        },
    )
    .unwrap();
    assert_eq!(summary(&svc), Status::Idle);
    invoke(&svc, &t, Operation::ReleaseLease { lease: next }).unwrap();
    invoke(&svc, &t, Operation::DeleteDeployment).unwrap();
    drop(svc);
    pair.primary()
        .microstore_shard_for_key(&id.0.to_be_bytes())
        .runtime()
        .read_fence()
        .unwrap();
    for node in [pair.primary(), pair.follower()] {
        assert_zero_residual_storage(node, &[&table::keys::row_prefix(id).unwrap()]).unwrap();
    }
    pair.shutdown().unwrap();
}

#[test]
fn blocker_count_survives_reopen_and_failed_journal() {
    let mut f = K4Fixture::open_new(1000);
    let svc = Service::new(f.tables());
    let t = target("blockers");
    let lease = acquire(&svc, &t, false);
    let submit = |entries| Operation::Journal {
        lease: lease.clone(),
        entries,
    };
    for start in [0, 10, 20, 30] {
        invoke(&svc, &t, submit((start..start + 10).map(replace).collect())).unwrap();
    }
    let pending = |n| {
        JournalEntry::Pending(Pending {
            addr: addr(n),
            op: PendingOp::Create,
            physical: "create".into(),
            desired_digest: "d".into(),
            operation_id: "op".into(),
            desired: serde_json::Value::String("x".repeat(4096)),
            deletion: DeletionPolicy::Delete,
            deps: vec![],
            bindings: vec![],
        })
    };
    invoke(&svc, &t, submit((40..80).map(pending).collect())).unwrap();
    invoke(&svc, &t, submit(vec![pending(40), pending(40)])).unwrap();
    assert!(invoke(&svc, &t, submit(vec![pending(81), publish(82, "old0")])).is_err());
    drop(svc);
    f.reopen_clean();
    let svc = Service::new(f.tables());
    let commit = Operation::Commit {
        lease: lease.clone(),
        generation: 1,
        spec_digest: "d".into(),
        spec_toml_gz: gzip(64),
    };
    PAGES.set(0);
    assert_eq!(
        invoke(&svc, &t, commit.clone()).unwrap_err(),
        StateError::PendingNotEmpty(80)
    );
    assert_eq!(PAGES.take(), 0);
    invoke(
        &svc,
        &t,
        submit(
            (40..80)
                .map(|i| JournalEntry::Removed { addr: addr(i) })
                .collect(),
        ),
    )
    .unwrap();
    assert_eq!(
        invoke(&svc, &t, commit.clone()).unwrap_err(),
        StateError::PendingNotEmpty(40)
    );
    for start in [0, 10, 20, 30] {
        invoke(
            &svc,
            &t,
            submit(
                (start..start + 10)
                    .map(|i| JournalEntry::Retired {
                        addr: addr(i),
                        id: format!("old{i}").into(),
                    })
                    .collect(),
            ),
        )
        .unwrap();
    }
    drop(svc);
    f.reopen_clean();
    let svc = Service::new(f.tables());
    PAGES.set(0);
    invoke(&svc, &t, commit).unwrap();
    assert_eq!(PAGES.take(), 0);
}

#[test]
fn missing_blocker_count_rejects_replay_without_scanning_or_rewriting() {
    let mut f = K4Fixture::open_new(1000);
    let t = target("missing-count");
    let (lease, bytes) = {
        let svc = Service::new(f.tables());
        let lease = acquire(&svc, &t, false);
        let id = svc.table_id().unwrap();
        let table = svc.router.engine_for_table(id).unwrap();
        let db = Db {
            table: table.as_ref(),
            id,
            t: &t,
        };
        let mut value = serde_json::to_value(db.header().unwrap().unwrap()).unwrap();
        assert_eq!(
            value.as_object_mut().unwrap().remove("blockers"),
            Some(serde_json::json!(0))
        );
        let bytes = pack(&value).unwrap();
        let action = db.write(db.dep(), Some(bytes.clone()), None);
        table
            .transact_write(&contracts::table::TransactWriteReq::untokenized(vec![
                action,
            ]))
            .unwrap();
        (lease, bytes)
    };
    f.reopen_clean();
    let svc = Service::new(f.tables());
    PAGES.set(0);
    let error = invoke(
        &svc,
        &t,
        Operation::Journal {
            lease,
            entries: vec![replace(0)],
        },
    )
    .unwrap_err();
    assert!(format!("{error:?}").contains("blockers"));
    assert_eq!(PAGES.take(), 0);
    let id = svc.table_id().unwrap();
    let table = svc.router.engine_for_table(id).unwrap();
    let db = Db {
        table: table.as_ref(),
        id,
        t: &t,
    };
    assert_eq!(db.get(&db.dep()).unwrap(), Some(bytes));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_only_load_skips_missing_spec_chunks() {
    let f = K4Fixture::open_new(1000);
    let svc = Service::new(f.tables());
    let t = target("incomplete");
    let id = svc.table_id().unwrap();
    let table = svc.router.engine_for_table(id).unwrap();
    let db = Db {
        table: table.as_ref(),
        id,
        t: &t,
    };
    let id_tok = token().unwrap();
    let mut h = Header {
        deployment: id_tok.clone(),
        etag: id_tok.clone(),
        revision: id_tok,
        ..Header::default()
    };
    let gz = gzip(MAX_SPEC_BYTES);
    let mut chunks = db.replace_spec(&mut h, 1, &gz).unwrap();
    assert!(chunks.len() > 1);
    let last = chunks.pop().unwrap();
    table
        .transact_write(&db.prepare(None, Some(&h), chunks).unwrap())
        .unwrap();
    let (server, pool, _) = serve(&f);
    let client = StackRegistryClient::new(pool, vec![]);
    assert_eq!(client.load(&t).await.unwrap(), DeploymentRecord::default());
    assert_eq!(
        client.get(&t).await.unwrap_err(),
        storage("missing spec chunk")
    );
    table
        .transact_write(&contracts::table::TransactWriteReq::untokenized(vec![last]))
        .unwrap();
    let measure = |state_only| {
        let mut output = None;
        let stats = allocation_counter::measure(|| {
            output = Some(
                invoke(
                    &svc,
                    &t,
                    Operation::GetDeployment {
                        cursor: None,
                        etag: None,
                        state_only,
                    },
                )
                .unwrap(),
            );
        });
        let Some(Response::Deployment { spec_toml_gz, .. }) = output else {
            panic!()
        };
        assert_eq!(
            spec_toml_gz.as_slice(),
            if state_only { &[][..] } else { gz.as_slice() }
        );
        stats.bytes_total
    };
    let state = measure(true);
    let full = measure(false);
    assert!(
        state + gz.len() as u64 <= full,
        "state={state}, full={full}"
    );
    drop(client);
    server.shutdown().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn observation_fences_writes_and_expiry_preserves_the_settled_summary() {
    let f = K4Fixture::open_new(1000);
    let (server, pool, clock) = serve(&f);
    let state = StackRegistryClient::new(pool, gzip(64));
    let key = target("observe");
    let writer = state
        .acquire_lease(&key, "writer", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    assert_eq!(state.get(&key).await.unwrap().0.state, Status::Applying);
    state
        .commit(&key, &writer, 1, &Digest::from("settled"))
        .await
        .unwrap();
    state.release_lease(&key, &writer).await.unwrap();
    let before = state.get(&key).await.unwrap();
    assert_eq!(before.0.state, Status::Idle);
    let reader = state
        .acquire_lease(&key, "reader", LeaseIntent::Observe, TTL)
        .await
        .unwrap();
    assert_eq!(state.get(&key).await.unwrap(), before);
    assert!(
        state
            .journal(&key, &reader, publish(0, "unwanted"))
            .await
            .is_err()
    );
    assert!(
        state
            .commit(&key, &reader, 2, &Digest::from("unwanted"))
            .await
            .is_err()
    );
    assert!(
        state
            .finalize_unchanged(&key, &reader, 1, &Digest::from("settled"))
            .await
            .is_err()
    );
    state.release_lease(&key, &reader).await.unwrap();
    assert_eq!(state.get(&key).await.unwrap(), before);

    let mut cluster = stack_client::conformance::fake::FakeCluster::new();
    cluster.observation_gate = Some(Default::default());
    let cluster = Arc::new(cluster);
    let (entered, resume) = cluster.observation_gate.as_ref().unwrap();
    let drivers = cluster.registry(&state);
    let graph = ResourceGraph::new(vec![
        ResourceNode::new(
            ResourceAddr::new(ResourceKind::RdbDatabase, "orders"),
            "orders",
            serde_json::json!({}),
            vec![],
            DeletionPolicy::Retain,
            false,
        )
        .unwrap(),
    ])
    .unwrap();
    let opts = PlanOptions::default();
    let mut task = Box::pin(plan(&key, &graph, &state, &drivers, &opts));
    tokio::select! {
        _=entered.notified()=>{},
        early=&mut task=>panic!("unexpected result {early:?}"),
    }
    assert_eq!(state.get(&key).await.unwrap(), before);
    clock
        .now
        .store(DEFAULT_LEASE_TTL.as_millis() as u64 + 1, Ordering::Relaxed);
    resume.notify_one();
    assert!(matches!(
        task.await,
        Err(EngineError::State(StateError::LeaseLost { .. }))
    ));
    assert_eq!(state.get(&key).await.unwrap(), before);
    resume.notify_one();
    plan(&key, &graph, &state, &drivers, &opts).await.unwrap();
    assert_eq!(state.get(&key).await.unwrap(), before);
    let failed = state
        .acquire_lease(&key, "writer", LeaseIntent::Apply, TTL)
        .await
        .unwrap();
    state.release_lease(&key, &failed).await.unwrap();
    assert_eq!(state.get(&key).await.unwrap().0.state, Status::Failed);
    drop(drivers);
    drop(state);
    server.shutdown().unwrap();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn established_registry_does_not_recreate_missing_guard_tables_after_restart() {
    use contracts::table::{
        TableName,
        platform_specs::{auth_policies_spec, auth_resource_policies_spec, shield_quarantine_spec},
    };
    let t = target("recovery-guard");
    for missing in [
        auth_policies_spec(),
        auth_resource_policies_spec(),
        shield_quarantine_spec(),
    ] {
        let mut f = K4Fixture::open_new(1000);
        let (server, pool, _) = serve(&f);
        let client = StackRegistryClient::new(pool, gzip(32));
        // Initial bootstrap establishes registry and all three guard tables.
        let lease = client
            .acquire_lease(&t, "initial", LeaseIntent::Apply, TTL)
            .await
            .unwrap();
        client.release_lease(&t, &lease).await.unwrap();
        drop(client);
        server.shutdown().unwrap();

        // Remove one guard table from the established store and reopen cleanly.
        let tables = f.tables();
        let schema = tables
            .get_table_schema_by_name(&TableName::parse(&missing.name).unwrap())
            .unwrap();
        tokio::task::spawn_blocking(move || tables.delete_table(schema.id))
            .await
            .unwrap()
            .unwrap();
        f.reopen_clean();

        // After restart, both AcquireLease and GetDeployment must fail closed
        // without recreating the missing guard table.
        let (server, pool, _) = serve(&f);
        let client = StackRegistryClient::new(pool, gzip(32));
        assert!(
            client
                .acquire_lease(&t, "after-restart", LeaseIntent::Apply, TTL)
                .await
                .is_err(),
            "AcquireLease must fail when {} is missing on an established store",
            missing.name
        );
        assert!(
            client.get(&t).await.is_err(),
            "GetDeployment must fail when {} is missing on an established store",
            missing.name
        );
        let err = f
            .tables()
            .get_table_schema_by_name(&TableName::parse(&missing.name).unwrap())
            .unwrap_err();
        assert!(
            matches!(err, model::Error::NotFound),
            "missing guard table {} must not be recreated; got {err:?}",
            missing.name
        );
        drop(client);
        server.shutdown().unwrap();
    }
}

#[test]
fn iam_publication_second_boundary_pause_distinguishes_sole_expiry_and_publishes_once()
-> model::Result<()> {
    use contracts::{
        stack_rpc::{
            iam::Target as IamTarget,
            mutation::{self as wire, EpochGuards},
            publication::{Publication, SigningSession},
        },
        table::{
            AttributeValue::{B, N, S},
            ConditionExpr, GetItemReq, PlatformTableClient, TransactWriteAction as Write,
            platform_specs::*,
        },
    };
    use model::time::ManualClock;
    use stack::publication::{Caller, Descriptor, Intent, Mutation, Scope};

    let start_ms = 1_700_000_000_999;
    let second_boundary = 1_700_000_001_000;
    let competing_deadline = second_boundary + 60_000;
    let clock = ManualClock::arc(start_ms);
    let f = K4Fixture::open_with_decision_clock(clock.clone());
    let router = f.tables();
    let tables = PlatformTableClient::from_unified(router.clone());
    tables.ensure_tables(&[
        auth_policies_spec(),
        auth_resource_policies_spec(),
        auth_sessions_spec(),
        shield_quarantine_spec(),
    ])?;
    let policies_table = router
        .get_table_schema_by_name(&TableName::parse(&auth_policies_spec().name)?)?
        .id;

    let t = target("iam-second-boundary");
    let registry = Service::new(router.clone());
    let lease = acquire(&registry, &t, false);
    let body = br#"{"name":"app-read","namespace":"acme","policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}}"#;
    let mut context = wire::MutationContext {
        target: t.clone(),
        lease: lease.clone(),
        kind: wire::Kind::IamPolicy,
        logical: "app-read".into(),
        name: "app-read".into(),
        action: wire::Action::Create,
        expected_revision: None,
        operation_id: "11".repeat(32),
        dependencies: Default::default(),
        payload: model::ChunkId::from_bytes(body).0,
    };
    let session = SigningSession::verified("iam-key")?;
    context.lease.token = Publication {
        session,
        account: "acme",
        arn: "arn:gamja:iam::acme:user/admin",
        userid: "admin",
        region: "east",
        target: &t,
        destroy: false,
    }
    .issue(&lease, "sealed")?;

    let intent = Intent {
        target: t.clone(),
        address: ResourceAddr::new(ResourceKind::IamPolicy, "app-read"),
        name: PhysicalName("app-read".into()),
        mutation: Mutation::Create,
        operation_id: Digest(context.operation_id.clone()),
        digest: Digest(model::hex::encode(&context.intent_digest()?)),
    };
    let iam_target = IamTarget::new(&context)?;
    let make_writes = || {
        vec![
            Write::Put {
                table_id: policies_table,
                item: [
                    ("pk".into(), S("ns:acme".into())),
                    ("sk".into(), S("policy/app-read".into())),
                    ("val".into(), B(body.to_vec())),
                    ("epoch".into(), N("1".into())),
                    ("stack_owner".into(), S("inc-1".into())),
                ]
                .into(),
                condition: Some(ConditionExpr {
                    expression: "attribute_not_exists(pk)".into(),
                    expr_attr_names: Default::default(),
                    expr_attr_values: Default::default(),
                }),
            },
            Write::Put {
                table_id: policies_table,
                item: [
                    ("pk".into(), S("meta".into())),
                    ("sk".into(), S("epoch".into())),
                    ("v".into(), N("1".into())),
                ]
                .into(),
                condition: Some(ConditionExpr {
                    expression: "attribute_not_exists(pk)".into(),
                    expr_attr_names: Default::default(),
                    expr_attr_values: Default::default(),
                }),
            },
        ]
    };
    let descriptor = Descriptor {
        intent: intent.clone(),
        region: "east".into(),
        incarnation: PhysicalId("inc-1".into()),
        owner_digest: context.payload,
    };
    let svc = Publications::new(router.clone());
    let make_scope = |guards| Scope {
        principal: Caller::Gateway {
            account: "acme",
            arn: "arn:gamja:iam::acme:user/admin",
            userid: "admin",
        },
        region: "east",
        guards,
    };
    let (verified_lease, prior) = svc.admit(
        &make_scope(EpochGuards::new(None, None, None, None, second_boundary)?),
        session,
        &context,
        &intent,
    )?;
    assert!(prior.is_none());

    let run_paused = |guards: EpochGuards, on_pause: &dyn Fn()| {
        let scope = make_scope(guards);
        let svc_ref = &svc;
        let lease_ref = &verified_lease;
        let desc_ref = &descriptor;
        std::thread::scope(|threads| {
            let (reached, ready) = std::sync::mpsc::channel();
            let (resume, wait) = std::sync::mpsc::channel();
            let owner = publication::TableParticipant(Some(make_writes()));
            let call = threads.spawn(move || {
                PAUSE.set(Some(Pause {
                    stage: Stage::Publication,
                    reached,
                    resume: wait,
                }));
                svc_ref.attempt(&scope, lease_ref, desc_ref, &owner)
            });
            ready.recv().unwrap();
            on_pause();
            resume.send(()).unwrap();
            call.join().unwrap()
        })
    };

    // 1. Without a strictly larger competing deadline (tie with competing deadline),
    //    crossing the second boundary must stay Denied (no retry signal).
    let tie_outcome = run_paused(
        EpochGuards::new(None, None, None, None, second_boundary)?
            .with_competing_deadline(second_boundary),
        &|| {
            clock.set_ms(second_boundary);
        },
    );
    assert!(
        matches!(tie_outcome, Err(publication::PublicationFailure::Denied)),
        "competing deadline tie must return Denied, got {tie_outcome:?}"
    );

    // 2. When the clock jumps past both second_boundary and competing_deadline,
    //    it must stay Denied (no retry signal).
    clock.set_ms(start_ms);
    let past_competing = run_paused(
        EpochGuards::new(None, None, None, None, second_boundary)?
            .with_competing_deadline(competing_deadline),
        &|| {
            clock.set_ms(competing_deadline);
        },
    );
    assert!(
        matches!(past_competing, Err(publication::PublicationFailure::Denied)),
        "expiry past competing deadline must return Denied, got {past_competing:?}"
    );

    // 3. When solely the whole-second evidence window expires (now == second_boundary < competing),
    //    the settled abort proves no effect and returns SecondBoundaryExpired.
    clock.set_ms(start_ms);
    let sole_outcome = run_paused(
        EpochGuards::new(None, None, None, None, second_boundary)?
            .with_competing_deadline(competing_deadline),
        &|| {
            clock.advance_ms(1);
            assert_eq!(clock.now_ms(), second_boundary);
        },
    );
    assert!(
        matches!(
            sole_outcome,
            Err(publication::PublicationFailure::SecondBoundaryExpired)
        ),
        "expected SecondBoundaryExpired on sole second-boundary abort, got {sole_outcome:?}"
    );
    // Zero effect and no receipt after the settled abort.
    assert!(
        router
            .get_item(&GetItemReq {
                table_id: policies_table,
                key: iam_target.key(),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item
            .is_none()
    );
    let fresh_guards = EpochGuards::new(None, None, None, None, second_boundary + 1000)?
        .with_competing_deadline(competing_deadline);
    assert_eq!(
        svc.lookup(&make_scope(fresh_guards), &intent).unwrap(),
        None
    );

    // 4. Fresh attempt with fresh guards commits exactly one policy row and one receipt.
    let committed = svc
        .attempt(
            &make_scope(
                EpochGuards::new(None, None, None, None, second_boundary + 1000)?
                    .with_competing_deadline(competing_deadline),
            ),
            &verified_lease,
            &descriptor,
            &publication::TableParticipant(Some(make_writes())),
        )
        .expect("fresh attempt must commit");
    assert_eq!(committed, descriptor.incarnation);
    assert!(
        router
            .get_item(&GetItemReq {
                table_id: policies_table,
                key: iam_target.key(),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item
            .is_some()
    );
    assert_eq!(
        svc.lookup(
            &make_scope(EpochGuards::new(
                None,
                None,
                None,
                None,
                second_boundary + 1000
            )?),
            &intent
        )
        .unwrap(),
        Some(descriptor.incarnation.clone())
    );

    // 5. Concurrent mutation (lease release + takeover) during pause must NOT return SecondBoundaryExpired.
    let mut context2 = context.clone();
    context2.logical = "app-write".into();
    context2.name = "app-write".into();
    context2.operation_id = "22".repeat(32);
    let intent2 = Intent {
        target: t.clone(),
        address: ResourceAddr::new(ResourceKind::IamPolicy, "app-write"),
        name: PhysicalName("app-write".into()),
        mutation: Mutation::Create,
        operation_id: Digest(context2.operation_id.clone()),
        digest: Digest(model::hex::encode(&context2.intent_digest()?)),
    };
    let descriptor2 = Descriptor {
        intent: intent2.clone(),
        region: "east".into(),
        incarnation: PhysicalId("inc-2".into()),
        owner_digest: context2.payload,
    };
    clock.set_ms(start_ms);
    let scope2 = make_scope(
        EpochGuards::new(None, None, None, None, second_boundary)?
            .with_competing_deadline(competing_deadline),
    );
    let svc_ref = &svc;
    let lease_ref = &verified_lease;
    let concurrent_outcome = std::thread::scope(|threads| {
        let (reached, ready) = std::sync::mpsc::channel();
        let (resume, wait) = std::sync::mpsc::channel();
        let owner = publication::TableParticipant(Some(vec![Write::Put {
            table_id: policies_table,
            item: [
                ("pk".into(), S("ns:acme".into())),
                ("sk".into(), S("policy/app-write".into())),
                ("val".into(), B(body.to_vec())),
                ("epoch".into(), N("2".into())),
                ("stack_owner".into(), S("inc-2".into())),
            ]
            .into(),
            condition: Some(ConditionExpr {
                expression: "attribute_not_exists(pk)".into(),
                expr_attr_names: Default::default(),
                expr_attr_values: Default::default(),
            }),
        }]));
        let call = threads.spawn(move || {
            PAUSE.set(Some(Pause {
                stage: Stage::Publication,
                reached,
                resume: wait,
            }));
            svc_ref.attempt(&scope2, lease_ref, &descriptor2, &owner)
        });
        ready.recv().unwrap();
        invoke(
            &registry,
            &t,
            Operation::ReleaseLease {
                lease: lease.clone(),
            },
        )
        .unwrap();
        let _ = acquire(&registry, &t, false);
        clock.advance_ms(1);
        resume.send(()).unwrap();
        call.join().unwrap()
    });
    assert!(
        matches!(
            concurrent_outcome,
            Err(publication::PublicationFailure::Unconfirmed(_))
        ),
        "concurrent header mutation must never return SecondBoundaryExpired, got {concurrent_outcome:?}"
    );
    Ok(())
}

#[test]
fn table_create_second_boundary_pause_distinguishes_sole_expiry_and_publishes_once()
-> model::Result<()> {
    use contracts::{
        stack_rpc::{
            mutation::{self as wire, EpochGuards},
            publication::{Publication, SigningSession},
        },
        table::{
            AttributeType, KeyAttribute, KeySchema, PartitionDirectorySnapshot,
            PlatformTableClient, TableId, TableOwnership, TableSpec,
            ddl_publication::{Change, Plan},
            decision::Outcome,
            platform_specs::*,
        },
    };
    use model::time::ManualClock;
    use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
    use stack::publication::{
        Caller, Intent, Mutation, Scope,
        table::{CatalogReply, CatalogRequest, physical_id},
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use transport::{
        ControllerClient, ControllerHandler, ControllerHttpResponse, MultiplexServices,
        ServerConfig, start_controller_tls,
    };

    #[derive(Clone, Copy)]
    enum ResolveMode {
        MatchDecision,
        Unresolved,
        WrongWinner,
        RpcError,
    }

    struct ControllerState {
        prepared: usize,
        resolved: Vec<Outcome>,
        mode: ResolveMode,
    }

    let start_ms = 1_700_000_000_999;
    let second_boundary = 1_700_000_001_000;
    let competing_deadline = second_boundary + 60_000;
    let clock = ManualClock::arc(start_ms);
    let f = K4Fixture::open_with_decision_clock(clock.clone());
    let router = f.tables();
    let tables = PlatformTableClient::from_unified(router.clone());
    tables.ensure_tables(&[
        auth_policies_spec(),
        auth_resource_policies_spec(),
        auth_sessions_spec(),
        shield_quarantine_spec(),
        tx_decisions_spec(),
    ])?;

    let ctrl_state = Arc::new(parking_lot::Mutex::new(ControllerState {
        prepared: 0,
        resolved: Vec::new(),
        mode: ResolveMode::MatchDecision,
    }));
    let resolver_router = router.clone();
    let ctrl_state_handler = ctrl_state.clone();
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        let state = ctrl_state_handler.clone();
        let r = resolver_router.clone();
        let body = req.body.clone();
        Box::pin(async move {
            let parsed: CatalogRequest = serde_json::from_slice(&body).expect("catalog req");
            let reply = match parsed {
                CatalogRequest::Prepare(_) => {
                    state.lock().prepared += 1;
                    Ok(CatalogReply::Ack)
                }
                CatalogRequest::Resolve(p) => {
                    let mode = state.lock().mode;
                    let evidence = p
                        .projection_evidence(
                            &crate::runtime::microstore_routing::MicroStoreTx2pcResolver(&r),
                        )
                        .expect("projection evidence");
                    let decision = evidence.decision.expect("settled decision");
                    state.lock().resolved.push(decision);
                    match mode {
                        ResolveMode::MatchDecision => Ok(CatalogReply::Closed(Some(decision))),
                        ResolveMode::Unresolved => Ok(CatalogReply::Closed(None)),
                        ResolveMode::WrongWinner => {
                            let opposite = match decision {
                                Outcome::Commit => Outcome::Abort,
                                Outcome::Abort => Outcome::Commit,
                            };
                            Ok(CatalogReply::Closed(Some(opposite)))
                        }
                        ResolveMode::RpcError => Err(model::Error::outcome_unknown(
                            "controller resolve transport failure",
                        )),
                    }
                }
                _ => Err(model::Error::Unauthorized),
            };
            let (status, data) = match reply {
                Ok(rep) => (200, serde_json::to_vec(&rep).unwrap()),
                Err(err) => transport::http_json::encode_domain_error(&err),
            };
            ControllerHttpResponse::json(status, data)
        })
    });

    let cert_now = model::time::now_secs();
    let (_, ca) = CaAuthority::generate("table-pub-test", cert_now)?;
    let leaf = |serial, role, node_id| -> model::Result<_> {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
        let cert = ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &["localhost".into()],
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: 3600,
            now_unix_secs: cert_now,
        })?;
        Ok((cert.cert_pem, kp.key_pem))
    };
    let (agent_cert, agent_key) = leaf(1, PeerRole::Agent, "table-pub-agent")?;
    let (ctrl_cert, ctrl_key) = leaf(2, PeerRole::Controller, "table-pub-ctrl")?;
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ctrl_server = rt.block_on(async {
        start_controller_tls(
            ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
            MultiplexServices::default().with_controller_api(handler),
            ctrl_cert.as_bytes(),
            ctrl_key.as_bytes(),
            ca.cert_pem().as_bytes(),
        )
    })?;
    let ctrl_client = ControllerClient::connect_mtls(
        vec![format!("https://{}", ctrl_server.address())],
        ca.cert_pem().as_bytes(),
        agent_cert.as_bytes(),
        agent_key.as_bytes(),
    )?;
    router.attach_publication_client(ctrl_client)?;

    let t = target("table-second-boundary");
    let registry = Service::new(router.clone());
    let lease = acquire(&registry, &t, false);
    let session = SigningSession::verified("acme-deployer-key")?;

    let make_context = |logical: &str, name: &str, op_id: &str, action: wire::Action| {
        let mut ctx = wire::MutationContext {
            target: t.clone(),
            lease: lease.clone(),
            kind: wire::Kind::Table,
            logical: logical.into(),
            name: name.into(),
            action,
            expected_revision: None,
            operation_id: op_id.into(),
            dependencies: Default::default(),
            payload: model::ChunkId::from_bytes(name.as_bytes()).0,
        };
        ctx.lease.token = Publication {
            session,
            account: "acme",
            arn: "arn:gamja:iam::acme:role/GamjaPreviewDeployer",
            userid: "deployer",
            region: "east",
            target: &t,
            destroy: false,
        }
        .issue(&lease, "sealed")
        .unwrap();
        ctx
    };

    let make_plan = |table_id: u64, name: &str| {
        let spec = TableSpec {
            name: name.into(),
            ownership: TableOwnership::user("acme"),
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: vec![],
            gsis: vec![],
            vector_indexes: vec![],
            sparse_indexes: vec![],
            payload_indexes: vec![],
            multi_vector_indexes: vec![],
            ttl: None,
            throughput: Default::default(),
            created_at_ms: start_ms,
            incarnation: 1,
            stream_specification: None,
        };
        let schema = spec.into_schema(TableId(table_id));
        let plan = Plan {
            schema: schema.clone(),
            change: Change::Create,
            transition_ms: start_ms,
        };
        let placement = PartitionDirectorySnapshot {
            table_id: TableId(table_id),
            epoch: 1,
            partitions: vec![],
        };
        (plan, placement, physical_id(&schema))
    };

    let svc = Publications::new(router.clone());
    let make_scope = |guards| Scope {
        principal: Caller::Gateway {
            account: "acme",
            arn: "arn:gamja:iam::acme:role/GamjaPreviewDeployer",
            userid: "deployer",
        },
        region: "east",
        guards,
    };

    // 0. Same-second control: CreateTable within the same second commits cleanly.
    let ctrl_ctx = make_context(
        "control-table",
        "preview-control",
        &"00".repeat(32),
        wire::Action::Create,
    );
    let ctrl_intent = Intent {
        target: t.clone(),
        address: ResourceAddr::new(ResourceKind::Table, "control-table"),
        name: PhysicalName("preview-control".into()),
        mutation: Mutation::Create,
        operation_id: Digest(ctrl_ctx.operation_id.clone()),
        digest: Digest(model::hex::encode(&ctrl_ctx.intent_digest()?)),
    };
    let (verified_lease, prior) = svc.admit(
        &make_scope(EpochGuards::new(None, None, None, None, second_boundary)?),
        session,
        &ctrl_ctx,
        &ctrl_intent,
    )?;
    assert!(prior.is_none());
    let (ctrl_plan, ctrl_placement, ctrl_phys) = make_plan(500, "preview-control");
    let ctrl_out = svc
        .publish_table(
            &make_scope(
                EpochGuards::new(None, None, None, None, second_boundary)?
                    .with_competing_deadline(competing_deadline),
            ),
            &verified_lease,
            ctrl_intent.clone(),
            ctrl_plan,
            ctrl_placement,
        )
        .expect("same-second control must commit");
    assert_eq!(ctrl_out, ctrl_phys);
    assert_eq!(ctrl_state.lock().prepared, 1);
    assert_eq!(ctrl_state.lock().resolved, vec![Outcome::Commit]);

    // 1. Competing-deadline tie must stay Denied (no retry signal).
    let ctx = make_context(
        "orders-table",
        "preview-orders",
        &"11".repeat(32),
        wire::Action::Create,
    );
    let intent = Intent {
        target: t.clone(),
        address: ResourceAddr::new(ResourceKind::Table, "orders-table"),
        name: PhysicalName("preview-orders".into()),
        mutation: Mutation::Create,
        operation_id: Digest(ctx.operation_id.clone()),
        digest: Digest(model::hex::encode(&ctx.intent_digest()?)),
    };
    let (plan, placement, phys) = make_plan(501, "preview-orders");

    let run_paused = |guards: EpochGuards,
                      intent_arg: Intent,
                      plan_arg: Plan,
                      placement_arg: PartitionDirectorySnapshot,
                      on_pause: &dyn Fn()| {
        let scope = make_scope(guards);
        let svc_ref = &svc;
        let lease_ref = &verified_lease;
        std::thread::scope(|threads| {
            let (reached, ready) = std::sync::mpsc::channel();
            let (resume, wait) = std::sync::mpsc::channel();
            let call = threads.spawn(move || {
                PAUSE.set(Some(Pause {
                    stage: Stage::Publication,
                    reached,
                    resume: wait,
                }));
                svc_ref.publish_table(&scope, lease_ref, intent_arg, plan_arg, placement_arg)
            });
            ready.recv().unwrap();
            on_pause();
            resume.send(()).unwrap();
            call.join().unwrap()
        })
    };

    ctrl_state.lock().prepared = 0;
    ctrl_state.lock().resolved.clear();
    ctrl_state.lock().mode = ResolveMode::MatchDecision;
    clock.set_ms(start_ms);
    let tie_outcome = run_paused(
        EpochGuards::new(None, None, None, None, second_boundary)?
            .with_competing_deadline(second_boundary),
        intent.clone(),
        plan.clone(),
        placement.clone(),
        &|| {
            clock.set_ms(second_boundary);
        },
    );
    assert!(
        matches!(tie_outcome, Err(publication::PublicationFailure::Denied)),
        "competing deadline tie must return Denied, got {tie_outcome:?}"
    );

    // 2. Clock jumping past both second_boundary and competing_deadline must stay Denied.
    clock.set_ms(start_ms);
    let past_competing = run_paused(
        EpochGuards::new(None, None, None, None, second_boundary)?
            .with_competing_deadline(competing_deadline),
        intent.clone(),
        plan.clone(),
        placement.clone(),
        &|| {
            clock.set_ms(competing_deadline);
        },
    );
    assert!(
        matches!(past_competing, Err(publication::PublicationFailure::Denied)),
        "expiry past competing deadline must return Denied, got {past_competing:?}"
    );

    // 3. Unresolved controller state (Closed(None)), wrong winner (Closed(Some(Commit))),
    //    and controller Resolve RPC error must all return Unconfirmed (never SecondBoundaryExpired).
    for mode in [
        ResolveMode::Unresolved,
        ResolveMode::WrongWinner,
        ResolveMode::RpcError,
    ] {
        clock.set_ms(start_ms);
        ctrl_state.lock().mode = mode;
        let out = run_paused(
            EpochGuards::new(None, None, None, None, second_boundary)?
                .with_competing_deadline(competing_deadline),
            intent.clone(),
            plan.clone(),
            placement.clone(),
            &|| {
                clock.advance_ms(1);
            },
        );
        assert!(
            matches!(out, Err(publication::PublicationFailure::Unconfirmed(_))),
            "unconfirmed controller resolve must return Unconfirmed, got {out:?}"
        );
    }

    // 4. Non-Create table mutations (Update and Delete) must stay Denied even on sole expiry.
    ctrl_state.lock().mode = ResolveMode::MatchDecision;
    let mut existing_schema = plan.schema.clone();
    existing_schema.schema_version = 1;
    let stream_plan = Plan {
        schema: existing_schema.clone(),
        change: Change::Stream(contracts::table::TableSchemaUpdate::SetStreamSpecification(
            contracts::table::StreamSpecification {
                enabled: true,
                view_type: Some(contracts::table::StreamViewType::NewImage),
                label_ms: start_ms,
            },
        )),
        transition_ms: start_ms,
    };
    let delete_plan = Plan {
        schema: existing_schema,
        change: Change::Delete,
        transition_ms: start_ms,
    };
    for (op_id, action, mutation, non_create_plan) in [
        (
            "22".repeat(32),
            wire::Action::Update(phys.0.clone()),
            Mutation::Update(phys.clone()),
            stream_plan,
        ),
        (
            "33".repeat(32),
            wire::Action::Delete(phys.0.clone()),
            Mutation::Delete(phys.clone()),
            delete_plan,
        ),
    ] {
        let non_create_ctx = make_context("orders-table", "preview-orders", &op_id, action);
        let non_create_intent = Intent {
            target: t.clone(),
            address: ResourceAddr::new(ResourceKind::Table, "orders-table"),
            name: PhysicalName("preview-orders".into()),
            mutation,
            operation_id: Digest(non_create_ctx.operation_id.clone()),
            digest: Digest(model::hex::encode(&non_create_ctx.intent_digest()?)),
        };
        clock.set_ms(start_ms);
        let out = run_paused(
            EpochGuards::new(None, None, None, None, second_boundary)?
                .with_competing_deadline(competing_deadline),
            non_create_intent,
            non_create_plan,
            placement.clone(),
            &|| {
                clock.advance_ms(1);
            },
        );
        assert!(
            matches!(out, Err(publication::PublicationFailure::Denied)),
            "non-Create table mutation must return Denied, got {out:?}"
        );
    }

    // 5. Platform table Create must be rejected before publication (never SecondBoundaryExpired).
    let plat_name = auth_policies_spec().name;
    let plat_ctx = make_context(
        "plat-table",
        &plat_name,
        &"44".repeat(32),
        wire::Action::Create,
    );
    let plat_intent = Intent {
        target: t.clone(),
        address: ResourceAddr::new(ResourceKind::Table, "plat-table"),
        name: PhysicalName(plat_name.clone()),
        mutation: Mutation::Create,
        operation_id: Digest(plat_ctx.operation_id.clone()),
        digest: Digest(model::hex::encode(&plat_ctx.intent_digest()?)),
    };
    let (plat_plan, plat_placement, _) = make_plan(502, &plat_name);
    clock.set_ms(start_ms);
    let plat_out = svc.publish_table(
        &make_scope(
            EpochGuards::new(None, None, None, None, second_boundary)?
                .with_competing_deadline(competing_deadline),
        ),
        &verified_lease,
        plat_intent,
        plat_plan,
        plat_placement,
    );
    assert!(
        !matches!(
            plat_out,
            Ok(_) | Err(publication::PublicationFailure::SecondBoundaryExpired)
        ),
        "platform table Create must never succeed or return SecondBoundaryExpired, got {plat_out:?}"
    );

    // 6. Sole second-boundary expiry on user-table Create after Prepare:
    //    2PC aborts, controller Resolve returns Closed(Some(Abort)), no receipt, header unchanged.
    ctrl_state.lock().prepared = 0;
    ctrl_state.lock().resolved.clear();
    clock.set_ms(start_ms);
    let sole_outcome = run_paused(
        EpochGuards::new(None, None, None, None, second_boundary)?
            .with_competing_deadline(competing_deadline),
        intent.clone(),
        plan.clone(),
        placement.clone(),
        &|| {
            clock.advance_ms(1);
            assert_eq!(clock.now_ms(), second_boundary);
        },
    );
    assert_eq!(
        ctrl_state.lock().prepared,
        1,
        "controller Prepare must have run"
    );
    assert_eq!(
        ctrl_state.lock().resolved,
        vec![Outcome::Abort],
        "controller Resolve must observe Abort"
    );
    assert!(
        matches!(
            sole_outcome,
            Err(publication::PublicationFailure::SecondBoundaryExpired)
        ),
        "expected SecondBoundaryExpired on sole second-boundary table Create abort, got {sole_outcome:?}"
    );
    let fresh_guards = EpochGuards::new(None, None, None, None, second_boundary + 1000)?
        .with_competing_deadline(competing_deadline);
    assert_eq!(
        svc.lookup(&make_scope(fresh_guards), &intent).unwrap(),
        None,
        "aborted attempt must leave no receipt"
    );

    // 7. Fresh attempt with fresh guards commits exactly once and records one receipt.
    ctrl_state.lock().prepared = 0;
    ctrl_state.lock().resolved.clear();
    let committed = svc
        .publish_table(
            &make_scope(
                EpochGuards::new(None, None, None, None, second_boundary + 1000)?
                    .with_competing_deadline(competing_deadline),
            ),
            &verified_lease,
            intent.clone(),
            plan.clone(),
            placement.clone(),
        )
        .expect("fresh attempt must commit");
    assert_eq!(committed, phys);
    assert_eq!(ctrl_state.lock().prepared, 1);
    assert_eq!(ctrl_state.lock().resolved, vec![Outcome::Commit]);
    assert_eq!(
        svc.lookup(
            &make_scope(EpochGuards::new(
                None,
                None,
                None,
                None,
                second_boundary + 1000,
            )?),
            &intent,
        )
        .unwrap(),
        Some(phys)
    );

    // 8. Concurrent header mutation (lease release + takeover) during pause must NOT return
    //    SecondBoundaryExpired.
    let ctx2 = make_context(
        "items-table",
        "preview-items",
        &"55".repeat(32),
        wire::Action::Create,
    );
    let intent2 = Intent {
        target: t.clone(),
        address: ResourceAddr::new(ResourceKind::Table, "items-table"),
        name: PhysicalName("preview-items".into()),
        mutation: Mutation::Create,
        operation_id: Digest(ctx2.operation_id.clone()),
        digest: Digest(model::hex::encode(&ctx2.intent_digest()?)),
    };
    let (plan2, placement2, _) = make_plan(503, "preview-items");
    clock.set_ms(start_ms);
    let concurrent_outcome = run_paused(
        EpochGuards::new(None, None, None, None, second_boundary)?
            .with_competing_deadline(competing_deadline),
        intent2,
        plan2,
        placement2,
        &|| {
            invoke(
                &registry,
                &t,
                Operation::ReleaseLease {
                    lease: lease.clone(),
                },
            )
            .unwrap();
            let _ = acquire(&registry, &t, false);
            clock.advance_ms(1);
        },
    );
    assert!(
        matches!(
            concurrent_outcome,
            Err(publication::PublicationFailure::Unconfirmed(_))
        ),
        "concurrent header mutation must never return SecondBoundaryExpired, got {concurrent_outcome:?}"
    );
    ctrl_server.shutdown()?;
    Ok(())
}
