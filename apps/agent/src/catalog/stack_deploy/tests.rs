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
    let l = s.acquire_lease(&t, "first", TTL).await.unwrap();
    assert!(matches!(
        s.acquire_lease(&t, "second", TTL).await,
        Err(StateError::StackBusy { .. })
    ));
    p.now.store(120001, Ordering::Relaxed);
    let next = s.acquire_lease(&t, "second", TTL).await.unwrap();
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
        other.acquire_lease(&t, "changed", TTL).await,
        Err(StateError::ManagedElsewhere { .. })
    ));
    let s = s.managed("operator:uid/ns/name".into(), true, false);
    let l = s.acquire_lease(&t, "changed", TTL).await.unwrap();
    s.commit(&t, &l, 2, &d).await.unwrap();
    s.release_lease(&t, &l).await.unwrap();
    s.delete(&t).await.unwrap();
    assert_eq!(s.load(&t).await.unwrap(), DeploymentRecord::default());
    drop((other, s));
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
        let l = s.acquire_lease(&t, "a", TTL).await.unwrap();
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
    let l = s.acquire_lease(&t, "a", TTL).await.unwrap();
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
        let items = db.journal(vec![publish(1, "id")], &mut vec![]).unwrap();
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
