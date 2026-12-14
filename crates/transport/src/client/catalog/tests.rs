#![allow(clippy::disallowed_types)]
use super::*;
use crate::{
    AgentEndpoint, AgentPool, AgentPoolConfig,
    server::{CatalogServices, MultiplexServices, ServerConfig, start_multiplex},
};
use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    time::Instant,
};

const TEST_TOKEN: &str = "catalog-client-test-token-32bytes";

struct CountingCatalog {
    list: Mutex<Vec<Container>>,
    next_ds: AtomicU64,
    resolves: AtomicUsize,
    enters: AtomicUsize,
    active: Arc<AtomicUsize>,
    zero: Arc<AtomicBool>,
    reject_del: AtomicBool,
    blocker: Mutex<Option<mpsc::Receiver<()>>>,
}
impl CountingCatalog {
    fn new(init: Vec<Container>) -> Self {
        Self {
            list: Mutex::new(init),
            next_ds: AtomicU64::new(100),
            resolves: AtomicUsize::new(0),
            enters: AtomicUsize::new(0),
            active: Arc::default(),
            zero: Arc::default(),
            reject_del: AtomicBool::new(false),
            blocker: Mutex::default(),
        }
    }
}
struct Lease(
    Arc<AtomicUsize>,
    Arc<AtomicBool>,
    Mutex<Option<mpsc::Receiver<()>>>,
);
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(rx) = self.2.lock().unwrap().take() {
            let _ = rx.recv_timeout(Duration::from_secs(5));
        }
        if self.0.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.1.store(true, Ordering::SeqCst);
        }
    }
}
impl Directory for CountingCatalog {
    fn containers(&self, k: Kind) -> Result<Vec<Container>> {
        Ok(self
            .list
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == k)
            .cloned()
            .collect())
    }
    fn create(&self, r: Create) -> Result<Container> {
        let mut l = self.list.lock().unwrap();
        if l.iter().any(|c| c.kind == r.kind && c.name == r.name) {
            return Err(Error::Conflict("exists".into()));
        }
        let c = Container {
            kind: r.kind,
            name: r.name.clone(),
            id: r.name,
            dataset: self.next_ds.fetch_add(1, Ordering::SeqCst),
            revision: 1,
            slot: 0,
            read_only: r.read_only,
            creation_token: None,
        };
        l.push(c.clone());
        Ok(c)
    }
    fn delete(&self, k: Kind, n: &str, rev: u64) -> Result<()> {
        if self.reject_del.load(Ordering::SeqCst) && self.active.load(Ordering::SeqCst) > 0 {
            return Err(Error::Conflict("active".into()));
        }
        let mut l = self.list.lock().unwrap();
        let p = l
            .iter()
            .position(|c| c.kind == k && c.name == n)
            .ok_or(Error::NotFound)?;
        if l[p].revision != rev {
            return Err(Error::Conflict("rev".into()));
        }
        l.remove(p);
        Ok(())
    }
    fn enter(&self, ds: DatasetId) -> Result<Box<dyn Send + Sync>> {
        if !self.list.lock().unwrap().iter().any(|c| c.dataset == ds.0) {
            return Err(Error::NotFound);
        }
        self.enters.fetch_add(1, Ordering::SeqCst);
        self.active.fetch_add(1, Ordering::SeqCst);
        Ok(Box::new(Lease(
            self.active.clone(),
            self.zero.clone(),
            Mutex::new(self.blocker.lock().unwrap().take()),
        )))
    }
    fn bucket_instance(&self, name: &str) -> Result<contracts::containers::BucketInstance> {
        self.resolves.fetch_add(1, Ordering::SeqCst);
        self.list
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.kind == Kind::Bucket && c.name == name)
            .map(|c| c.bucket_instance())
            .ok_or(Error::NotFound)
    }
}

fn wait_until(mut p: impl FnMut() -> bool) -> bool {
    let dl = Instant::now() + Duration::from_secs(2);
    while Instant::now() < dl {
        if p() {
            return true;
        }
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(Duration::from_millis(5));
    }
    p()
}
fn setup(t: CatalogTimings) -> Result<(Arc<CountingCatalog>, crate::ServerHandle, CatalogClient)> {
    let cat = Arc::new(CountingCatalog::new(vec![Container {
        kind: Kind::Bucket,
        name: "alpha".into(),
        id: "alpha".into(),
        dataset: 10,
        revision: 1,
        slot: 0,
        read_only: false,
        creation_token: None,
    }]));
    let srv = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default().with_catalog(CatalogServices::new(cat.clone())),
    )?;
    let cli = CatalogClient::with_timings(ClientConfig::new(srv.address(), TEST_TOKEN), None, t)?;
    Ok((cat, srv, cli))
}

#[test]
fn admission_reuses_the_grant_and_rejects_a_stale_resolution() -> Result<()> {
    let (cat, _server, client) = setup(CatalogTimings::default())?;
    assert!(matches!(
        client.bucket_lifecycle("absent")?,
        contracts::containers::BucketLifecycle::Absent { retired_through: 0 }
    ));
    assert!(matches!(client.bucket_lifecycle("alpha")?,
        contracts::containers::BucketLifecycle::Active(c) if c.dataset == 10));
    let first = client.admit_bucket("alpha")?;
    let reads = cat.resolves.load(Ordering::SeqCst);
    let second = client.admit_bucket("alpha")?;
    assert_eq!(first.instance, second.instance);
    assert_eq!(cat.resolves.load(Ordering::SeqCst), reads);
    assert_eq!(cat.enters.load(Ordering::SeqCst), 1);
    drop((first, second));
    client.shared.leases.invalidate_and_release(DatasetId(10));
    let mut list = cat.list.lock().unwrap();
    list[0].dataset = 11;
    list[0].revision = 2;
    list[0].creation_token = Some("alpha:7:9".into());
    drop(list);
    assert_eq!(
        client.admit_bucket("alpha")?.instance,
        BucketInstance {
            dataset: DatasetId(11),
            revision: 2,
            owner_generation: 7,
        }
    );
    assert_eq!(cat.enters.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn shared_lease_coalescing_renewal_cache_invalidation_and_nonblocking_drop() -> Result<()> {
    // 1. 16-way coalescing, grace reuse, AgentPool pooled catalog, and background renewal.
    let (cat, _srv, cli) = setup(CatalogTimings {
        resolve_ttl: Duration::from_secs(2),
        lease_ttl_ms: 500,
        grace_period: Duration::from_millis(60),
    })?;
    let bar = Arc::new(std::sync::Barrier::new(16));
    let mut ls: Vec<_> = (0..16)
        .map(|_| {
            let (c, b) = (cli.clone(), bar.clone());
            std::thread::spawn(move || {
                b.wait();
                c.enter_shared(DatasetId(10))
            })
        })
        .collect::<Vec<_>>()
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect::<Result<_>>()?;
    assert_eq!(
        (
            cat.enters.load(Ordering::SeqCst),
            cat.active.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    ls.clear();
    let reused = cli.enter_shared(DatasetId(10))?;
    assert_eq!(
        (
            cat.enters.load(Ordering::SeqCst),
            cat.active.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    drop(reused);
    assert!(wait_until(|| cat.active.load(Ordering::SeqCst) == 0));

    let pair = crate::tests::mtls_pair("cat-pool", pki::PeerRole::Agent, pki::PeerRole::GatewayS3)?;
    let msrv = crate::start_multiplex_tls(
        ServerConfig::mtls(std::net::SocketAddr::from((
            std::net::Ipv4Addr::LOCALHOST,
            0,
        ))),
        MultiplexServices::default().with_catalog(CatalogServices::new(cat.clone())),
        &pair.srv_cert,
        &pair.srv_key,
        &pair.ca_pem,
    )?;
    let pooled = AgentPool::direct(
        AgentEndpoint::direct(msrv.address()),
        AgentPoolConfig::mtls(&pair.ca_pem, &pair.cli_cert, &pair.cli_key)?,
    )?
    .pooled_catalog();
    let before = cat.enters.load(Ordering::SeqCst);
    let (g1, g2) = (pooled.enter(DatasetId(10))?, pooled.enter(DatasetId(10))?);
    assert_eq!(
        (
            cat.enters.load(Ordering::SeqCst),
            cat.active.load(Ordering::SeqCst)
        ),
        (before + 1, 1)
    );
    drop((g1, g2, pooled));
    assert!(wait_until(|| cat.active.load(Ordering::SeqCst) == 0));
    msrv.shutdown()?;

    let (cat2, _s2, cli2) = setup(CatalogTimings {
        resolve_ttl: Duration::from_secs(2),
        lease_ttl_ms: 120,
        grace_period: Duration::from_millis(60),
    })?;
    let l = cli2.enter_shared(DatasetId(10))?;
    cat2.zero.store(false, Ordering::SeqCst);
    assert!(wait_until(|| cat2.enters.load(Ordering::SeqCst) >= 2));
    assert!(!cat2.zero.load(Ordering::SeqCst) && cat2.active.load(Ordering::SeqCst) >= 1);
    drop(l);
    assert!(wait_until(|| cat2.active.load(Ordering::SeqCst) == 0));

    // 2. Resolution cache TTL, delete invalidation, and non-blocking Tokio drop.
    let (cat3, _s3, cli3) = setup(CatalogTimings {
        resolve_ttl: Duration::from_millis(90),
        lease_ttl_ms: 5_000,
        grace_period: Duration::from_secs(5),
    })?;
    cat3.reject_del.store(true, Ordering::SeqCst);
    assert_eq!(
        (
            cli3.bucket("alpha")?,
            cli3.bucket("alpha")?,
            cat3.resolves.load(Ordering::SeqCst)
        ),
        (DatasetId(10), DatasetId(10), 1)
    );
    drop(cli3.enter_shared(DatasetId(10))?);
    #[allow(clippy::disallowed_methods)]
    std::thread::sleep(Duration::from_millis(120));
    assert_eq!(
        (cli3.bucket("alpha")?, cat3.resolves.load(Ordering::SeqCst)),
        (DatasetId(10), 2)
    );
    cli3.delete(Kind::Bucket, "alpha", 1)?;
    assert!(
        cat3.active.load(Ordering::SeqCst) == 0
            && matches!(cli3.bucket("alpha"), Err(Error::NotFound))
    );
    let created = cli3.create(Create {
        kind: Kind::Bucket,
        name: "alpha".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
        creation_token: None,
    })?;
    assert_eq!(
        (cli3.bucket("alpha")?, cat3.resolves.load(Ordering::SeqCst)),
        (DatasetId(created.dataset), 4)
    );

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let ds = DatasetId(created.dataset);
    for shared in [false, true] {
        let (tx, rx) = mpsc::channel();
        *cat3.blocker.lock().unwrap() = Some(rx);
        let guard: Box<dyn Send> = if shared {
            let l = cli3.enter_shared(ds)?;
            cli3.shared.leases.invalidate_and_release(ds);
            Box::new(l)
        } else {
            Box::new(cli3.enter(ds)?)
        };
        rt.block_on(async {
            let t0 = Instant::now();
            drop(guard);
            assert!(t0.elapsed() < Duration::from_millis(200));
            tx.send(()).unwrap();
        });
        assert!(wait_until(|| cat3.active.load(Ordering::SeqCst) == 0));
    }
    Ok(())
}
