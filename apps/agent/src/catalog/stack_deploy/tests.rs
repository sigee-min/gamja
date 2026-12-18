use super::*;
use crate::catalog::stack_branch::tests::K4Fixture;
use contracts::stack_rpc::Operation;
use flate2::{Compression, write::GzEncoder};
use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop};
use std::{
    io::Write,
    net::{Ipv4Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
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
