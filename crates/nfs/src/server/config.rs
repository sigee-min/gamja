use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
    time::Duration,
};

#[derive(Clone)]
pub struct Config {
    pub tables: contracts::table::PlatformTableClient,
    pub node_credits: Option<Arc<contracts::admission::Credits>>,
    /// AUTH_SYS has no cryptographic authentication; only these exact peer IPs or CIDRs are exported.
    pub allowed_peers: Vec<IpAddr>,
    /// Optional explicit CIDR allowlist (`(network_ip, prefix_len)`) paired with `allowed_peers`.
    pub allowed_peer_cidrs: Vec<(IpAddr, u8)>,
    pub root_squash: bool,
    pub read_only: bool,
    pub max_connections: usize,
    pub max_record_bytes: usize,
    pub max_reply_bytes: usize,
    pub max_io_bytes: u32,
    pub max_clients: usize,
    pub max_states: usize,
    pub max_replay_bytes: usize,
    pub lease: Duration,
    pub connection_timeout: Duration,
}
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("tables", &"configured")
            .field("allowed_peers", &self.allowed_peers)
            .field("allowed_peer_cidrs", &self.allowed_peer_cidrs)
            .field("root_squash", &self.root_squash)
            .field("read_only", &self.read_only)
            .field("max_connections", &self.max_connections)
            .field("max_record_bytes", &self.max_record_bytes)
            .field("max_reply_bytes", &self.max_reply_bytes)
            .field("max_io_bytes", &self.max_io_bytes)
            .field("max_clients", &self.max_clients)
            .field("max_states", &self.max_states)
            .field("max_replay_bytes", &self.max_replay_bytes)
            .field("lease", &self.lease)
            .field("connection_timeout", &self.connection_timeout)
            .finish()
    }
}
impl Config {
    pub fn with_tables(tables: contracts::table::PlatformTableClient) -> Self {
        Self {
            tables,
            node_credits: None,
            allowed_peers: vec![
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            ],
            allowed_peer_cidrs: Vec::new(),
            root_squash: true,
            read_only: false,
            max_connections: 16,
            max_record_bytes: 1024 * 1024,
            max_reply_bytes: 1024 * 1024,
            max_io_bytes: 64 * 1024,
            max_clients: 128,
            max_states: 1024,
            max_replay_bytes: 4 * 1024 * 1024,
            lease: Duration::from_secs(90),
            connection_timeout: Duration::from_secs(30),
        }
    }
    pub(crate) fn policy_digest(&self) -> [u8; 32] {
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja-nfs-handoff-policy-v1");
        hash.update(&[u8::from(self.root_squash), u8::from(self.read_only)]);
        hash.update(&(self.lease.as_nanos() as u64).to_be_bytes());
        for value in [
            self.max_record_bytes as u64,
            self.max_reply_bytes as u64,
            self.max_io_bytes as u64,
        ] {
            hash.update(&value.to_be_bytes());
        }
        let mut peers = self.allowed_peers.clone();
        peers.sort_unstable();
        peers.dedup();
        for peer in peers {
            match peer {
                IpAddr::V4(ip) => {
                    hash.update(&[4]);
                    hash.update(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    hash.update(&[6]);
                    hash.update(&ip.octets());
                }
            }
        }
        let mut cidrs = self.allowed_peer_cidrs.clone();
        cidrs.sort_unstable();
        cidrs.dedup();
        for (net, prefix) in cidrs {
            match net {
                IpAddr::V4(ip) => {
                    hash.update(&[14, prefix]);
                    hash.update(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    hash.update(&[16, prefix]);
                    hash.update(&ip.octets());
                }
            }
        }
        *hash.finalize().as_bytes()
    }
    pub fn allows_peer(&self, peer: IpAddr) -> bool {
        if self.allowed_peers.contains(&peer) {
            return true;
        }
        self.allowed_peer_cidrs
            .iter()
            .any(|&(net, prefix)| cidr_contains(net, prefix, peer))
    }
    pub(super) fn validate(&self) -> io::Result<()> {
        let total_peers = self.allowed_peers.len() + self.allowed_peer_cidrs.len();
        let bad_cidr = self
            .allowed_peer_cidrs
            .iter()
            .any(|&(net, prefix)| match net {
                IpAddr::V4(_) => prefix > 32,
                IpAddr::V6(_) => prefix > 128,
            });
        if total_peers == 0
            || total_peers > 256
            || bad_cidr
            || self.max_connections == 0
            || self.max_connections > 128
            || self.max_record_bytes < 4096
            || self.max_record_bytes > 4 * 1024 * 1024
            || self.max_reply_bytes < 4096
            || self.max_reply_bytes > 4 * 1024 * 1024
            || self.max_io_bytes == 0
            || self.max_io_bytes as usize + 1024 > self.max_record_bytes
            || self.max_io_bytes as usize + 1024 > self.max_reply_bytes
            || self.max_replay_bytes > 64 * 1024 * 1024
            || self.connection_timeout.is_zero()
            || self.lease.as_millis() == 0
            || self.lease.as_secs() > u32::MAX as u64
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid NFS resource configuration",
            ));
        }
        Ok(())
    }
}

fn cidr_contains(net: IpAddr, prefix: u8, peer: IpAddr) -> bool {
    match (net, peer) {
        (IpAddr::V4(net), IpAddr::V4(peer)) => {
            if prefix > 32 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(net) & mask) == (u32::from(peer) & mask)
        }
        (IpAddr::V6(net), IpAddr::V6(peer)) => {
            if prefix > 128 {
                return false;
            }
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(net) & mask) == (u128::from(peer) & mask)
        }
        _ => false,
    }
}
