#![allow(clippy::disallowed_methods)]
use model::{Error, Result};
use pki::{CaAuthority, LeafCertSpec, PeerRole, generate_keypair_and_pop, now_secs};
use std::{
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    path::Path,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

pub struct CertBundle {
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

impl CertBundle {
    pub fn agent(&self, a: SocketAddr) -> Result<transport::AgentClient> {
        transport::AgentClient::with_tls(
            transport::ClientConfig::mtls(a),
            &self.ca_pem,
            &self.cert_pem,
            &self.key_pem,
        )
    }
    pub fn obj(&self, a: SocketAddr, scope: &str) -> Result<transport::ObjectClient> {
        transport::ObjectClient::with_tls(
            transport::ClientConfig::mtls(a),
            1,
            &self.ca_pem,
            &self.cert_pem,
            &self.key_pem,
        )?
        .with_scope(scope)
    }
    pub fn files(
        &self,
        a: SocketAddr,
        ds: Option<model::DatasetId>,
    ) -> Result<transport::FilesClient> {
        transport::FilesClient::with_tls(
            transport::ClientConfig::mtls(a),
            ds,
            &self.ca_pem,
            &self.cert_pem,
            &self.key_pem,
        )
    }
    pub fn blk(&self, a: SocketAddr) -> Result<transport::BlockClient> {
        transport::BlockClient::with_tls(
            transport::ClientConfig::mtls(a),
            &self.ca_pem,
            &self.cert_pem,
            &self.key_pem,
        )
    }
    pub fn blk_admin(
        &self,
        a: SocketAddr,
        s: contracts::routing::ShardId,
        p: [u8; 16],
    ) -> Result<transport::BlockAdminClient> {
        transport::BlockAdminClient::with_tls(
            transport::ClientConfig::mtls(a),
            s,
            p,
            &self.ca_pem,
            &self.cert_pem,
            &self.key_pem,
        )
    }
    pub fn table(&self, a: SocketAddr) -> Result<transport::TableClient> {
        transport::DirectPeerPool::new_mtls(&self.ca_pem, &self.cert_pem, &self.key_pem)?
            .table_client(a, Duration::from_secs(30))
    }
    pub fn serve(
        &self,
        cfg: transport::ServerConfig,
        svcs: transport::MultiplexServices,
    ) -> Result<transport::ServerHandle> {
        transport::start_multiplex_tls(cfg, svcs, &self.cert_pem, &self.key_pem, &self.ca_pem)
    }
}

pub struct TestCerts {
    pub ca_pem: Vec<u8>,
    ca_key_pem: Vec<u8>,
    ca: CaAuthority,
    serial: AtomicU64,
}

impl TestCerts {
    pub fn new(cn: &str) -> Result<Self> {
        let (mat, ca) = CaAuthority::generate(cn, now_secs())?;
        Ok(Self {
            ca_pem: mat.cert_pem.into_bytes(),
            ca_key_pem: mat.key_pem.as_bytes().to_vec(),
            ca,
            serial: AtomicU64::new(10),
        })
    }

    pub fn issue(&self, role: PeerRole, node_id: &str) -> Result<CertBundle> {
        let kp = generate_keypair_and_pop(|_| b"test-pop".to_vec())?;
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        let dns = ["localhost".to_owned()];
        let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let signed = self.ca.sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: &dns,
            ip_addrs: &ips,
            pubkey_sec1: &kp.pubkey_sec1,
            now_unix_secs: now_secs(),
            ttl_secs: 3600,
        })?;
        Ok(CertBundle {
            ca_pem: self.ca_pem.clone(),
            cert_pem: signed.cert_pem.into_bytes(),
            key_pem: kp.key_pem.as_bytes().to_vec(),
        })
    }

    pub fn issue_no_spiffe(&self, name: &str) -> Result<CertBundle> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join("ca.crt"), &self.ca_pem)?;
        fs::write(dir.path().join("ca.key"), &self.ca_key_pem)?;
        fs::write(
            dir.path().join("ext"),
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n",
        )?;
        // Use the same PKCS#8 encoding as normal peer credentials across OpenSSL versions.
        let key = generate_keypair_and_pop(|_| b"test-pop".to_vec())?;
        fs::write(dir.path().join("k.key"), key.key_pem.as_bytes())?;
        openssl(
            dir.path(),
            &[
                "req",
                "-new",
                "-key",
                "k.key",
                "-out",
                "k.csr",
                "-subj",
                &format!("/CN={name}"),
            ],
        )?;
        openssl(
            dir.path(),
            &[
                "x509",
                "-req",
                "-in",
                "k.csr",
                "-CA",
                "ca.crt",
                "-CAkey",
                "ca.key",
                "-CAcreateserial",
                "-sha256",
                "-out",
                "k.crt",
                "-days",
                "1",
                "-extfile",
                "ext",
            ],
        )?;
        Ok(CertBundle {
            ca_pem: self.ca_pem.clone(),
            cert_pem: fs::read(dir.path().join("k.crt"))?,
            key_pem: fs::read(dir.path().join("k.key"))?,
        })
    }
}

pub fn openssl(dir: &Path, args: &[&str]) -> Result<()> {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(Error::Conflict(
            format!("openssl failed: {}", String::from_utf8_lossy(&out.stderr)).into(),
        ));
    }
    Ok(())
}

pub fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}

pub fn mtls_addr() -> SocketAddr {
    SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
}

pub fn http_req(addr: SocketAddr, method: &str, path: &str) -> Result<(u16, String, String)> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    write!(
        s,
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw)?;
    let txt = String::from_utf8(raw).map_err(|_| Error::Corruption("non-UTF8".into()))?;
    let (head, body) = txt
        .split_once("\r\n\r\n")
        .ok_or_else(|| Error::Corruption("bad HTTP".into()))?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_ascii_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| Error::Corruption("bad status".into()))?;
    Ok((status, head.to_owned(), body.to_owned()))
}
