//! Full Multi-Process MSA End-to-End Test Suite (`#283` §3).
#![allow(clippy::disallowed_methods)]

#[path = "stack_cli.rs"]
mod stack_cli;

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, NodeState, OnlineGcRequest},
    controller::{
        AdminOpKind, AdminOpRequest, AuditListRequest, JoinTokenSpec, PeerRole, verify_audit_chain,
    },
    replication::{
        AuthorityTerm, QuorumReplica, ReadFenceReply, ReadFenceRequest, ReplicaGroupId, ReplicaId,
        ReplicaRole,
    },
};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use hmac::{Hmac, KeyInit, Mac};
use model::{DatasetId, ObjectCondition};
use nfs_v4::{
    ArgOp, CompoundArgs, CompoundRes, CreateMode4, LockOwner4, LockType4, Locker4, OpenClaim4,
    OpenFlag4, OpenOwner4, ResOpData, Stateid4,
};
use onc_xdr::{Pack, Unpack};
use pki::{CaAuthority, JoinToken};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket},
    ops::Deref,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    AgentClient, ClientConfig, ControllerClient, ObjectClient, ReplicationClient,
    bootstrap::write_pki_files_atomic,
    http_client::{HttpClient, HttpClientConfig, HttpRequest, HttpResponse, Method, TlsMode},
};

const ADMIN_PW: &str = "Gamja-MSA-E2E-Admin-Pass-2026!";

#[derive(Clone, Copy, Debug)]
pub(crate) enum SiblingBin {
    Cli,
    Agent,
    ConsoleAdmin,
    ConsoleUser,
    Controller,
    GwSqs,
    GwRdb,
    GwFunction,
    GwKvstore,
    GwNfs,
    GwRegistry,
    GwS3,
    GwTable,
    GwWebdav,
    Id,
}

impl SiblingBin {
    fn path(self) -> PathBuf {
        let name = match self {
            Self::Cli => "gamja",
            Self::Agent => "gamja-agent",
            Self::ConsoleAdmin => "gamja-console-admin",
            Self::ConsoleUser => "gamja-console-user",
            Self::Controller => "gamja-controller",
            Self::GwSqs => "gamja-gw-sqs",
            Self::GwRdb => "gamja-gw-rdb",
            Self::GwFunction => "gamja-gw-function",
            Self::GwKvstore => "gamja-gw-kvstore",
            Self::GwNfs => "gamja-gw-nfs",
            Self::GwRegistry => "gamja-gw-registry",
            Self::GwS3 => "gamja-gw-s3",
            Self::GwTable => "gamja-gw-table",
            Self::GwWebdav => "gamja-gw-webdav",
            Self::Id => "gamja-id",
        };
        let p = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join(name);
        assert!(
            p.is_file(),
            "missing sibling binary {}; run `mise run build`",
            p.display()
        );
        p
    }
}

pub(crate) struct ProcessGuard {
    name: String,
    child: Child,
    stderr_path: PathBuf,
}
impl ProcessGuard {
    pub(crate) fn spawn(name: &str, mut cmd: Command, logs: &Path) -> Self {
        let (s, sub_ns) = model::time::now_parts();
        let ns = u128::from(s) * 1_000_000_000 + u128::from(sub_ns);
        let stderr_path = logs.join(format!("{name}-{ns}.stderr.log"));
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::from(File::create(&stderr_path).unwrap()))
            .spawn()
            .unwrap();
        Self {
            name: name.into(),
            child,
            stderr_path,
        }
    }
    #[allow(clippy::disallowed_methods)]
    fn stderr(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }
    pub(crate) fn kill_and_wait(&mut self) {
        let _ = self.child.kill();
        assert!(!self.child.wait().unwrap().success());
    }
    fn terminate_and_wait(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .output();
        let dl = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                assert!(
                    st.success(),
                    "{} SIGTERM ({st}):\n{}",
                    self.name,
                    self.stderr()
                );
                return;
            }
            assert!(
                Instant::now() < dl,
                "{} SIGTERM timeout:\n{}",
                self.name,
                self.stderr()
            );
            thread::sleep(Duration::from_millis(25));
        }
    }
}
impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = (self.child.kill(), self.child.wait());
        if thread::panicking() {
            let s = self.stderr();
            if !s.is_empty() {
                eprintln!("=== {} stderr ===\n{s}", self.name);
            }
        }
    }
}

const PORT_RANGE_START: u16 = 20_000;
const PORT_BLOCK_SIZE: u16 = 50;
const PORT_BLOCK_COUNT: usize = 240; // 20_000..32_000 (outside Linux/macOS ephemeral ranges)

static NEXT_PORT_BLOCK: AtomicUsize = AtomicUsize::new(0);

/// Kernel-enforced disjoint port block lease for a single E2E test run.
///
/// Holding `_anchor` bound on the block's base port guarantees that no other test —
/// whether in the same process, another nextest worker, or an independent run with a
/// distinct `TMPDIR` — can claim any port in `[base + 1, base + PORT_BLOCK_SIZE)` until
/// this lease drops (with zero lock files on disk).
pub(crate) struct PortLease {
    _anchor: TcpListener,
    addrs: Vec<SocketAddr>,
}

impl Deref for PortLease {
    type Target = [SocketAddr];

    fn deref(&self) -> &[SocketAddr] {
        &self.addrs
    }
}

pub(crate) fn reserve_loopback_addrs(count: usize) -> PortLease {
    let offset = (std::process::id() as usize).wrapping_mul(17);
    let step = NEXT_PORT_BLOCK.fetch_add(1, Ordering::Relaxed);
    reserve_loopback_addrs_from(count, offset.wrapping_add(step) % PORT_BLOCK_COUNT)
}

fn reserve_loopback_addrs_from(count: usize, start_block: usize) -> PortLease {
    assert!(
        count < usize::from(PORT_BLOCK_SIZE),
        "requested {count} ports exceeds block capacity {}",
        PORT_BLOCK_SIZE - 1
    );
    for i in 0..PORT_BLOCK_COUNT {
        let block = (start_block + i) % PORT_BLOCK_COUNT;
        let base = PORT_RANGE_START + (block as u16) * PORT_BLOCK_SIZE;
        let Ok(anchor) = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, base))) else {
            continue;
        };
        let (mut held, mut addrs) = (Vec::with_capacity(count), Vec::with_capacity(count));
        for delta in 1..PORT_BLOCK_SIZE {
            if addrs.len() == count {
                break;
            }
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, base + delta));
            if let (Ok(tcp), Ok(udp)) = (TcpListener::bind(addr), UdpSocket::bind(addr)) {
                held.push((tcp, udp));
                addrs.push(addr);
            }
        }
        if addrs.len() == count {
            drop(held);
            return PortLease {
                _anchor: anchor,
                addrs,
            };
        }
    }
    panic!("exhausted all {PORT_BLOCK_COUNT} disjoint E2E port blocks for {count} ports");
}

pub(crate) fn run_bin_ok(bin: SiblingBin, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin.path());
    cmd.args(args);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{bin:?} {args:?} failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

pub(crate) fn http_get_raw(
    addr: SocketAddr,
    path: &str,
) -> std::result::Result<(u16, String), String> {
    let mut s =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| e.to_string())?;
    let mut raw = String::new();
    s.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    let st = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| raw.clone())?;
    Ok((
        st,
        raw.split_once("\r\n\r\n")
            .map(|(_, b)| b.into())
            .unwrap_or_default(),
    ))
}

pub(crate) fn spawn_svc(
    bin: SiblingBin,
    name: &str,
    args: &[&str],
    env_lines: &str,
    maddr: SocketAddr,
    logs: &Path,
) -> ProcessGuard {
    let mut cmd = Command::new(bin.path());
    cmd.args(args);
    for l in env_lines.lines() {
        if let Some((k, v)) = l.trim().split_once('=') {
            cmd.env(k, v);
        }
    }
    let mut g = ProcessGuard::spawn(name, cmd, logs);
    let dl = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(st) = g.child.try_wait().unwrap() {
            panic!("{name} exited early ({st}):\n{}", g.stderr());
        }
        if let Ok((200, _)) = http_get_raw(maddr, "/readyz") {
            return g;
        }
        assert!(
            Instant::now() < dl,
            "{name} /readyz timeout at {maddr}:\n{}",
            g.stderr()
        );
        thread::sleep(Duration::from_millis(40));
    }
}

pub(crate) fn wait_until<T>(secs: u64, msg: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let dl = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < dl, "timeout: {msg}");
        thread::sleep(Duration::from_millis(60));
    }
}

fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}
pub(crate) fn id_replica(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}
pub(crate) fn id_group(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}
fn hex_lower(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
fn hmac256(k: &[u8], m: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(k).unwrap();
    mac.update(m);
    mac.finalize().into_bytes().to_vec()
}

/// Client for every gateway listener that serves only cluster mTLS (`gw-table` `:8000`,
/// `gw-sqs` `:8085`, `gw-rdb` `:8086`, `gw-function` `:8087`, `gamja-id` `:8084`, `gw-s3`
/// `:9000`, `gw-registry`, `gw-webdav` `:8081`, and both console surfaces `:8080`).
/// It reaches them the way `gamja-edge` does: it presents a `PeerRole::Edge` leaf (enrolled
/// from the test controller with a join token, or signed by the direct-mode CA) and verifies
/// the gateway leaf against the cluster CA and its `127.0.0.1` SAN. It offers only `http/1.1`
/// ALPN, which every such listener serves next to `h2`.
#[derive(Clone)]
pub(crate) struct EdgePeerClient {
    http: HttpClient,
    tls: Arc<tokio_rustls::rustls::ClientConfig>,
}

impl EdgePeerClient {
    pub(crate) fn enroll(cc: &ControllerClient, controller: &str, node_id: &str) -> Self {
        let token = JoinToken::parse(&issue_token_rpc(cc, PeerRole::Edge, node_id)).unwrap();
        let (reply, keypair) = ControllerClient::enroll_with_token(
            &[controller.to_owned()],
            &token,
            node_id,
            vec!["localhost".into()],
            vec!["127.0.0.1".into()],
        )
        .unwrap();
        Self::from_pem(
            reply.cert_pem.as_bytes(),
            keypair.key_pem.as_bytes(),
            reply.ca_cert_pem.as_bytes(),
            HttpClientConfig::default(),
        )
    }

    /// Build the client from an `Edge` leaf generation; `base` carries pool settings
    /// (e.g. `pool_max_idle_per_host: 0` across gateway rolling restarts).
    pub(crate) fn from_pem(
        cert_pem: &[u8],
        key_pem: &[u8],
        ca_pem: &[u8],
        base: HttpClientConfig,
    ) -> Self {
        let material = pki::tls::ClusterPeerMaterial::from_pem(cert_pem, key_pem, ca_pem).unwrap();
        let mut tls = (*material.client_config().unwrap()).clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tls = Arc::new(tls);
        let http = HttpClient::new(HttpClientConfig {
            tls: TlsMode::Custom(Arc::clone(&tls)),
            https_only: true,
            ..base
        })
        .unwrap();
        Self { http, tls }
    }

    /// `https://` origin of a cluster mTLS listener at `addr`.
    pub(crate) fn origin(addr: SocketAddr) -> String {
        format!("https://{addr}")
    }

    /// Send one request over the verified `PeerRole::Edge` mTLS hop, declaring HTTPS ingress
    /// (`x-forwarded-proto: https`) unless the caller overrides it (#989).
    pub(crate) async fn send(
        &self,
        mut req: HttpRequest,
    ) -> std::result::Result<HttpResponse, transport::http_client::HttpClientError> {
        if !req.headers.contains_key("x-forwarded-proto") {
            req = req.header("x-forwarded-proto", "https").unwrap();
        }
        self.http.send(req).await
    }

    /// Send one SigV4-signed request to a cluster mTLS gateway listener at `addr`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn sigv4(
        &self,
        addr: SocketAddr,
        svc: &str,
        ak: &str,
        sk: &str,
        method: &str,
        path: &str,
        target: Option<&str>,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        let r = sigv4_send(
            self,
            "https",
            addr,
            svc,
            ak,
            sk,
            method,
            path,
            target,
            &[],
            body,
        )
        .await;
        (r.status.as_u16(), r.body.to_vec())
    }

    /// [`Self::sigv4`] for an S3 request that also signs and sends the `x-amz-*` `headers`
    /// (e.g. `x-amz-server-side-encryption`); returns the whole response.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn s3_with_headers(
        &self,
        addr: SocketAddr,
        ak: &str,
        sk: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> HttpResponse {
        sigv4_send(
            self, "https", addr, "s3", ak, sk, method, path, None, headers, body,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn sigv4_send(
    c: &EdgePeerClient,
    scheme: &str,
    addr: SocketAddr,
    svc: &str,
    ak: &str,
    sk: &str,
    method: &str,
    path: &str,
    target: Option<&str>,
    extra: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let secs = model::time::now_secs();
    let (sec, min, hr, z) = (
        (secs % 60) as u32,
        ((secs / 60) % 60) as u32,
        ((secs / 3600) % 24) as u32,
        (secs / 86400) as i64 + 719468,
    );
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (d, m) = (
        (doy - (153 * mp + 2) / 5 + 1) as u32,
        (if mp < 10 { mp + 3 } else { mp - 9 }) as u32,
    );
    let ds = format!(
        "{:04}{m:02}{d:02}",
        yoe as i64 + era * 400 + i64::from(m <= 2)
    );
    let (amz, host, ph) = (
        format!("{ds}T{hr:02}{min:02}{sec:02}Z"),
        addr.to_string(),
        hex_lower(&Sha256::digest(body)),
    );

    let mut hdrs = vec![
        ("host", host.as_str()),
        (contracts::headers::amz::CONTENT_SHA256, ph.as_str()),
        (contracts::headers::amz::DATE, amz.as_str()),
    ];
    if let Some(t) = target {
        hdrs.push((contracts::headers::amz::TARGET, t));
    }
    hdrs.extend_from_slice(extra);
    hdrs.sort_by_key(|(k, _)| *k);
    let ch: String = hdrs
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let sh = hdrs.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(";");
    let scope = format!("{ds}/us-east-1/{svc}/aws4_request");
    let sts = format!(
        "AWS4-HMAC-SHA256\n{amz}\n{scope}\n{}",
        hex_lower(&Sha256::digest(
            format!("{method}\n{path}\n\n{ch}\n{sh}\n{ph}").as_bytes()
        ))
    );
    let mut k = hmac256(format!("AWS4{sk}").as_bytes(), ds.as_bytes());
    for part in [&b"us-east-1"[..], svc.as_bytes(), b"aws4_request"] {
        k = hmac256(&k, part);
    }
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={sh}, Signature={}",
        hex_lower(&hmac256(&k, sts.as_bytes()))
    );

    let mut req = HttpRequest::new(
        Method::from_bytes(method.as_bytes()).unwrap(),
        format!("{scheme}://{host}{path}"),
    )
    .header("host", &host)
    .unwrap()
    .header(contracts::headers::amz::DATE, &amz)
    .unwrap()
    .header(contracts::headers::amz::CONTENT_SHA256, &ph)
    .unwrap()
    .header("authorization", &auth)
    .unwrap();
    if let Some(t) = target {
        req = req
            .header(contracts::headers::amz::TARGET, t)
            .unwrap()
            .header("content-type", "application/x-amz-json-1.0")
            .unwrap();
    } else if svc != "s3" {
        req = req.header("content-type", "application/json").unwrap();
    }
    for (k, v) in extra {
        req = req.header(k, v).unwrap();
    }
    c.send(req.body(body.to_vec())).await.unwrap()
}

async fn s3(
    c: &EdgePeerClient,
    a: SocketAddr,
    ak: &str,
    sk: &str,
    m: &str,
    p: &str,
    b: &[u8],
) -> (u16, Vec<u8>) {
    c.sigv4(a, "s3", ak, sk, m, p, None, b).await
}

async fn create_sa(
    c: &EdgePeerClient,
    con_o: &str,
    ck: &str,
    csrf: &str,
    name: &str,
    policy_json: &str,
) -> (String, String) {
    let r = c
        .send(
            HttpRequest::post(format!("{con_o}/auth/v1/static-keys"))
                .header("origin", con_o)
                .unwrap()
                .header("cookie", ck)
                .unwrap()
                .header("x-csrf-token", csrf)
                .unwrap()
                .header("content-type", "application/json")
                .unwrap()
                .body(
                    serde_json::to_vec(&json!({
                        "name": name,
                        "description": "e2e",
                        "policy_json": policy_json,
                    }))
                    .unwrap(),
                ),
        )
        .await
        .unwrap();
    assert_eq!(
        r.status,
        201,
        "create static key failed: {}",
        r.text().unwrap_or_default()
    );
    let v: Value = r.json().unwrap();
    (
        v["access_key"].as_str().unwrap().to_owned(),
        v["secret_access_key"].as_str().unwrap().to_owned(),
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn provision_e2e_sa(
    edge: &EdgePeerClient,
    dir: &Path,
    tag: &str,
    a_bind: SocketAddr,
    a_met: SocketAddr,
    auth: &str,
    logs: &Path,
    policy_json: &str,
) -> (String, String) {
    let mut conp = spawn_console(
        SiblingBin::ConsoleAdmin,
        dir,
        tag,
        a_bind,
        a_met,
        auth,
        logs,
    );
    let con_o = EdgePeerClient::origin(a_bind);
    let (ck, csrf) = login_admin(edge, &con_o).await;
    let creds = create_sa(edge, &con_o, &ck, &csrf, &format!("sa-{tag}"), policy_json).await;
    conp.terminate_and_wait();
    creds
}

struct Nfs {
    s: TcpStream,
    xid: u32,
    cid: u64,
}
impl Nfs {
    fn connect(addr: SocketAddr, tag: &[u8]) -> Self {
        let s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut n = Self { s, xid: 1, cid: 0 };
        let r = n.call(vec![ArgOp::Setclientid {
            client_verifier: [7; 8],
            client_id: tag.into(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }]);
        let ResOpData::Setclientid {
            clientid,
            confirm_verifier,
        } = r.results[0].data
        else {
            panic!()
        };
        assert_eq!(
            n.call(vec![ArgOp::SetclientidConfirm {
                clientid,
                verifier: confirm_verifier
            }])
            .status,
            0
        );
        n.cid = clientid;
        n
    }
    fn call(&mut self, ops: Vec<ArgOp>) -> CompoundRes {
        let (xid, mut body, mut pkt) = (self.xid, Vec::new(), Vec::new());
        self.xid += 1;
        CompoundArgs {
            tag: String::new(),
            minorversion: 0,
            ops,
        }
        .pack(&mut body)
        .unwrap();
        let hdr = [
            xid,
            0,
            2,
            100003,
            4,
            1,
            1,
            24,
            0,
            4,
            u32::from_be_bytes(*b"msa4"),
            0,
            0,
            0,
            0,
            0,
        ];
        for w in hdr {
            pkt.extend_from_slice(&w.to_be_bytes());
        }
        pkt.extend_from_slice(&body);
        self.s
            .write_all(&(0x8000_0000u32 | pkt.len() as u32).to_be_bytes())
            .unwrap();
        self.s.write_all(&pkt).unwrap();
        let mut h = [0u8; 4];
        self.s.read_exact(&mut h).unwrap();
        let mut resp = vec![0u8; (u32::from_be_bytes(h) & 0x7fff_ffff) as usize];
        self.s.read_exact(&mut resp).unwrap();
        CompoundRes::unpack(&mut &resp[24..]).unwrap().0
    }
    fn open(&mut self, owner: &[u8], name: &str) -> (Vec<u8>, Stateid4, u32) {
        let r = self.call(vec![
            ArgOp::Putrootfh,
            ArgOp::Open {
                seqid: 1,
                share_access: 3,
                share_deny: 0,
                owner: OpenOwner4 {
                    clientid: self.cid,
                    owner: owner.into(),
                },
                openhow: OpenFlag4::Create {
                    mode: CreateMode4::Unchecked,
                    attrs: vec![0; 8],
                },
                claim: OpenClaim4::Null(name.into()),
            },
            ArgOp::Getfh,
        ]);
        let (ResOpData::Open { stateid, .. }, ResOpData::Fh(fh)) =
            (&r.results[1].data, &r.results[2].data)
        else {
            panic!()
        };
        let fh = fh.clone();
        let ResOpData::Stateid(id) = self
            .call(vec![
                ArgOp::Putfh(fh.clone()),
                ArgOp::OpenConfirm {
                    stateid: sid_b(*stateid),
                    seqid: 2,
                },
            ])
            .results[1]
            .data
        else {
            panic!()
        };
        (fh, id, 3)
    }
    fn lock(&mut self, fh: &[u8], oid: Stateid4, seq: u32, own: &[u8]) -> Stateid4 {
        let r = self.call(vec![
            ArgOp::Putfh(fh.into()),
            ArgOp::Lock {
                locktype: LockType4::WriteLt,
                reclaim: false,
                offset: 0,
                length: 4096,
                locker: Locker4::NewLockOwner {
                    open_seqid: seq,
                    open_stateid: oid,
                    lock_seqid: 0,
                    lock_owner: LockOwner4 {
                        clientid: self.cid,
                        owner: own.into(),
                    },
                },
            },
        ]);
        let ResOpData::Stateid(id) = r.results[1].data else {
            panic!()
        };
        id
    }
    fn renew(&mut self) -> u32 {
        self.call(vec![ArgOp::Renew { clientid: self.cid }]).status
    }
    fn write(&mut self, fh: &[u8], id: Stateid4, off: u64, d: &[u8]) {
        assert_eq!(
            self.call(vec![
                ArgOp::Putfh(fh.into()),
                ArgOp::Write {
                    stateid: sid_b(id),
                    offset: off,
                    stable: 2,
                    data: d.into()
                }
            ])
            .status,
            0
        );
    }
    fn read(&mut self, fh: &[u8], id: Stateid4, off: u64, n: u32) -> Vec<u8> {
        let r = self.call(vec![
            ArgOp::Putfh(fh.into()),
            ArgOp::Read {
                stateid: sid_b(id),
                offset: off,
                count: n,
            },
        ]);
        let ResOpData::Read { data, .. } = &r.results[1].data else {
            panic!()
        };
        data.clone()
    }
}
fn sid_b(id: Stateid4) -> [u8; 16] {
    let mut o = Vec::new();
    id.pack(&mut o).unwrap();
    o.try_into().unwrap()
}

struct MockIdp {
    issuer: String,
    key: SigningKey,
    stop: Arc<AtomicBool>,
    th: Option<thread::JoinHandle<()>>,
}
impl MockIdp {
    fn start() -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let (issuer, key) = (
            format!("http://{}", l.local_addr().unwrap()),
            SigningKey::from_bytes(&[0x42; 32]),
        );
        let jwks = format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"msa-e2e-kid","x":"{}"}}]}}"#,
            URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())
        );
        let (stop, iss) = (Arc::new(AtomicBool::new(false)), issuer.clone());
        let s2 = stop.clone();
        let th = thread::spawn(move || {
            while !s2.load(Ordering::Acquire) {
                let Ok((mut st, _)) = l.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = (
                    st.set_nonblocking(false),
                    st.set_read_timeout(Some(Duration::from_secs(2))),
                );
                let mut buf = [0u8; 2048];
                let n = st.read(&mut buf).unwrap_or(0);
                let path = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .and_then(|ln| ln.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                let body = if path == "/jwks" {
                    jwks.clone()
                } else {
                    format!(
                        r#"{{"issuer":"{iss}","authorization_endpoint":"{iss}/a","token_endpoint":"{iss}/t","jwks_uri":"{iss}/jwks","code_challenge_methods_supported":["S256"]}}"#
                    )
                };
                let _ = write!(
                    st,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self {
            issuer,
            key,
            stop,
            th: Some(th),
        }
    }
    fn sign(&self, aud: &str) -> String {
        let now = model::time::now_secs();
        let claims = json!({"iss": self.issuer, "sub": "pub", "aud": aud, "iat": now - 1, "exp": now + 600, "groups": ["operators"], "roles": ["registry-admin"]});
        let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        h.kid = Some("msa-e2e-kid".into());
        jsonwebtoken::encode(
            &h,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_der(self.key.to_pkcs8_der().unwrap().as_bytes()),
        )
        .unwrap()
    }
}
impl Drop for MockIdp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

async fn login_admin(c: &EdgePeerClient, o: &str) -> (String, String) {
    let r = c
        .send(
            HttpRequest::post(format!("{o}/auth/local/login"))
                .header("origin", o)
                .unwrap()
                .header("content-type", "application/json")
                .unwrap()
                .body(format!(r#"{{"username":"admin","password":"{ADMIN_PW}"}}"#)),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    let ck = r
        .headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.split(';').next().map(str::to_owned))
        .unwrap();
    let v: Value = r.json().unwrap();
    (ck, v["csrf_token"].as_str().unwrap().into())
}

async fn exec_2step(c: &EdgePeerClient, o: &str, ck: &str, csrf: &str, op: Value) -> Value {
    let post = |path: &str, b: Value| {
        c.send(
            HttpRequest::post(format!("{o}{path}"))
                .header("origin", o)
                .unwrap()
                .header("cookie", ck)
                .unwrap()
                .header("x-csrf-token", csrf)
                .unwrap()
                .header("content-type", "application/json")
                .unwrap()
                .body(serde_json::to_vec(&b).unwrap()),
        )
    };
    let prev: Value = post("/console/api/admin/ops/preview", json!({"op": op}))
        .await
        .unwrap()
        .json()
        .unwrap();
    let r = post("/console/api/admin/ops", json!({"op": op, "confirmation_token": prev["confirmation_token"], "confirm_target": prev["expected_confirmation"]})).await.unwrap();
    assert_eq!(r.status, 200);
    let v: Value = r.json().unwrap();
    assert_eq!(v["ok"], true);
    v
}

pub(crate) fn init_single_controller(
    dir: &Path,
    addr: SocketAddr,
    m: SocketAddr,
    cid: &str,
    grp: u8,
    logs: &Path,
) -> (ProcessGuard, String, PathBuf) {
    let (origin, state, cfg) = (
        format!("https://{addr}"),
        dir.join("ctrl-1"),
        dir.join("ctrl-1.json"),
    );
    fs::write(&cfg, serde_json::to_vec(&json!({"cluster_id":cid,"group_id":id_group(grp),"replica_id":id_replica(1),"node_id":"ctrl-1","bind":addr,"advertise_addr":origin,"metrics_bind":m,"state_dir":state,"peers":[],"cert_dns_names":["localhost"],"cert_ip_addrs":["127.0.0.1"],"heartbeat_interval_ms":150,"election_timeout_min_ms":400,"election_timeout_max_ms":800})).unwrap()).unwrap();
    run_bin_ok(
        SiblingBin::Controller,
        &["init", cfg.to_str().unwrap()],
        &[],
    );
    let g = spawn_svc(
        SiblingBin::Controller,
        "gamja-controller",
        &["serve", cfg.to_str().unwrap()],
        "GAMJA_CTRL_FAILOVER_GRACE_MS=1000\nGAMJA_CTRL_FAILOVER_CHECK_MS=250",
        m,
        logs,
    );
    (g, origin, state.join("pki"))
}

pub(crate) fn issue_token_rpc(c: &ControllerClient, role: PeerRole, hint: &str) -> String {
    c.issue_join_token(&JoinTokenSpec {
        role,
        node_hint: Some(hint.into()),
        ttl_secs: 600,
        max_uses: 1,
    })
    .unwrap()
    .token
}

#[allow(clippy::disallowed_methods)]
pub(crate) fn read_pki_bundle(d: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    (
        fs::read(d.join("ca.crt")).unwrap(),
        fs::read(d.join("tls.crt")).unwrap(),
        fs::read(d.join("tls.key")).unwrap(),
    )
}

pub(crate) struct ReplClusterCfg {
    pub(crate) cfgs: [PathBuf; 3],
    pub(crate) pkis: [PathBuf; 3],
}

pub(crate) fn spawn_repl_agent(
    i: usize,
    cfg: &ReplClusterCfg,
    ctrl: &str,
    tok: Option<&str>,
    m: SocketAddr,
    logs: &Path,
) -> ProcessGuard {
    let nid = format!("agent-{}", i + 1);
    let mut env = format!(
        "GAMJA_NODE_ID={nid}\nGAMJA_CONTROLLER={ctrl}\nGAMJA_PKI_DIR={}\nGAMJA_HEARTBEAT_INTERVAL_MS=250",
        cfg.pkis[i].display()
    );
    if let Some(t) = tok {
        env.push_str(&format!("\nGAMJA_JOIN_TOKEN={t}"));
    }
    spawn_svc(
        SiblingBin::Agent,
        &nid,
        &["serve", cfg.cfgs[i].to_str().unwrap()],
        &env,
        m,
        logs,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn boot_replicated_agents(
    dir: &Path,
    ctrl_o: &str,
    cc: &ControllerClient,
    grp: ReplicaGroupId,
    rids: [ReplicaId; 3],
    addrs: [SocketAddr; 3],
    metrics: [SocketAddr; 3],
    logs: &Path,
) -> (ReplClusterCfg, [ProcessGuard; 3]) {
    let (mut cfgs, mut pkis) = (Vec::with_capacity(3), Vec::with_capacity(3));
    for i in 0..3usize {
        let (nid, ndir) = (
            format!("agent-{}", i + 1),
            dir.join(format!("agent-{}", i + 1)),
        );
        fs::create_dir_all(&ndir).unwrap();
        let img = ndir.join("pool.img");
        run_bin_ok(
            SiblingBin::Cli,
            &["storage", "create-image", img.to_str().unwrap(), "67108864"],
            &[],
        );
        let peers: String = (0..3).filter(|&p| p != i).map(|p| format!("\n[[replication.peers]]\nreplica_id=\"{}\"\nnode=\"agent-{}\"\nrack=\"rack-{}\"\naddress=\"{}\"\nquorum=true\n", rids[p].to_hex(), p + 1, p + 1, addrs[p])).collect();
        let role = if i == 0 { "primary" } else { "follower" };
        let p = dir.join(format!("{nid}.toml"));
        fs::write(&p, format!(
            "node_id=\"{nid}\"\nrack=\"rack-{}\"\ndevices=[{:?}]\nrpc_bind=\"{}\"\nmetrics_bind=\"{}\"\nheartbeat_interval_ms=250\nallow_console_admin=true\nbuckets_enabled=true\nshares_enabled=false\n[gc]\ninterval_secs=0\n[ec]\nauto_seal_interval_secs=0\norphan_scrub_interval_secs=0\n[replication]\nreplica_id=\"{}\"\ngroup_id=\"{}\"\nrole=\"{role}\"\nterm=1\ncatchup_directory={:?}\nrpc_timeout_ms=1500\n{peers}",
            i + 1, img.to_str().unwrap(), addrs[i], metrics[i], rids[i].to_hex(), grp.to_hex(),
            ndir.join("catchup").to_str().unwrap(),
        )).unwrap();
        cfgs.push(p);
        pkis.push(dir.join(format!("pki-{nid}")));
    }
    let rcfg = ReplClusterCfg {
        cfgs: cfgs.try_into().unwrap(),
        pkis: pkis.try_into().unwrap(),
    };
    let toks = [
        issue_token_rpc(cc, PeerRole::Agent, "agent-1"),
        issue_token_rpc(cc, PeerRole::Agent, "agent-2"),
        issue_token_rpc(cc, PeerRole::Agent, "agent-3"),
    ];
    let (a2, a3, a1) = (
        spawn_repl_agent(1, &rcfg, ctrl_o, Some(&toks[1]), metrics[1], logs),
        spawn_repl_agent(2, &rcfg, ctrl_o, Some(&toks[2]), metrics[2], logs),
        spawn_repl_agent(0, &rcfg, ctrl_o, Some(&toks[0]), metrics[0], logs),
    );
    wait_until(15, "3 repl agents", || {
        let s = cc.cluster_snapshot().ok()?;
        (s.agents.len() == 3
            && s.replica_groups.len() == 1
            && s.replica_groups[0].members.len() == 3
            && s.replica_groups[0].leader_replica == rids[0])
            .then_some(())
    });
    (rcfg, [a1, a2, a3])
}

fn spawn_s3(
    _dir: &Path,
    tag: &str,
    a: SocketAddr,
    m: SocketAddr,
    auth: &str,
    logs: &Path,
) -> ProcessGuard {
    spawn_svc(
        SiblingBin::GwS3,
        &format!("s3-{tag}"),
        &["serve"],
        &format!("GAMJA_NODE_ID=gw-s3-{tag}\nGAMJA_S3_BIND={a}\nGAMJA_METRICS_BIND={m}\n{auth}"),
        m,
        logs,
    )
}
fn spawn_nfs(a: SocketAddr, m: SocketAddr, auth: &str, logs: &Path) -> ProcessGuard {
    spawn_svc(
        SiblingBin::GwNfs,
        "nfs",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=gw-nfs-1\nGAMJA_NFS_BIND={a}\nGAMJA_METRICS_BIND={m}\nGAMJA_NFS_DATASET=20\nGAMJA_NFS_ALLOWED_PEERS=127.0.0.1/32,::1/128\nGAMJA_NFS_ROOT_SQUASH=false\n{auth}"
        ),
        m,
        logs,
    )
}
/// Spawn one feature-isolated console binary (`gamja-console-user` or `gamja-console-admin`).
fn spawn_console(
    bin: SiblingBin,
    _dir: &Path,
    tag: &str,
    a: SocketAddr,
    m: SocketAddr,
    auth: &str,
    logs: &Path,
) -> ProcessGuard {
    spawn_svc(
        bin,
        &format!("con-{tag}"),
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=console-{tag}\nGAMJA_CONSOLE_BIND={a}\nGAMJA_METRICS_BIND={m}\nGAMJA_PUBLIC_ORIGIN=https://{a}\nGAMJA_ALLOW_INSECURE_LOOPBACK=true\nGAMJA_ADMIN_BOOTSTRAP_PASSWORD={ADMIN_PW}\n{auth}",
        ),
        m,
        logs,
    )
}
/// Join-token enrollment env; the leaf carries the `localhost`/`127.0.0.1` SANs that
/// [`EdgePeerClient`] verifies on the cluster mTLS gateway listeners.
pub(crate) fn cauth(co: &str, tok: &str, pki: &Path) -> String {
    format!(
        "GAMJA_CONTROLLER={co}\nGAMJA_JOIN_TOKEN={tok}\nGAMJA_PKI_DIR={}\nGAMJA_CERT_DNS=localhost\nGAMJA_CERT_IPS=127.0.0.1",
        pki.display()
    )
}

#[test]
fn msa_auto_join_token_mtls_bootstrap() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();
        let a = reserve_loopback_addrs(18);
        let (ctrl, co, pki) = init_single_controller(dir.path(), a[0], a[1], "msa-e2e-1", 1, &logs);
        let issue = |role: &str, nid: &str| -> String {
            let line = format!("join-token issue {role} --node-id {nid} --max-uses 1 --controller {co} --pki-dir {}", pki.display());
            let args: Vec<&str> = line.split_whitespace().collect();
            serde_json::from_slice::<Value>(&run_bin_ok(SiblingBin::Cli, &args, &[]).stdout).unwrap()["token"].as_str().unwrap().to_owned()
        };
        let (t_ag, t_s3, t_nfs, t_reg, t_dav, t_con) = (
            issue("agent", "agent-1"), issue("gateway-s3", "gw-s3-1"), issue("gateway-nfs", "gw-nfs-1"),
            issue("gateway-registry", "gw-reg-1"), issue("gateway-webdav", "gw-dav-1"), issue("console", "console-1"),
        );
        let t_con_user = issue("console", "console-user-1");
        let t_id = issue("id-vault", "id-vault-1");

        let img = dir.path().join("agent1.img");
        run_bin_ok(SiblingBin::Cli, &["storage", "create-image", img.to_str().unwrap(), "67108864"], &[]);
        let agent = spawn_svc(SiblingBin::Agent, "agent", &["serve"], &format!(
            "GAMJA_NODE_ID=agent-1\nGAMJA_RACK=rack-a\nGAMJA_DEVICES={}\nGAMJA_AGENT_BIND={}\nGAMJA_METRICS_BIND={}\nGAMJA_HEARTBEAT_INTERVAL_MS=300\nGAMJA_AGENT_ALLOW_CONSOLE_ADMIN=true\nGAMJA_NFS_DATASET=20\nGAMJA_NFS_CREATE=true\nGAMJA_NFS_ROOT_MODE=777\n{}",
            img.display(), a[2], a[3], cauth(&co, &t_ag, &dir.path().join("pki-ag"))
        ), a[3], &logs);
        wait_until(15, "agent-1 status", || {
            let out = run_bin_ok(SiblingBin::Cli, &["status", "--controller", &co, "--pki-dir", pki.to_str().unwrap()], &[]);
            serde_json::from_slice::<Value>(&out.stdout).unwrap()["agents"].as_array().is_some_and(|xs| xs.iter().any(|x| x["node_id"] == "agent-1")).then_some(())
        });
        assert!(matches!(ControllerClient::enroll_with_token(std::slice::from_ref(&co), &JoinToken::parse(&t_ag).unwrap(), "rogue", vec![], vec!["127.0.0.1".into()]), Err(model::Error::Unauthorized) | Err(model::Error::Conflict(_))));

        let nfsp = spawn_nfs(a[6], a[7], &cauth(&co, &t_nfs, &dir.path().join("pki-nfs")), &logs);
        let idp = MockIdp::start();
        let (reg_o, reg_c) = (EdgePeerClient::origin(a[8]), dir.path().join("reg.toml"));
        let con_o = EdgePeerClient::origin(a[12]);
        let conp = spawn_console(SiblingBin::ConsoleAdmin, dir.path(), "1", a[12], a[13], &cauth(&co, &t_con, &dir.path().join("pki-con")), &logs);
        let edge = EdgePeerClient::enroll(&ControllerClient::connect_mtls_files(vec![co.clone()], &pki).unwrap(), &co, "edge-1");
        let http = edge.clone();
        let (cc, ccs) = login_admin(&http, &con_o).await;
        for (path, body) in [
            ("/auth/v1/authz/namespaces/root", json!({"display_name": "Root"})),
            ("/auth/v1/authz/roles/root/stack-cli", json!({"trust_policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]},"inline_policy_json":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","stack:*"],"Resource":"*"}]},"enabled":true})),
            ("/auth/v1/authz/policies/root/publisher-pol", json!({"policy_json": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["registry:*"], "Resource": "*"}]}})),
            ("/auth/v1/authz/roles/root/publisher", json!({"trust_policy_json": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sts:AssumeRoleWithWebIdentity", "Condition": {"StringEquals": {"gamja:sub": "pub"}}}]}, "attached_policies": ["publisher-pol"], "enabled": true})),
        ] {
            let r = http.send(HttpRequest::put(format!("{con_o}{path}")).header("origin", &con_o).unwrap().header("cookie", &cc).unwrap().header("x-csrf-token", &ccs).unwrap().header("content-type", "application/json").unwrap().body(serde_json::to_vec(&body).unwrap())).await.unwrap();
            assert_eq!(r.status, 200, "authz setup {path} failed: {}", r.text().unwrap_or_default());
        }
        // #647: SSE-KMS over the production `gw-s3 -> gamja-id` cluster mTLS hop. `gamja-id`
        // auto-unseals, the KMS principal owns `alias/gamja/s3` in its namespace, and `gw-s3`
        // wraps/unwraps every object DEK through that key with its `GatewayS3` leaf.
        let id_o = EdgePeerClient::origin(a[16]);
        // Registry delegates web identity issuance to the live ID Vault over mTLS.
        let verifier = format!("[auth.oidc]\nissuer={:?}\nclient_id=\"gamja-registry\"\nallowed_algorithms=[\"EdDSA\"]\n", idp.issuer);
        let id_c = dir.path().join("id.toml");
        fs::write(&id_c, format!("allow_loopback_webhooks=true\n{verifier}")).unwrap();
        let idvp = spawn_svc(SiblingBin::Id, "id", &["serve", id_c.to_str().unwrap()], &format!(
            "GAMJA_NODE_ID=id-vault-1\nGAMJA_ID_VAULT_BIND={}\nGAMJA_METRICS_BIND={}\nGAMJA_PUBLIC_ORIGIN={id_o}\nGAMJA_ID_VAULT_UNSEAL_KEY={}\n{}",
            a[16], a[17], "5a".repeat(32), cauth(&co, &t_id, &dir.path().join("pki-id"))
        ), a[17], &logs);
        fs::write(&reg_c, format!("bind=\"{}\"\nmetrics_bind=\"{}\"\npublic_origin=\"{reg_o}\"\nallow_insecure_loopback=true\nid_vault_url={id_o:?}\n{verifier}", a[8], a[9])).unwrap();
        let regp = spawn_svc(SiblingBin::GwRegistry, "reg", &["serve", reg_c.to_str().unwrap()], &format!("GAMJA_NODE_ID=gw-reg-1\n{}", cauth(&co, &t_reg, &dir.path().join("pki-reg"))), a[9], &logs);

        let (dav_o, dav_c) = (EdgePeerClient::origin(a[10]), dir.path().join("dav.toml"));
        fs::write(&dav_c, format!("bind=\"{}\"\nmetrics_bind=\"{}\"\npublic_origin=\"{dav_o}\"\nallow_insecure_loopback=true\n", a[10], a[11])).unwrap();
        let davp = spawn_svc(SiblingBin::GwWebdav, "dav", &["serve", dav_c.to_str().unwrap()], &format!("GAMJA_NODE_ID=gw-dav-1\nGAMJA_ID_VAULT_URL={id_o}\n{}", cauth(&co, &t_dav, &dir.path().join("pki-dav"))), a[11], &logs);

        let (kms_ak, kms_sk) = create_sa(&http, &con_o, &cc, &ccs, "msa-kms", r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"kms:*","Resource":"*"}]}"#).await;
        let kms = |target: &'static str, body: Value| { let (edge, kms_ak, kms_sk, id_addr) = (edge.clone(), kms_ak.clone(), kms_sk.clone(), a[16]); async move {
            edge.sigv4(id_addr, "kms", &kms_ak, &kms_sk, "POST", "/", Some(target), &serde_json::to_vec(&body).unwrap()).await
        } };
        let dl = Instant::now() + Duration::from_secs(30);
        let key_id = loop {
            let (st, b) = kms("TrentService.CreateKey", json!({"KeySpec": "SYMMETRIC_DEFAULT"})).await;
            if st == 200 { break serde_json::from_slice::<Value>(&b).unwrap()["KeyMetadata"]["KeyId"].as_str().unwrap().to_owned(); }
            assert!(Instant::now() < dl, "gamja-id CreateKey: {st} {}", String::from_utf8_lossy(&b));
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        let (st, b) = kms("TrentService.CreateAlias", json!({"AliasName": "alias/gamja/s3", "TargetKeyId": key_id})).await;
        assert_eq!(st, 200, "CreateAlias: {}", String::from_utf8_lossy(&b));
        let s3_kms = format!(
            "{}\nGAMJA_KMS_ENDPOINT=https://localhost:{}\nGAMJA_KMS_REGION=us-east-1\nGAMJA_KMS_DEFAULT_KEY_ID=alias/gamja/s3\nGAMJA_KMS_ACCESS_KEY_ID={kms_ak}\nGAMJA_KMS_SECRET_ACCESS_KEY={kms_sk}",
            cauth(&co, &t_s3, &dir.path().join("pki-s3")), a[16].port()
        );
        let s3p = spawn_s3(dir.path(), "1", a[4], a[5], &s3_kms, &logs);
        let (s3_ak, s3_sk) = create_sa(&http, &con_o, &cc, &ccs, "msa-s3", r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#).await;
        assert_eq!(s3(&edge, a[4], &s3_ak, &s3_sk, "PUT", "/photos", b"").await.0, 200);
        let publisher = create_sa(&http, &con_o, &cc, &ccs, "stack-cli", r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}]}"#).await;
        stack_cli::lifecycle(&edge, a[16], publisher, (&s3_ak, &s3_sk)).await;
        assert_eq!(s3(&edge, a[4], &s3_ak, &s3_sk, "PUT", "/photos/msa.txt", b"hello-s3").await.0, 200);
        assert_eq!(s3(&edge, a[4], &s3_ak, &s3_sk, "GET", "/photos/msa.txt", b"").await, (200, b"hello-s3".to_vec()));
        let sse = [("x-amz-server-side-encryption", "aws:kms")];
        let put = edge.s3_with_headers(a[4], &s3_ak, &s3_sk, "PUT", "/photos/kms.txt", &sse, b"hello-sse-kms").await;
        assert_eq!(put.status, 200, "SSE-KMS PUT: {}", put.text().unwrap_or_default());
        assert_eq!(put.headers.get("x-amz-server-side-encryption").and_then(|v| v.to_str().ok()), Some("aws:kms"));
        let got = edge.s3_with_headers(a[4], &s3_ak, &s3_sk, "GET", "/photos/kms.txt", &[], b"").await;
        assert_eq!((got.status.as_u16(), got.body.as_ref()), (200, &b"hello-sse-kms"[..]));
        assert_eq!(got.headers.get("x-amz-server-side-encryption").and_then(|v| v.to_str().ok()), Some("aws:kms"));
        assert!(got.headers.get("x-amz-server-side-encryption-aws-kms-key-id").and_then(|v| v.to_str().ok()).is_some_and(|k| k.contains(&key_id)), "SSE-KMS object must name the id-vault key {key_id}: {:?}", got.headers);
        let mut ns = Nfs::connect(a[6], b"msa-e2e-nfs");
        let (fh, st, _) = ns.open(b"o1", "nfs-msa.txt");
        ns.write(&fh, st, 0, b"hello-nfs-msa");
        assert_eq!(ns.read(&fh, st, 0, 13), b"hello-nfs-msa");

        let rauth = format!("Basic {}", STANDARD.encode(format!("publisher:{}", idp.sign("gamja-registry"))));
        let discovery = http.send(HttpRequest::get(format!("{reg_o}/v2/")).header("authorization", &rauth).unwrap()).await.unwrap();
        assert_eq!(discovery.status, 200, "Registry discovery: {}", discovery.text().unwrap_or_default());
        let (cb, lb) = (&br#"{"architecture":"arm64","os":"linux"}"#[..], &b"oci-layer"[..]);
        let (cd, ld) = (format!("sha256:{}", hex_lower(&Sha256::digest(cb))), format!("sha256:{}", hex_lower(&Sha256::digest(lb))));
        for (d, b) in [(&cd, cb), (&ld, lb)] {
            assert_eq!(http.send(HttpRequest::post(format!("{reg_o}/v2/team/app/blobs/uploads/?digest={d}")).header("authorization", &rauth).unwrap().header("content-type", "application/octet-stream").unwrap().body(b.to_vec())).await.unwrap().status, 201);
        }
        let mf = format!(r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{cd}","size":{}}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{ld}","size":{}}}]}}"#, cb.len(), lb.len()).into_bytes();
        assert_eq!(http.send(HttpRequest::put(format!("{reg_o}/v2/team/app/manifests/v1")).header("authorization", &rauth).unwrap().header("content-type", "application/vnd.oci.image.manifest.v1+json").unwrap().body(mf.clone())).await.unwrap().status, 201);
        assert_eq!(http.send(HttpRequest::get(format!("{reg_o}/v2/team/app/manifests/v1")).header("authorization", &rauth).unwrap()).await.unwrap().body.as_ref(), mf.as_slice());

        // The edge peer reaches the auth front door on gamja-id and the DAV protocol on gw-webdav.
        let (dc, dcs) = login_admin(&http, &id_o).await;
        let issued = http.send(HttpRequest::post(format!("{id_o}/auth/dav/credentials")).header("origin", &id_o).unwrap().header("cookie", &dc).unwrap().header("x-csrf-token", &dcs).unwrap()).await.unwrap();
        assert_eq!(issued.status, 200, "DAV credentials: {}", issued.text().unwrap_or_default());
        let cred: Value = issued.json().unwrap();
        let db = format!("Basic {}", STANDARD.encode(format!("{}:{}", cred["username"].as_str().unwrap(), cred["password"].as_str().unwrap())));
        let pf = http.send(HttpRequest::new(Method::from_bytes(b"PROPFIND").unwrap(), format!("{dav_o}/dav/dataset-20/")).header("authorization", &db).unwrap().header("depth", "1").unwrap()).await.unwrap();
        assert!(pf.status == 207 && pf.text().unwrap().contains("nfs-msa.txt"));
        assert!(matches!(http.send(HttpRequest::put(format!("{dav_o}/dav/dataset-20/dav.txt")).header("authorization", &db).unwrap().body("hello-dav")).await.unwrap().status.as_u16(), 200 | 201 | 204));
        assert_eq!(http.send(HttpRequest::get(format!("{dav_o}/dav/dataset-20/dav.txt")).header("authorization", &db).unwrap()).await.unwrap().text().unwrap(), "hello-dav");

        let csnap: Value = http.send(HttpRequest::get(format!("{con_o}/console/api/cluster/snapshot")).header("cookie", &cc).unwrap()).await.unwrap().json().unwrap();
        assert!(csnap["mode"] == "cluster" && csnap["agents"][0]["node_id"] == "agent-1");
        assert!(exec_2step(&http, &con_o, &cc, &ccs, json!({"action":"gc_trigger","target_node_id":"agent-1","dry_run":true})).await["audit_seq"].as_u64().unwrap() >= 1);
        let aud: contracts::controller::AuditListReply = http.send(HttpRequest::get(format!("{con_o}/console/api/admin/audit")).header("cookie", &cc).unwrap()).await.unwrap().json().unwrap();
        verify_audit_chain(&aud.entries, Some([0; 32])).unwrap();
        assert!(aud.entries.iter().any(|e| e.action == "gc_trigger" && e.target == "agent-1"));

        // #717/#718: the User Portal binary serves its own surface and 404s every admin route;
        // the Admin Console binary 404s every User Portal route.
        let usr_o = EdgePeerClient::origin(a[14]);
        let usrp = spawn_console(SiblingBin::ConsoleUser, dir.path(), "user-1", a[14], a[15], &cauth(&co, &t_con_user, &dir.path().join("pki-con-user")), &logs);
        let (uc, _) = login_admin(&http, &usr_o).await;
        let get = |o: &str, path: &str, cookie: &str| http.send(HttpRequest::get(format!("{o}{path}")).header("cookie", cookie).unwrap());
        assert_eq!(get(&usr_o, "/console/api/user/endpoints", &uc).await.unwrap().status, 200);
        for path in ["/console/api/cluster/snapshot", "/console/api/admin/audit", "/auth/v1/authz/roles"] {
            assert_eq!(get(&usr_o, path, &uc).await.unwrap().status, 404, "gamja-console-user must 404 {path}");
        }
        assert_eq!(get(&con_o, "/console/api/user/endpoints", &cc).await.unwrap().status, 404, "gamja-console-admin must 404 the User Portal");

        // Exercise the signed guide snapshot sequence on the enrolled cluster stack:
        // S3 PUT triggers the real outbox dispatcher to `gamja-controller`, and signed
        // `branch create runbook-snapshot --include s3:docs` must succeed with 1 S3 member,
        // a positive base_timestamp_ms, and working main + historical as-of reads.
        let (guide_ak, guide_sk) = create_sa(
            &http,
            &con_o,
            &cc,
            &ccs,
            "enrolled-guide",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*"],"Resource":"*"},{"Effect":"Allow","Action":"branch:CreateBranch","Resource":"arn:gamja:branch:us-east-1:root:stack/runbook-snapshot"}]}"#,
        )
        .await;
        let (branch_addr, branch_proxy) = spawn_edge_branch_proxy(Arc::clone(&edge.tls), a[14]).await;
        let guide_path = "/docs/dr-runbook.pdf";
        assert_eq!(s3(&edge, a[4], &guide_ak, &guide_sk, "PUT", "/docs", b"").await.0, 200);
        assert_eq!(s3(&edge, a[4], &guide_ak, &guide_sk, "PUT", guide_path, b"runbook").await.0, 200);
        let snap_out = {
            let (ak, sk) = (guide_ak.clone(), guide_sk.clone());
            tokio::task::spawn_blocking(move || {
                run_bin_ok(
                    SiblingBin::Cli,
                    &[
                        "--output",
                        "json",
                        "branch",
                        "create",
                        "runbook-snapshot",
                        "--include",
                        "s3:docs",
                        "--addr",
                        &format!("http://{branch_addr}"),
                    ],
                    &[
                        ("AWS_ACCESS_KEY_ID", &ak),
                        ("AWS_SECRET_ACCESS_KEY", &sk),
                        ("AWS_REGION", "us-east-1"),
                    ],
                )
                .stdout
            })
            .await
            .unwrap()
        };
        let snapshot: contracts::branch_stack::StackRef = serde_json::from_slice(&snap_out).unwrap();
        let [pinned] = snapshot.members.as_slice() else {
            panic!("expected precisely one matching S3 member, got: {:?}", snapshot.members);
        };
        assert_eq!(pinned.service, contracts::branch_stack::MemberService::S3);
        assert_eq!(pinned.resource, "docs");
        assert!(pinned.base_timestamp_ms > 0);
        // Legitimate duplicate create must still fail with HTTP 409 conflict.
        let dup_out = {
            let (ak, sk) = (guide_ak.clone(), guide_sk.clone());
            tokio::task::spawn_blocking(move || {
                let mut cmd = std::process::Command::new(SiblingBin::Cli.path());
                cmd.args([
                    "--output",
                    "json",
                    "branch",
                    "create",
                    "runbook-snapshot",
                    "--include",
                    "s3:docs",
                    "--addr",
                    &format!("http://{branch_addr}"),
                ])
                .env("AWS_ACCESS_KEY_ID", &ak)
                .env("AWS_SECRET_ACCESS_KEY", &sk)
                .env("AWS_REGION", "us-east-1")
                .output()
                .unwrap()
            })
            .await
            .unwrap()
        };
        assert!(!dup_out.status.success(), "duplicate runbook-snapshot must fail");
        let dup_err = String::from_utf8_lossy(&dup_out.stderr);
        assert!(dup_err.contains("conflict"), "duplicate runbook-snapshot must report conflict, got: {dup_err}");
        let ts = pinned.base_timestamp_ms.to_string();
        for historical in [false, true] {
            let mut headers = vec![("x-gamja-branch", "main")];
            if historical {
                headers.push(("x-gamja-as-of", ts.as_str()));
            }
            let read = edge
                .s3_with_headers(a[4], &guide_ak, &guide_sk, "GET", guide_path, &headers, b"")
                .await;
            assert_eq!(read.status, 200, "enrolled guide read {headers:?}: {read:?}");
            assert_eq!(read.body.as_ref(), b"runbook");
            if historical {
                assert_eq!(
                    read.headers.get("x-gamja-as-of").and_then(|v| v.to_str().ok()),
                    Some(ts.as_str())
                );
            }
        }
        branch_proxy.abort();

        for mut p in [usrp, conp, davp, regp, nfsp, s3p, idvp, agent, ctrl] { p.terminate_and_wait(); }
    });
}

async fn spawn_edge_branch_proxy(
    tls: Arc<tokio_rustls::rustls::ClientConfig>,
    user: SocketAddr,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let connector = tokio_rustls::TlsConnector::from(tls);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let proxy = tokio::spawn(async move {
        loop {
            let (client, _) = listener.accept().await.unwrap();
            let conn = connector.clone();
            tokio::spawn(async move {
                let stream = tokio::net::TcpStream::connect(user).await.unwrap();
                let mut server = conn.connect(user.ip().into(), stream).await.unwrap();
                use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
                let mut client = BufReader::new(client);
                let mut line = String::new();
                client.read_line(&mut line).await.unwrap();
                server.write_all(line.as_bytes()).await.unwrap();
                server
                    .write_all(b"x-forwarded-proto: https\r\nconnection: close\r\n")
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            });
        }
    });
    (addr, proxy)
}

// Direct mode uses the same Edge peer as the other MSA requests. Tunnel
// the signed host, path and payload unchanged and supply Edge transport metadata.
async fn branch_lifecycle(
    edge: &EdgePeerClient,
    material: pki::tls::ClusterPeerMaterial,
    user: SocketAddr,
    s3_addr: SocketAddr,
    table: SocketAddr,
    db: impl contracts::rdb::RdbPort,
    (ak, sk): (String, String),
) {
    use contracts::rdb::{RdbSessionContext, RdbValue};
    let mut tls = (*material.client_config().unwrap()).clone();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let (addr, proxy) = spawn_edge_branch_proxy(Arc::new(tls), user).await;
    let cli = |args: &str| {
        let (ak, sk, args) = (ak.clone(), sk.clone(), args.to_owned());
        tokio::task::spawn_blocking(move || {
            let line = format!("--output json branch {args} --addr http://{addr}");
            run_bin_ok(
                SiblingBin::Cli,
                &line.split_whitespace().collect::<Vec<_>>(),
                &[
                    ("AWS_ACCESS_KEY_ID", &ak),
                    ("AWS_SECRET_ACCESS_KEY", &sk),
                    ("AWS_REGION", "us-east-1"),
                ],
            )
            .stdout
        })
    };
    let path = "/docs/dr-runbook.pdf";
    assert_eq!(
        s3(edge, s3_addr, &ak, &sk, "PUT", "/docs", b"").await.0,
        200
    );
    assert_eq!(
        s3(edge, s3_addr, &ak, &sk, "PUT", path, b"runbook").await.0,
        200
    );
    let snapshot: contracts::branch_stack::StackRef = serde_json::from_slice(
        &cli("create runbook-snapshot --include s3:docs")
            .await
            .unwrap(),
    )
    .unwrap();
    let [pinned] = snapshot.members.as_slice() else {
        panic!("expected a single bucket")
    };
    assert_eq!(pinned.service, contracts::branch_stack::MemberService::S3);
    assert_eq!(pinned.resource, "docs");
    assert!(pinned.base_timestamp_ms > 0);
    let timestamp = pinned.base_timestamp_ms.to_string();
    let mut headers = vec![("x-gamja-branch", "main")];
    for historical in [false, true] {
        if historical {
            headers.push(("x-gamja-as-of", &timestamp));
        }
        let read = edge
            .s3_with_headers(s3_addr, &ak, &sk, "GET", path, &headers, b"")
            .await;
        assert_eq!(read.status, 200, "{headers:?} {read:?}");
        assert_eq!(read.body.as_ref(), b"runbook");
        if historical {
            assert_eq!(read.headers["x-gamja-as-of"], timestamp);
        }
    }
    cli("delete runbook-snapshot").await.unwrap();
    let dyn_call = |op: &str, body: Value| {
        let (ak, sk, edge, op) = (
            ak.clone(),
            sk.clone(),
            edge.clone(),
            format!("DynamoDB_20120810.{op}"),
        );
        async move {
            let (status, data) = edge
                .sigv4(
                    table,
                    "dynamodb",
                    &ak,
                    &sk,
                    "POST",
                    "/",
                    Some(&op),
                    &serde_json::to_vec(&body).unwrap(),
                )
                .await;
            assert_eq!(status, 200, "{op}: {}", String::from_utf8_lossy(&data));
            serde_json::from_slice::<Value>(&data).unwrap()
        }
    };
    dyn_call("CreateTable",json!({"TableName":"orders","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"BillingMode":"PAY_PER_REQUEST"})).await;
    let main = RdbSessionContext::default();
    db.execute_statement(
        &main,
        "CREATE TABLE items (id INT PRIMARY KEY, v TEXT)",
        &[],
    )
    .await
    .unwrap();
    db.execute_statement(&main, "INSERT INTO items VALUES (1,'before')", &[])
        .await
        .unwrap();
    let unsigned=edge.send(HttpRequest::post(format!("https://{user}/branch/v1/{}",contracts::request_id::Ulid::try_new().unwrap())).body(serde_json::to_vec(&json!({"CreateBranch":{"name":"experiment","members":[{"service":"s3","resource":"photos"}],"as_of":{"kind":"latest"}}})).unwrap())).await.unwrap();
    assert!(matches!(unsigned.status.as_u16(), 401 | 403));
    assert_eq!(
        serde_json::from_slice::<Value>(&cli("list --prefix experiment").await.unwrap()).unwrap(),
        json!([])
    );
    let stack: contracts::branch_stack::StackRef = serde_json::from_slice(
        &cli("create experiment --include s3:photos table:orders rdb:postgres")
            .await
            .unwrap(),
    )
    .unwrap();
    use contracts::branch_stack::MemberService;
    let id = |svc| {
        stack
            .members
            .iter()
            .find(|m| m.service == svc)
            .unwrap()
            .branch_id
            .to_string()
    };
    let put = edge
        .s3_with_headers(
            s3_addr,
            &ak,
            &sk,
            "PUT",
            "/photos/d.txt",
            &[("x-gamja-branch", &id(MemberService::S3))],
            b"after",
        )
        .await;
    assert_eq!(put.status, 200, "{}", put.text().unwrap_or_default());
    dyn_call("PutItem",json!({"TableName":"orders","BranchName":id(MemberService::Table),"Item":{"pk":{"S":"one"}}})).await;
    let child = RdbSessionContext {
        database: id(MemberService::Rdb),
        ..main.clone()
    };
    db.execute_statement(&child, "UPDATE items SET v='after' WHERE id=1", &[])
        .await
        .unwrap();
    let changes: Vec<contracts::branch::BranchDiffEntry> =
        serde_json::from_slice(&cli("diff experiment").await.unwrap()).unwrap();
    for member in &stack.members {
        assert!(
            changes
                .iter()
                .any(|entry| entry.key.service() == member.service)
        );
    }
    assert_eq!(
        s3(edge, s3_addr, &ak, &sk, "GET", "/photos/d.txt", b"").await,
        (200, b"direct-s3".to_vec())
    );
    cli("promote experiment").await.unwrap();
    assert_eq!(
        s3(edge, s3_addr, &ak, &sk, "GET", "/photos/d.txt", b"").await,
        (200, b"after".to_vec())
    );
    assert_eq!(
        dyn_call(
            "GetItem",
            json!({"TableName":"orders","Key":{"pk":{"S":"one"}},"ConsistentRead":true})
        )
        .await["Item"]["pk"]["S"],
        "one"
    );
    assert_eq!(
        db.execute_statement(&main, "SELECT v FROM items WHERE id=1", &[])
            .await
            .unwrap()
            .rows[0]
            .values[0],
        RdbValue::Text("after".into())
    );
    proxy.abort();
}

#[test]
fn msa_direct_single_node_bypass_and_gateway_rolling_restart() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();
        let a = reserve_loopback_addrs(12);
        let img = dir.path().join("direct.img");
        run_bin_ok(SiblingBin::Cli, &["storage", "create-image", img.to_str().unwrap(), "67108864"], &[]);

        let now = pki::now_secs();
        let (mat, ca) = CaAuthority::generate("msa-direct-cluster", now).unwrap();
        let ca_pem = mat.cert_pem.into_bytes();
        let dns = ["localhost".to_owned()];
        let ips = [std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)];
        let issue_dir = |serial: u64, subdir: &str, role: pki::PeerRole, node_id: &str| {
            let d = dir.path().join(subdir);
            let kp = pki::generate_keypair_and_pop(|_| b"msa-direct-pop".to_vec()).unwrap();
            let signed = ca
                .sign_leaf(&pki::LeafCertSpec {
                    serial,
                    role,
                    node_id,
                    dns_names: &dns,
                    ip_addrs: &ips,
                    pubkey_sec1: &kp.pubkey_sec1,
                    now_unix_secs: now,
                    ttl_secs: 3600,
                })
                .unwrap();
            let cert_pem = signed.cert_pem.into_bytes();
            let key_pem = kp.key_pem.as_bytes().to_vec();
            write_pki_files_atomic(&d, &ca_pem, &cert_pem, &key_pem).unwrap();
            (d, cert_pem, key_pem)
        };
        let (agent_tls, _, _) = issue_dir(10, "tls-agent", pki::PeerRole::Agent, "direct-agent-1");
        let (s3_tls, _, _) = issue_dir(11, "tls-s3", pki::PeerRole::GatewayS3, "direct-gw-s3");
        let (nfs_tls, _, _) = issue_dir(12, "tls-nfs", pki::PeerRole::GatewayNfs, "direct-gw-nfs");
        let (con_tls, _, _) = issue_dir(13, "tls-console", pki::PeerRole::Console, "direct-console");
        let (cli_tls_dir, cli_cert, cli_key) = issue_dir(14, "tls-cli", pki::PeerRole::CliAdmin, "direct-cli");
        let (_, edge_cert, edge_key) = issue_dir(15, "tls-edge", pki::PeerRole::Edge, "direct-edge");

        let mut agent = spawn_svc(SiblingBin::Agent, "agent", &["serve"], &format!(
            "GAMJA_NODE_ID=direct-agent-1\nGAMJA_DEVICES={}\nGAMJA_AGENT_BIND={}\nGAMJA_METRICS_BIND={}\nGAMJA_TLS_DIR={}\nGAMJA_AGENT_ALLOW_CONSOLE_ADMIN=true\nGAMJA_NFS_DATASET=20\nGAMJA_NFS_CREATE=true\nGAMJA_NFS_ROOT_MODE=777",
            img.display(), a[0], a[1], agent_tls.display()
        ), a[1], &logs);
        let (pid0, ag_cli) = (
            agent.child.id(),
            AgentClient::with_tls(ClientConfig::mtls(a[0]), &ca_pem, &cli_cert, &cli_key).unwrap(),
        );
        let pool0 = ag_cli.status().unwrap().pool_id;

        let da_s3 = format!("GAMJA_AGENT={}\nGAMJA_TLS_DIR={}", a[0], s3_tls.display());
        let da_nfs = format!("GAMJA_AGENT={}\nGAMJA_TLS_DIR={}", a[0], nfs_tls.display());
        let da_con = format!("GAMJA_AGENT={}\nGAMJA_TLS_DIR={}", a[0], con_tls.display());
        let nfsp = spawn_nfs(a[4], a[5], &da_nfs, &logs);
        let mut conp = spawn_console(SiblingBin::ConsoleAdmin, dir.path(), "v1", a[6], a[7], &da_con, &logs);
        let mut s3p = spawn_s3(dir.path(), "v1", a[2], a[3], &da_s3, &logs);
        let edge = EdgePeerClient::from_pem(&edge_cert, &edge_key, &ca_pem, HttpClientConfig { pool_max_idle_per_host: 0, ..Default::default() });
        let http = edge.clone();
        let con_o = EdgePeerClient::origin(a[6]);

        let (ck, csrf) = login_admin(&http, &con_o).await;
        let (s3_ak, s3_sk) = create_sa(&http, &con_o, &ck, &csrf, "direct-s3", r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#).await;
        assert_eq!(s3(&edge, a[2], &s3_ak, &s3_sk, "PUT", "/photos", b"").await.0, 200);
        assert_eq!(s3(&edge, a[2], &s3_ak, &s3_sk, "PUT", "/photos/d.txt", b"direct-s3").await.0, 200);
        assert_eq!(s3(&edge, a[2], &s3_ak, &s3_sk, "GET", "/photos/d.txt", b"").await, (200, b"direct-s3".to_vec()));
        assert_eq!(http.send(HttpRequest::get(format!("{con_o}/console/api/snapshot")).header("cookie", &ck).unwrap()).await.unwrap().status, 200);
        let cs: Value = http.send(HttpRequest::get(format!("{con_o}/console/api/cluster/snapshot")).header("cookie", &ck).unwrap()).await.unwrap().json().unwrap();
        assert!(cs["mode"] == "direct" && cs["agents"][0]["node_id"] == "direct-agent-1");
        for (m, mk) in [(a[1], "gamja_agent_info"), (a[3], "gamja_node_ready 1"), (a[5], "gamja_node_ready 1"), (a[7], "gamja_node_ready 1")] {
            let (code, body) = http_get_raw(m, "/metrics").unwrap();
            assert!(code == 200 && body.contains(mk));
        }
        run_bin_ok(SiblingBin::Cli, &["probe", &format!("http://{}/readyz", a[1])], &[]);
        assert_eq!(serde_json::from_slice::<Value>(&run_bin_ok(SiblingBin::Cli, &["status", "--agent", &a[0].to_string(), "--tls-dir", cli_tls_dir.to_str().unwrap()], &[]).stdout).unwrap()["node_id"], "direct-agent-1");

        let mut ns = Nfs::connect(a[4], b"rolling-lease");
        let (fh, oid, seq) = ns.open(b"ro", "leased.dat");
        let lid = ns.lock(&fh, oid, seq, b"rl");
        ns.write(&fh, lid, 0, b"before-");
        s3p.terminate_and_wait();
        assert_eq!(ns.renew(), 0);
        ns.write(&fh, lid, 7, b"during-");
        let s3_v2 = spawn_s3(dir.path(), "v2", a[2], a[3], &da_s3, &logs);
        conp.terminate_and_wait();
        assert_eq!(ns.renew(), 0);
        ns.write(&fh, lid, 14, b"after");
        let con_v2 = spawn_console(SiblingBin::ConsoleAdmin, dir.path(), "v2", a[6], a[7], &da_con, &logs);

        assert!(ns.renew() == 0 && ns.read(&fh, lid, 0, 19) == b"before-during-after");
        assert!(agent.child.try_wait().unwrap().is_none() && agent.child.id() == pid0 && ag_cli.status().unwrap().pool_id == pool0);
        assert_eq!(s3(&edge, a[2], &s3_ak, &s3_sk, "PUT", "/photos/post.txt", b"ok-v2").await.0, 200);
        assert_eq!(s3(&edge, a[2], &s3_ak, &s3_sk, "GET", "/photos/post.txt", b"").await, (200, b"ok-v2".to_vec()));
        let (c2, _) = login_admin(&http, &con_o).await;
        let s2: Value = http.send(HttpRequest::get(format!("{con_o}/console/api/cluster/snapshot")).header("cookie", &c2).unwrap()).await.unwrap().json().unwrap();
        assert_eq!(s2["agents"][0]["node_id"], "direct-agent-1");
        let (_, db_cert, db_key) = issue_dir(16, "tls-db", PeerRole::GatewayRdb, "direct-gw-rdb");
        let (table_tls, _, _) = issue_dir(17, "tls-table", PeerRole::GatewayTable, "direct-table");
        let (user_tls, _, _) = issue_dir(18, "tls-user", PeerRole::Console, "console-user");
        let direct = |tls:&Path| format!("GAMJA_AGENT={}\nGAMJA_TLS_DIR={}",a[0],tls.display());
        let user = spawn_console(SiblingBin::ConsoleUser,dir.path(),"user",a[8],a[9],&direct(&user_tls),&logs);
        let table = spawn_svc(SiblingBin::GwTable,"table",&["serve"], &format!("GAMJA_NODE_ID=direct-table\nGAMJA_TABLE_BIND={}\nGAMJA_METRICS_BIND={}\nGAMJA_TABLE_REGION=us-east-1\nGAMJA_PUBLIC_ORIGIN=http://{}\nGAMJA_ALLOW_INSECURE_LOOPBACK=true\n{}",a[10],a[11],a[10],direct(&table_tls)),a[11],&logs);
        let (ck,csrf)=login_admin(&edge,&con_o).await;
        let creds=create_sa(&edge,&con_o,&ck,&csrf,"direct-stack",r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["branch:*","s3:*","dynamodb:*","rds-data:*"],"Resource":"*"}]}"#).await;
        let db=transport::DirectPeerPool::new_mtls(&ca_pem,&db_cert,&db_key).unwrap().rdb_client(a[0],Duration::from_secs(10)).unwrap();
        let material=pki::tls::ClusterPeerMaterial::from_pem(&edge_cert,&edge_key,&ca_pem).unwrap();
        branch_lifecycle(&edge, material, a[8],a[2],a[10],db,creds).await;
        for mut p in [user,table,con_v2, s3_v2, nfsp, agent] { p.terminate_and_wait(); }
    });
}

#[test]
fn msa_controller_3node_quorum_leader_kill_and_control_outage() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();
        let a = reserve_loopback_addrs(12);
        let origins: Vec<String> = (0..3).map(|i| format!("https://{}", a[i])).collect();
        let seeds = origins.join(",");
        let (mut cfgs, mut paths) = (vec![], vec![]);
        for i in 0..3usize {
            let peers: Vec<Value> = (0..3).filter(|&p| p != i).map(|p| json!({"replica_id": id_replica((p + 1) as u8), "node_id": format!("ctrl-{}", p + 1), "addr": origins[p]})).collect();
            let c = json!({"cluster_id":"msa-ha-3","group_id":id_group(3),"replica_id":id_replica((i + 1) as u8),"node_id":format!("ctrl-{}", i + 1),"bind":a[i],"advertise_addr":origins[i],"metrics_bind":a[i + 3],"state_dir":dir.path().join(format!("ctrl-{}", i + 1)),"peers":peers,"cert_dns_names":["localhost"],"cert_ip_addrs":["127.0.0.1"],"heartbeat_interval_ms":150,"election_timeout_min_ms":500,"election_timeout_max_ms":900});
            let p = dir.path().join(format!("ctrl-{}.json", i + 1));
            fs::write(&p, serde_json::to_vec(&c).unwrap()).unwrap();
            paths.push(p);
            cfgs.push(c);
        }
        let init_p = dir.path().join("init.json");
        fs::write(&init_p, serde_json::to_vec(&cfgs).unwrap()).unwrap();
        run_bin_ok(SiblingBin::Controller, &["init", init_p.to_str().unwrap()], &[]);

        let mut ctrls: Vec<_> = (0..3).map(|i| {
            let mut cmd = Command::new(SiblingBin::Controller.path());
            cmd.args(["serve", paths[i].to_str().unwrap()]);
            ProcessGuard::spawn(&format!("ctrl-{}", i + 1), cmd, &logs)
        }).collect();
        let pki = dir.path().join("ctrl-1/pki");
        let cc = ControllerClient::connect_mtls_files(origins.clone(), &pki).unwrap();
        cc.with_timeout(Duration::from_secs(2)).unwrap();
        let init_l = wait_until(15, "leader", || { let s = cc.cluster_snapshot().ok()?; (!s.leader_addr.is_empty() && s.quorum_size == 2).then_some(s.leader_addr) });

        let (t_ag, t_s3, t_un, t_con) = (issue_token_rpc(&cc, PeerRole::Agent, "agent-ha-1"), issue_token_rpc(&cc, PeerRole::GatewayS3, "gw-s3-ha"), issue_token_rpc(&cc, PeerRole::GatewayS3, "gw-s3-outage"), issue_token_rpc(&cc, PeerRole::Console, "console-ha"));
        let img = dir.path().join("ha.img");
        run_bin_ok(SiblingBin::Cli, &["storage", "create-image", img.to_str().unwrap(), "67108864"], &[]);
        let mut agent = spawn_svc(SiblingBin::Agent, "agent", &["serve"], &format!("GAMJA_NODE_ID=agent-ha-1\nGAMJA_DEVICES={}\nGAMJA_AGENT_BIND={}\nGAMJA_METRICS_BIND={}\nGAMJA_HEARTBEAT_INTERVAL_MS=300\n{}", img.display(), a[6], a[7], cauth(&seeds, &t_ag, &dir.path().join("pki-ag"))), a[7], &logs);
        let edge = EdgePeerClient::enroll(&cc, &init_l, "edge-ha");
        let (s3_ak, s3_sk) = provision_e2e_sa(&edge, dir.path(), "ha", a[10], a[11], &cauth(&seeds, &t_con, &dir.path().join("pki-con")), &logs, r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#).await;
        let mut s3p = spawn_s3(dir.path(), "ha", a[8], a[9], &cauth(&seeds, &t_s3, &dir.path().join("pki-s3")), &logs);
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos", b"").await.0, 200);
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos/pre.txt", b"pre-kill").await.0, 200);
        let aud0 = cc.list_audit(&AuditListRequest::default()).unwrap().head_seq;

        let l_idx = origins.iter().position(|o| o == &init_l).unwrap();
        let t0 = Instant::now();
        ctrls[l_idx].kill_and_wait();
        let fc = ControllerClient::connect_mtls_files(origins.iter().enumerate().filter(|&(i, _)| i != l_idx).map(|(_, o)| o.clone()).collect(), &pki).unwrap();
        fc.with_timeout(Duration::from_secs(1)).unwrap();
        while !fc.cluster_snapshot().is_ok_and(|s| !s.leader_addr.is_empty() && s.leader_addr != init_l) {
            assert!(t0.elapsed() < Duration::from_secs(3), "failover > 3s");
            thread::sleep(Duration::from_millis(50));
        }
        assert!(!issue_token_rpc(&fc, PeerRole::Console, "con-post").is_empty());
        let aud1 = fc.list_audit(&AuditListRequest::default()).unwrap();
        assert!(aud1.head_seq > aud0);
        verify_audit_chain(&aud1.entries, Some([0; 32])).unwrap();

        let v2 = (0..3).find(|&i| i != l_idx).unwrap();
        let last = (0..3).find(|&i| i != l_idx && i != v2).unwrap();
        ctrls[v2].kill_and_wait();
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos/out.txt", b"lives").await.0, 200);
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "GET", "/photos/out.txt", b"").await, (200, b"lives".to_vec()));
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "GET", "/photos/pre.txt", b"").await, (200, b"pre-kill".to_vec()));

        let oc = ControllerClient::connect_mtls_files(vec![origins[last].clone()], &pki).unwrap();
        oc.with_timeout(Duration::from_secs(2)).unwrap();
        wait_until(4, "outage fail closed", || oc.issue_join_token(&JoinTokenSpec { role: PeerRole::GatewayS3, node_hint: Some("x".into()), ttl_secs: 60, max_uses: 1 }).is_err().then_some(()));
        assert!(oc.admin_execute(&AdminOpRequest { on_behalf_of: "t".into(), confirmation_digest: "aa".repeat(32), op: AdminOpKind::TriggerOnlineGc { target_node_id: "agent-ha-1".into(), request: OnlineGcRequest::default() } }).is_err());
        assert!(ControllerClient::enroll_with_token(std::slice::from_ref(&origins[last]), &JoinToken::parse(&t_un).unwrap(), "gw-s3-outage", vec![], vec!["127.0.0.1".into()]).is_err());

        s3p.terminate_and_wait();
        agent.terminate_and_wait();
        ctrls[last].terminate_and_wait();
    });
}

#[test]
fn msa_tier1_auto_failover_rpo0_and_subquorum_fail_closed() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();
        let a = reserve_loopback_addrs(12);
        let (ag_a, ag_m) = ([a[2], a[3], a[4]], [a[5], a[6], a[7]]);
        let (mut ctrl_p, co, pki) = init_single_controller(dir.path(), a[0], a[1], "msa-tier1", 61, &logs);
        let cc = ControllerClient::connect_mtls_files(vec![co.clone()], &pki).unwrap();
        let (grp, rids) = (id_group(61), [id_replica(11), id_replica(12), id_replica(13)]);
        let (rcfg, [mut a1, mut a2, mut a3]) = boot_replicated_agents(dir.path(), &co, &cc, grp, rids, ag_a, ag_m, &logs);
        let mut conp = spawn_console(SiblingBin::ConsoleAdmin, dir.path(), "t1", a[10], a[11], &cauth(&co, &issue_token_rpc(&cc, PeerRole::Console, "console-t1"), &dir.path().join("pki-con")), &logs);
        let mut s3p = spawn_s3(dir.path(), "t1", a[8], a[9], &cauth(&co, &issue_token_rpc(&cc, PeerRole::GatewayS3, "gw-s3-t1"), &dir.path().join("pki-s3")), &logs);
        let edge = EdgePeerClient::enroll(&cc, &co, "edge-1");
        let (http, con_o) = (edge.clone(), EdgePeerClient::origin(a[10]));

        let (ck, csrf) = login_admin(&http, &con_o).await;
        let (s3_ak, s3_sk) = create_sa(&http, &con_o, &ck, &csrf, "tier1-s3", r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#).await;
        let snap: Value = http.send(HttpRequest::get(format!("{con_o}/console/api/cluster/snapshot")).header("cookie", &ck).unwrap()).await.unwrap().json().unwrap();
        assert!(snap["mode"] == "cluster" && snap["agents"].as_array().unwrap().len() == 3 && snap["replica_groups"][0]["quorum_size"] == 2);
        let a1t = snap["agents"].as_array().unwrap().iter().find(|x| x["node_id"] == "agent-1").unwrap();
        assert!(matches!(a1t["disk"]["gc_adaptive_threshold_percent"].as_u64(), Some(50 | 70 | 85)) && a1t["replication"]["auto_seal"]["sealed_segments_total"].is_u64() && a1t["replication"]["orphan_gc"]["pending_deletes"].is_u64());
        assert_eq!(http.send(HttpRequest::post(format!("{con_o}/console/api/admin/ops/preview")).header("origin", &con_o).unwrap().header("cookie", &ck).unwrap().header("x-csrf-token", "bad").unwrap().header("content-type", "application/json").unwrap().body(r#"{"op":{"action":"gc_trigger","target_node_id":"agent-1","dry_run":true}}"#)).await.unwrap().status, 401);
        for op in [
            json!({"action":"gc_trigger","target_node_id":"agent-1","dry_run":true}),
            json!({"action":"repl_reconcile","target_node_id":"agent-1"}),
            json!({"action":"node_cordon","target_node_id":"agent-2","reason":"e2e"}),
            json!({"action":"node_uncordon","target_node_id":"agent-2","reason":"e2e"}),
        ] { exec_2step(&http, &con_o, &ck, &csrf, op).await; }
        let issued = exec_2step(&http, &con_o, &ck, &csrf, json!({"action":"join_token_issue","role":"gateway_s3","node_hint":"tmp","ttl_secs":300,"max_uses":1})).await;
        let tid = serde_json::from_str::<Value>(issued["payload_json"].as_str().unwrap()).unwrap()["summary"]["token_id"].as_str().unwrap().to_owned();
        exec_2step(&http, &con_o, &ck, &csrf, json!({"action":"join_token_revoke","token_id":tid})).await;

        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos", b"").await.0, 200);
        let fix = [("/photos/a.txt", &b"rpo0-a"[..]), ("/photos/b.txt", &b"rpo0-b"[..]), ("/photos/c.txt", &b"rpo0-c"[..])];
        for (p, b) in fix { assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", p, b).await.0, 200); }
        let (ca, cert, key) = read_pki_bundle(&pki);
        let ag_cli = |addr: SocketAddr| AgentClient::with_tls(ClientConfig::mtls(addr), &ca, &cert, &key).unwrap();
        assert!(ag_cli(ag_a[1]).status().unwrap().applied_order.max(ag_cli(ag_a[2]).status().unwrap().applied_order) >= 3);
        wait_until(5, "followers apply", || (ag_cli(ag_a[1]).status().unwrap().applied_order >= 3 && ag_cli(ag_a[2]).status().unwrap().applied_order >= 3).then_some(()));

        a1.kill_and_wait();
        let (nidx, pterm) = wait_until(15, "Tier 1 failover", || {
            let s = cc.cluster_snapshot().ok()?;
            let g = &s.replica_groups[0];
            (g.term >= AuthorityTerm(2) && g.leader_replica != rids[0] && !g.sub_quorum_fail_closed
                && s.agents.iter().any(|x| x.replica_id == g.leader_replica && x.role == ReplicaRole::Primary && x.node_state == NodeState::Active))
                .then(|| (rids.iter().position(|id| *id == g.leader_replica).unwrap(), g.term))
        });
        let aud = cc.list_audit(&AuditListRequest { after_seq: 0, limit: 128 }).unwrap();
        verify_audit_chain(&aud.entries, Some([0; 32])).unwrap();
        for act in ["gc_trigger", "repl_reconcile", "node_state_set", "join_token_issue", "join_token_revoke", "cluster_epoch_advance", "promotion_audit"] {
            assert!(aud.entries.iter().any(|e| e.action == act && e.outcome == "ok"), "missing {act}");
        }

        let dl = Instant::now() + Duration::from_secs(10);
        while s3(&edge, a[8], &s3_ak, &s3_sk, "GET", "/photos/a.txt", b"").await != (200, fix[0].1.to_vec()) {
            assert!(Instant::now() < dl);
            thread::sleep(Duration::from_millis(100));
        }
        for (p, exp) in fix { assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "GET", p, b"").await, (200, exp.to_vec())); }
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos/post.txt", b"new-p").await.0, 200);
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "GET", "/photos/post.txt", b"").await, (200, b"new-p".to_vec()));

        // Include the acknowledged post-failover write. Background outbox
        // commits after catch-up cannot be compared to an earlier follower read.
        let committed_before_rejoin = ag_cli(ag_a[nidx]).status().unwrap().committed_order;
        let mut a1_re = spawn_repl_agent(0, &rcfg, &co, None, ag_m[0], &logs);
        let ost = ag_cli(ag_a[0]).status().unwrap();
        assert_eq!(ost.role, ReplicaRole::Follower);
        assert!(ost.last_term >= pterm);
        assert!(ost.applied_order >= committed_before_rejoin, "follower at {}, committed before rejoin {committed_before_rejoin}", ost.applied_order);
        let rc = ReplicationClient::with_tls(rids[nidx], ClientConfig::mtls(ag_a[nidx]), &ca, &cert, &key).unwrap();
        assert_eq!(rc.read_fence(ReadFenceRequest { group: grp, term: AuthorityTerm(1), leader: rids[0], read_order: 0 }).unwrap(), ReadFenceReply::StaleTerm { current_term: pterm });
        let (sca, scert, skey) = read_pki_bundle(&dir.path().join("pki-s3"));
        assert!(ObjectClient::with_tls(ClientConfig::mtls(ag_a[0]), 1, &sca, &scert, &skey).unwrap().with_scope("user").unwrap().put_object_bytes(DatasetId(10), "stale", b"no", ObjectCondition::Any, &[]).is_err());

        a1_re.kill_and_wait();
        let sidx = if nidx == 1 { a2.kill_and_wait(); 2 } else { a3.kill_and_wait(); 1 };
        let tsub = wait_until(12, "subquorum", || { let s = cc.cluster_snapshot().ok()?; s.replica_groups[0].sub_quorum_fail_closed.then_some(s.replica_groups[0].term) });
        let adv0 = cc.list_audit(&AuditListRequest { after_seq: 0, limit: 128 }).unwrap().entries.iter().filter(|e| e.action == "cluster_epoch_advance").count();
        thread::sleep(Duration::from_millis(700));
        let sq = cc.cluster_snapshot().unwrap();
        assert!(sq.replica_groups[0].sub_quorum_fail_closed && sq.replica_groups[0].term == tsub && ag_cli(ag_a[sidx]).status().unwrap().role == ReplicaRole::Follower);
        assert_eq!(cc.list_audit(&AuditListRequest { after_seq: 0, limit: 128 }).unwrap().entries.iter().filter(|e| e.action == "cluster_epoch_advance").count(), adv0);
        assert_ne!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos/blk.txt", b"no").await.0, 200);

        let (gh, sh, ps) = (grp.to_hex(), rids[sidx].to_hex(), pki.to_str().unwrap());
        assert!(!Command::new(SiblingBin::Cli.path()).args(["repl", "force-recover", "--group", &gh, "--target", &sh, "--controller", &co, "--pki-dir", ps]).output().unwrap().status.success());
        let rec: Value = serde_json::from_slice(&run_bin_ok(SiblingBin::Cli, &["repl", "force-recover", "--group", &gh, "--target", &sh, "--confirm-subquorum-recovery", "--reason", "e2e", "--controller", &co, "--pki-dir", ps], &[]).stdout).unwrap();
        assert!(rec["ok"] == true && rec["group"]["sub_quorum_fail_closed"] == false && rec["group"]["leader_replica"] == sh);
        let af = cc.list_audit(&AuditListRequest { after_seq: 0, limit: 128 }).unwrap();
        verify_audit_chain(&af.entries, Some([0; 32])).unwrap();
        assert!(af.entries.iter().any(|e| e.action == "force_recover_subquorum" && e.confirmation_digest.is_some()));

        conp.terminate_and_wait();
        s3p.terminate_and_wait();
        if sidx == 1 { a2.terminate_and_wait(); } else { a3.terminate_and_wait(); }
        ctrl_p.terminate_and_wait();
    });
}

#[test]
fn msa_sf25_sf27_three_node_slab_failover_rpo0_degrades_to_rs11() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();
        let a = reserve_loopback_addrs(12);
        let (ag_a, ag_m) = ([a[2], a[3], a[4]], [a[5], a[6], a[7]]);
        let (mut ctrl_p, co, pki) = init_single_controller(dir.path(), a[0], a[1], "msa-sf25", 62, &logs);
        let cc = ControllerClient::connect_mtls_files(vec![co.clone()], &pki).unwrap();
        let (grp, rids) = (id_group(62), [id_replica(21), id_replica(22), id_replica(23)]);
        let (_rcfg, [mut a1, mut a2, mut a3]) = boot_replicated_agents(dir.path(), &co, &cc, grp, rids, ag_a, ag_m, &logs);
        let mut conp = spawn_console(SiblingBin::ConsoleAdmin, dir.path(), "sf25", a[10], a[11], &cauth(&co, &issue_token_rpc(&cc, PeerRole::Console, "console-sf25"), &dir.path().join("pki-con")), &logs);
        let mut s3p = spawn_s3(dir.path(), "sf25", a[8], a[9], &cauth(&co, &issue_token_rpc(&cc, PeerRole::GatewayS3, "gw-s3-sf25"), &dir.path().join("pki-s3")), &logs);
        let edge = EdgePeerClient::enroll(&cc, &co, "edge-1");
        let (http, con_o) = (edge.clone(), EdgePeerClient::origin(a[10]));

        let (ck, csrf) = login_admin(&http, &con_o).await;
        let (s3_ak, s3_sk) = create_sa(&http, &con_o, &ck, &csrf, "sf25-s3", r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#).await;

        // Write > 1 MiB across 3-node RS(2,1) cluster (2 x 768 KiB = 1.5 MiB via ApprovalJournal +
        // SlabFabric RS(2,1)) before killing leader agent-1.
        let part_len = 768 * 1024usize;
        let pre_a: Vec<u8> = (0..part_len).map(|i| ((i * 131 + 17) % 251) as u8).collect();
        let pre_b: Vec<u8> = (0..part_len).map(|i| ((i * 97 + 53) % 239) as u8).collect();
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos", b"").await.0, 200);
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos/slab-pre-a.bin", &pre_a).await.0, 200);
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos/slab-pre-b.bin", &pre_b).await.0, 200);
        let (ca, cert, key) = read_pki_bundle(&pki);
        let ag_cli = |addr: SocketAddr| AgentClient::with_tls(ClientConfig::mtls(addr), &ca, &cert, &key).unwrap();
        wait_until(10, "followers apply pre-failover >1MiB objects", || {
            (ag_cli(ag_a[1]).status().unwrap().applied_order >= 2
                && ag_cli(ag_a[2]).status().unwrap().applied_order >= 2)
                .then_some(())
        });

        // Kill leader agent-1 (2/3 healthy -> RS(2,1) must degrade to RS(1,1) cleanly without crashing).
        a1.kill_and_wait();
        let (_nidx, _pterm) = wait_until(15, "SF-25 survivor promotion", || {
            let s = cc.cluster_snapshot().ok()?;
            let g = &s.replica_groups[0];
            (g.term >= AuthorityTerm(2)
                && g.leader_replica != rids[0]
                && !g.sub_quorum_fail_closed
                && s.agents.iter().any(|x| x.replica_id == g.leader_replica && x.role == ReplicaRole::Primary && x.node_state == NodeState::Active))
                .then(|| (rids.iter().position(|id| *id == g.leader_replica).unwrap(), g.term))
        });

        // Read 100% of > 1 MiB pre-failover bytes intact from surviving 2 nodes (RPO=0).
        let dl = Instant::now() + Duration::from_secs(15);
        loop {
            let (sta, gota) = s3(&edge, a[8], &s3_ak, &s3_sk, "GET", "/photos/slab-pre-a.bin", b"").await;
            let (stb, gotb) = s3(&edge, a[8], &s3_ak, &s3_sk, "GET", "/photos/slab-pre-b.bin", b"").await;
            if sta == 200 && stb == 200 && gota == pre_a && gotb == pre_b {
                break;
            }
            assert!(Instant::now() < dl, "timed out reading >1MiB objects after leader kill: ({sta}, {stb})");
            thread::sleep(Duration::from_millis(100));
        }

        // Write & read > 1 MiB post-failover under degraded 2/3 membership (RS(2,1) -> RS(1,1)).
        let post_len = 640 * 1024usize;
        let post_a: Vec<u8> = (0..post_len).map(|i| ((i * 73 + 41) % 241) as u8).collect();
        let post_b: Vec<u8> = (0..post_len).map(|i| ((i * 59 + 83) % 233) as u8).collect();
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos/slab-post-a.bin", &post_a).await.0, 200);
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "PUT", "/photos/slab-post-b.bin", &post_b).await.0, 200);
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "GET", "/photos/slab-post-a.bin", b"").await, (200, post_a));
        assert_eq!(s3(&edge, a[8], &s3_ak, &s3_sk, "GET", "/photos/slab-post-b.bin", b"").await, (200, post_b));

        conp.terminate_and_wait();
        s3p.terminate_and_wait();
        a2.terminate_and_wait();
        a3.terminate_and_wait();
        ctrl_p.terminate_and_wait();
    });
}

#[test]
fn port_lease_assigns_disjoint_ranges_across_concurrent_runs_and_distinct_tmpdirs() {
    use std::collections::BTreeSet;

    let tmp_a = tempfile::tempdir().unwrap();
    let tmp_b = tempfile::tempdir().unwrap();

    // Two concurrent runs probing from the exact same start_block (as happens when
    // independent test runs use distinct TMPDIRs with no shared lock file) must still
    // receive mathematically disjoint port blocks enforced by the OS kernel.
    let lease_a = reserve_loopback_addrs_from(14, 0);
    let lease_b = reserve_loopback_addrs_from(14, 0);
    let set_a: BTreeSet<u16> = lease_a.iter().map(SocketAddr::port).collect();
    let set_b: BTreeSet<u16> = lease_b.iter().map(SocketAddr::port).collect();
    assert_eq!(set_a.len(), 14);
    assert_eq!(set_b.len(), 14);
    assert!(
        set_a.is_disjoint(&set_b),
        "concurrent leases collided: {set_a:?} vs {set_b:?}"
    );

    // While `lease_a` is live, its kernel anchor port cannot be bound by another caller.
    let anchor_a = lease_a._anchor.local_addr().unwrap();
    assert!(TcpListener::bind(anchor_a).is_err());

    // Zero lock files are written to either temp directory.
    assert!(fs::read_dir(tmp_a.path()).unwrap().next().is_none());
    assert!(fs::read_dir(tmp_b.path()).unwrap().next().is_none());

    // Dropping the first lease releases its anchor; any subsequent lease remains
    // disjoint from the still-active second lease without assuming exclusive global
    // ownership of the pool across parallel test runs.
    drop(lease_a);
    let lease_c = reserve_loopback_addrs_from(14, 0);
    let set_c: BTreeSet<u16> = lease_c.iter().map(SocketAddr::port).collect();
    assert_eq!(set_c.len(), 14);
    assert!(set_c.is_disjoint(&set_b));
}

#[test]
fn msa_gateway_entrypoint_lifecycle() {
    use SiblingBin::*;
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let ports = reserve_loopback_addrs(34);
    let mut pki = super::TestPki::new("gateway-startup");
    let mut issue = |role: PeerRole| {
        let (cert, key) = pki.issue(role, role.as_str());
        let path = dir.join(role.as_str());
        write_pki_files_atomic(&path, &pki.ca_pem, &cert, &key).unwrap();
        path
    };
    let image = dir.join("agent.img");
    run_bin_ok(
        Cli,
        &[
            "storage",
            "create-image",
            image.to_str().unwrap(),
            "67108864",
        ],
        &[],
    );
    let mut agent = spawn_svc(
        Agent,
        "agent",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=agent\nGAMJA_DEVICES={}\nGAMJA_AGENT_BIND={}\nGAMJA_METRICS_BIND={}\nGAMJA_TLS_DIR={}\nGAMJA_NFS_DATASET=20\nGAMJA_NFS_CREATE=true\nGAMJA_AGENT_ALLOW_CONSOLE_ADMIN=true",
            image.display(),
            ports[0],
            ports[1],
            issue(PeerRole::Agent).display()
        ),
        ports[1],
        dir,
    );
    // Seed the read-only gateways' authority through the normal admin bootstrap.
    let mut admin = spawn_console(
        ConsoleAdmin,
        dir,
        "startup",
        ports[32],
        ports[33],
        &format!(
            "GAMJA_AGENT={}\nGAMJA_TLS_DIR={}",
            ports[0],
            issue(PeerRole::Console).display()
        ),
        dir,
    );
    let bad = dir.join("invalid.toml");
    fs::write(&bad, "unrecognized_setting = true").unwrap();
    for (i, (bin, role)) in [
        (GwNfs, PeerRole::GatewayNfs),
        (GwS3, PeerRole::GatewayS3),
        (GwRegistry, PeerRole::GatewayRegistry),
        (GwWebdav, PeerRole::GatewayWebdav),
        (GwTable, PeerRole::GatewayTable),
        (GwSqs, PeerRole::GatewaySqs),
        (GwRdb, PeerRole::GatewayRdb),
        (GwKvstore, PeerRole::GatewayKvstore),
        (GwFunction, PeerRole::GatewayFunction),
        (Id, PeerRole::IdVault),
    ]
    .into_iter()
    .enumerate()
    {
        let name = role.as_str();
        for verb in ["serve", "check-config"] {
            let status = Command::new(bin.path())
                .arg(verb)
                .arg(&bad)
                .output()
                .unwrap()
                .status;
            assert_eq!(status.code(), Some(1), "{name} {verb}");
        }
        let [bind, metrics, secondary] = ports[2 + i * 3..5 + i * 3] else {
            unreachable!()
        };
        let extra = match bin {
            GwNfs => "state_dataset=20\nroot_dataset=20".to_owned(),
            GwRdb => format!("data_api_bind='{secondary}'"),
            GwKvstore => format!(
                "api_bind='{secondary}'\npublic_endpoint_host='localhost'\npublic_endpoint_port=6379"
            ),
            _ => String::new(),
        };
        let path = dir.join(format!("{name}.toml"));
        fs::write(
            &path,
            format!("bind='{bind}'\nmetrics_bind='{metrics}'\n{extra}"),
        )
        .unwrap();
        let path = path.to_str().unwrap();
        let env = format!(
            "GAMJA_AGENT={}\nGAMJA_TLS_DIR={}\nGAMJA_NODE_ID={name}",
            ports[0],
            issue(role).display()
        );
        run_bin_ok(bin, &["check-config", path], &[]);
        let mut gateway = spawn_svc(bin, name, &["serve", path], &env, metrics, dir);
        run_bin_ok(bin, &["probe", &format!("http://{metrics}/readyz")], &[]);
        gateway.terminate_and_wait();
    }
    admin.terminate_and_wait();
    agent.terminate_and_wait();
}
