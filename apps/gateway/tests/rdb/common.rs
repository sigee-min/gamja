#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use base64::{Engine, engine::general_purpose::STANDARD as B64};
use bytes::{BufMut, BytesMut};
use contracts::{
    controller::PeerRole,
    rdb::{
        RdbBatchExecuteResp, RdbBeginTxResp, RdbCommandTag, RdbCopyOutResp, RdbDescribeResp,
        RdbError, RdbErrorCode, RdbFuture, RdbIsolationLevel, RdbPort, RdbQueryResult,
        RdbRoleAuthInfo, RdbSessionContext, RdbTxId, RdbValue, ScramVerifier,
    },
};
use gamja_gateway::rdb::{
    PgTlsMode,
    auth::RdsIamVerifier,
    pgwire::{
        PgWireLimits, PgWireServer, PreAuthMemoryBudget,
        codec::{PG_PROTOCOL_V3, PG_SSL_REQUEST},
        serve_pgwire,
        session::PgConnContext,
    },
};
use gateway_kit::http::{ClusterTlsReloader, ClusterTlsSlot};
use model::crypto::{hmac_sha256, pbkdf2_hmac_sha256, sha256};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, now_secs};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinHandle,
    time::timeout,
};
use tokio_rustls::TlsConnector;

pub fn pg_iam() -> Arc<RdsIamVerifier> {
    Arc::new(RdsIamVerifier::new("us-east-1", "default", 300, true, None))
}

pub fn pg_context(backend: Arc<dyn RdbPort>, limits: &PgWireLimits, is_tls: bool) -> PgConnContext {
    PgConnContext {
        backend,
        iam_verifier: pg_iam(),
        preauth_memory_budget: limits.preauth_memory_budget.clone(),
        max_frame_bytes: limits.max_frame_bytes,
        frame_read_timeout: limits.frame_read_timeout,
        frame_memory_budget: limits.frame_memory_budget.clone(),
        cluster: "default".into(),
        peer_ip: None,
        is_tls,
        pid: 1001,
        secret: 7,
    }
}

pub struct PgListener {
    pub addr: SocketAddr,
    pub backend: Arc<StubRdbPort>,
    pub budget: Arc<PreAuthMemoryBudget>,
    stop: watch::Sender<bool>,
    handle: JoinHandle<model::Result<()>>,
}

impl PgListener {
    pub async fn start(
        max_connections: usize,
        timeout: Duration,
        slot: Option<ClusterTlsSlot>,
        budget: Arc<PreAuthMemoryBudget>,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let backend = Arc::new(StubRdbPort::new("test-secret"));
        let limits = PgWireLimits::new(timeout).with_preauth_memory_budget(budget.clone());
        let mode = if slot.is_some() {
            PgTlsMode::EdgeMtls
        } else {
            PgTlsMode::Direct
        };
        let server =
            PgWireServer::new(backend.clone(), pg_iam(), "default", mode, slot, limits).unwrap();
        let (stop, rx) = watch::channel(false);
        let handle = tokio::spawn(serve_pgwire(
            listener,
            server,
            max_connections,
            Duration::from_secs(1),
            rx,
        ));
        Self {
            addr,
            backend,
            budget,
            stop,
            handle,
        }
    }

    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        self.handle.await.unwrap().unwrap();
        assert_eq!(self.budget.used(), 0);
    }
}

enum RoleMode {
    Default,
    Empty,
    BindingFixture,
}

pub struct StubRdbPort {
    scram: String,
    role_mode: RoleMode,
    pub next_tx: AtomicU64,
    pub lookups: AtomicUsize,
    pub queries: AtomicUsize,
    pub rollbacks: AtomicUsize,
    pub last_rolled_back_tx: AtomicU64,
    pub calls: parking_lot::Mutex<Vec<RdbSessionContext>>,
    pub lookup_delay_until: Option<tokio::time::Instant>,
}

impl StubRdbPort {
    pub fn new(password: &str) -> Self {
        let verifier = ScramVerifier::from_password_with_salt(password, b"0123456789abcdef", 64);
        Self {
            scram: verifier.format(),
            role_mode: RoleMode::Default,
            next_tx: AtomicU64::new(10),
            lookups: AtomicUsize::new(0),
            queries: AtomicUsize::new(0),
            rollbacks: AtomicUsize::new(0),
            last_rolled_back_tx: AtomicU64::new(0),
            calls: Default::default(),
            lookup_delay_until: None,
        }
    }

    pub fn empty_roles() -> Self {
        Self {
            role_mode: RoleMode::Empty,
            ..Self::new("unused")
        }
    }

    pub fn binding_fixture() -> Self {
        Self {
            role_mode: RoleMode::BindingFixture,
            next_tx: AtomicU64::new(1),
            ..Self::new("fixture-password")
        }
    }

    pub fn with_lookup_delay(mut self, until: tokio::time::Instant) -> Self {
        self.lookup_delay_until = Some(until);
        self
    }
}

impl RdbPort for StubRdbPort {
    fn describe_statement<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _sql: &'a str,
        param_oids: &'a [u32],
    ) -> RdbFuture<'a, RdbDescribeResp> {
        self.calls.lock().push(session.clone());
        let param_oids = param_oids.to_vec();
        Box::pin(async move {
            Ok(RdbDescribeResp {
                param_oids,
                columns: Vec::new(),
            })
        })
    }

    fn execute_statement_typed<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        _params: &'a [RdbValue],
        _param_oids: &'a [u32],
        _result_cap: Option<contracts::rdb::RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        self.calls.lock().push(session.clone());
        let is_begin = sql.trim().eq_ignore_ascii_case("BEGIN");
        let tx = if is_begin {
            Some(RdbTxId(self.next_tx.fetch_add(1, Ordering::SeqCst)))
        } else {
            session.tx_id
        };
        let tag = if is_begin {
            RdbCommandTag::Begin
        } else {
            RdbCommandTag::Select(1)
        };
        Box::pin(async move { Ok(RdbQueryResult::empty(tag, tx)) })
    }

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        self.calls.lock().push(session.clone());
        Box::pin(async { Ok(RdbBatchExecuteResp { results: vec![] }) })
    }

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        self.calls.lock().push(session.clone());
        let id = self.next_tx.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move { Ok(RdbBeginTxResp { tx_id: RdbTxId(id) }) })
    }

    fn commit_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        self.calls.lock().push(session.clone());
        Box::pin(async { Ok(()) })
    }

    fn rollback_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        self.calls.lock().push(session.clone());
        self.rollbacks.fetch_add(1, Ordering::SeqCst);
        self.last_rolled_back_tx.store(tx_id.0, Ordering::SeqCst);
        Box::pin(async { Ok(()) })
    }

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        let tx = session.tx_id;
        Box::pin(async move { Ok(RdbQueryResult::empty(RdbCommandTag::Copy(0), tx)) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unused")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let role = role_name.to_owned();
        if matches!(self.role_mode, RoleMode::Empty) {
            let msg = format!("role \"{role}\" does not exist");
            return Box::pin(async move { Err(RdbError::new(RdbErrorCode::InvalidPassword, msg)) });
        }
        if matches!(self.role_mode, RoleMode::BindingFixture) {
            assert!(matches!(cluster, "orders" | "default"));
            let verifier =
                |pw| ScramVerifier::from_password_with_salt(pw, b"fixture-salt", 4096).format();
            return Box::pin(async move {
                match role.as_str() {
                    "missing" => Err(RdbError::new(RdbErrorCode::InvalidPassword, "missing")),
                    "internal_err" => Err(RdbError::internal(
                        "internal-rdb-role-lookup-backend-detail",
                    )),
                    _ => Ok(RdbRoleAuthInfo {
                        role_name: if role == "mismatch" {
                            "other".into()
                        } else {
                            role.clone()
                        },
                        can_login: role != "disabled",
                        is_superuser: false,
                        has_rds_iam: false,
                        scram_verifier: match role.as_str() {
                            "absent" => None,
                            "malformed" => Some("invalid".into()),
                            "wrong" => Some(verifier("different")),
                            _ => Some(verifier("fixture-password")),
                        },
                    }),
                }
            });
        }
        let scram = self.scram.clone();
        let delay = self.lookup_delay_until;
        Box::pin(async move {
            if let Some(until) = delay {
                tokio::time::sleep_until(until).await;
            }
            match role.as_str() {
                "scram_user" | "app" | "postgres" => Ok(RdbRoleAuthInfo {
                    role_name: role,
                    can_login: true,
                    is_superuser: false,
                    has_rds_iam: false,
                    scram_verifier: Some(scram),
                }),
                "iam_user" => Ok(RdbRoleAuthInfo {
                    role_name: role,
                    can_login: true,
                    is_superuser: false,
                    has_rds_iam: true,
                    scram_verifier: Some(scram),
                }),
                _ => Err(RdbError::new(
                    RdbErrorCode::InvalidAuthorization,
                    "unknown role",
                )),
            }
        })
    }
}

pub struct TlsFixture {
    pub ca: CaAuthority,
    pub ca_pem: Vec<u8>,
    pub reloader: ClusterTlsReloader,
    pub tls_slot: ClusterTlsSlot,
    pub edge_cert: Vec<u8>,
    pub edge_key: Vec<u8>,
    pub non_edge_cert: Vec<u8>,
    pub non_edge_key: Vec<u8>,
}

pub fn issue_tls(ca: &CaAuthority, serial: u64, role: PeerRole, node: &str) -> (Vec<u8>, Vec<u8>) {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let leaf = ca
        .sign_leaf(&LeafCertSpec {
            serial,
            role,
            node_id: node,
            dns_names: &["localhost".into()],
            ip_addrs: &[ip],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now_secs(),
        })
        .unwrap();
    (leaf.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
}

pub fn build_tls_fixture() -> TlsFixture {
    let (_, ca) = CaAuthority::generate("pgwire-test-ca", now_secs()).unwrap();
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (srv_c, srv_k) = issue_tls(&ca, 1, PeerRole::GatewayRdb, "gw-rdb-1");
    let (edge_cert, edge_key) = issue_tls(&ca, 2, PeerRole::Edge, "edge-1");
    let (non_edge_cert, non_edge_key) = issue_tls(&ca, 3, PeerRole::GatewayS3, "gw-s3-1");
    let reloader = ClusterTlsReloader::new();
    let tls_slot = reloader.install_material(&srv_c, &srv_k, &ca_pem).unwrap();
    TlsFixture {
        ca,
        ca_pem,
        reloader,
        tls_slot,
        edge_cert,
        edge_key,
        non_edge_cert,
        non_edge_key,
    }
}

pub fn build_tls_connector(ca_pem: &[u8], cert_pem: &[u8], key_pem: &[u8]) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(ca_pem).map(Result::unwrap) {
        roots.add(c).unwrap();
    }
    let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem)
        .map(Result::unwrap)
        .collect();
    let key = PrivateKeyDer::from_pem_slice(key_pem).unwrap();
    TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(certs, key)
            .unwrap(),
    ))
}

pub fn encode_startup_packet(params: &[(&str, &str)]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    buf.put_i32(0);
    buf.put_i32(PG_PROTOCOL_V3);
    for &(k, v) in params {
        buf.put_slice(k.as_bytes());
        buf.put_u8(0);
        buf.put_slice(v.as_bytes());
        buf.put_u8(0);
    }
    buf.put_u8(0);
    let len = buf.len() as i32;
    buf[0..4].copy_from_slice(&len.to_be_bytes());
    buf.to_vec()
}

pub fn encode_ssl_request() -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&8i32.to_be_bytes());
    out[4..8].copy_from_slice(&PG_SSL_REQUEST.to_be_bytes());
    out
}

pub async fn write_frontend_frame<W: AsyncWrite + Unpin>(w: &mut W, tag: u8, body: &[u8]) {
    let mut frame = BytesMut::with_capacity(5 + body.len());
    frame.put_u8(tag);
    frame.put_i32((4 + body.len()) as i32);
    frame.put_slice(body);
    w.write_all(&frame).await.unwrap();
    w.flush().await.unwrap();
}

pub async fn try_read_backend_frame<R: AsyncRead + Unpin>(r: &mut R) -> Option<(u8, Vec<u8>)> {
    let mut tag = [0u8; 1];
    if r.read_exact(&mut tag).await.is_err() {
        return None;
    }
    let len = r.read_i32().await.ok()?;
    assert!(len >= 4);
    let mut body = vec![0u8; (len as usize) - 4];
    if !body.is_empty() {
        r.read_exact(&mut body).await.ok()?;
    }
    Some((tag[0], body))
}

pub async fn read_backend_frame<R: AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
    try_read_backend_frame(r)
        .await
        .expect("expected backend frame")
}

pub fn extract_sqlstate(body: &[u8]) -> Option<String> {
    let mut i = 0;
    while i < body.len() {
        let code = body[i];
        i += 1;
        if code == 0 {
            break;
        }
        let end = body[i..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(body.len() - i);
        let val = String::from_utf8_lossy(&body[i..i + end]).into_owned();
        if code == b'C' {
            return Some(val);
        }
        i += end + 1;
    }
    None
}

pub async fn finish_scram_after_auth_sasl<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    user: &str,
    password: &str,
) {
    let bare = format!("n={user},r=boundsNonce123456");
    let first = format!("n,,{bare}");
    let mut init = BytesMut::new();
    init.put_slice(b"SCRAM-SHA-256\0");
    init.put_i32(first.len() as i32);
    init.put_slice(first.as_bytes());
    write_frontend_frame(stream, b'p', &init).await;

    let (tag, body) = read_backend_frame(stream).await;
    assert_eq!(
        (tag, i32::from_be_bytes(body[0..4].try_into().unwrap())),
        (b'R', 11)
    );
    let sf = std::str::from_utf8(&body[4..]).unwrap();
    let (mut nonce, mut salt_b64, mut iters) = ("", "", 64u32);
    for part in sf.split(',') {
        if let Some(v) = part.strip_prefix("r=") {
            nonce = v;
        } else if let Some(v) = part.strip_prefix("s=") {
            salt_b64 = v;
        } else if let Some(v) = part.strip_prefix("i=") {
            iters = v.parse().unwrap();
        }
    }
    let salted = pbkdf2_hmac_sha256(password.as_bytes(), &B64.decode(salt_b64).unwrap(), iters);
    let ck = hmac_sha256(&salted, b"Client Key");
    let sk = sha256(&ck);
    let wp = format!("c={},r={nonce}", B64.encode(b"n,,"));
    let sig = hmac_sha256(&sk, format!("{bare},{sf},{wp}").as_bytes());
    let proof: [u8; 32] = std::array::from_fn(|i| ck[i] ^ sig[i]);
    write_frontend_frame(
        stream,
        b'p',
        format!("{wp},p={}", B64.encode(proof)).as_bytes(),
    )
    .await;

    loop {
        let (tag, _) = read_backend_frame(stream).await;
        if tag == b'Z' {
            return;
        }
        assert_ne!(tag, b'E', "unexpected auth error");
    }
}

pub async fn complete_scram_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    user: &str,
    password: &str,
) {
    stream
        .write_all(&encode_startup_packet(&[
            ("user", user),
            ("database", "postgres"),
        ]))
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let (tag, body) = read_backend_frame(stream).await;
    assert_eq!(
        (tag, i32::from_be_bytes(body[0..4].try_into().unwrap())),
        (b'R', 10)
    );
    finish_scram_after_auth_sasl(stream, user, password).await;
}

pub async fn assert_peer_closed(stream: &mut TcpStream, wait: Duration) {
    let mut buf = [0u8; 16];
    let res = timeout(wait, stream.read(&mut buf))
        .await
        .expect("timed out waiting for server to close peer");
    assert!(
        matches!(res, Ok(0) | Err(_)),
        "expected EOF/reset, got {res:?}"
    );
}
