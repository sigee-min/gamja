#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod concurrency;
mod errors;
mod rpc_mux;
mod security;
mod streaming;

use crate::{
    ClientConfig, ObjectClient, ServerConfig, ServerHandle, start_objects,
    wire::{self, Encoder},
};
use contracts::ObjectService;
use model::{DatasetId, ObjectCondition, Result};
use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";

pub(crate) struct MtlsPair {
    pub ca_pem: Vec<u8>,
    pub srv_cert: Vec<u8>,
    pub srv_key: Vec<u8>,
    pub cli_cert: Vec<u8>,
    pub cli_key: Vec<u8>,
}

pub(crate) fn mtls_pair(
    cn: &str,
    srv_role: pki::PeerRole,
    cli_role: pki::PeerRole,
) -> Result<MtlsPair> {
    let now = pki::now_secs();
    let (ca_mat, ca) = pki::CaAuthority::generate(cn, now)?;
    let skp = pki::generate_keypair_and_pop(|_| vec![])?;
    let ckp = pki::generate_keypair_and_pop(|_| vec![])?;
    let dns = ["localhost".to_owned()];
    let ips = [IpAddr::V4(Ipv4Addr::LOCALHOST)];
    let sc = ca.sign_leaf(&pki::LeafCertSpec {
        serial: 1,
        role: srv_role,
        node_id: "srv-1",
        pubkey_sec1: &skp.pubkey_sec1,
        dns_names: &dns,
        ip_addrs: &ips,
        ttl_secs: 3600,
        now_unix_secs: now,
    })?;
    let cc = ca.sign_leaf(&pki::LeafCertSpec {
        serial: 2,
        role: cli_role,
        node_id: "cli-1",
        pubkey_sec1: &ckp.pubkey_sec1,
        dns_names: &[],
        ip_addrs: &[],
        ttl_secs: 3600,
        now_unix_secs: now,
    })?;
    Ok(MtlsPair {
        ca_pem: ca_mat.cert_pem.into_bytes(),
        srv_cert: sc.cert_pem.into_bytes(),
        srv_key: skp.key_pem.as_bytes().to_vec(),
        cli_cert: cc.cert_pem.into_bytes(),
        cli_key: ckp.key_pem.as_bytes().to_vec(),
    })
}

fn config() -> ServerConfig {
    let mut c = ServerConfig::loopback(0, TOKEN);
    c.request_timeout = Duration::from_secs(3);
    c.max_workers = 2;
    c.max_connections = 4;
    c
}

fn mk_pool() -> (tempfile::TempDir, pool::Pool) {
    let dir = tempfile::tempdir().unwrap();
    let p = pool::Pool::create_image(
        dir.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    (dir, p)
}

fn object_server() -> (
    tempfile::TempDir,
    Arc<dyn ObjectService>,
    ServerHandle,
    ObjectClient,
) {
    let (dir, p) = mk_pool();
    let svc = p.offline_user_objects();
    let s = start_objects(config(), svc.clone(), 1).unwrap();
    let c = ObjectClient::with_config(ClientConfig::new(s.address(), TOKEN), 1).unwrap();
    (dir, svc, s, c)
}

fn encode_req_head(
    path: &str,
    token: Option<&str>,
    extra: &[(&str, &str)],
    decl: Option<u64>,
) -> Result<Vec<u8>> {
    let mut headers = vec![(
        "content-type".to_owned(),
        b"application/x-gamja-rpc".to_vec(),
    )];
    if let Some(t) = token {
        headers.push((
            "authorization".to_owned(),
            format!("Bearer {t}").into_bytes(),
        ));
    }
    headers.extend(
        extra
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.as_bytes().to_vec())),
    );
    crate::rpc::frame::RequestHead {
        path: path.to_owned(),
        declared_len: decl,
        headers,
    }
    .encode()
}

fn read_gjrpc_resp(stream: &mut TcpStream) -> Result<(u16, Vec<u8>)> {
    use crate::rpc::frame::{FrameHeader, HEADER_BYTES, ResponseHead};
    let (mut out, mut status) = (Vec::new(), None);
    loop {
        let mut raw = [0u8; HEADER_BYTES];
        stream.read_exact(&mut raw)?;
        let hdr = FrameHeader::decode(&raw)?;
        let mut payload = vec![0u8; hdr.payload_len as usize];
        if !payload.is_empty() {
            stream.read_exact(&mut payload)?;
        }
        if hdr.is_credit() {
            continue;
        }
        if status.is_none() {
            let (head, n) = ResponseHead::decode(&payload)?;
            status = Some(head.status);
            out.extend_from_slice(&payload[n..]);
        } else {
            out.extend_from_slice(&payload);
        }
        if hdr.is_fin() {
            return Ok((status.unwrap_or(500), out));
        }
    }
}

fn send_frame(
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    tok: Option<&str>,
    extra: &[(&str, &str)],
    decl: Option<u64>,
    fin: bool,
) -> Result<TcpStream> {
    use crate::rpc::{
        frame::{FLAG_FIN, FrameHeader},
        qos::{opcode_for_route, tier_for_route},
    };
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut payload = encode_req_head(path, tok, extra, decl.or(Some(body.len() as u64)))?;
    if fin || !body.is_empty() {
        payload.extend_from_slice(body);
    }
    let flags = if fin { FLAG_FIN } else { 0 };
    let hdr = FrameHeader::new(
        tier_for_route(path),
        flags,
        opcode_for_route(path),
        1,
        payload.len() as u32,
        1024,
    )?;
    s.write_all(&hdr.encode())?;
    s.write_all(&payload)?;
    Ok(s)
}

fn raw(
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    tok: Option<&str>,
    extra: &[(&str, &str)],
) -> Result<(u16, Vec<u8>)> {
    let mut s = send_frame(addr, path, body, tok, extra, None, true)?;
    read_gjrpc_resp(&mut s)
}

fn raw_with_headers(
    addr: SocketAddr,
    path: &str,
    body: &[u8],
    tok: Option<&str>,
    extra: &[(&str, &str)],
    decl: Option<u64>,
    send_body: bool,
) -> Result<(u16, Vec<u8>)> {
    let mut s = send_frame(
        addr,
        path,
        if send_body { body } else { &[] },
        tok,
        extra,
        decl,
        send_body,
    )?;
    read_gjrpc_resp(&mut s)
}

fn lost_reply(addr: SocketAddr, path: &str, body: &[u8], extra: &[(&str, &str)]) -> Result<()> {
    let s = send_frame(addr, path, body, Some(TOKEN), extra, None, true)?;
    s.shutdown(Shutdown::Both)?;
    Ok(())
}

fn retry_put(client: &ObjectClient, key: &str, bytes: &[u8]) -> Result<model::ObjectInfo> {
    let mut last = model::Error::OutcomeUnknown("retry budget exhausted".into());
    for _ in 0..100 {
        match client.put_object_bytes(DatasetId(7), key, bytes, ObjectCondition::Any, &[]) {
            Ok(info) => return Ok(info.into_info()),
            Err(e @ (model::Error::ResourceExhausted(_) | model::Error::OutcomeUnknown(_))) => {
                last = e;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
    Err(last)
}
